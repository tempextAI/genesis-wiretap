//! genesis-wiretap CLI. Hand-rolled flags per the `genesis-serve` precedent.

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[path = "cli/assets.rs"]
mod assets;
#[path = "cli/capture.rs"]
mod capture;
#[path = "cli/console.rs"]
mod console;
#[path = "cli/exec.rs"]
mod exec;
#[path = "cli/flags.rs"]
mod flags;
#[path = "cli/gates.rs"]
mod gates;
#[path = "cli/listen.rs"]
mod listen;
#[path = "cli/mcp_call.rs"]
mod mcp_call;
#[path = "cli/transfer.rs"]
mod transfer;
#[path = "cli/usage.rs"]
mod usage;
#[path = "cli/view.rs"]
mod view;

use assets::*;
use capture::*;
use console::*;
use exec::*;
use flags::*;
use gates::*;
use listen::*;
use mcp_call::*;
use transfer::*;
use usage::*;
use view::*;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use genesis_wiretap::log::{WireEvent, WireLog};
use genesis_wiretap::proxy::{
    ConsoleRouter, ProxyState, ReplayRoute, apply_bind_policy, console_html, console_lease, router,
};
use genesis_wiretap::security::LeaseAuthorizer;
use genesis_wiretap::service::ServiceError;

fn exit_error(code: i32, error: &str) -> ! {
    eprintln!("genesis-wiretap: {error}");
    std::process::exit(code);
}

fn checked<T>(result: Result<T, String>) -> T {
    result.unwrap_or_else(|error| exit_error(2, &error))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first().map(String::as_str) else {
        print_usage();
        std::process::exit(2);
    };
    if mode == "--help" || mode == "-h" || mode == "help" {
        print_usage();
        return;
    }
    if mode == "--version" || mode == "-v" {
        println!("genesis-wiretap {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let rest = &args[1..];
    let parsed_mode = CliMode::parse(mode);
    let unique: &[&str] = match parsed_mode {
        Some(CliMode::Stdio) => stdio_command(rest).await,
        Some(CliMode::Exec) => exec_command(rest).await,
        Some(CliMode::McpCall) => mcp_call_command(rest).await,
        Some(CliMode::Connectors) => std::process::exit(checked(run_connectors(rest))),
        Some(CliMode::Plugin) => std::process::exit(checked(run_plugin(rest).await)),
        Some(CliMode::Describe | CliMode::Health | CliMode::Version) => &["format"],
        Some(CliMode::Api) => &["log", "demo", "tshark", "format"],
        Some(CliMode::Tui) => &[
            "log",
            "demo",
            "tshark",
            "replay-target",
            "theme",
            "width",
            "height",
        ],
        _ => &[],
    };
    let flags = checked(Flags::parse_with_unique(rest, unique));
    if let Some(cli_mode) = parsed_mode
        && matches!(
            cli_mode,
            CliMode::Describe | CliMode::Health | CliMode::Version
        )
    {
        if let Some(allowed) = cli_mode.allowed_flags() {
            checked(flags.ensure_only(cli_mode.as_str(), allowed));
        }
        checked(parse_meta_format(
            cli_mode.as_str(),
            &flags,
            cli_mode == CliMode::Version,
        ));
    }
    // `genesis-wiretap <mode> --help` prints usage instead of demanding the
    // mode's required flags.
    if flags.has("help") {
        print_usage();
        return;
    }
    let Some(cli_mode) = parsed_mode else {
        exit_error(2, &format!("unknown mode {mode:?} (see --help)"));
    };
    if let Some(allowed) = cli_mode.allowed_flags() {
        checked(flags.ensure_only(cli_mode.as_str(), allowed));
    }
    if cli_mode == CliMode::Sanitize {
        checked(flags.validate_sanitize());
    }
    if cli_mode == CliMode::Tail
        && let Some(expr) = flags.get("filter")
    {
        checked(genesis_wiretap::inspect::FilterExpr::parse_strict(expr));
    }
    if cli_mode == CliMode::Export {
        checked(validate_export_flags(&flags));
    }
    if cli_mode == CliMode::Import {
        checked(validate_import_flags(&flags));
    }
    if cli_mode == CliMode::Intercept {
        checked(intercept_config(&flags));
    }
    if let Err(error) = dispatch(cli_mode, flags).await {
        exit_error(1, &error);
    }
}

async fn dispatch(mode: CliMode, flags: Flags) -> Result<(), String> {
    match mode {
        CliMode::Proxy => run_proxy(flags).await,
        CliMode::Console => run_console(flags).await,
        CliMode::Workbench => run_workbench(flags).await,
        CliMode::Intercept => run_intercept(flags).await,
        CliMode::TrustEnv => run_trust_env(flags).await,
        CliMode::Export => tokio::task::spawn_blocking(move || run_export(flags))
            .await
            .unwrap_or_else(|join| Err(join.to_string())),
        CliMode::Import => tokio::task::spawn_blocking(move || run_import(flags))
            .await
            .unwrap_or_else(|join| Err(join.to_string())),
        CliMode::Tail => run_tail(flags).await,
        CliMode::Tui | CliMode::Api => {
            let interactive = mode == CliMode::Tui;
            tokio::task::spawn_blocking(move || inspect(flags, interactive))
                .await
                .unwrap_or_else(|join| Err(join.to_string()))
        }
        CliMode::Compare => run_compare(flags).await,
        CliMode::Run => run_script(flags).await,
        CliMode::Replay => run_replay(flags).await,
        CliMode::Doctor => match run_doctor(flags).await {
            Ok(0) => Ok(()),
            Ok(code) => std::process::exit(code),
            Err(error) => Err(error),
        },
        CliMode::Sanitize => run_sanitize(flags).await,
        CliMode::Up => run_up(flags).await,
        CliMode::Sidecar => run_sidecar(flags).await,
        CliMode::Describe => {
            println!(
                "{}",
                serde_json::json!(genesis_wiretap::service::WiretapService::new().describe())
            );
            Ok(())
        }
        CliMode::Health => {
            println!(
                "{}",
                serde_json::json!(genesis_wiretap::service::WiretapService::new().health())
            );
            Ok(())
        }
        CliMode::Version => {
            match parse_meta_format("version", &flags, true)? {
                MetaFormat::Json => println!(
                    "{}",
                    serde_json::json!(genesis_wiretap::service::WiretapService::new().version())
                ),
                MetaFormat::Human => {
                    println!("genesis-wiretap {}", env!("CARGO_PKG_VERSION"));
                }
            }
            Ok(())
        }
        CliMode::Mcp => run_mcp().await,
        CliMode::Stdio
        | CliMode::Connectors
        | CliMode::Plugin
        | CliMode::Exec
        | CliMode::McpCall => Err(format!("mode {} runs before flag dispatch", mode.as_str())),
    }
}

#[cfg(test)]
#[path = "cli/tests.rs"]
mod tests;
