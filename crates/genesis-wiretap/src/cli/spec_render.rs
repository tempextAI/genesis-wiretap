//! Renderers for shell completion scripts (`bash`, `zsh`, `fish`, `powershell`)
//! and the `man(1)` roff manual page from `cli/spec.rs`.

use super::spec::{COMMAND_SPECS, CommandSpec, ShellKind};

fn all_mode_names() -> String {
    let mut out = String::with_capacity(256);
    for (idx, spec) in COMMAND_SPECS.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(spec.name());
    }
    out
}

fn format_flag_list(spec: &CommandSpec) -> String {
    let mut out = String::with_capacity(spec.flags.len() * 14 + 8);
    for sub in spec.subcommands {
        out.push_str(sub);
        out.push(' ');
    }
    for flag in spec.flags {
        out.push_str("--");
        out.push_str(flag);
        out.push(' ');
    }
    out.push_str("--help");
    out
}

fn render_bash() -> String {
    let modes = all_mode_names();
    let mut out = String::with_capacity(4096);
    out.push_str("# bash completion for genesis-wiretap\n");
    out.push_str("_genesis_wiretap_completions() {\n");
    out.push_str("  local cur prev cmd\n");
    out.push_str("  cur=\"${COMP_WORDS[COMP_CWORD]}\"\n");
    out.push_str("  prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n");
    out.push_str("  if [[ ${COMP_CWORD} -eq 1 ]]; then\n");
    out.push_str("    COMPREPLY=( $(compgen -W \"");
    out.push_str(&modes);
    out.push_str(" --help --version\" -- \"${cur}\") )\n");
    out.push_str("    return 0\n");
    out.push_str("  fi\n");
    out.push_str("  cmd=\"${COMP_WORDS[1]}\"\n");
    out.push_str("  case \"${cmd}\" in\n");
    for spec in COMMAND_SPECS {
        out.push_str("    ");
        out.push_str(spec.name());
        out.push_str(")\n      COMPREPLY=( $(compgen -W \"");
        out.push_str(&format_flag_list(spec));
        out.push_str("\" -- \"${cur}\") )\n      return 0\n      ;;\n");
    }
    out.push_str("  esac\n}\n");
    out.push_str("complete -o default -F _genesis_wiretap_completions genesis-wiretap\n");
    out
}

fn escape_zsh_desc(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\'', "'\\''")
        .replace(':', "\\:")
}

fn render_zsh() -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("#compdef genesis-wiretap\n");
    out.push_str("_genesis_wiretap() {\n");
    out.push_str("  local -a commands\n");
    out.push_str("  commands=(\n");
    for spec in COMMAND_SPECS {
        out.push_str("    '");
        out.push_str(spec.name());
        out.push(':');
        out.push_str(&escape_zsh_desc(spec.summary));
        out.push_str("'\n");
    }
    out.push_str("  )\n");
    out.push_str("  if (( CURRENT == 2 )); then\n");
    out.push_str("    _describe -t commands 'genesis-wiretap command' commands\n");
    out.push_str("    return\n");
    out.push_str("  fi\n");
    out.push_str("  case \"${words[2]}\" in\n");
    for spec in COMMAND_SPECS {
        out.push_str("    ");
        out.push_str(spec.name());
        out.push_str(")\n      compadd --");
        for sub in spec.subcommands {
            out.push_str(" '");
            out.push_str(sub);
            out.push('\'');
        }
        for flag in spec.flags {
            out.push_str(" '--");
            out.push_str(flag);
            out.push('\'');
        }
        out.push_str(" '--help'\n      ;;\n");
    }
    out.push_str("  esac\n}\n");
    out.push_str("if [[ \"$funcstack[1]\" == \"_genesis_wiretap\" ]]; then\n");
    out.push_str("  _genesis_wiretap \"$@\"\n");
    out.push_str("else\n");
    out.push_str("  compdef _genesis_wiretap genesis-wiretap\n");
    out.push_str("fi\n");
    out
}

fn escape_fish(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\'', "\\'")
}

fn render_fish() -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("# fish completion for genesis-wiretap\n");
    for spec in COMMAND_SPECS {
        let name = spec.name();
        out.push_str("complete -c genesis-wiretap -n '__fish_use_subcommand' -a '");
        out.push_str(name);
        out.push_str("' -d '");
        out.push_str(&escape_fish(spec.summary));
        out.push_str("'\n");
        for sub in spec.subcommands {
            out.push_str("complete -c genesis-wiretap -n '__fish_seen_subcommand_from ");
            out.push_str(name);
            out.push_str("' -a '");
            out.push_str(sub);
            out.push_str("'\n");
        }
        for flag in spec.flags {
            out.push_str("complete -c genesis-wiretap -n '__fish_seen_subcommand_from ");
            out.push_str(name);
            out.push_str("' -l '");
            out.push_str(flag);
            out.push_str("'\n");
        }
        out.push_str("complete -c genesis-wiretap -n '__fish_seen_subcommand_from ");
        out.push_str(name);
        out.push_str("' -l 'help'\n");
    }
    out
}

fn render_powershell() -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("# PowerShell completion for genesis-wiretap\n");
    out.push_str(
        "Register-ArgumentCompleter -Native -CommandName 'genesis-wiretap' -ScriptBlock {\n",
    );
    out.push_str("  param($wordToComplete, $commandAst, $cursorPosition)\n");
    out.push_str(
        "  $tokens = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })\n",
    );
    out.push_str("  $commands = @(\n");
    for spec in COMMAND_SPECS {
        out.push_str("    @{ Name = '");
        out.push_str(spec.name());
        out.push_str("'; Desc = '");
        out.push_str(&spec.summary.replace('\'', "''"));
        out.push_str("'; Opts = @(");
        let mut first = true;
        for sub in spec.subcommands {
            if !first {
                out.push_str(", ");
            }
            first = false;
            out.push('\'');
            out.push_str(sub);
            out.push('\'');
        }
        for flag in spec.flags {
            if !first {
                out.push_str(", ");
            }
            first = false;
            out.push_str("'--");
            out.push_str(flag);
            out.push('\'');
        }
        if !first {
            out.push_str(", ");
        }
        out.push_str("'--help') }\n");
    }
    out.push_str("  )\n");
    out.push_str(
        "  if ($tokens.Count -eq 1 -or ($tokens.Count -eq 2 -and $wordToComplete -ne '')) {\n",
    );
    out.push_str(
        "    $commands | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object {\n",
    );
    out.push_str("      [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc)\n");
    out.push_str("    }\n    return\n  }\n");
    out.push_str(
        "  $cmd = $commands | Where-Object { $_.Name -eq $tokens[1] } | Select-Object -First 1\n",
    );
    out.push_str("  if ($null -ne $cmd) {\n");
    out.push_str(
        "    $cmd.Opts | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n",
    );
    out.push_str(
        "      [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterName', $_)\n",
    );
    out.push_str("    }\n  }\n}\n");
    out
}

pub(super) fn render_completions(shell: ShellKind) -> String {
    match shell {
        ShellKind::Bash => render_bash(),
        ShellKind::Zsh => render_zsh(),
        ShellKind::Fish => render_fish(),
        ShellKind::Powershell => render_powershell(),
    }
}

fn roff_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let escaped = line.replace('\\', "\\\\").replace('-', "\\-");
        if escaped.starts_with('.') || escaped.starts_with('\'') {
            out.push_str("\\&");
        }
        out.push_str(&escaped);
    }
    out
}

pub(super) fn render_man_page() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let mut out = String::with_capacity(8192);
    out.push_str(".TH GENESIS\\-WIRETAP 1 \"2026-12-28\" \"genesis\\-wiretap ");
    out.push_str(&roff_escape(version));
    out.push_str("\" \"User Commands\"\n");
    out.push_str(".SH NAME\n");
    out.push_str("genesis\\-wiretap \\- offline protocol debugger for HTTP/1.1, HTTP/2, WebSocket, GraphQL, gRPC, LLM streams, and MCP\n");
    out.push_str(".SH SYNOPSIS\n");
    out.push_str(".B genesis\\-wiretap\n");
    out.push_str(".I COMMAND\n");
    out.push_str("[\\fIOPTIONS\\fR]\n");
    out.push_str(".SH DESCRIPTION\n");
    out.push_str("Genesis Wiretap records, inspects, compares, replays, and sanitizes HTTP, HTTPS, WebSocket, GraphQL, gRPC, LLM provider streams, and stdio JSON\\-RPC protocols from one offline binary.\n");
    out.push_str(".SH COMMANDS\n");
    for spec in COMMAND_SPECS {
        out.push_str(".TP\n.B ");
        out.push_str(&roff_escape(spec.name()));
        if !spec.subcommands.is_empty() {
            out.push(' ');
            for (idx, sub) in spec.subcommands.iter().enumerate() {
                if idx > 0 {
                    out.push('|');
                }
                out.push_str(&roff_escape(sub));
            }
        }
        out.push('\n');
        out.push_str(&roff_escape(spec.summary));
        out.push('\n');
        if !spec.flags.is_empty() {
            out.push_str("Flags: ");
            for (idx, flag) in spec.flags.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str("\\-\\-");
                out.push_str(&roff_escape(flag));
            }
            out.push_str(".\n");
        }
    }
    out.push_str(".SH ENVIRONMENT\n");
    out.push_str(".TP\n.B WIRETAP_CONNECTORS_DIR\nHighest\\-precedence directory searched for custom connectors when \\-\\-connectors\\-dir is omitted.\n");
    out.push_str(".TP\n.B GENESIS_WIRETAP_LEASE_KEY\nKey used for single\\-use capability leases when binding off loopback.\n");
    out.push_str(".SH EXAMPLES\n");
    out.push_str(".TP\nReverse proxy in front of a local server:\n");
    out.push_str("genesis\\-wiretap proxy \\-\\-upstream http://127.0.0.1:3000 \\-\\-listen 4097 \\-\\-open\n");
    out.push_str(".TP\nOne\\-shot HTTPS capture with live Workbench:\n");
    out.push_str("genesis\\-wiretap exec \\-\\-open \\-\\-log session.jsonl \\-\\- curl https://example.com\n");
    out.push_str(".TP\nInstall zsh completions:\n");
    out.push_str("genesis\\-wiretap completions zsh > _genesis\\-wiretap\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completions_and_man_render_for_every_supported_shell() -> Result<(), String> {
        for raw in ["bash", "zsh", "fish", "powershell"] {
            let script = render_completions(ShellKind::parse(raw)?);
            assert!(script.contains("genesis-wiretap"), "{raw}");
            assert!(script.contains("connectors"), "{raw}");
            assert!(script.contains("completions"), "{raw}");
            assert!(script.contains("replay-target"), "{raw}");
            assert!(
                !script.contains("--family"),
                "{raw} must not emit phantom --family"
            );
            assert!(
                !script.contains("--out-dir"),
                "{raw} must not emit phantom --out-dir"
            );
        }
        let zsh = render_completions(ShellKind::Zsh);
        assert!(zsh.contains("compadd --"), "{zsh}");
        assert!(zsh.contains("$funcstack[1]"), "{zsh}");
        assert!(!zsh.contains("_values 'options'"), "{zsh}");

        let fish = render_completions(ShellKind::Fish);
        assert!(fish.contains("-l 'help'"), "{fish}");

        let ps = render_completions(ShellKind::Powershell);
        assert!(
            ps.contains(
                "$tokens.Count -eq 1 -or ($tokens.Count -eq 2 -and $wordToComplete -ne '')"
            ),
            "{ps}"
        );

        assert_eq!(
            roff_escape("ok\n.SH bad\n'quote"),
            "ok\n\\&.SH bad\n\\&'quote"
        );
        assert_eq!(escape_zsh_desc("a\\b:c"), "a\\\\b\\:c");

        let man = render_man_page();
        assert!(man.contains(".TH GENESIS\\-WIRETAP 1"));
        assert!(man.contains(".SH COMMANDS"));
        assert!(man.contains("completions"));
        assert!(man.contains("WIRETAP_CONNECTORS_DIR"));
        Ok(())
    }
}
