//! Refuse requests that a web page sends to a listener on this computer.
//!
//! A loopback address does not identify the caller. A browser can reach it for
//! any site: directly, or after the site points its own name at 127.0.0.1.
//! Both leave a trace that the page cannot change, in `Origin` or in `Host`.

use std::net::IpAddr;

use axum::http::{HeaderMap, Uri};

/// One of the checks below. `Some(reason)` refuses the request.
#[cfg(feature = "gmcp-sidecar")]
pub(crate) type LocalCheck = fn(&Uri, &HeaderMap) -> Option<&'static str>;

const FOREIGN_HOST: &str = "wiretap: non-local Host refused; connect to 127.0.0.1 or localhost";
const FOREIGN_ORIGIN: &str = "wiretap: cross-origin request refused";

/// Name and port, or nothing if any part is left over. An IPv6 name loses its
/// brackets.
fn split_host(host: &str) -> Option<(&str, Option<u16>)> {
    let (name, port) = match host.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?,
        None => host.split_at(host.find(':').unwrap_or(host.len())),
    };
    if port.is_empty() {
        return Some((name, None));
    }
    let port = port.strip_prefix(':')?;
    let digits = port.bytes().all(|byte| byte.is_ascii_digit());
    Some((name, Some(port.parse().ok().filter(|_| digits)?)))
}

/// The value of a header that appears exactly once.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

/// The host that the caller named, if it is this computer.
fn local_host<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<(&'a str, Option<u16>)> {
    // HTTP/2 names the host in the request target, not in a header.
    let host = match headers.contains_key("host") {
        true => single(headers, "host")?,
        false => uri.authority()?.as_str(),
    };
    split_host(host).filter(|(name, _)| {
        name.eq_ignore_ascii_case("localhost")
            || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    })
}

/// Refuse a caller that names another host. `Origin` stays the business of
/// whoever answers the request.
pub(crate) fn foreign_host(uri: &Uri, headers: &HeaderMap) -> Option<&'static str> {
    local_host(uri, headers).is_none().then_some(FOREIGN_HOST)
}

/// Refuse a read from another host or site. A browser omits `Origin` on a
/// same-origin GET, so only a wrong one is refused.
pub(crate) fn foreign_caller(uri: &Uri, headers: &HeaderMap) -> Option<&'static str> {
    let Some(host) = local_host(uri, headers) else {
        return Some(FOREIGN_HOST);
    };
    let foreign = headers.contains_key("origin")
        && !single(headers, "origin").is_some_and(|origin| origin_is(origin, host));
    foreign.then_some(FOREIGN_ORIGIN)
}

/// The same for a live feed or an action, where `Origin` must be present. A
/// client that is not a browser sends the listener's own address.
pub(crate) fn not_same_origin(uri: &Uri, headers: &HeaderMap) -> Option<&'static str> {
    foreign_caller(uri, headers).or_else(|| {
        (!headers.contains_key("origin")).then_some("wiretap: same-origin Origin required")
    })
}

fn origin_is(origin: &str, (name, port): (&str, Option<u16>)) -> bool {
    let (default, rest) = match (
        origin.strip_prefix("http://"),
        origin.strip_prefix("https://"),
    ) {
        (Some(rest), _) => (80, rest),
        (_, Some(rest)) => (443, rest),
        _ => return false,
    };
    split_host(rest).is_some_and(|(from, from_port)| {
        from.eq_ignore_ascii_case(name) && from_port.unwrap_or(default) == port.unwrap_or(default)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        headers
    }

    #[test]
    fn only_a_caller_on_this_computer_passes() -> TestResult {
        let path = Uri::from_static("/");
        for host in [
            "127.0.0.1:4097",
            "localhost:4097",
            "LOCALHOST",
            "[::1]:4097",
            "[::1]",
        ] {
            assert_eq!(
                foreign_host(&path, &headers(&[("host", host)])),
                None,
                "{host}"
            );
        }
        for host in [
            "attacker.example:4097",
            "127.0.0.1.attacker.example",
            "localhost.attacker.example",
            "[::1].attacker.example",
            "[localhost]x",
            "127.0.0.1:99999",
            "127.0.0.1:+80",
            "127.0.0.1:80:80",
            "user@localhost",
            "192.0.2.7:4097",
            "0.0.0.0:4097",
            "",
        ] {
            let named = headers(&[("host", host)]);
            assert!(foreign_host(&path, &named).is_some(), "{host}");
            assert!(foreign_caller(&path, &named).is_some(), "{host}");
        }
        let twice = headers(&[("host", "localhost"), ("host", "attacker.example")]);
        assert!(foreign_host(&path, &twice).is_some());
        // HTTP/2 has no `Host`. The header wins when both are present.
        let none = HeaderMap::new();
        assert!(foreign_host(&path, &none).is_some());
        assert_eq!(foreign_host(&"https://localhost:1/".parse()?, &none), None);
        let target = "https://attacker.example/".parse()?;
        assert!(foreign_host(&target, &none).is_some());
        Ok(())
    }

    #[test]
    fn origin_must_match_the_listener() {
        let path = Uri::from_static("/");
        for (origin, host) in [
            ("http://127.0.0.1:4097", "127.0.0.1:4097"),
            ("https://localhost", "localhost:443"),
            ("https://localhost", "localhost"),
            ("http://[::1]:4097", "[::1]:4097"),
        ] {
            let same = headers(&[("host", host), ("origin", origin)]);
            assert_eq!(not_same_origin(&path, &same), None, "{origin}");
        }
        for origin in [
            "https://attacker.example",
            // Same port, so only the name can tell them apart.
            "http://attacker.example:4097",
            "http://127.0.0.1:1",
            "http://127.0.0.1",
            "http://user@127.0.0.1:4097",
            "ftp://127.0.0.1:4097",
            "null",
            "",
        ] {
            let foreign = headers(&[("host", "127.0.0.1:4097"), ("origin", origin)]);
            assert!(foreign_caller(&path, &foreign).is_some(), "{origin}");
            assert!(not_same_origin(&path, &foreign).is_some(), "{origin}");
        }
        let twice = headers(&[
            ("host", "127.0.0.1:4097"),
            ("origin", "http://127.0.0.1:4097"),
            ("origin", "https://attacker.example"),
        ]);
        assert!(foreign_caller(&path, &twice).is_some());
        let absent = headers(&[("host", "127.0.0.1:4097")]);
        assert_eq!(foreign_caller(&path, &absent), None);
        assert!(not_same_origin(&path, &absent).is_some());
    }
}
