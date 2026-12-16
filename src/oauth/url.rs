use anyhow::{Context, Result, ensure};

/// The host portion of `authority[/path][?query][#fragment]`, with any port
/// stripped, or `""` if the authority carries userinfo (`user@host`).
/// Returning empty is deliberate: `127.0.0.1@evil.example` is userinfo in
/// front of host `evil.example`, and reading it as `127.0.0.1` would let such
/// an issuer or redirect pass a loopback-only guard while clients actually
/// talk to `evil`.
pub(crate) fn authority_host(rest: &str) -> &str {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return "";
    }
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("");
    }
    authority.split(':').next().unwrap_or("")
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

pub(crate) fn is_header_value_safe(value: &str) -> bool {
    value.bytes().all(|byte| matches!(byte, 0x21..=0x7e))
}

pub(crate) fn valid_authority_port(authority: &str) -> bool {
    let port = if let Some(rest) = authority.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return false;
        };
        let after_host = &rest[(close + 1)..];
        if after_host.is_empty() {
            return true;
        }
        let Some(port) = after_host.strip_prefix(':') else {
            return false;
        };
        port
    } else {
        let Some((_, port)) = authority.rsplit_once(':') else {
            return true;
        };
        port
    };
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

/// The issuer and resource indicators identify the same root URL. Check
/// the original syntax before browser normalization can discard dot segments,
/// then normalize host case, IPv6 spelling and default ports consistently.
pub(crate) fn root_origin(value: &str) -> Result<String> {
    ensure!(
        is_header_value_safe(value) && !value.contains(['"', '\\']),
        "contains characters unsafe for HTTP headers or OAuth challenge syntax"
    );
    ensure!(
        !value.contains(['?', '#']),
        "must not contain a query or fragment"
    );
    let parsed = value.parse::<http::Uri>().context("not a valid URI")?;
    ensure!(
        matches!(parsed.scheme_str(), Some("http" | "https")),
        "must be an absolute https:// URL or a loopback http:// URL"
    );
    ensure!(parsed.path() == "/", "must not contain a path");
    let authority = parsed.authority().context("URL has no host")?.as_str();
    ensure!(
        !authority_host(authority).is_empty(),
        "URL has no host or contains userinfo"
    );
    ensure!(valid_authority_port(authority), "invalid authority port");
    let url = url::Url::parse(value).context("not a valid browser URL")?;
    ensure!(url.port() != Some(0), "invalid authority port");
    Ok(url.origin().ascii_serialization())
}
