use claudeenv_core::socks5::{Socks5Host, parse_socks5_endpoint};
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn parses_an_authenticated_endpoint_without_exposing_credentials_in_debug_output() {
    let endpoint =
        parse_socks5_endpoint("socks5://demo_user:demo_pass@203.0.113.10:50101").unwrap();

    assert_eq!(
        endpoint.host(),
        &Socks5Host::Ipv4(Ipv4Addr::new(203, 0, 113, 10))
    );
    assert_eq!(endpoint.port(), 50101);
    assert_eq!(endpoint.username(), Some("demo_user"));
    assert_eq!(endpoint.password(), Some("demo_pass"));
    assert!(endpoint.has_authentication());

    let debug = format!("{endpoint:?}");
    assert!(!debug.contains("demo_user"));
    assert!(!debug.contains("demo_pass"));
    assert!(debug.contains("redacted"));
}

#[test]
fn parses_an_unauthenticated_ipv4_endpoint() {
    let endpoint = parse_socks5_endpoint("socks5://192.0.2.12:1080/").unwrap();

    assert_eq!(
        endpoint.host(),
        &Socks5Host::Ipv4(Ipv4Addr::new(192, 0, 2, 12))
    );
    assert_eq!(endpoint.port(), 1080);
    assert_eq!(endpoint.username(), None);
    assert_eq!(endpoint.password(), None);
    assert!(!endpoint.has_authentication());
}

#[test]
fn decodes_percent_encoded_username_and_password_as_utf8() {
    let endpoint =
        parse_socks5_endpoint("socks5://user%40region:p%3A%40ss%25word@proxy.example:9050")
            .unwrap();

    assert_eq!(endpoint.username(), Some("user@region"));
    assert_eq!(endpoint.password(), Some("p:@ss%word"));
}

#[test]
fn preserves_additional_colons_in_the_password() {
    let endpoint =
        parse_socks5_endpoint("socks5://user:pass:with:colons@proxy.example:1080").unwrap();

    assert_eq!(endpoint.username(), Some("user"));
    assert_eq!(endpoint.password(), Some("pass:with:colons"));
}

#[test]
fn parses_ipv6_proxy_hosts_without_brackets_in_the_host_value() {
    let endpoint = parse_socks5_endpoint("socks5://[2001:db8::17]:50101").unwrap();

    assert_eq!(
        endpoint.host(),
        &Socks5Host::Ipv6("2001:db8::17".parse::<Ipv6Addr>().unwrap())
    );
    assert_eq!(endpoint.port(), 50101);
}

#[test]
fn accepts_outer_whitespace_and_normalizes_internationalized_domains() {
    let endpoint = parse_socks5_endpoint(" \r\nsocks5://user:pass@bücher.example:1080\t ").unwrap();

    assert_eq!(
        endpoint.host(),
        &Socks5Host::Domain("xn--bcher-kva.example".to_owned())
    );
}

#[test]
fn accepts_the_rfc_1929_maximum_credential_byte_lengths() {
    let username = "u".repeat(255);
    let password = "p".repeat(255);
    let input = format!("socks5://{username}:{password}@proxy.example:1080");

    let endpoint = parse_socks5_endpoint(&input).unwrap();

    assert_eq!(endpoint.username().unwrap().len(), 255);
    assert_eq!(endpoint.password().unwrap().len(), 255);
}

#[test]
fn rejects_unsupported_or_incomplete_endpoints() {
    for input in [
        "",
        "http://proxy.example:1080",
        "socks5://proxy.example",
        "socks5://proxy.example:0",
        "socks5://proxy.example:65536",
        "socks5://:1080",
        "socks5://user@proxy.example:1080",
        "socks5://user:@proxy.example:1080",
        "socks5://@proxy.example:1080",
        "socks5://user:pass@proxy.example:1080/path",
        "socks5://user:pass@proxy.example:1080?mode=1",
        "socks5://user:pass@proxy.example:1080#fragment",
        "socks5://u%ZZ:p@proxy.example:1080",
        "socks5://u%FF:p@proxy.example:1080",
        "socks5://u:p%00@proxy.example:1080",
        "socks5://u:p%0d%0a@proxy.example:1080",
        "socks5://u:p@one@proxy.example:1080",
        "socks5://u:raw space@proxy.example:1080",
        "socks5://u:p@proxy.example:1080\nother",
    ] {
        assert!(
            parse_socks5_endpoint(input).is_err(),
            "unexpectedly accepted {input:?}"
        );
    }
}

#[test]
fn rejects_hosts_that_become_invalid_when_normalized() {
    let error = parse_socks5_endpoint("socks5://proxy%2Fadmin.example:1080").unwrap_err();

    assert_eq!(error, claudeenv_core::socks5::Socks5UrlError::InvalidHost);
}

#[test]
fn rejects_credentials_that_exceed_rfc_1929_byte_limits() {
    let username = "u".repeat(256);
    let password = "p".repeat(256);

    assert!(parse_socks5_endpoint(&format!("socks5://{username}:p@proxy.example:1080")).is_err());
    assert!(parse_socks5_endpoint(&format!("socks5://u:{password}@proxy.example:1080")).is_err());
    assert!(
        parse_socks5_endpoint(&format!(
            "socks5://{}:p@proxy.example:1080",
            "密".repeat(86)
        ))
        .is_err()
    );
}

#[test]
fn errors_and_debug_output_never_include_the_supplied_secret() {
    let secret = "private-customer-secret";
    let endpoint =
        parse_socks5_endpoint(&format!("socks5://user:{secret}@proxy.example:1080")).unwrap();
    assert!(!format!("{endpoint:?}").contains(secret));

    let malformed = format!("socks5://user:{secret}%ZZ@proxy.example:1080");
    let error = parse_socks5_endpoint(&malformed).unwrap_err();
    assert!(!format!("{error}").contains(secret));
    assert!(!format!("{error:?}").contains(secret));
}
