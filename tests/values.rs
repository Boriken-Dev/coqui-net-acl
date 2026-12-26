//! The value types: thread-safe, and their text forms round-trip.

use coqui_net_acl::{
    Acl, AclDecision, Action, BindDecision, IpNet, Outcome, ParseError, PortRange, Rule, is_private,
};

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn every_public_type_is_send_and_sync() {
    assert_send_sync::<Acl>();
    assert_send_sync::<AclDecision>();
    assert_send_sync::<Action>();
    assert_send_sync::<BindDecision>();
    assert_send_sync::<IpNet>();
    assert_send_sync::<Outcome>();
    assert_send_sync::<ParseError>();
    assert_send_sync::<PortRange>();
    assert_send_sync::<Rule>();
}

#[test]
fn every_documented_spelling_parses_and_its_display_parses_back() -> Result<(), ParseError> {
    for text in [
        "any",
        "10.0.0.1",
        "10.0.0.0/8",
        "::1",
        "fd00::/8",
        "::ffff:10.0.0.0/120",
    ] {
        let network: IpNet = text.parse()?;
        assert_eq!(network.to_string().parse::<IpNet>()?, network, "{text}");
    }
    for text in ["443", "8000-8100", " 7000 - 7100 "] {
        let ports: PortRange = text.parse()?;
        assert_eq!(ports.to_string().parse::<PortRange>()?, ports, "{text}");
    }
    Ok(())
}

#[test]
fn a_refused_spelling_is_an_error_that_does_not_quote_it() {
    for text in ["10.0.0.0/33", "secret-token", "::/129", ""] {
        let error = text.parse::<IpNet>().expect_err(text);
        assert!(
            text.is_empty() || !error.to_string().contains(text),
            "{error}"
        );
    }
    for text in ["70000", "9-1", "secret-token"] {
        let error = text.parse::<PortRange>().expect_err(text);
        assert!(!error.to_string().contains(text), "{error}");
    }
}

#[test]
fn an_action_displays_as_its_text_form() {
    assert_eq!(Action::Permit.to_string(), "permit");
    assert_eq!(Action::Deny.to_string(), "deny");
    assert_eq!(Action::default(), Action::Deny);
    assert_eq!(Rule::new(Action::Permit, IpNet::Any).action, Action::Permit);
}

#[test]
fn a_network_built_with_a_prefix_past_its_width_matches_as_a_host() {
    let host = IpNet::V4(u32::from_be_bytes([10, 0, 0, 1]), 40);
    assert!(host.contains([10, 0, 0, 1].into()));
    assert!(!host.contains([10, 0, 0, 2].into()));
    let host = IpNet::V6(1, 200);
    assert!(host.contains(core::net::Ipv6Addr::LOCALHOST.into()));
    assert!(!host.contains(core::net::Ipv6Addr::from(2u128).into()));
}

#[test]
fn a_private_address_is_one_the_internet_does_not_route() {
    for private in [
        "127.0.0.1",
        "127.255.255.255",
        "10.0.0.0",
        "10.255.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.168.0.0",
        "192.168.255.255",
        "169.254.0.1",
        "100.64.0.0",
        "100.127.255.255",
        "::1",
        "fc00::",
        "fdff:ffff::1",
        "fe80::",
        "febf:ffff::1",
        "::ffff:10.0.0.9",
        "::ffff:127.0.0.1",
        "::ffff:100.64.0.1",
    ] {
        assert!(is_private(private.parse().unwrap()), "{private}");
    }
    // The addresses beside each network, and those that name no host.
    for public in [
        "126.255.255.255",
        "128.0.0.0",
        "9.255.255.255",
        "11.0.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.167.255.255",
        "192.169.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "8.8.8.8",
        "0.0.0.0",
        "255.255.255.255",
        "::",
        "::2",
        "fbff:ffff::1",
        "fe00::",
        "fe7f:ffff::1",
        "fec0::",
        "2001:4860:4860::8888",
        "::ffff:8.8.8.8",
        "::10.0.0.9",
    ] {
        assert!(!is_private(public.parse().unwrap()), "{public}");
    }
}
