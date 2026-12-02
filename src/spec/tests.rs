use std::str::FromStr;

use super::*;

fn spec(route: RouteId, lhost: &str, lport: u16) -> PayloadSpec {
    PayloadSpec {
        route,
        lhost: lhost.parse().unwrap(),
        lport,
        encoder: None,
        out: None,
        injection: None,
        profile: None,
    }
}

#[test]
fn route_ids_match_clap_and_serde_names() {
    for route in RouteId::ALL {
        let id = route.name();
        assert_eq!(serde_json::to_value(route).unwrap(), id);
        assert_eq!(route.to_possible_value().unwrap().get_name(), id);
        assert_eq!(RouteId::from_name(id), Some(route));
    }
    assert!(RouteId::from_name("windows-x64-exe").is_none());
}

#[test]
fn lhost_accepts_ips_and_strict_hostnames() {
    assert_eq!(
        Lhost::from_str("10.0.0.5").unwrap(),
        Lhost::Ip("10.0.0.5".parse().unwrap())
    );
    assert_eq!(
        Lhost::from_str("fd00::1").unwrap(),
        Lhost::Ip("fd00::1".parse().unwrap())
    );
    for host in ["host.example.com", "localhost", "a-b.c1", "10.0.0.5"] {
        assert!(is_rfc1123_host(host), "{host}");
    }
    for host in [
        "",
        "bad host",
        "-lead.example",
        "trail-.example",
        "a..b",
        "under_score",
        "host\n",
        "exa mple",
        "é.example",
        &"a".repeat(64),
        &[
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
        ]
        .join("."),
    ] {
        assert!(!is_rfc1123_host(host), "{host:?}");
    }
}

#[test]
fn lhost_rejects_anything_but_an_ip_or_a_hostname() {
    for bad in [
        "10.0.0.5\n!id",
        "10.0.0.5 -x",
        "!cmd",
        "-x",
        "a b",
        "host\n",
        "é.example",
        "a..b",
        "",
    ] {
        assert!(bad.parse::<Lhost>().is_err(), "{bad:?}");
        assert!(
            serde_json::from_value::<Lhost>(serde_json::Value::String(bad.into())).is_err(),
            "{bad:?}"
        );
    }
    for host in ["auto", "h.example", "localhost"] {
        assert_eq!(Lhost::from_str(host).unwrap(), Lhost::Host(host.into()));
        assert_eq!(
            serde_json::from_str::<Lhost>("\"h.example\"").unwrap(),
            Lhost::Host("h.example".into())
        );
    }
}

#[test]
fn lhost_accepts_scoped_and_bracketed_ipv6() {
    for good in ["fe80::1%eth0", "fe80::1%3", "[fd00::1]", "[fe80::1%eth0]"] {
        assert!(good.parse::<Lhost>().is_ok(), "{good}");
        assert!(
            serde_json::from_value::<Lhost>(serde_json::Value::String(good.into())).is_ok(),
            "{good}"
        );
    }
    for bad in [
        "fe80::1%",
        "fe80::1%eth 0",
        "fe80::1%eth0\n!id",
        "[fd00::1",
        "not-an-ip%eth0",
        "[10.0.0.5]",
    ] {
        assert!(bad.parse::<Lhost>().is_err(), "{bad:?}");
    }
}

#[test]
fn validate_rejects_bad_lport_and_out() {
    let err = spec(RouteId::CmdSh, "10.0.0.5", 0).validate().unwrap_err();
    assert!(matches!(err, FatratError::Spec { ref field, .. } if field == "/lport"));
    for out in [
        "", ".", "..", "../evil", "/tmp/x", "a\\b", "-dash", "a..b", "sp ace", ".hidden", "x\n",
    ] {
        let mut s = spec(RouteId::CmdSh, "10.0.0.5", 4444);
        s.out = Some(out.into());
        let err = s.validate().unwrap_err();
        assert!(
            matches!(err, FatratError::Spec { ref field, .. } if field == "/out"),
            "{out:?}: {err}"
        );
    }
    for out in ["shell.exe", "a.b-c_d", "x"] {
        let mut s = spec(RouteId::CmdSh, "10.0.0.5", 4444);
        s.out = Some(out.into());
        assert!(s.validate().is_ok(), "{out}");
    }
}

#[test]
fn spec_rejects_unknown_fields_and_missing_route() {
    let ok = r#"{"route":"cmd_sh","lhost":"10.0.0.5","lport":1}"#;
    let parsed: PayloadSpec = serde_json::from_str(ok).unwrap();
    assert_eq!(parsed, spec(RouteId::CmdSh, "10.0.0.5", 1));
    assert!(serde_json::from_str::<PayloadSpec>(
        r#"{"route":"cmd_sh","lhost":"10.0.0.5","lport":1,"extra_args":["-x"]}"#
    )
    .is_err());
    assert!(serde_json::from_str::<PayloadSpec>(r#"{"lhost":"10.0.0.5","lport":1}"#).is_err());
    let round: PayloadSpec =
        serde_json::from_str(r#"{"route":"cmd_sh","lhost":"h.example","lport":1}"#).unwrap();
    assert_eq!(round.lhost, Lhost::Host("h.example".into()));
}

#[test]
fn encoder_accepts_only_exact_msfvenom_names() {
    assert_eq!(
        "x86/shikata_ga_nai".parse::<Encoder>().unwrap(),
        Encoder::ShikataGaNai
    );
    assert_eq!(Encoder::PhpBase64.msf_name(), "php/base64");
    assert_eq!(serde_json::to_value(Encoder::X64Xor).unwrap(), "x64/xor");
    assert_eq!(
        serde_json::from_str::<Encoder>("\"none\"").unwrap(),
        Encoder::None
    );
    for bad in ["mmx", "shikata", "x86/shikata_ga_nai -x", ""] {
        assert!(bad.parse::<Encoder>().is_err(), "{bad}");
    }
}
