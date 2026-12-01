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
fn validate_rejects_bad_lhost_lport_and_out() {
    assert!(spec(RouteId::CmdSh, "10.0.0.5 -x", 4444)
        .validate()
        .is_err());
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
