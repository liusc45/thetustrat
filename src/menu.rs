//! Interactive successor of the legacy bash menu. Every choice builds the same
//! typed Args the CLI uses, so validation and verification are identical.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use dialoguer::{console::Term, Confirm, Input, Select};
use thetustrat::apk::Via;
use thetustrat::cpp::{EncoderKind, Target};
use thetustrat::iocs::IocFormat;
use thetustrat::post::{self, PostScript, ScriptInfo};
use thetustrat::pump::DEFAULT_MAX_BYTES;
use thetustrat::spec::{Lhost, RouteId};

use crate::commands::{
    ApkArgs, AuditArgs, BuildArgs, IocsArgs, ListenArgs, PayloadArgs, PostArgs, PumpArgs,
    VerifyArgs,
};
use crate::{cli, Command};

#[derive(Clone, Copy)]
enum Entry {
    Payload,
    Listen,
    Post,
    Build,
    Apk,
    Pump,
    Verify,
    Doctor,
    Iocs,
    Audit,
    Config,
    Credits,
    Exit,
}

const ENTRIES: &[(&str, Entry)] = &[
    ("payload", Entry::Payload),
    ("listen", Entry::Listen),
    ("post", Entry::Post),
    ("build", Entry::Build),
    ("apk", Entry::Apk),
    ("pump", Entry::Pump),
    ("verify", Entry::Verify),
    ("doctor", Entry::Doctor),
    ("iocs", Entry::Iocs),
    ("audit", Entry::Audit),
    ("config", Entry::Config),
    ("credits", Entry::Credits),
    ("exit", Entry::Exit),
];

fn pick(title: &str, items: &[(&str, Entry)]) -> dialoguer::Result<Option<Entry>> {
    let selected = Select::new()
        .with_prompt(title)
        .items(items.iter().map(|(name, _)| name))
        .default(0)
        .interact_opt()?;
    Ok(selected.map(|index| items[index].1))
}

fn pick_index(title: &str, items: &[&str]) -> dialoguer::Result<Option<usize>> {
    Select::new()
        .with_prompt(title)
        .items(items)
        .default(0)
        .interact_opt()
}

fn route_by_name(name: &str) -> Option<RouteId> {
    RouteId::ALL
        .iter()
        .copied()
        .find(|route| route.name() == name)
}

fn script_by_name(name: &str) -> Option<PostScript> {
    PostScript::ALL
        .iter()
        .copied()
        .find(|script| script.name() == name)
}

fn pick_route() -> dialoguer::Result<Option<RouteId>> {
    let names: Vec<&str> = RouteId::ALL.iter().map(|r| r.name()).collect();
    Ok(pick_index("Route", &names)?.and_then(|i| route_by_name(names[i])))
}

fn script_labels() -> (Vec<String>, Vec<ScriptInfo>) {
    let scripts = post::list();
    let names = scripts
        .iter()
        .map(|info| {
            format!(
                "{}{}",
                info.name,
                if info.intrusive { "  (intrusive)" } else { "" }
            )
        })
        .collect();
    (names, scripts)
}

fn pick_script() -> dialoguer::Result<Option<PostScript>> {
    let (names, scripts) = script_labels();
    let borrowed: Vec<&str> = names.iter().map(String::as_str).collect();
    Ok(pick_index("Post script", &borrowed)?.and_then(|i| script_by_name(scripts[i].name)))
}

fn pick_autorun() -> dialoguer::Result<Option<PostScript>> {
    let (mut names, scripts) = script_labels();
    names.insert(0, "none".into());
    let borrowed: Vec<&str> = names.iter().map(String::as_str).collect();
    Ok(pick_index("Autorun post script", &borrowed)?.and_then(|i| {
        if i == 0 {
            None
        } else {
            script_by_name(scripts[i - 1].name)
        }
    }))
}

fn ask_lhost() -> dialoguer::Result<String> {
    Input::<String>::new()
        .with_prompt("LHOST (ip or RFC 1123 hostname)")
        .validate_with(|value: &String| Lhost::from_str(value).map(|_| ()))
        .interact_text()
}

fn ask_port() -> dialoguer::Result<u16> {
    Input::new()
        .with_prompt("LPORT (1..=65535)")
        .default(4444)
        .validate_with(|port: &u16| {
            if *port == 0 {
                Err("port must be in 1..=65535")
            } else {
                Ok(())
            }
        })
        .interact_text()
}

fn file_path(prompt: &str) -> dialoguer::Result<PathBuf> {
    Input::<String>::new()
        .with_prompt(prompt)
        .interact_text()
        .map(PathBuf::from)
}

fn optional_session() -> dialoguer::Result<Option<u32>> {
    Input::<String>::new()
        .with_prompt("Session id (empty = current)")
        .allow_empty(true)
        .validate_with(|value: &String| {
            if value.is_empty() || value.parse::<u32>().is_ok() {
                Ok(())
            } else {
                Err("expected an unsigned integer or empty")
            }
        })
        .interact_text()
        .map(|value| {
            if value.is_empty() {
                None
            } else {
                Some(value.parse().expect("validated"))
            }
        })
}

fn optional_dc() -> dialoguer::Result<Option<IpAddr>> {
    Input::<String>::new()
        .with_prompt("Domain controller IP")
        .validate_with(|value: &String| value.parse::<IpAddr>().map(|_| ()))
        .interact_text()
        .map(|value| value.parse().ok())
}

fn dry_run() -> dialoguer::Result<bool> {
    Confirm::new()
        .with_prompt("Dry-run only (print argv, run nothing)")
        .default(false)
        .interact()
}

async fn interact() -> dialoguer::Result<()> {
    while let Some(entry) = pick("thetustrat", ENTRIES)? {
        let command = match entry {
            Entry::Payload => Command::Payload(PayloadArgs {
                route: match pick_route()? {
                    Some(r) => r,
                    None => continue,
                },
                lhost: ask_lhost()?,
                lport: ask_port()?,
                encoder: None,
                out: None,
                output_dir: None,
                timeout: None,
                template: None,
                keep: false,
                profile: None,
                dry_run: dry_run()?,
            }),
            Entry::Listen => {
                let route = match pick_route()? {
                    Some(r) => r,
                    None => continue,
                };
                let lhost = ask_lhost()?;
                let lport = ask_port()?;
                let autorun = pick_autorun()?;
                let rhosts = if autorun == Some(PostScript::PrivescWindows) {
                    optional_dc()?
                } else {
                    None
                };
                Command::Listen(ListenArgs {
                    route,
                    lhost,
                    lport,
                    name: None,
                    exit_on_session: false,
                    launch: Confirm::new()
                        .with_prompt("Start msfconsole now (local CLI only)")
                        .default(false)
                        .interact()?,
                    output_dir: None,
                    timeout: None,
                    dry_run: dry_run()?,
                    autorun,
                    rhosts,
                    profile: None,
                })
            }
            Entry::Post => {
                let script = match pick_script()? {
                    Some(s) => s,
                    None => continue,
                };
                let info = post::list()
                    .into_iter()
                    .find(|i| i.name == script.name())
                    .expect("catalog entry");
                let (lhost, lport) = if info.needs_listener {
                    (Some(ask_lhost()?), Some(ask_port()?))
                } else {
                    (None, None)
                };
                Command::Post(PostArgs {
                    script: Some(script),
                    list: false,
                    session: optional_session()?,
                    lhost,
                    lport,
                    rhosts: if info.needs_rhosts {
                        optional_dc()?
                    } else {
                        None
                    },
                    name: None,
                    output_dir: None,
                    dry_run: dry_run()?,
                })
            }
            Entry::Build => {
                let targets = [
                    Target::WindowsX64Gnu,
                    Target::WindowsX86Gnu,
                    Target::WindowsX64Msvc,
                ];
                let names: Vec<&str> = targets.iter().map(|t| t.name()).collect();
                let target = match pick_index("Target", &names)? {
                    Some(i) => targets[i],
                    None => continue,
                };
                let encoder = match pick_index("Encoder", &["none", "mmx", "chainxor"])? {
                    Some(1) => Some(EncoderKind::Mmx),
                    Some(2) => Some(EncoderKind::ChainXor),
                    _ => None,
                };
                Command::Build(BuildArgs {
                    target,
                    shellcode: file_path("Raw input file")?,
                    encoder,
                    badchars: Vec::new(),
                    seed: None,
                    out: None,
                    output_dir: None,
                    timeout: None,
                    dry_run: dry_run()?,
                })
            }
            Entry::Apk => Command::Apk(ApkArgs {
                lhost: ask_lhost()?,
                lport: ask_port()?,
                via: Via::Flutter,
                input: None,
                keystore: file_path("Release keystore path")?,
                ks_alias: Input::new()
                    .with_prompt("Key alias")
                    .default("carrier".into())
                    .interact_text()?,
                store_pass_env: "THETUSTRAT_KEYSTORE_PASS".into(),
                key_pass_env: None,
                out: None,
                output_dir: None,
            }),
            Entry::Pump => Command::Pump(PumpArgs {
                input: file_path("File to grow")?,
                target: Input::new()
                    .with_prompt("Target size in bytes")
                    .interact_text()?,
                out: None,
                max: DEFAULT_MAX_BYTES,
                dry_run: false,
            }),
            Entry::Verify => Command::Verify(VerifyArgs {
                file: file_path("File to identify")?,
            }),
            Entry::Iocs => Command::Iocs(IocsArgs {
                preset: None,
                format: IocFormat::Json,
            }),
            Entry::Audit => Command::Audit(AuditArgs {
                cidr: vec![Input::new()
                    .with_prompt("Lab range to inventory (e.g. 10.0.0.0/30)")
                    .interact_text()?],
                ports: vec![22, 23, 80, 443, 8080],
                max_hosts: 64,
                max_connections: 8,
                rate: 20,
                timeout_ms: 800,
            }),
            Entry::Doctor => Command::Doctor {
                fix: false,
                dry_run: false,
                tool: None,
                carrier: false,
            },
            Entry::Config => Command::Config,
            Entry::Credits => {
                print!("{}", include_str!("../AUTHORS.md"));
                continue;
            }
            Entry::Exit => break,
        };
        match crate::run(&command).await {
            Ok(outcome) => cli::print_human(&outcome),
            Err(error) => cli::print_error(&error, false),
        }
    }
    Ok(())
}

pub(crate) async fn run() -> io::Result<()> {
    match interact().await.map_err(io::Error::from) {
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Term::stderr().show_cursor(),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::Cli;

    #[test]
    fn only_absent_subcommand_selects_menu() {
        assert!(Cli::try_parse_from(["thetustrat"])
            .unwrap()
            .command
            .is_none());
        assert!(matches!(
            Cli::try_parse_from(["thetustrat", "config"])
                .unwrap()
                .command,
            Some(Command::Config)
        ));
        assert!(Cli::try_parse_from(["thetustrat", "unknown"]).is_err());
    }

    #[test]
    fn exit_is_last_and_labels_are_unique() {
        assert!(matches!(ENTRIES.last(), Some(("exit", Entry::Exit))));
        for (i, (name, _)) in ENTRIES.iter().enumerate() {
            assert!(ENTRIES[..i].iter().all(|(other, _)| other != name));
        }
    }

    #[test]
    fn every_cli_destination_is_in_the_menu() {
        for name in [
            "payload", "listen", "post", "build", "apk", "pump", "verify", "doctor", "config",
        ] {
            assert!(ENTRIES.iter().any(|(entry, _)| *entry == name), "{name}");
        }
    }

    #[test]
    fn lookups_resolve_against_the_real_catalogs() {
        for route in RouteId::ALL {
            assert_eq!(route_by_name(route.name()), Some(route));
        }
        assert!(route_by_name("nope").is_none());
        for script in PostScript::ALL {
            assert_eq!(script_by_name(script.name()), Some(*script));
        }
        assert!(script_by_name("nope").is_none());
    }
}
