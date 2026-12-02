#![forbid(unsafe_code)]

mod cli;
mod commands;
mod menu;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use thetustrat::config::{self, Config};
use thetustrat::doctor;
use thetustrat::error::FatratError;
use thetustrat::tools;

use commands::{
    apk_cmd, audit_cmd, build_cmd, context, iocs_cmd, listen, payload, post_cmd, pump_cmd, ApkArgs,
    AuditArgs, BuildArgs, IocsArgs, ListenArgs, PayloadArgs, PostArgs, PumpArgs, VerifyArgs,
};

use crate::cli::Outcome;

#[derive(Parser)]
#[command(
    name = "thetustrat",
    version,
    about = "Orchestrates external tools for an authorized lab; never runs what it generates"
)]
struct Cli {
    /// Emit machine-readable JSON (reports on stdout, errors on stderr)
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a payload through msfvenom and verify it before publishing
    Payload(PayloadArgs),
    /// Write the handler .rc for a route (optionally start msfconsole; CLI only)
    Listen(ListenArgs),
    /// Write a post-exploitation .rc for a session: recon, privesc, migrate, credentials, persistence
    Post(PostArgs),
    /// Grow a file to an exact size by appending zero padding
    Pump(PumpArgs),
    /// Identify a file by magic bytes, size and SHA-256 (PE header when applicable)
    Verify(VerifyArgs),
    /// Compile a C++ template for Windows with the pinned cross toolchain (mingw) or MSVC
    Build(BuildArgs),
    /// Wrap an Android payload in the Flutter carrier, sign and verify the APK
    Apk(ApkArgs),
    /// Check presence, permissions and minimum version of every tool (exit 1 if any fails)
    Doctor {
        /// Repair the tools that need attention (downloads only what tools.toml pins; otherwise prints the install command)
        #[arg(long)]
        fix: bool,
        /// Show what --fix would do without downloading anything
        #[arg(long)]
        dry_run: bool,
        /// Only report this tool
        tool: Option<String>,
        /// Check the Flutter/Android carrier instead: toolchain plus the Flutter/Java/Gradle/SDK pins
        #[arg(long)]
        carrier: bool,
    },
    /// Print the effective configuration
    Config,
    /// Print the known indicator presets: the IOC set, its YARA rule or its credential list
    Iocs(IocsArgs),
    /// Inventory the lab: a scope-guarded exposure scan reported as a manifest artifact
    Audit(AuditArgs),
    /// Serve the same core over MCP on stdio (build with --features mcp; stdout is the protocol)
    #[cfg(feature = "mcp")]
    Mcp,
    /// Serve MCP (Streamable HTTP) and the JSON API with axum; loopback unless THETUSTRAT_HTTP_TOKEN is set
    #[cfg(feature = "http")]
    Serve {
        /// Listen address, default 127.0.0.1:8787
        #[arg(long, default_value = "127.0.0.1:8787")]
        addr: String,
    },
}

async fn run(command: &Command) -> Result<Outcome, FatratError> {
    let home = config::thetustrat_home()?;
    match command {
        Command::Config => Ok(Outcome::Config(Config::load(&home)?)),
        Command::Iocs(args) => iocs_cmd(args, &home).await,
        Command::Audit(args) => audit_cmd(args, &home).await,
        Command::Verify(args) => Ok(Outcome::Verify(cli::inspect(&args.file)?)),
        Command::Doctor {
            fix,
            dry_run,
            tool,
            carrier,
        } => {
            let ctx = context(&home, None, None)?;
            if *carrier {
                let report = thetustrat::flutter::doctor(&ctx).await;
                return Ok(Outcome::CarrierDoctor(report));
            }
            let selected = match tool {
                Some(name) => vec![tools::find(name)?.clone()],
                None => tools::all().to_vec(),
            };
            let report = if *fix {
                doctor::fix(&ctx, &selected, *dry_run).await
            } else {
                doctor::check(&ctx, &selected).await
            };
            Ok(Outcome::Doctor(report))
        }
        Command::Payload(args) => payload(args, &home).await,
        Command::Listen(args) => listen(args, &home).await,
        Command::Post(args) => post_cmd(args, &home).await,
        Command::Pump(args) => pump_cmd(args, &home).await,
        Command::Build(args) => build_cmd(args, &home).await,
        Command::Apk(args) => apk_cmd(args, &home).await,
        #[cfg(feature = "mcp")]
        Command::Mcp => {
            thetustrat::mcp::serve().await?;
            Ok(Outcome::Silent)
        }
        #[cfg(feature = "http")]
        Command::Serve { addr } => {
            thetustrat::http::serve(thetustrat::http::parse_addr(Some(addr))?).await?;
            Ok(Outcome::Silent)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    let Some(command) = &cli.command else {
        return match menu::run().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                cli::print_error(&err.into(), cli.json);
                ExitCode::FAILURE
            }
        };
    };
    match run(command).await {
        Ok(outcome) => {
            let code = outcome.exit_code();
            #[cfg(feature = "mcp")]
            if matches!(outcome, Outcome::Silent) {
                return code;
            }
            if cli.json {
                match outcome.to_json() {
                    Ok(value) => println!("{value}"),
                    Err(err) => {
                        cli::print_error(&err, true);
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                cli::print_human(&outcome);
            }
            code
        }
        Err(err) => {
            cli::print_error(&err, cli.json);
            ExitCode::FAILURE
        }
    }
}
