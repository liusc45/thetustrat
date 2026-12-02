//! Subcommand arguments and their handlers; `main.rs` owns parsing and presentation only.

mod handlers;

pub(crate) use handlers::{
    apk_cmd, audit_cmd, build_cmd, context, iocs_cmd, listen, payload, post_cmd, pump_cmd,
};

fn parse_badchar(value: &str) -> Result<u8, String> {
    let trimmed = value.trim();
    let digits = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    u8::from_str_radix(digits, 16).map_err(|_| format!("bad hex byte {value:?}"))
}

fn parse_seed(value: &str) -> Result<u64, String> {
    match value.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).map_err(|e| e.to_string()),
        None => value.parse::<u64>().map_err(|e| e.to_string()),
    }
}

use std::net::IpAddr;
use std::path::PathBuf;

use clap::Args;
use thetustrat::apk::Via;
use thetustrat::cpp::{EncoderKind, Target};
use thetustrat::iocs::IocFormat;
use thetustrat::post::PostScript;
use thetustrat::pump;
use thetustrat::spec::{Encoder, RouteId};

#[derive(Args)]
pub(crate) struct PayloadArgs {
    /// Closed route table: payload, arch, format and verification kind
    pub(crate) route: RouteId,
    /// Listener address: IP or RFC 1123 hostname
    #[arg(long)]
    pub(crate) lhost: String,
    /// Listener port (1..=65535)
    #[arg(long)]
    pub(crate) lport: u16,
    /// Single msfvenom encoder (no pipelines)
    #[arg(long)]
    pub(crate) encoder: Option<Encoder>,
    /// Output file name inside the output directory (never a path)
    #[arg(long)]
    pub(crate) out: Option<String>,
    /// Directory where verified artifacts are published
    #[arg(long)]
    pub(crate) output_dir: Option<PathBuf>,
    /// Override the msfvenom timeout in seconds
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Inject into an existing PE instead of a bare payload (msfvenom -x)
    #[arg(long)]
    pub(crate) template: Option<PathBuf>,
    /// Keep the template's original behavior alive as a new thread (msfvenom -k)
    #[arg(long, requires = "template")]
    pub(crate) keep: bool,
    /// Malleable C2 profile file (Metasploit 6.5+); only for the reverse HTTP(S) routes
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Print the exact argv without running anything
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Args)]
pub(crate) struct ListenArgs {
    /// Route whose payload the handler catches
    pub(crate) route: RouteId,
    /// Listener address: IP or RFC 1123 hostname
    #[arg(long)]
    pub(crate) lhost: String,
    /// Listener port (1..=65535)
    #[arg(long)]
    pub(crate) lport: u16,
    /// File name inside <output_dir>/listeners (never a path); defaults to <route>_<lport>
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Stop the handler after the first session
    #[arg(long)]
    pub(crate) exit_on_session: bool,
    /// Run `msfconsole -q -r <rc>` after writing it
    #[arg(long)]
    pub(crate) launch: bool,
    /// Directory where the .rc is written
    #[arg(long)]
    pub(crate) output_dir: Option<PathBuf>,
    /// Override the msfconsole timeout in seconds
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Print the rendered .rc without writing or launching anything
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Post script to run automatically on every new session (written next to the handler)
    #[arg(long)]
    pub(crate) autorun: Option<PostScript>,
    /// Malleable C2 profile shared with the payload (Metasploit 6.5+)
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Domain controller IP when the autorun script is privesc-windows
    #[arg(long)]
    pub(crate) rhosts: Option<IpAddr>,
}

#[derive(Args)]
pub(crate) struct PostArgs {
    /// Script from the closed catalog; omit with `--json` / `--list` to print the catalog
    pub(crate) script: Option<PostScript>,
    /// List the closed catalog (same as `--json` without a script)
    #[arg(long)]
    pub(crate) list: bool,
    /// Session id; defaults to the current session (-1)
    #[arg(long)]
    pub(crate) session: Option<u32>,
    /// Listener address for scripts that start a payload (persistence, kernel LPE)
    #[arg(long)]
    pub(crate) lhost: Option<String>,
    /// Listener port for scripts that start a payload
    #[arg(long)]
    pub(crate) lport: Option<u16>,
    /// Domain controller IP (privesc-windows)
    #[arg(long)]
    pub(crate) rhosts: Option<IpAddr>,
    /// File name inside <output_dir>/post (never a path)
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Directory where the .rc is written
    #[arg(long)]
    pub(crate) output_dir: Option<PathBuf>,
    /// Print the rendered .rc without writing it
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Args)]
pub(crate) struct AuditArgs {
    /// Lab ranges to inventory, comma-separated (must be inside scope.toml)
    #[arg(long, value_delimiter = ',', required = true)]
    pub(crate) cidr: Vec<String>,
    /// Ports to probe, comma-separated
    #[arg(long, value_delimiter = ',', default_value = "22,23,80,443,8080")]
    pub(crate) ports: Vec<u16>,
    /// Maximum number of hosts to inventory
    #[arg(long, default_value_t = 256)]
    pub(crate) max_hosts: usize,
    /// Maximum simultaneous connections
    #[arg(long, default_value_t = 32)]
    pub(crate) max_connections: usize,
    /// Connections per second
    #[arg(long, default_value_t = 50)]
    pub(crate) rate: usize,
    /// Connection timeout in milliseconds
    #[arg(long, default_value_t = 800)]
    pub(crate) timeout_ms: u64,
}

#[derive(Args)]
pub(crate) struct IocsArgs {
    /// Preset name; omit to list the presets this build knows about
    #[arg(long)]
    pub(crate) preset: Option<String>,
    /// What to print for the preset
    #[arg(long, value_enum, default_value = "json")]
    pub(crate) format: IocFormat,
}

#[derive(Args)]
pub(crate) struct PumpArgs {
    /// File to grow (left untouched)
    pub(crate) input: PathBuf,
    /// Exact size of the output in bytes
    #[arg(long)]
    pub(crate) target: u64,
    /// Output file; defaults to <input dir>/<stem>.pumped.<ext>
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// Hard cap for the target size in bytes
    #[arg(long, default_value_t = pump::DEFAULT_MAX_BYTES)]
    pub(crate) max: u64,
    /// Print the planned output without writing it
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Args)]
pub(crate) struct VerifyArgs {
    /// File to identify
    pub(crate) file: PathBuf,
}

#[derive(Args)]
pub(crate) struct BuildArgs {
    /// windows-x64-gnu | windows-x86-gnu (cross from macOS/Linux) | windows-x64-msvc (Windows host only)
    #[arg(long)]
    pub(crate) target: Target,
    /// Raw input file the template consumes
    #[arg(long)]
    pub(crate) shellcode: PathBuf,
    /// In-process encoder applied before compiling (mmx: x86 only; chainxor: any target)
    #[arg(long)]
    pub(crate) encoder: Option<EncoderKind>,
    /// Bytes the encoded blob must not contain, as comma-separated hex (default: 00)
    #[arg(long, value_delimiter = ',', value_parser = parse_badchar)]
    pub(crate) badchars: Vec<u8>,
    /// Exact chainxor master seed, decimal or 0x hex; the chunk seeds are still searched
    #[arg(long, value_parser = parse_seed)]
    pub(crate) seed: Option<u64>,
    /// Output file name inside the output directory (never a path)
    #[arg(long)]
    pub(crate) out: Option<String>,
    /// Directory where verified artifacts are published
    #[arg(long)]
    pub(crate) output_dir: Option<PathBuf>,
    /// Override the compiler timeout in seconds
    #[arg(long)]
    pub(crate) timeout: Option<u64>,
    /// Print the exact argv without compiling anything
    #[arg(long)]
    pub(crate) dry_run: bool,
}

#[derive(Args)]
pub(crate) struct ApkArgs {
    /// Listener address: IP or RFC 1123 hostname
    #[arg(long)]
    pub(crate) lhost: String,
    /// Listener port (1..=65535)
    #[arg(long)]
    pub(crate) lport: u16,
    /// Carrier build route
    #[arg(long, value_enum, default_value_t = Via::Flutter)]
    pub(crate) via: Via,
    /// Existing APK to inject into (required by --via apktool)
    #[arg(long)]
    pub(crate) input: Option<PathBuf>,
    /// Release keystore (kept outside the repo, 0600)
    #[arg(long)]
    pub(crate) keystore: PathBuf,
    /// Alias of the release key inside the keystore
    #[arg(long)]
    pub(crate) ks_alias: String,
    /// Environment variable that holds the keystore password (never a command-line value)
    #[arg(long, default_value = "THETUSTRAT_KEYSTORE_PASS")]
    pub(crate) store_pass_env: String,
    /// Environment variable that holds the key password (defaults to the store password)
    #[arg(long)]
    pub(crate) key_pass_env: Option<String>,
    /// Output file name inside the output directory (never a path)
    #[arg(long)]
    pub(crate) out: Option<String>,
    /// Directory where verified artifacts are published
    #[arg(long)]
    pub(crate) output_dir: Option<PathBuf>,
}
