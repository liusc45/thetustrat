use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use clap::ValueEnum;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::FatratError;
use crate::verify::ArtifactKind;

pub struct Route {
    pub id: &'static str,
    pub payload: &'static str,
    pub arch: Option<&'static str>,
    pub format: &'static str,
    pub ext: &'static str,
    pub kind: ArtifactKind,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "snake_case")]
#[value(rename_all = "snake_case")]
pub enum RouteId {
    WindowsX64Exe,
    WindowsX86Exe,
    LinuxX64Elf,
    AndroidApkRaw,
    OsxMacho,
    WebPhp,
    WebJsp,
    WebWar,
    CmdSh,
    CmdPl,
    CmdPy,
    /// Windows x64 Meterpreter over HTTP(S): the only family that supports MALLEABLEC2
    WindowsX64Http,
    /// PHP Meterpreter over HTTP(S)
    WebPhpHttp,
}

impl RouteId {
    pub const ALL: [RouteId; 13] = [
        RouteId::WindowsX64Exe,
        RouteId::WindowsX86Exe,
        RouteId::LinuxX64Elf,
        RouteId::AndroidApkRaw,
        RouteId::OsxMacho,
        RouteId::WebPhp,
        RouteId::WebJsp,
        RouteId::WebWar,
        RouteId::CmdSh,
        RouteId::CmdPl,
        RouteId::CmdPy,
        RouteId::WindowsX64Http,
        RouteId::WebPhpHttp,
    ];

    pub fn table(self) -> Route {
        use RouteId::*;
        let (payload, arch, format, ext, kind) = match self {
            WindowsX64Exe => (
                "windows/x64/meterpreter/reverse_tcp",
                Some("x64"),
                "exe",
                "exe",
                ArtifactKind::Pe,
            ),
            WindowsX86Exe => (
                "windows/meterpreter/reverse_tcp",
                Some("x86"),
                "exe",
                "exe",
                ArtifactKind::Pe,
            ),
            LinuxX64Elf => (
                "linux/x64/shell_reverse_tcp",
                Some("x64"),
                "elf",
                "elf",
                ArtifactKind::Elf,
            ),
            AndroidApkRaw => (
                "android/meterpreter/reverse_tcp",
                Some("dalvik"),
                "raw",
                "jar",
                ArtifactKind::Zip,
            ),
            OsxMacho => (
                "osx/x64/shell_reverse_tcp",
                Some("x64"),
                "macho",
                "macho",
                ArtifactKind::MachO,
            ),
            WebPhp => (
                "php/meterpreter/reverse_tcp",
                None,
                "php",
                "php",
                ArtifactKind::Text,
            ),
            WebJsp => (
                "java/jsp_shell_reverse_tcp",
                None,
                "raw",
                "jsp",
                ArtifactKind::Text,
            ),
            WebWar => (
                "java/jsp_shell_reverse_tcp",
                None,
                "war",
                "war",
                ArtifactKind::Zip,
            ),
            CmdSh => (
                "cmd/unix/reverse_bash",
                None,
                "raw",
                "sh",
                ArtifactKind::Text,
            ),
            CmdPl => (
                "cmd/unix/reverse_perl",
                None,
                "raw",
                "pl",
                ArtifactKind::Text,
            ),
            CmdPy => (
                "cmd/unix/reverse_python",
                None,
                "raw",
                "py",
                ArtifactKind::Text,
            ),
            WindowsX64Http => (
                "windows/x64/meterpreter/reverse_http",
                Some("x64"),
                "exe",
                "exe",
                ArtifactKind::Pe,
            ),
            WebPhpHttp => (
                "php/meterpreter/reverse_http",
                None,
                "php",
                "php",
                ArtifactKind::Text,
            ),
        };
        Route {
            id: self.name(),
            payload,
            arch,
            format,
            ext,
            kind,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::WindowsX64Exe => "windows_x64_exe",
            Self::WindowsX86Exe => "windows_x86_exe",
            Self::LinuxX64Elf => "linux_x64_elf",
            Self::AndroidApkRaw => "android_apk_raw",
            Self::OsxMacho => "osx_macho",
            Self::WebPhp => "web_php",
            Self::WebJsp => "web_jsp",
            Self::WebWar => "web_war",
            Self::CmdSh => "cmd_sh",
            Self::CmdPl => "cmd_pl",
            Self::CmdPy => "cmd_py",
            Self::WindowsX64Http => "windows_x64_http",
            Self::WebPhpHttp => "web_php_http",
        }
    }

    pub fn from_name(name: &str) -> Option<RouteId> {
        Self::ALL.into_iter().find(|route| route.name() == name)
    }

    pub fn default_out(self) -> String {
        format!("{}.{ext}", self.name(), ext = self.table().ext)
    }
}

pub fn is_rfc1123_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.is_ascii()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Lhost {
    Ip(IpAddr),
    Host(String),
}

impl FromStr for Lhost {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(s.parse::<IpAddr>()
            .map_or_else(|_| Lhost::Host(s.to_owned()), Lhost::Ip))
    }
}

impl fmt::Display for Lhost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Host(host) => write!(f, "{host}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoder {
    None,
    ShikataGaNai,
    X86Xor,
    X64Xor,
    X64XorDynamic,
    Call4DwordXor,
    Countdown,
    FnstenvMov,
    JmpCallAdditive,
    UnicodeMixed,
    UnicodeUpper,
    PhpBase64,
    PowershellBase64,
}

impl Encoder {
    pub const ALL: [Encoder; 13] = [
        Encoder::None,
        Encoder::ShikataGaNai,
        Encoder::X86Xor,
        Encoder::X64Xor,
        Encoder::X64XorDynamic,
        Encoder::Call4DwordXor,
        Encoder::Countdown,
        Encoder::FnstenvMov,
        Encoder::JmpCallAdditive,
        Encoder::UnicodeMixed,
        Encoder::UnicodeUpper,
        Encoder::PhpBase64,
        Encoder::PowershellBase64,
    ];

    pub fn msf_name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ShikataGaNai => "x86/shikata_ga_nai",
            Self::X86Xor => "x86/xor",
            Self::X64Xor => "x64/xor",
            Self::X64XorDynamic => "x64/xor_dynamic",
            Self::Call4DwordXor => "x86/call4_dword_xor",
            Self::Countdown => "x86/countdown",
            Self::FnstenvMov => "x86/fnstenv_mov",
            Self::JmpCallAdditive => "x86/jmp_call_additive",
            Self::UnicodeMixed => "x86/unicode_mixed",
            Self::UnicodeUpper => "x86/unicode_upper",
            Self::PhpBase64 => "php/base64",
            Self::PowershellBase64 => "cmd/powershell_base64",
        }
    }

    pub fn from_name(name: &str) -> Option<Encoder> {
        Self::ALL
            .into_iter()
            .find(|encoder| encoder.msf_name() == name)
    }
}

impl FromStr for Encoder {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_name(s).ok_or_else(|| {
            let names: Vec<&str> = Self::ALL.iter().map(|e| e.msf_name()).collect();
            format!(
                "unknown encoder `{s}`; expected one of {}",
                names.join(", ")
            )
        })
    }
}

impl Serialize for Encoder {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.msf_name())
    }
}

impl<'de> Deserialize<'de> for Encoder {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Injection into an existing PE template (msfvenom `-x`, and `-k` to keep it alive).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Injection {
    pub template: std::path::PathBuf,
    pub keep: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadSpec {
    pub route: RouteId,
    pub lhost: Lhost,
    pub lport: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder: Option<Encoder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injection: Option<Injection>,
    /// Malleable C2 profile path (Metasploit 6.5+); only valid for the reverse HTTP(S) routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<std::path::PathBuf>,
}

impl PayloadSpec {
    pub fn validate(&self) -> Result<(), FatratError> {
        match &self.lhost {
            Lhost::Ip(_) => {}
            Lhost::Host(host) if is_rfc1123_host(host) => {}
            Lhost::Host(host) => {
                return Err(spec_error("/lhost", host, "not an RFC 1123 hostname"))
            }
        }
        if self.lport == 0 {
            return Err(spec_error("/lport", "0", "port must be in 1..=65535"));
        }
        if let Some(out) = &self.out {
            check_out_name(out)?;
        }
        Ok(())
    }
}

pub(crate) fn spec_error(field: &str, value: &str, reason: &str) -> FatratError {
    FatratError::Spec {
        field: field.into(),
        value: value.into(),
        reason: reason.into(),
    }
}

fn check_out_name(name: &str) -> Result<(), FatratError> {
    let bad = |reason: &str| spec_error("/out", name, reason);
    if name.is_empty() || name.len() > 255 {
        return Err(bad("length must be 1..=255"));
    }
    if name.starts_with('-') {
        return Err(bad("leading dash (argument injection)"));
    }
    if name.starts_with('.') {
        return Err(bad("leading dot"));
    }
    if name.contains("..") {
        return Err(bad("contains `..`"));
    }
    if name.contains(['/', '\\']) {
        return Err(bad("path separator"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(bad("only [A-Za-z0-9._-] allowed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

/// `--lhost auto`: resolves the address of the interface owning the default route.
/// The UDP connect never sends a packet; it only asks the kernel for the source address.
pub fn resolve_lhost(lhost: Lhost) -> Result<Lhost, FatratError> {
    match &lhost {
        Lhost::Host(host) if host == "auto" => {
            let socket = std::net::UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| FatratError::Tool(format!("lhost auto: {e}")))?;
            socket
                .connect("8.8.8.8:53")
                .map_err(|e| FatratError::Tool(format!("lhost auto: no default route: {e}")))?;
            let ip = socket
                .local_addr()
                .map_err(|e| FatratError::Tool(format!("lhost auto: {e}")))?
                .ip();
            Ok(Lhost::Ip(ip))
        }
        _ => Ok(lhost),
    }
}
