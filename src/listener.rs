use std::path::{Path, PathBuf};

use minijinja::{context, AutoEscape, Environment};
use serde::{Deserialize, Serialize};

use crate::config::RunContext;
use crate::error::FatratError;
use crate::exec::{self, ExecOutput};
use crate::msfvenom::Artifact;
use crate::spec::{is_rfc1123_host, Lhost, RouteId};
use crate::tools;
use crate::verify::{self, ArtifactKind};

pub const DEP: &str = "msfconsole";
// `msfconsole -r` is interactive and long-running: from MCP it would hold the stdio session
// forever, and an .rc file is console input where `!cmd` and `irb` are shell/Ruby escapes.
pub const MCP_SAFE: bool = false;

const TEMPLATE: &str = include_str!("../templates/listener.rc.j2");

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerSpec {
    pub payload: String,
    pub lhost: Lhost,
    pub lport: u16,
    #[serde(default)]
    pub exit_on_session: bool,
    /// Malleable C2 profile shared with the payload (Metasploit 6.5+).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<PathBuf>,
}

impl ListenerSpec {
    pub fn new(route: RouteId, lhost: Lhost, lport: u16, exit_on_session: bool) -> Self {
        Self {
            payload: route.table().payload.into(),
            lhost,
            lport,
            exit_on_session,
            profile: None,
        }
    }

    pub fn validate(&self) -> Result<(), FatratError> {
        check_rc_value("/payload", &self.payload)?;
        if !RouteId::ALL
            .iter()
            .any(|route| route.table().payload == self.payload)
        {
            return Err(spec_error(
                "/payload",
                &self.payload,
                "not a payload of the route table",
            ));
        }
        if let Lhost::Host(host) = &self.lhost {
            check_rc_value("/lhost", host)?;
            if !is_rfc1123_host(host) {
                return Err(spec_error("/lhost", host, "not an RFC 1123 hostname"));
            }
        }
        if self.lport == 0 {
            return Err(spec_error("/lport", "0", "port must be in 1..=65535"));
        }
        Ok(())
    }
}

fn spec_error(field: &str, value: &str, reason: &str) -> FatratError {
    FatratError::Spec {
        field: field.into(),
        value: value.into(),
        reason: reason.into(),
    }
}

// .rc lines are msfconsole console input: CR/LF start a new command (`!cmd` is a shell escape)
// and whitespace would split the `set` arguments, so a value must be a single token.
fn check_rc_value(field: &str, value: &str) -> Result<(), FatratError> {
    let bad = |reason: &str| spec_error(field, value, reason);
    if value.contains(['\r', '\n', '\0']) {
        return Err(bad("CR, LF or NUL (command injection in .rc)"));
    }
    if value.starts_with('-') {
        return Err(bad("leading dash (argument injection)"));
    }
    if value.starts_with('!') {
        return Err(bad("leading `!` (msfconsole shell escape)"));
    }
    if value.contains(char::is_whitespace) {
        return Err(bad("whitespace"));
    }
    Ok(())
}

pub fn render_rc(spec: &ListenerSpec) -> Result<String, FatratError> {
    spec.validate()?;
    let mut env = Environment::new();
    // Safety is the allowlist + single-token checks above, not HTML escaping (which would
    // silently corrupt the LHOST value): an .rc file has no escape syntax.
    env.set_auto_escape_callback(|_| AutoEscape::None);
    env.set_syntax(
        minijinja::syntax::SyntaxConfig::builder()
            .keep_trailing_newline(true)
            .build()
            .map_err(template_error)?,
    );
    env.add_template("listener.rc", TEMPLATE)
        .map_err(template_error)?;
    env.get_template("listener.rc")
        .and_then(|template| {
            template.render(context! {
                payload => spec.payload.as_str(),
                lhost => spec.lhost.to_string(),
                lport => spec.lport,
                // msfconsole wants lowercase true/false; minijinja renders bools Python-style.
                exit_on_session => if spec.exit_on_session { "true" } else { "false" },
                // The handler and the payload must point at the same profile file.
                profile => match &spec.profile {
                    Some(path) => format!("set MALLEABLEC2 {}\n", path.display()),
                    None => String::new(),
                },
            })
        })
        .map_err(template_error)
}

fn template_error(e: minijinja::Error) -> FatratError {
    FatratError::Tool(format!("listener template: {e}"))
}

/// `multi_console_command -r <post.rc>` runs a post script automatically on every new session.
pub fn render_rc_with_autorun(
    spec: &ListenerSpec,
    autorun: Option<&Path>,
) -> Result<String, FatratError> {
    let mut rc = render_rc(spec)?;
    let Some(path) = autorun else {
        return Ok(rc);
    };
    let line = path.to_string_lossy();
    check_rc_value("/autorun", &line)?;
    let insertion = format!("set AutoRunScript multi_console_command -r {line}\n");
    let marker = "run -z\n";
    let idx = rc
        .rfind(marker)
        .expect("listener template ends with run -z");
    rc.insert_str(idx, &insertion);
    Ok(rc)
}

pub fn check_name(name: &str) -> Result<(), FatratError> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && !name.starts_with(['-', '.'])
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        return Ok(());
    }
    Err(spec_error(
        "/name",
        name,
        "expected 1..=255 chars of [A-Za-z0-9._-], no leading '-' or '.', no `..`",
    ))
}

pub fn rc_path(ctx: &RunContext, name: &str) -> PathBuf {
    ctx.out_dir.join("listeners").join(format!("{name}.rc"))
}

pub fn write_rc(
    ctx: &RunContext,
    spec: &ListenerSpec,
    name: &str,
) -> Result<Artifact, FatratError> {
    write_rendered(ctx, &render_rc(spec)?, name)
}

/// Publishes an already validated/rendered .rc (the handler, with or without an autorun line).
pub fn write_rendered(ctx: &RunContext, rc: &str, name: &str) -> Result<Artifact, FatratError> {
    check_name(name)?;
    let path = rc_path(ctx, name);
    let dir = path.parent().expect("rc path has a parent");
    std::fs::create_dir_all(dir)?;
    let staged = dir.join(format!(".{name}.rc.partial"));
    std::fs::write(&staged, rc)?;
    std::fs::rename(&staged, &path)?;
    let verified = verify::verify_artifact(&path, ArtifactKind::Text)?;
    Ok(Artifact {
        path,
        kind: ArtifactKind::Text,
        argv: Vec::new(),
        bytes: Some(verified.bytes),
        sha256: Some(verified.sha256),
    })
}

pub async fn launch(ctx: &RunContext, rc_path: &Path) -> Result<ExecOutput, FatratError> {
    let tool = tools::find(DEP)?;
    exec::run(
        ctx,
        tool,
        &["-q".into(), "-r".into(), rc_path.as_os_str().to_os_string()],
    )
    .await
}
