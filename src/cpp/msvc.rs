use std::path::Path;

use crate::config::RunContext;
use crate::error::FatratError;

pub const TOOL: &str = "cl.exe";

pub fn missing() -> FatratError {
    FatratError::MissingTool {
        tool: TOOL.into(),
        need: "MSVC x64 build tools (cl.exe discovered through vswhere, activated by vcvars64.bat)"
            .into(),
        fix: "requires a Windows host with the Visual Studio `Desktop development with C++` \
              workload; from macOS/Linux cross-compile with --target windows-x64-gnu"
            .into(),
    }
}

#[cfg(not(windows))]
pub fn require_host() -> Result<(), FatratError> {
    Err(missing())
}

#[cfg(windows)]
pub fn require_host() -> Result<(), FatratError> {
    Ok(())
}

#[cfg(not(windows))]
pub async fn compile(_: &RunContext, _: &Path, _: &Path) -> Result<(), FatratError> {
    Err(missing())
}

// Not routed through exec.rs: it has no raw-arg or env hook, and cmd.exe needs both for vcvars64.
#[cfg(windows)]
pub async fn compile(ctx: &RunContext, src: &Path, out: &Path) -> Result<(), FatratError> {
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use tokio::process::Command;
    use tokio::time::timeout;

    use crate::exec::ExecOutput;

    let vswhere = PathBuf::from(std::env::var_os("ProgramFiles(x86)").ok_or_else(missing)?)
        .join(r"Microsoft Visual Studio\Installer\vswhere.exe");
    let found = Command::new(&vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .output()
        .await
        .map_err(|e| FatratError::Tool(format!("{}: {e}", vswhere.display())))?;
    let vsroot = String::from_utf8_lossy(&found.stdout).trim().to_owned();
    if !found.status.success() || !Path::new(&vsroot).is_absolute() || vsroot.contains(['"', '%']) {
        return Err(missing());
    }
    let workdir = src.parent().unwrap_or(Path::new(".")).to_path_buf();
    let (src, out) = (
        src.file_name().unwrap_or_default(),
        out.file_name().unwrap_or_default(),
    );
    let line = format!(
        "call \"%VSROOT%\\VC\\Auxiliary\\Build\\vcvars64.bat\" >nul && \
         {TOOL} /nologo /EHsc {} /Fe{}",
        src.to_string_lossy(),
        out.to_string_lossy()
    );
    let secs = ctx.timeout_for(TOOL);
    let mut cmd = Command::new(std::env::var_os("ComSpec").unwrap_or_else(|| "cmd.exe".into()));
    cmd.args(["/d", "/v:off", "/s", "/c"])
        .raw_arg(format!("\"{line}\""))
        .env("VSROOT", vsroot)
        .current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let started = Instant::now();
    let child = cmd
        .spawn()
        .map_err(|e| FatratError::Tool(format!("cannot start cmd.exe: {e}")))?;
    let output = match timeout(Duration::from_secs(secs), child.wait_with_output()).await {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            return Err(FatratError::Timeout {
                tool: TOOL.into(),
                secs,
                normal: 60,
            });
        }
    };
    // cl.exe also prints diagnostics on stdout.
    let mut stderr = output.stdout;
    stderr.extend_from_slice(&output.stderr);
    ExecOutput {
        success: output.status.success(),
        exit_code: output.status.code(),
        stdout: Vec::new(),
        stderr,
        duration: started.elapsed(),
        tool: TOOL.into(),
        argv: vec![format!("cmd.exe /d /v:off /s /c \"{line}\"")],
    }
    .checked()?;
    Ok(())
}
