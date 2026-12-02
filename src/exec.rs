use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

#[cfg(unix)]
use nix::sys::signal::{killpg, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::config::RunContext;
use crate::error::{redact, FatratError};
use crate::tools::Tool;

pub const TAIL_LINES: usize = 40;
pub const TAIL_BYTES: usize = 4096;
/// Cap captured stdout/stderr so a noisy child cannot OOM the orchestrator.
pub const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const FAILURE_HINT: &str =
    "run `thetustrat doctor`; if the tool is healthy, its version may not support these options";

#[derive(Debug)]
pub struct ExecOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration: Duration,
    pub tool: String,
    pub argv: Vec<String>,
}

impl ExecOutput {
    pub fn checked(self) -> Result<Self, FatratError> {
        if self.success {
            return Ok(self);
        }
        let (stderr_tail, truncated) = tail(&self.stderr, TAIL_LINES, TAIL_BYTES);
        Err(FatratError::ToolFailed {
            tool: self.tool,
            argv: self.argv,
            exit: self.exit_code,
            stderr_tail,
            truncated,
            hint: Some(FAILURE_HINT.into()),
        })
    }
}

#[derive(Default)]
pub struct RunOpts<'a> {
    pub cwd: Option<&'a Path>,
    pub extra_env: Vec<(OsString, OsString)>,
}

pub fn tail(bytes: &[u8], max_lines: usize, max_bytes: usize) -> (String, bool) {
    let text = String::from_utf8_lossy(bytes);
    let mut lines: Vec<&str> = Vec::new();
    let mut total = 0;
    let mut truncated = false;
    for line in text.lines().rev() {
        let line = if line.len() > max_bytes {
            truncated = true;
            let start = (line.len() - max_bytes..=line.len())
                .find(|&i| line.is_char_boundary(i))
                .unwrap_or(0);
            &line[start..]
        } else {
            line
        };
        if lines.len() >= max_lines || total + line.len() > max_bytes {
            truncated = true;
            break;
        }
        lines.push(line);
        total += line.len();
    }
    lines.reverse();
    (lines.join("\n"), truncated)
}

pub async fn run(
    ctx: &RunContext,
    tool: &Tool,
    argv: &[OsString],
) -> Result<ExecOutput, FatratError> {
    run_with_opts(
        ctx,
        tool,
        argv,
        ctx.timeout_for(&tool.name),
        RunOpts::default(),
    )
    .await
}

pub async fn run_with_timeout(
    ctx: &RunContext,
    tool: &Tool,
    argv: &[OsString],
    secs: u64,
) -> Result<ExecOutput, FatratError> {
    run_with_opts(ctx, tool, argv, secs, RunOpts::default()).await
}

pub async fn run_with_opts(
    ctx: &RunContext,
    tool: &Tool,
    argv: &[OsString],
    secs: u64,
    opts: RunOpts<'_>,
) -> Result<ExecOutput, FatratError> {
    let bin = tool.resolve(ctx)?;
    // The PATH is rebuilt from scratch instead of inherited: the pinned tool directory
    // first, then the system directories. Tools like msfvenom shell out to ruby, grep
    // and friends, but nothing from the caller's environment (".", user dirs) leaks in.
    let mut path_entries = vec![bin.parent().unwrap_or(Path::new("/")).to_path_buf()];
    path_entries.push(ctx.thetustrat_home.join("bin"));
    for system in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let candidate = PathBuf::from(system);
        if candidate.is_dir() {
            path_entries.push(candidate);
        }
    }
    let path =
        std::env::join_paths(&path_entries).map_err(|e| FatratError::Tool(format!("PATH: {e}")))?;
    let cwd = opts.cwd.unwrap_or_else(|| ctx.tempdir.path());
    let mut cmd = Command::new(&bin);
    cmd.args(argv)
        .env_clear()
        .env("PATH", &path)
        .env("HOME", &ctx.thetustrat_home)
        .env("TMPDIR", ctx.tempdir.path())
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        for key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
    }
    for (key, value) in &opts.extra_env {
        cmd.env(key, value);
    }
    #[cfg(unix)]
    cmd.process_group(0);

    let started = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| FatratError::Tool(format!("cannot start `{}`: {e}", bin.display())))?;
    #[cfg(unix)]
    let pid = Pid::from_raw(child.id().expect("child was spawned") as i32);
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let collect = async {
        tokio::try_join!(
            read_capped(&mut stdout, &mut out, MAX_CAPTURE_BYTES),
            read_capped(&mut stderr, &mut err, MAX_CAPTURE_BYTES),
            child.wait()
        )
    };
    let status = match timeout(Duration::from_secs(secs), collect).await {
        Ok(Ok((_, _, status))) => status,
        Ok(Err(e)) => return Err(FatratError::Io(e)),
        Err(_) => {
            #[cfg(unix)]
            let _ = killpg(pid, Signal::SIGKILL);
            // TODO(windows): nested children need a Job Object; only the direct child dies today.
            #[cfg(not(unix))]
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(FatratError::Timeout {
                tool: tool.name.clone(),
                secs,
                normal: tool.normal_secs,
            });
        }
    };
    tracing::debug!(
        tool = %tool.name,
        exit = ?status.code(),
        ms = started.elapsed().as_millis() as u64,
        "exec finished"
    );
    let argv: Vec<String> = std::iter::once(bin.clone().into_os_string())
        .chain(argv.iter().cloned())
        .map(|arg| redact(&arg.to_string_lossy()))
        .collect();
    Ok(ExecOutput {
        success: status.success(),
        exit_code: status.code(),
        stdout: out,
        stderr: err,
        duration: started.elapsed(),
        tool: tool.name.clone(),
        argv,
    })
}

async fn read_capped(
    reader: &mut (impl AsyncReadExt + Unpin),
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<usize> {
    let mut chunk = [0u8; 8192];
    let mut total = 0usize;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let room = max.saturating_sub(buf.len());
        if room == 0 {
            // Drain the rest so the child is not blocked on a full pipe.
            continue;
        }
        let take = n.min(room);
        buf.extend_from_slice(&chunk[..take]);
        total += take;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_keeps_the_last_lines_and_marks_truncation() {
        let text: String = (0..100).map(|i| format!("line {i}\n")).collect();
        let (got, truncated) = tail(text.as_bytes(), TAIL_LINES, TAIL_BYTES);
        assert!(truncated);
        let lines: Vec<&str> = got.lines().collect();
        assert_eq!(lines.len(), TAIL_LINES);
        assert_eq!(lines[0], "line 60");
        assert_eq!(*lines.last().unwrap(), "line 99");

        let (got, truncated) = tail(b"a\nb\nc\n", 3, 4096);
        assert_eq!((got.as_str(), truncated), ("a\nb\nc", false));
        assert_eq!(tail(b"", 40, 4096), (String::new(), false));
    }

    #[test]
    fn tail_caps_bytes_and_splits_on_char_boundaries() {
        let long = "é".repeat(100);
        let (got, truncated) = tail(long.as_bytes(), TAIL_LINES, 100);
        assert!(truncated);
        assert_eq!(got.len(), 100);
        assert!(got.chars().all(|c| c == 'é'));

        let text: String = (0..1000)
            .map(|_| "0123456789")
            .collect::<Vec<_>>()
            .join("\n");
        let (got, truncated) = tail(text.as_bytes(), TAIL_LINES, 100);
        assert!(truncated);
        assert_eq!(got.lines().count(), 10);
        assert!(got.starts_with("0123456789\n"));
    }
}
