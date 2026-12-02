use std::io;

use serde_json::{json, Value};
use thiserror::Error;

const SECRET_MARKERS: &[&str] = &["pass:", "--ks-pass", "KEY_PASS="];

fn describe_exit(exit: &Option<i32>) -> String {
    match exit {
        Some(code) => format!("exit code {code}"),
        None => "killed by signal".to_owned(),
    }
}

pub fn redact(input: &str) -> String {
    let mut out = input.to_owned();
    for marker in SECRET_MARKERS {
        let mut from = 0;
        while let Some(found) = out[from..].find(marker) {
            let start = from + found;
            let after_marker = start + marker.len();
            let value_start = after_marker
                + out[after_marker..]
                    .chars()
                    .take_while(|c| c.is_whitespace())
                    .map(char::len_utf8)
                    .sum::<usize>();
            let value_start = value_start + usize::from(out[value_start..].starts_with('='));
            let end = out[value_start..]
                .find(char::is_whitespace)
                .map_or(out.len(), |i| value_start + i);
            if value_start == end {
                from = value_start;
                continue;
            }
            out.replace_range(value_start..end, "[REDACTED]");
            from = value_start + "[REDACTED]".len();
        }
    }
    out
}

#[derive(Debug, Error)]
pub enum FatratError {
    #[error("invalid spec at `{field}`: {reason} (got `{value}`)")]
    Spec {
        field: String,
        value: String,
        reason: String,
    },
    #[error("missing tool `{tool}`: {need}")]
    MissingTool {
        tool: String,
        need: String,
        fix: String,
    },
    #[error("tool `{tool}` failed ({})", describe_exit(.exit))]
    ToolFailed {
        tool: String,
        argv: Vec<String>,
        exit: Option<i32>,
        stderr_tail: String,
        truncated: bool,
        hint: Option<String>,
    },
    #[error("tool `{tool}` timed out after {secs}s (normally ~{normal}s)")]
    Timeout {
        tool: String,
        secs: u64,
        normal: u64,
    },
    #[error("verification failed for `{artifact}`: expected {expected}, found {found}")]
    VerificationFailed {
        artifact: String,
        expected: String,
        found: String,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Tool(String),
}

impl FatratError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Spec { .. } => "spec",
            Self::MissingTool { .. } => "missing_tool",
            Self::ToolFailed { .. } => "tool_failed",
            Self::Timeout { .. } => "timeout",
            Self::VerificationFailed { .. } => "verification_failed",
            Self::Io(_) => "io",
            Self::Tool(_) => "tool",
        }
    }

    pub fn to_json(&self) -> Value {
        let message = self.to_string();
        match self {
            Self::Spec {
                field,
                value,
                reason,
            } => json!({
                "code": "spec", "message": message, "field": field, "value": value, "reason": reason,
            }),
            Self::MissingTool { tool, need, fix } => json!({
                "code": "missing_tool", "message": message, "tool": tool, "need": need, "fix": fix,
            }),
            Self::ToolFailed {
                tool,
                argv,
                exit,
                stderr_tail,
                truncated,
                hint,
            } => json!({
                "code": "tool_failed", "message": message, "tool": tool,
                "argv": argv.iter().map(|a| redact(a)).collect::<Vec<_>>(),
                "exit": exit, "stderr_tail": redact(stderr_tail), "truncated": truncated, "hint": hint,
            }),
            Self::Timeout { tool, secs, normal } => json!({
                "code": "timeout", "message": message, "tool": tool, "secs": secs, "normal_secs": normal,
            }),
            Self::VerificationFailed {
                artifact,
                expected,
                found,
            } => json!({
                "code": "verification_failed", "message": message,
                "artifact": artifact, "expected": expected, "found": found,
            }),
            Self::Io(e) => {
                json!({ "code": "io", "message": message, "kind": format!("{:?}", e.kind()) })
            }
            Self::Tool(_) => json!({ "code": "tool", "message": message }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_known_secret_patterns() {
        assert_eq!(redact("--ks-pass pass:hunter2"), "--ks-pass [REDACTED]");
        assert_eq!(redact("--ks-pass=file:/tmp/k"), "--ks-pass=[REDACTED]");
        assert_eq!(redact("KEY_PASS=abc def"), "KEY_PASS=[REDACTED] def");
        assert_eq!(redact("pass:"), "pass:");
        assert_eq!(redact("password: hunter2"), "password: hunter2");
        assert_eq!(redact("clean line"), "clean line");
    }

    #[test]
    fn redact_handles_multibyte_whitespace() {
        assert_eq!(
            redact("pass:\u{00a0}hunter2 x"),
            "pass:\u{00a0}[REDACTED] x"
        );
    }

    #[test]
    fn json_carries_stable_codes() {
        let err = FatratError::Spec {
            field: "/lhost".into(),
            value: "a b".into(),
            reason: "not_rfc1123".into(),
        };
        assert_eq!(err.to_json()["code"], "spec");
        assert_eq!(err.code(), "spec");
        let err = FatratError::Tool("nope".into());
        assert_eq!(err.to_json()["message"], "nope");
    }
}
