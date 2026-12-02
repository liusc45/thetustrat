//! Carrier pin doctor: tool reports plus the version pins the wrapper enforces.
use serde::Serialize;

use crate::config::RunContext;
use crate::doctor::{self, ToolReport};
use crate::tools::{self, Tool};

use super::{sdk_root, DEPS, FLUTTER_VERSION, GRADLE_SHA256, GRADLE_VERSION, SDK_PINS, TEMPLATE};

#[derive(Serialize)]
pub struct PinCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Serialize)]
pub struct CarrierDoctor {
    pub ok: bool,
    pub tools: Vec<ToolReport>,
    pub pins: Vec<PinCheck>,
}

pub async fn doctor(ctx: &RunContext) -> CarrierDoctor {
    let wanted: Vec<Tool> = tools::all()
        .iter()
        .filter(|tool| DEPS.contains(&tool.name.as_str()))
        .cloned()
        .collect();
    let reports = doctor::check(ctx, &wanted).await.tools;
    let mut pins = vec![
        version_pin(ctx, "flutter", FLUTTER_VERSION).await,
        version_pin(ctx, "java", "17").await,
        PinCheck {
            ok: gradle_wrapper_pinned(),
            detail: format!("gradle {GRADLE_VERSION} + distributionSha256Sum"),
            name: "gradle wrapper pin".into(),
        },
    ];
    let sdk = sdk_root(ctx);
    pins.extend(SDK_PINS.iter().map(|(name, rel)| {
        let path = sdk.join(rel);
        PinCheck {
            ok: path.exists(),
            detail: path.display().to_string(),
            name: (*name).into(),
        }
    }));
    let ok = reports.iter().all(|r| r.version_ok && r.perms_ok) && pins.iter().all(|p| p.ok);
    CarrierDoctor {
        ok,
        tools: reports,
        pins,
    }
}

async fn version_pin(ctx: &RunContext, tool: &str, expected: &str) -> PinCheck {
    let name = format!("{tool} pin");
    let version = match tools::find(tool) {
        Ok(found) => match tools::detect_version(ctx, found).await {
            Ok(version) => version,
            Err(e) => {
                return PinCheck {
                    ok: false,
                    detail: e.to_string(),
                    name,
                }
            }
        },
        Err(e) => {
            return PinCheck {
                ok: false,
                detail: e.to_string(),
                name,
            }
        }
    };
    PinCheck {
        ok: version.to_string() == expected || version.major.to_string() == expected,
        detail: format!("{version} (required {expected})"),
        name,
    }
}

/// The wrapper itself verifies the distribution: the pin only has to be present.
fn gradle_wrapper_pinned() -> bool {
    TEMPLATE
        .iter()
        .find(|(rel, _)| rel.ends_with("gradle-wrapper.properties"))
        .is_some_and(|(_, body)| {
            body.contains(&format!("gradle-{GRADLE_VERSION}-all.zip"))
                && body.contains(GRADLE_SHA256)
        })
}
