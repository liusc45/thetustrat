//! Environment-held secrets: only allowlisted names are readable.

use crate::error::FatratError;

pub const KEYSTORE_ENV_PREFIX: &str = "THETUSTRAT_KEYSTORE_";

pub fn env_secret(name: &str) -> Result<String, FatratError> {
    if !name.starts_with(KEYSTORE_ENV_PREFIX) {
        return Err(FatratError::Spec {
            field: "/password_env".into(),
            value: name.into(),
            reason: format!("must start with {KEYSTORE_ENV_PREFIX}"),
        });
    }
    std::env::var(name).map_err(|_| FatratError::Spec {
        field: "/password_env".into(),
        value: name.into(),
        reason: "environment variable is not set; passwords never travel on the command line"
            .into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_names_outside_the_keystore_prefix() {
        let err = env_secret("PATH").unwrap_err();
        assert!(matches!(err, FatratError::Spec { ref field, .. } if field == "/password_env"));
        assert!(err.to_string().contains(KEYSTORE_ENV_PREFIX));
    }
}
