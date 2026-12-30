// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use dashmap::DashMap;

/// In-memory HTTP-01 challenge token map shared between the ACME manager and
/// the proxy request pipeline. Token validation (non-empty, no path separator)
/// is the caller's responsibility; the proxy rejects invalid path tokens.
#[derive(Debug, Default)]
pub struct AcmeChallenges {
    tokens: DashMap<String, String>,
}

impl AcmeChallenges {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: String, key_authorization: String) {
        self.tokens.insert(token, key_authorization);
    }

    pub fn remove(&self, token: &str) -> Option<String> {
        self.tokens.remove(token).map(|(_, value)| value)
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.get(token).map(|entry| entry.value().clone())
    }

    pub fn clear(&self) {
        self.tokens.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_get_remove_and_clear() {
        let challenges = AcmeChallenges::new();
        assert!(challenges.get("token-1").is_none());

        challenges.insert("token-1".to_string(), "token-1.thumbprint".to_string());
        challenges.insert("token-2".to_string(), "token-2.thumbprint".to_string());
        assert_eq!(
            challenges.get("token-1").as_deref(),
            Some("token-1.thumbprint")
        );
        assert_eq!(
            challenges.get("token-2").as_deref(),
            Some("token-2.thumbprint")
        );

        assert_eq!(
            challenges.remove("token-1"),
            Some("token-1.thumbprint".to_string())
        );
        assert!(challenges.get("token-1").is_none());
        assert_eq!(challenges.remove("token-1"), None);

        challenges.clear();
        assert!(challenges.get("token-2").is_none());
    }

    #[test]
    fn empty_token_is_not_present_by_default() {
        let challenges = AcmeChallenges::new();
        assert!(challenges.get("").is_none());
        assert_eq!(challenges.remove(""), None);

        challenges.insert(String::new(), "value".to_string());
        assert_eq!(challenges.get("").as_deref(), Some("value"));
        challenges.clear();
        assert!(challenges.get("").is_none());
    }
}
