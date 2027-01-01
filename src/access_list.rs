// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::state::{AccessDirective, AccessListClientRule, AppState};
use argon2::{
    Argon2,
    password_hash::{PasswordVerifier, phc::PasswordHash},
};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessDecision {
    Allow { strip_auth_header: bool },
    DenyForbidden,
    ChallengeBasic { realm: String },
}

#[derive(Debug)]
struct CompiledAccessList {
    realm: String,
    satisfy_any: bool,
    pass_auth_header: bool,
    users: HashMap<String, String>,
    clients: Vec<AccessListClientRule>,
}

#[derive(Debug, Default)]
pub struct AccessListTable {
    lists: HashMap<String, CompiledAccessList>,
}

impl AccessListTable {
    pub fn from_state(state: &AppState) -> Self {
        let mut lists = HashMap::with_capacity(state.access_lists.len());
        for list in &state.access_lists {
            let mut users = HashMap::with_capacity(list.users.len());
            for user in &list.users {
                users.insert(user.username.trim().to_string(), user.password_hash.clone());
            }
            lists.insert(
                list.id.clone(),
                CompiledAccessList {
                    realm: sanitize_realm(&list.name),
                    satisfy_any: list.satisfy_any,
                    pass_auth_header: list.pass_auth_header,
                    users,
                    clients: list.clients.clone(),
                },
            );
        }
        Self { lists }
    }

    pub fn evaluate(
        &self,
        list_id: &str,
        client_ip: Option<IpAddr>,
        auth_header: Option<&str>,
    ) -> AccessDecision {
        let Some(list) = self.lists.get(list_id) else {
            return AccessDecision::Allow {
                strip_auth_header: false,
            };
        };
        let has_clients = !list.clients.is_empty();
        let has_users = !list.users.is_empty();
        let strip_auth_header = !list.pass_auth_header && has_users;

        let ip_allowed = if has_clients {
            match client_ip {
                Some(ip) => list
                    .clients
                    .iter()
                    .find(|rule| rule.address.contains(ip))
                    .is_some_and(|rule| rule.directive == AccessDirective::Allow),
                None => false,
            }
        } else {
            true
        };

        let auth_valid = if has_users {
            auth_header
                .and_then(decode_basic_credentials)
                .and_then(|(username, password)| {
                    list.users
                        .get(&username)
                        .map(|hash| verify_argon2_password(hash, &password))
                })
                .unwrap_or(false)
        } else {
            true
        };

        match (has_clients, has_users, list.satisfy_any) {
            (false, false, _) => AccessDecision::Allow {
                strip_auth_header: false,
            },
            (true, false, _) => {
                if ip_allowed {
                    AccessDecision::Allow {
                        strip_auth_header: false,
                    }
                } else {
                    AccessDecision::DenyForbidden
                }
            }
            (false, true, _) => {
                if auth_valid {
                    AccessDecision::Allow { strip_auth_header }
                } else {
                    AccessDecision::ChallengeBasic {
                        realm: list.realm.clone(),
                    }
                }
            }
            (true, true, true) => {
                if ip_allowed || auth_valid {
                    AccessDecision::Allow { strip_auth_header }
                } else {
                    AccessDecision::ChallengeBasic {
                        realm: list.realm.clone(),
                    }
                }
            }
            (true, true, false) => {
                if !ip_allowed {
                    AccessDecision::DenyForbidden
                } else if !auth_valid {
                    AccessDecision::ChallengeBasic {
                        realm: list.realm.clone(),
                    }
                } else {
                    AccessDecision::Allow { strip_auth_header }
                }
            }
        }
    }
}

fn sanitize_realm(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|ch| !matches!(ch, '"' | '\\' | '\r' | '\n') && !ch.is_control())
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Protected".to_string()
    } else {
        trimmed.to_string()
    }
}

fn verify_argon2_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Decodes an HTTP `Authorization: Basic <base64>` header into `(username, password)`.
pub fn decode_basic_credentials(header_value: &str) -> Option<(String, String)> {
    let mut parts = header_value.trim().splitn(2, ' ');
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let encoded = parts.next()?.trim();
    if encoded.is_empty() {
        return None;
    }
    let decoded = decode_base64_strict(encoded)?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            break;
        }
        let c = b64_val(chunk[2])?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            break;
        }
        let d = b64_val(chunk[3])?;
        out.push((c << 6) | d);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AccessList, AccessListAuthUser};
    use argon2::password_hash::PasswordHasher;

    fn hash_pw(password: &str) -> String {
        Argon2::default()
            .hash_password(password.as_bytes())
            .unwrap()
            .to_string()
    }

    #[test]
    fn basic_decoder_handles_valid_and_invalid_inputs() {
        // "alice:s3cr:et" -> base64 "YWxpY2U6czNjcjpldA=="
        assert_eq!(
            decode_basic_credentials("Basic YWxpY2U6czNjcjpldA=="),
            Some(("alice".to_string(), "s3cr:et".to_string()))
        );
        assert_eq!(
            decode_basic_credentials("basic YWxpY2U6cGFzcw=="),
            Some(("alice".to_string(), "pass".to_string()))
        );
        assert_eq!(decode_basic_credentials("Bearer abc"), None);
        assert_eq!(decode_basic_credentials("Basic !!!"), None);
        assert_eq!(decode_basic_credentials("Basic YWJj"), None); // no ':'
    }

    #[test]
    fn access_list_evaluates_ip_basic_satisfy_any_and_strip_flag() {
        let state = AppState {
            access_lists: vec![
                AccessList {
                    id: "ip-only".to_string(),
                    name: "IP Only".to_string(),
                    satisfy_any: false,
                    pass_auth_header: false,
                    users: Vec::new(),
                    clients: vec![
                        AccessListClientRule {
                            directive: AccessDirective::Deny,
                            address: "10.0.0.5".parse().unwrap(),
                        },
                        AccessListClientRule {
                            directive: AccessDirective::Allow,
                            address: "10.0.0.0/24".parse().unwrap(),
                        },
                    ],
                },
                AccessList {
                    id: "both-all".to_string(),
                    name: "Both Required".to_string(),
                    satisfy_any: false,
                    pass_auth_header: false,
                    users: vec![AccessListAuthUser {
                        username: "alice".to_string(),
                        password_hash: hash_pw("pass"),
                    }],
                    clients: vec![AccessListClientRule {
                        directive: AccessDirective::Allow,
                        address: "192.168.1.0/24".parse().unwrap(),
                    }],
                },
                AccessList {
                    id: "both-any".to_string(),
                    name: "Either".to_string(),
                    satisfy_any: true,
                    pass_auth_header: true,
                    users: vec![AccessListAuthUser {
                        username: "alice".to_string(),
                        password_hash: hash_pw("pass"),
                    }],
                    clients: vec![AccessListClientRule {
                        directive: AccessDirective::Allow,
                        address: "192.168.1.0/24".parse().unwrap(),
                    }],
                },
            ],
            ..Default::default()
        };
        let table = AccessListTable::from_state(&state);
        let good_auth = Some("Basic YWxpY2U6cGFzcw==");
        let bad_auth = Some("Basic YWxpY2U6d3Jvbmc=");

        // IP-only: first matching rule wins (deny 10.0.0.5 before allow 10.0.0.0/24)
        assert_eq!(
            table.evaluate("ip-only", Some("10.0.0.5".parse().unwrap()), None),
            AccessDecision::DenyForbidden
        );
        assert_eq!(
            table.evaluate("ip-only", Some("10.0.0.6".parse().unwrap()), None),
            AccessDecision::Allow {
                strip_auth_header: false
            }
        );
        assert_eq!(
            table.evaluate("ip-only", Some("203.0.113.1".parse().unwrap()), None),
            AccessDecision::DenyForbidden
        );

        // satisfy_any=false: requires BOTH IP and Basic Auth; strips header by default
        assert_eq!(
            table.evaluate("both-all", Some("203.0.113.1".parse().unwrap()), good_auth),
            AccessDecision::DenyForbidden
        );
        assert_eq!(
            table.evaluate("both-all", Some("192.168.1.10".parse().unwrap()), bad_auth),
            AccessDecision::ChallengeBasic {
                realm: "Both Required".to_string()
            }
        );
        assert_eq!(
            table.evaluate("both-all", Some("192.168.1.10".parse().unwrap()), good_auth),
            AccessDecision::Allow {
                strip_auth_header: true
            }
        );

        // satisfy_any=true + pass_auth_header=true
        assert_eq!(
            table.evaluate("both-any", Some("192.168.1.10".parse().unwrap()), None),
            AccessDecision::Allow {
                strip_auth_header: false
            }
        );
        assert_eq!(
            table.evaluate("both-any", Some("203.0.113.1".parse().unwrap()), good_auth),
            AccessDecision::Allow {
                strip_auth_header: false
            }
        );
        assert_eq!(
            table.evaluate("both-any", Some("203.0.113.1".parse().unwrap()), bad_auth),
            AccessDecision::ChallengeBasic {
                realm: "Either".to_string()
            }
        );
    }
}
