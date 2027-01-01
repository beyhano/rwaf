// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use crate::normalize;
use crate::state::{
    ChallengeProvider, ChallengeSettings, MAX_CHALLENGE_DIFFICULTY_BITS,
    MIN_CHALLENGE_DIFFICULTY_BITS,
};
use arc_swap::ArcSwap;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

pub const CHALLENGE_VERIFY_PATH: &str = "/.well-known/rwaf-challenge";
pub const CHALLENGE_COOKIE_NAME: &str = "rwaf_challenge";
pub const CHALLENGE_TOKEN_TTL_SECS: i64 = 300;
const CHALLENGE_CLOCK_SKEW_SECS: i64 = 60;
pub const MAX_CHALLENGE_SUBMIT_BYTES: usize = 2048;

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn decode_secret(secret_hex: Option<&str>) -> [u8; 32] {
    if let Some(raw) = secret_hex
        && let Some(bytes) = hex_decode(raw.trim())
        && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return arr;
    }
    let mut secret = [0u8; 32];
    if let Err(err) = getrandom::fill(&mut secret) {
        // Fallback derives entropy from timestamp + pid if OS RNG unexpectedly fails.
        tracing::error!(error = %err, "getrandom failed while generating challenge secret");
        let mut hasher = Sha256::new();
        hasher.update(std::process::id().to_le_bytes());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        hasher.update(nanos.to_le_bytes());
        let digest = hasher.finalize();
        secret.copy_from_slice(&digest[..32]);
    }
    secret
}

fn generate_nonce_hex() -> String {
    let mut nonce = [0u8; 16];
    if let Err(err) = getrandom::fill(&mut nonce) {
        tracing::error!(error = %err, "getrandom failed while generating challenge nonce");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        nonce.copy_from_slice(&nanos.to_le_bytes());
    }
    hex_encode(&nonce)
}

/// Checks whether a digest begins with at least `bits` zero bits.
pub fn has_leading_zero_bits(digest: &[u8], bits: u8) -> bool {
    let full_bytes = usize::from(bits / 8);
    let rem_bits = bits % 8;
    if full_bytes > digest.len() {
        return false;
    }
    if digest.iter().take(full_bytes).any(|&b| b != 0) {
        return false;
    }
    if rem_bits == 0 {
        return true;
    }
    let Some(&byte) = digest.get(full_bytes) else {
        return false;
    };
    let mask = 0xffu8 << (8 - rem_bits);
    (byte & mask) == 0
}

/// Sanitizes the post-challenge redirect target to prevent open redirects and CRLF injection.
pub fn sanitize_redirect(raw: &str) -> String {
    if raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        raw.to_owned()
    } else {
        "/".to_string()
    }
}

/// Parses a challenge submission body (`application/x-www-form-urlencoded` or `application/json`).
/// Returns `(token, solution_or_captcha_response, redirect)`.
pub fn parse_submission_body(
    body: &[u8],
    content_type: Option<&str>,
) -> Option<(String, String, String)> {
    let media_type = content_type
        .and_then(|ct| ct.split(';').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if media_type == "application/json" || media_type.ends_with("+json") {
        let parsed: serde_json::Value = serde_json::from_slice(body).ok()?;
        let token = parsed.get("token")?.as_str()?.to_string();
        let solution = parsed
            .get("solution")
            .or_else(|| parsed.get("cf-turnstile-response"))
            .or_else(|| parsed.get("h-captcha-response"))
            .or_else(|| parsed.get("captcha_response"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let redirect = sanitize_redirect(
            parsed
                .get("redirect")
                .and_then(|v| v.as_str())
                .unwrap_or("/"),
        );
        return Some((token, solution, redirect));
    }

    let raw = std::str::from_utf8(body).ok()?;
    let mut token: Option<String> = None;
    let mut solution: Option<String> = None;
    let mut redirect = "/".to_string();
    for pair in raw.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let key = normalize::decode_query(key);
        let value = normalize::decode_query(value);
        match key.as_ref() {
            "token" => token = Some(value.into_owned()),
            "solution" | "cf-turnstile-response" | "h-captcha-response" | "captcha_response" => {
                if !value.is_empty() {
                    solution = Some(value.into_owned());
                }
            }
            "redirect" => redirect = sanitize_redirect(value.as_ref()),
            _ => {}
        }
    }
    Some((token?, solution?, redirect))
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a challenge page according to the active [`ChallengeSettings`]
/// provider (`pow`, `turnstile`, or `hcaptcha`).
pub fn render_challenge_html_for_settings(
    settings: &ChallengeSettings,
    token: &str,
    redirect_path: &str,
    request_id: &str,
) -> String {
    match settings.provider {
        ChallengeProvider::Pow => {
            render_challenge_html(token, settings.difficulty_bits, redirect_path, request_id)
        }
        ChallengeProvider::Turnstile | ChallengeProvider::Hcaptcha => {
            let safe_token = escape_html(token);
            let safe_redirect = escape_html(&sanitize_redirect(redirect_path));
            let safe_request_id = escape_html(request_id);
            let safe_site_key = escape_html(settings.site_key.as_deref().unwrap_or(""));
            let (script_url, widget_class, title) = match settings.provider {
                ChallengeProvider::Turnstile => (
                    "https://challenges.cloudflare.com/turnstile/v0/api.js",
                    "cf-turnstile",
                    "Cloudflare Turnstile",
                ),
                _ => ("https://js.hcaptcha.com/1/api.js", "h-captcha", "hCaptcha"),
            };
            format!(
                r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Verifying your browser — rwaf</title>
<script src="{script_url}" async defer></script>
<style>
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#0a0d10;color:#e8eef3;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.5}}
main{{width:min(460px,100%);padding:28px;background:#11171d;border:1px solid #24303a;border-top:2px solid #ffb454;border-radius:2px}}
.code{{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.82rem;letter-spacing:.14em;text-transform:uppercase;color:#ffb454}}
h1{{margin:8px 0 12px;font-size:1.35rem;font-weight:650}}
p{{margin:0 0 14px;color:#9aa9b6;font-size:.9rem}}
button{{margin-top:14px;padding:9px 16px;background:#ffb454;color:#0a0d10;border:0;border-radius:2px;font-weight:600;cursor:pointer}}
.meta{{margin-top:16px;padding-top:12px;border-top:1px solid #24303a;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.75rem;color:#7f8e9b}}
</style>
</head>
<body>
<main>
<p class="code">Security check</p>
<h1>Complete verification ({title})</h1>
<p>Please complete the challenge below to continue.</p>
<form method="POST" action="{CHALLENGE_VERIFY_PATH}">
<input type="hidden" name="token" value="{safe_token}">
<input type="hidden" name="redirect" value="{safe_redirect}">
<div class="{widget_class}" data-sitekey="{safe_site_key}"></div>
<button type="submit">Continue</button>
</form>
<div class="meta">Request ID: {safe_request_id}</div>
</main>
</body>
</html>"#
            )
        }
    }
}

/// Verifies a Cloudflare Turnstile or hCaptcha response token against the
/// provider's official HTTPS siteverify endpoint.
pub fn verify_captcha_siteverify(
    provider: ChallengeProvider,
    secret_key: &str,
    response_token: &str,
    remote_ip: IpAddr,
) -> Result<bool, String> {
    let endpoint = match provider {
        ChallengeProvider::Turnstile => "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        ChallengeProvider::Hcaptcha => "https://api.hcaptcha.com/siteverify",
        ChallengeProvider::Pow => return Err("pow provider does not use siteverify".to_string()),
    };
    crate::update::install_crypto_provider();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .new_agent();
    let form = [
        ("secret", secret_key),
        ("response", response_token),
        ("remoteip", &remote_ip.to_string()),
    ];
    let mut resp = agent
        .post(endpoint)
        .send_form(form)
        .map_err(|err| format!("captcha siteverify request failed: {err}"))?;
    let raw = resp
        .body_mut()
        .read_to_string()
        .map_err(|err| format!("captcha siteverify read failed: {err}"))?;
    let body: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|err| format!("captcha siteverify invalid JSON: {err}"))?;
    Ok(body
        .get("success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false))
}

/// Renders the standalone dark-theme JavaScript Proof-of-Work challenge page.
/// Uses WebCrypto SHA-256 when available (HTTPS/localhost) and falls back to a
/// compact pure-JS SHA-256 implementation on plain HTTP origins.
pub fn render_challenge_html(
    token: &str,
    difficulty_bits: u8,
    redirect_path: &str,
    request_id: &str,
) -> String {
    let safe_token = escape_html(token);
    let safe_redirect = escape_html(&sanitize_redirect(redirect_path));
    let safe_request_id = escape_html(request_id);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Verifying your browser — rwaf</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#0a0d10;color:#e8eef3;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.5}}
main{{width:min(460px,100%);padding:28px;background:#11171d;border:1px solid #24303a;border-top:2px solid #ffb454;border-radius:2px}}
.code{{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.82rem;letter-spacing:.14em;text-transform:uppercase;color:#ffb454}}
h1{{margin:8px 0 12px;font-size:1.35rem;font-weight:650}}
p{{margin:0 0 14px;color:#9aa9b6;font-size:.9rem}}
.spin{{display:inline-block;width:14px;height:14px;margin-right:8px;border:2px solid #24303a;border-top-color:#ffb454;border-radius:50%;vertical-align:-2px;animation:s .8s linear infinite}}
@keyframes s{{to{{transform:rotate(360deg)}}}}
.meta{{margin-top:16px;padding-top:12px;border-top:1px solid #24303a;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.75rem;color:#7f8e9b}}
</style>
</head>
<body>
<main>
<p class="code">Security check</p>
<h1><span class="spin" aria-hidden="true"></span>Verifying your browser</h1>
<p id="status">Please wait a moment while we complete an automatic verification check.</p>
<noscript><p>JavaScript is required to pass this verification check.</p></noscript>
<form id="cf" method="POST" action="{CHALLENGE_VERIFY_PATH}">
<input type="hidden" name="token" value="{safe_token}">
<input type="hidden" name="solution" id="sol" value="">
<input type="hidden" name="redirect" value="{safe_redirect}">
</form>
<div class="meta">Request ID: {safe_request_id}</div>
</main>
<script>
(function(){{
  var token = document.querySelector('input[name="token"]').value;
  var bits = {difficulty_bits};
  function ok(h, b){{
    var full = (b / 8) | 0, rem = b % 8;
    for (var i = 0; i < full; i++) if (h[i] !== 0) return false;
    if (rem === 0) return true;
    return (h[full] & (0xff << (8 - rem))) === 0;
  }}
  var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  function ror(n,x){{return (x>>>n)|(x<<(32-n));}}
  function jsSha256(bytes){{
    var l=bytes.length, bl=l*8, m=bytes.slice(); m.push(0x80);
    while((m.length%64)!==56) m.push(0);
    var hi=Math.floor(bl/0x100000000), lo=bl>>>0;
    for(var i=3;i>=0;i--) m.push((hi>>>(i*8))&255);
    for(var i=3;i>=0;i--) m.push((lo>>>(i*8))&255);
    var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var w=new Array(64);
    for(var o=0;o<m.length;o+=64){{
      for(var i=0;i<16;i++) w[i]=(m[o+i*4]<<24)|(m[o+i*4+1]<<16)|(m[o+i*4+2]<<8)|m[o+i*4+3];
      for(var i=16;i<64;i++){{
        var s0=ror(7,w[i-15])^ror(18,w[i-15])^(w[i-15]>>>3);
        var s1=ror(17,w[i-2])^ror(19,w[i-2])^(w[i-2]>>>10);
        w[i]=(w[i-16]+s0+w[i-7]+s1)|0;
      }}
      var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
      for(var i=0;i<64;i++){{
        var S1=ror(6,e)^ror(11,e)^ror(25,e);
        var ch=(e&f)^((~e)&g);
        var t1=(h+S1+ch+K[i]+w[i])|0;
        var S0=ror(2,a)^ror(13,a)^ror(22,a);
        var maj=(a&b)^(a&c)^(b&c);
        var t2=(S0+maj)|0;
        h=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;
      }}
      H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;
      H[4]=(H[4]+e)|0;H[5]=(H[5]+f)|0;H[6]=(H[6]+g)|0;H[7]=(H[7]+h)|0;
    }}
    var out=new Uint8Array(32);
    for(var i=0;i<8;i++){{out[i*4]=(H[i]>>>24)&255;out[i*4+1]=(H[i]>>>16)&255;out[i*4+2]=(H[i]>>>8)&255;out[i*4+3]=H[i]&255;}}
    return out;
  }}
  var enc = new TextEncoder();
  var useSubtle = !!(window.crypto && window.crypto.subtle && window.crypto.subtle.digest);
  async function digest(str){{
    var data = enc.encode(str);
    if (useSubtle) return new Uint8Array(await window.crypto.subtle.digest("SHA-256", data));
    return jsSha256(Array.from(data));
  }}
  (async function run(){{
    var n = 0;
    while (true) {{
      var h = await digest(token + ":" + n);
      if (ok(h, bits)) {{
        document.getElementById("sol").value = String(n);
        document.getElementById("cf").submit();
        return;
      }}
      n++;
      if ((n & 1023) === 0) await new Promise(function(r){{ setTimeout(r, 0); }});
    }}
  }})();
}})();
</script>
</body>
</html>"#
    )
}

pub struct JsChallengeEngine {
    secret: [u8; 32],
    secret_hex: String,
    settings: ArcSwap<ChallengeSettings>,
}

impl JsChallengeEngine {
    pub fn new(secret_hex: Option<&str>, settings: &ChallengeSettings) -> Self {
        let secret = decode_secret(secret_hex);
        let secret_hex = hex_encode(&secret);
        Self {
            secret,
            secret_hex,
            settings: ArcSwap::from_pointee(settings.clone()),
        }
    }

    pub fn secret_hex(&self) -> &str {
        &self.secret_hex
    }

    pub fn settings(&self) -> Arc<ChallengeSettings> {
        self.settings.load_full()
    }

    pub fn is_enabled(&self) -> bool {
        self.settings.load().enabled
    }

    pub fn should_challenge_score(&self, score: u32) -> bool {
        let settings = self.settings.load();
        settings.enabled
            && settings
                .score_threshold
                .is_some_and(|threshold| score >= threshold)
    }

    pub fn apply_settings(&self, settings: &ChallengeSettings) {
        self.settings.store(Arc::new(settings.clone()));
    }

    fn sign(&self, message: &[u8]) -> Option<[u8; 32]> {
        let mut mac = HmacSha256::new_from_slice(&self.secret).ok()?;
        mac.update(message);
        let bytes = mac.finalize().into_bytes();
        <[u8; 32]>::try_from(bytes.as_slice()).ok()
    }

    fn extract_cookie_value(cookie_header: &str, name: &str) -> Option<String> {
        for pair in cookie_header.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let value = v.trim();
                if !value.is_empty() {
                    return Some(value.to_owned());
                }
            }
        }
        None
    }

    pub fn has_valid_pass_cookie(
        &self,
        cookie_header: Option<&str>,
        client_ip: IpAddr,
        host: &str,
        now_unix: i64,
    ) -> bool {
        let Some(header) = cookie_header else {
            return false;
        };
        let Some(raw) = Self::extract_cookie_value(header, CHALLENGE_COOKIE_NAME) else {
            return false;
        };
        let Some((exp_str, tag_hex)) = raw.split_once('.') else {
            return false;
        };
        let Ok(exp) = exp_str.parse::<i64>() else {
            return false;
        };
        if exp <= now_unix {
            return false;
        }
        let Some(provided_tag) = hex_decode(tag_hex) else {
            return false;
        };
        let msg = format!("pass|{exp}|{client_ip}|{host}");
        let Some(expected_tag) = self.sign(msg.as_bytes()) else {
            return false;
        };
        constant_time_eq(&provided_tag, &expected_tag)
    }

    pub fn issue_pass_cookie(
        &self,
        client_ip: IpAddr,
        host: &str,
        now_unix: i64,
        is_https: bool,
    ) -> String {
        let ttl = self.settings.load().cookie_ttl_secs;
        let exp = now_unix.saturating_add(i64::try_from(ttl).unwrap_or(1800));
        let msg = format!("pass|{exp}|{client_ip}|{host}");
        let tag_hex = self
            .sign(msg.as_bytes())
            .map(|tag| hex_encode(&tag))
            .unwrap_or_default();
        let secure = if is_https { "; Secure" } else { "" };
        format!(
            "{CHALLENGE_COOKIE_NAME}={exp}.{tag_hex}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}{secure}"
        )
    }

    /// Issues a signed stateless PoW token and its difficulty in leading zero bits.
    pub fn issue_challenge_token(
        &self,
        client_ip: IpAddr,
        host: &str,
        now_unix: i64,
    ) -> (String, u8) {
        let difficulty = self.settings.load().difficulty_bits;
        let nonce = generate_nonce_hex();
        let msg = format!("chal|{now_unix}|{nonce}|{client_ip}|{host}|{difficulty}");
        let tag_hex = self
            .sign(msg.as_bytes())
            .map(|tag| hex_encode(&tag))
            .unwrap_or_default();
        let token = format!("{now_unix}.{nonce}.{difficulty}.{tag_hex}");
        (token, difficulty)
    }

    /// Verifies only the HMAC-signed challenge token (expiry, IP, host, difficulty).
    pub fn verify_token_only(
        &self,
        token: &str,
        client_ip: IpAddr,
        host: &str,
        now_unix: i64,
    ) -> bool {
        let mut parts = token.split('.');
        let (Some(issued_str), Some(nonce), Some(diff_str), Some(tag_hex), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        let Ok(issued) = issued_str.parse::<i64>() else {
            return false;
        };
        let age = now_unix.saturating_sub(issued);
        if !(-CHALLENGE_CLOCK_SKEW_SECS..=CHALLENGE_TOKEN_TTL_SECS).contains(&age) {
            return false;
        }
        let Ok(difficulty) = diff_str.parse::<u8>() else {
            return false;
        };
        if !(MIN_CHALLENGE_DIFFICULTY_BITS..=MAX_CHALLENGE_DIFFICULTY_BITS).contains(&difficulty) {
            return false;
        }
        let Some(provided_tag) = hex_decode(tag_hex) else {
            return false;
        };
        let msg = format!("chal|{issued}|{nonce}|{client_ip}|{host}|{difficulty}");
        let Some(expected_tag) = self.sign(msg.as_bytes()) else {
            return false;
        };
        constant_time_eq(&provided_tag, &expected_tag)
    }

    /// Verifies a client's signed token and SHA-256 Proof-of-Work solution.
    pub fn verify_submission(
        &self,
        token: &str,
        solution: &str,
        client_ip: IpAddr,
        host: &str,
        now_unix: i64,
    ) -> bool {
        if solution.is_empty() || solution.len() > 64 {
            return false;
        }
        if !self.verify_token_only(token, client_ip, host, now_unix) {
            return false;
        }
        let Some(difficulty) = token.split('.').nth(2).and_then(|s| s.parse::<u8>().ok()) else {
            return false;
        };
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        hasher.update(b":");
        hasher.update(solution.as_bytes());
        let digest = hasher.finalize();
        has_leading_zero_bits(digest.as_slice(), difficulty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_settings(bits: u8) -> ChallengeSettings {
        ChallengeSettings {
            enabled: true,
            difficulty_bits: bits,
            cookie_ttl_secs: 600,
            score_threshold: Some(4),
            ..Default::default()
        }
    }

    fn solve(token: &str, bits: u8) -> String {
        for n in 0u64..1_000_000 {
            let sol = n.to_string();
            let mut hasher = Sha256::new();
            hasher.update(token.as_bytes());
            hasher.update(b":");
            hasher.update(sol.as_bytes());
            if has_leading_zero_bits(hasher.finalize().as_slice(), bits) {
                return sol;
            }
        }
        panic!("failed to solve PoW in test budget");
    }

    #[test]
    fn leading_zero_bits_checks_full_and_partial_bytes() {
        assert!(has_leading_zero_bits(&[0x00, 0x0f], 8));
        assert!(has_leading_zero_bits(&[0x00, 0x0f], 12));
        assert!(!has_leading_zero_bits(&[0x00, 0x10], 12));
        assert!(has_leading_zero_bits(&[0x00, 0x00], 16));
        assert!(!has_leading_zero_bits(&[0x00, 0x01], 16));
    }

    #[test]
    fn pass_cookie_is_bound_to_ip_host_and_expiry() {
        let engine = JsChallengeEngine::new(None, &test_settings(8));
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let other_ip: IpAddr = "203.0.113.11".parse().unwrap();
        let now = 1_700_000_000;

        let cookie = engine.issue_pass_cookie(ip, "app.test", now, true);
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("; Secure"));
        let pair = cookie.split(';').next().unwrap();

        assert!(engine.has_valid_pass_cookie(Some(pair), ip, "app.test", now + 10));
        assert!(!engine.has_valid_pass_cookie(Some(pair), other_ip, "app.test", now + 10));
        assert!(!engine.has_valid_pass_cookie(Some(pair), ip, "other.test", now + 10));
        assert!(!engine.has_valid_pass_cookie(Some(pair), ip, "app.test", now + 601));

        let http_cookie = engine.issue_pass_cookie(ip, "app.test", now, false);
        assert!(!http_cookie.contains("; Secure"));

        let same_secret = JsChallengeEngine::new(Some(engine.secret_hex()), &test_settings(8));
        assert!(same_secret.has_valid_pass_cookie(Some(pair), ip, "app.test", now + 10));
    }

    #[test]
    fn pow_token_issue_solve_and_verify() {
        let engine = JsChallengeEngine::new(None, &test_settings(8));
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let now = 1_700_000_000;

        let (token, bits) = engine.issue_challenge_token(ip, "example.test", now);
        assert_eq!(bits, 8);
        let solution = solve(&token, bits);

        assert!(engine.verify_submission(&token, &solution, ip, "example.test", now + 5));
        assert!(!engine.verify_submission(
            &token,
            &solution,
            "198.51.100.8".parse().unwrap(),
            "example.test",
            now + 5
        ));
        assert!(!engine.verify_submission(&token, &solution, ip, "other.test", now + 5));
        assert!(!engine.verify_submission(
            &token,
            &solution,
            ip,
            "example.test",
            now + CHALLENGE_TOKEN_TTL_SECS + 1
        ));
        assert!(!engine.verify_submission(&token, "", ip, "example.test", now + 5));
    }

    #[test]
    fn sanitize_redirect_blocks_open_redirects_and_crlf() {
        assert_eq!(sanitize_redirect("/dashboard?tab=1"), "/dashboard?tab=1");
        assert_eq!(sanitize_redirect("//evil.test/x"), "/");
        assert_eq!(sanitize_redirect("https://evil.test"), "/");
        assert_eq!(sanitize_redirect("/ok\r\nSet-Cookie: bad"), "/");
        assert_eq!(sanitize_redirect(""), "/");
    }

    #[test]
    fn parse_submission_body_supports_form_and_json() {
        let form = b"token=a.b.8.c&solution=42&redirect=%2Fhello%3Fa%3D1";
        assert_eq!(
            parse_submission_body(form, Some("application/x-www-form-urlencoded")),
            Some((
                "a.b.8.c".to_string(),
                "42".to_string(),
                "/hello?a=1".to_string()
            ))
        );

        let json = br#"{"token":"t","solution":"99","redirect":"//evil.test"}"#;
        assert_eq!(
            parse_submission_body(json, Some("application/json; charset=utf-8")),
            Some(("t".to_string(), "99".to_string(), "/".to_string()))
        );

        assert!(parse_submission_body(b"token=only", None).is_none());
    }

    #[test]
    fn render_challenge_html_escapes_inputs() {
        let html = render_challenge_html("tok\"<>", 12, "/ok?x=\"1\"", "req-<77>");
        assert!(html.contains("action=\"/.well-known/rwaf-challenge\""));
        assert!(html.contains("var bits = 12;"));
        assert!(html.contains("tok&quot;&lt;&gt;"));
        assert!(html.contains("/ok?x=&quot;1&quot;"));
        assert!(html.contains("Request ID: req-&lt;77&gt;"));
    }

    #[test]
    fn should_challenge_score_respects_enabled_and_threshold() {
        let engine = JsChallengeEngine::new(None, &test_settings(12));
        assert!(!engine.should_challenge_score(3));
        assert!(engine.should_challenge_score(4));

        engine.apply_settings(&ChallengeSettings {
            enabled: false,
            difficulty_bits: 12,
            cookie_ttl_secs: 600,
            score_threshold: Some(1),
            ..Default::default()
        });
        assert!(!engine.should_challenge_score(10));
    }

    #[test]
    fn turnstile_and_hcaptcha_rendering_and_submission_parsing() {
        let turnstile = ChallengeSettings {
            enabled: true,
            provider: ChallengeProvider::Turnstile,
            site_key: Some("site-123".to_string()),
            secret_key: Some("secret-456".to_string()),
            ..Default::default()
        };
        let html = render_challenge_html_for_settings(&turnstile, "tok", "/ok", "req-1");
        assert!(html.contains("cf-turnstile"));
        assert!(html.contains("data-sitekey=\"site-123\""));

        let hcap = ChallengeSettings {
            provider: ChallengeProvider::Hcaptcha,
            ..turnstile
        };
        let h_html = render_challenge_html_for_settings(&hcap, "tok", "/ok", "req-2");
        assert!(h_html.contains("h-captcha"));

        let parsed = parse_submission_body(
            b"token=t1&cf-turnstile-response=resp-abc&redirect=%2Fhome",
            Some("application/x-www-form-urlencoded"),
        )
        .unwrap();
        assert_eq!(
            parsed,
            (
                "t1".to_string(),
                "resp-abc".to_string(),
                "/home".to_string()
            )
        );

        let parsed_hc = parse_submission_body(
            br#"{"token":"t2","h-captcha-response":"hc-xyz","redirect":"/dash"}"#,
            Some("application/json"),
        )
        .unwrap();
        assert_eq!(
            parsed_hc,
            ("t2".to_string(), "hc-xyz".to_string(), "/dash".to_string())
        );

        let engine = JsChallengeEngine::new(None, &hcap);
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        let (tok, _) = engine.issue_challenge_token(ip, "app.test", 1_700_000_000);
        assert!(engine.verify_token_only(&tok, ip, "app.test", 1_700_000_010));
        assert!(!engine.verify_token_only(&tok, ip, "other.test", 1_700_000_010));
    }
}
