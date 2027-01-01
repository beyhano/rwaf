// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

const DEFAULT_RELEASE_API_URL: &str = "https://api.github.com/repos/beyhano/rwaf/releases/latest";
const UPDATE_API_URL_ENV: &str = "RWAF_UPDATE_API_URL";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RELEASE_JSON_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
pub enum UpdateError {
    Http(String),
    Json(String),
    UnsupportedPlatform(String),
    NoAsset(String),
    Archive(String),
    Io(std::io::Error),
    CurrentExe(String),
    Replace(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Http(message) => write!(f, "update request failed: {message}"),
            UpdateError::Json(message) => write!(f, "invalid release metadata: {message}"),
            UpdateError::UnsupportedPlatform(platform) => {
                write!(f, "self-update is not supported on platform {platform}")
            }
            UpdateError::NoAsset(asset) => {
                write!(f, "release asset not found: {asset}")
            }
            UpdateError::Archive(message) => write!(f, "invalid release archive: {message}"),
            UpdateError::Io(err) => write!(f, "filesystem error: {err}"),
            UpdateError::CurrentExe(message) => {
                write!(f, "failed to resolve current executable: {message}")
            }
            UpdateError::Replace(message) => write!(f, "failed to replace binary: {message}"),
        }
    }
}

impl std::error::Error for UpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            UpdateError::Io(err) => Some(err),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    TarGz,
    Zip,
}

#[derive(Debug)]
pub struct AssetSpec {
    pub archive_name: &'static str,
    pub binary_name: &'static str,
    pub format: ArchiveFormat,
}

fn linux_tar(archive_name: &'static str) -> AssetSpec {
    AssetSpec {
        archive_name,
        binary_name: "rwaf",
        format: ArchiveFormat::TarGz,
    }
}

/// Map an OS/architecture/libc combination to the matching release asset.
/// `libc` is `"gnu"` or `"musl"` for Linux; ignored on Windows.
pub fn asset_for_platform(os: &str, arch: &str, libc: &str) -> Result<AssetSpec, UpdateError> {
    match (os, arch, libc) {
        ("windows", "x86_64", _) => Ok(AssetSpec {
            archive_name: "rwaf-x86_64-pc-windows-msvc.zip",
            binary_name: "rwaf.exe",
            format: ArchiveFormat::Zip,
        }),
        ("linux", "x86_64", "gnu") => Ok(linux_tar("rwaf-x86_64-unknown-linux-gnu.tar.gz")),
        ("linux", "x86_64", "musl") => Ok(linux_tar("rwaf-x86_64-unknown-linux-musl.tar.gz")),
        ("linux", "aarch64", "gnu") => Ok(linux_tar("rwaf-aarch64-unknown-linux-gnu.tar.gz")),
        ("linux", "aarch64", "musl") => Ok(linux_tar("rwaf-aarch64-unknown-linux-musl.tar.gz")),
        ("linux", "arm", "gnu") => Ok(linux_tar("rwaf-armv7-unknown-linux-gnueabihf.tar.gz")),
        ("linux", "arm", "musl") => Ok(linux_tar("rwaf-armv7-unknown-linux-musleabihf.tar.gz")),
        _ => Err(UpdateError::UnsupportedPlatform(format!(
            "{os}-{arch}-{libc}"
        ))),
    }
}

fn current_libc() -> &'static str {
    if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "gnu") {
        "gnu"
    } else {
        "unknown"
    }
}

pub fn asset_for_current_platform() -> Result<AssetSpec, UpdateError> {
    asset_for_platform(std::env::consts::OS, std::env::consts::ARCH, current_libc())
}

#[allow(deprecated)]
pub(crate) fn install_crypto_provider() {
    // rustls 0.23.49 deprecates the ring default provider constructor in favor
    // of post-quantum providers, but ring remains the project's pure-Rust
    // provider and this is still the only public constructor for it.
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn build_agent() -> ureq::Agent {
    install_crypto_provider();
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(REQUEST_TIMEOUT))
        .user_agent(format!("rwaf/{}", crate::VERSION))
        .build();
    config.into()
}

fn release_api_url() -> String {
    match std::env::var(UPDATE_API_URL_ENV) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => DEFAULT_RELEASE_API_URL.to_string(),
    }
}

fn fetch_text(url: &str) -> Result<String, UpdateError> {
    let agent = build_agent();
    let mut response = agent
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|err| UpdateError::Http(err.to_string()))?;
    response
        .body_mut()
        .with_config()
        .limit(MAX_RELEASE_JSON_BYTES)
        .read_to_string()
        .map_err(|err| UpdateError::Http(err.to_string()))
}

fn download_asset(url: &str) -> Result<Vec<u8>, UpdateError> {
    let agent = build_agent();
    let mut response = agent
        .get(url)
        .call()
        .map_err(|err| UpdateError::Http(err.to_string()))?;
    let declared_length = response
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    if let Some(length) = declared_length
        && length > MAX_ARCHIVE_BYTES
    {
        return Err(UpdateError::Http(format!(
            "release asset exceeds maximum allowed size of {MAX_ARCHIVE_BYTES} bytes"
        )));
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_ARCHIVE_BYTES)
        .read_to_vec()
        .map_err(|err| match err {
            ureq::Error::BodyExceedsLimit(_) => UpdateError::Http(format!(
                "release asset exceeds maximum allowed size of {MAX_ARCHIVE_BYTES} bytes"
            )),
            other => UpdateError::Http(other.to_string()),
        })?;
    if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(UpdateError::Http(format!(
            "release asset exceeds maximum allowed size of {MAX_ARCHIVE_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

#[derive(Debug, Deserialize)]
struct ReleaseJson {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<AssetJson>,
}

#[derive(Debug, Deserialize)]
struct AssetJson {
    name: String,
    browser_download_url: String,
}

const CHECKSUMS_ASSET_NAME: &str = "SHA256SUMS.txt";
const ALLOWED_GITHUB_DOWNLOAD_HOSTS: [&str; 4] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: String,
    pub html_url: String,
    pub asset_name: String,
    pub asset_url: String,
    pub checksums_url: Option<String>,
}

fn url_host(raw: &str) -> Option<(bool, &str)> {
    let (is_https, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else {
        let rest = raw.strip_prefix("http://")?;
        (false, rest)
    };
    let authority = rest.split('/').next()?;
    let authority = authority.split('?').next()?.split('#').next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    if host.is_empty() {
        return None;
    }
    Some((is_https, host))
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn validate_download_url(url: &str, api_url: &str) -> Result<(), UpdateError> {
    let (is_https, host) = url_host(url)
        .ok_or_else(|| UpdateError::Http(format!("invalid release download URL '{url}'")))?;
    let host_lower = host.to_ascii_lowercase();
    if is_https && ALLOWED_GITHUB_DOWNLOAD_HOSTS.contains(&host_lower.as_str()) {
        return Ok(());
    }
    if let Some((_, api_host)) = url_host(api_url)
        && is_loopback_host(api_host)
        && api_host.eq_ignore_ascii_case(host)
    {
        return Ok(());
    }
    Err(UpdateError::Http(format!(
        "refusing untrusted release download URL host '{host}'"
    )))
}

fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        let normalized = file.trim_start_matches('*').trim_start_matches("./");
        if normalized == asset_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), UpdateError> {
    let actual = sha256_hex(bytes);
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::Archive(
            "invalid SHA256 checksum format in SHA256SUMS.txt".to_string(),
        ));
    }
    let mut diff = 0u8;
    for (a, b) in actual.bytes().zip(expected.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(UpdateError::Archive(format!(
            "SHA256 checksum mismatch for downloaded archive (expected {expected}, got {actual})"
        )));
    }
    Ok(())
}

/// Parses a GitHub release JSON document and selects the asset matching
/// `asset_name`. The returned version strips a single leading `v` from the tag.
pub fn parse_release_json(json: &str, asset_name: &str) -> Result<ReleaseInfo, UpdateError> {
    let release: ReleaseJson =
        serde_json::from_str(json).map_err(|err| UpdateError::Json(err.to_string()))?;
    let tag = release.tag_name.trim();
    if tag.is_empty() {
        return Err(UpdateError::Json("release tag_name is empty".to_string()));
    }
    let checksums_url = release
        .assets
        .iter()
        .find(|asset| asset.name == CHECKSUMS_ASSET_NAME)
        .map(|asset| asset.browser_download_url.clone());
    let asset = release
        .assets
        .into_iter()
        .find(|asset| asset.name == asset_name)
        .ok_or_else(|| UpdateError::NoAsset(asset_name.to_string()))?;
    let version = tag.strip_prefix('v').unwrap_or(tag).to_string();
    Ok(ReleaseInfo {
        tag: tag.to_string(),
        version,
        html_url: release.html_url,
        asset_name: asset.name,
        asset_url: asset.browser_download_url,
        checksums_url,
    })
}

pub fn latest_release() -> Result<ReleaseInfo, UpdateError> {
    let spec = asset_for_current_platform()?;
    let url = release_api_url();
    let body = fetch_text(&url)?;
    parse_release_json(&body, spec.archive_name)
}

fn parse_version_parts(input: &str) -> Option<Vec<u64>> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let core = trimmed.split('-').next().unwrap_or(trimmed);
    if core.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for part in core.split('.') {
        parts.push(part.parse::<u64>().ok()?);
    }
    Some(parts)
}

/// Returns true when `latest` is a newer dotted numeric version than `current`.
/// Leading `v` and prerelease suffixes after `-` are ignored. If either version
/// cannot be parsed numerically, falls back to a direct string inequality check.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version_parts(latest), parse_version_parts(current)) {
        (Some(latest_parts), Some(current_parts)) => {
            let max_len = latest_parts.len().max(current_parts.len());
            for index in 0..max_len {
                let latest_part = latest_parts.get(index).copied().unwrap_or(0);
                let current_part = current_parts.get(index).copied().unwrap_or(0);
                if latest_part != current_part {
                    return latest_part > current_part;
                }
            }
            false
        }
        _ => latest != current,
    }
}

#[derive(Debug, Serialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub asset_name: Option<String>,
    pub download_url: Option<String>,
    pub release_url: Option<String>,
    pub error: Option<String>,
}

pub fn check_status() -> UpdateStatus {
    let current_version = crate::VERSION.to_string();
    match latest_release() {
        Ok(release) => {
            let update_available = is_newer(&release.version, crate::VERSION);
            UpdateStatus {
                current_version,
                latest_version: Some(release.version),
                update_available,
                asset_name: Some(release.asset_name),
                download_url: Some(release.asset_url),
                release_url: Some(release.html_url),
                error: None,
            }
        }
        Err(err) => UpdateStatus {
            current_version,
            latest_version: None,
            update_available: false,
            asset_name: None,
            download_url: None,
            release_url: None,
            error: Some(err.to_string()),
        },
    }
}

#[derive(Debug, Serialize)]
pub struct UpdateResult {
    pub updated: bool,
    pub version: Option<String>,
    pub restart_required: bool,
    pub restarting: bool,
    pub message: String,
}

fn read_limited<R: Read>(reader: R, cap: u64) -> Result<Vec<u8>, UpdateError> {
    let mut limited = reader.take(cap.saturating_add(1));
    let mut data = Vec::new();
    limited
        .read_to_end(&mut data)
        .map_err(|err| UpdateError::Archive(err.to_string()))?;
    if data.len() as u64 > cap {
        return Err(UpdateError::Archive(format!(
            "binary exceeds maximum allowed size of {cap} bytes"
        )));
    }
    Ok(data)
}

fn extract_from_tar_gz(bytes: &[u8], binary_name: &str) -> Result<Vec<u8>, UpdateError> {
    let decoder = GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|err| UpdateError::Archive(err.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|err| UpdateError::Archive(err.to_string()))?;
        let is_file = entry.header().entry_type().is_file();
        let matches = {
            let path = entry
                .path()
                .map_err(|err| UpdateError::Archive(err.to_string()))?;
            path.file_name() == Some(std::ffi::OsStr::new(binary_name))
        };
        if !matches || !is_file {
            continue;
        }
        if entry.size() > MAX_BINARY_BYTES {
            return Err(UpdateError::Archive(format!(
                "binary exceeds maximum allowed size of {MAX_BINARY_BYTES} bytes"
            )));
        }
        return read_limited(entry, MAX_BINARY_BYTES);
    }
    Err(UpdateError::Archive(format!(
        "binary '{binary_name}' not found in archive"
    )))
}

fn extract_from_zip(bytes: &[u8], binary_name: &str) -> Result<Vec<u8>, UpdateError> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| UpdateError::Archive(err.to_string()))?;
    for index in 0..archive.len() {
        let mut file = archive
            .by_index(index)
            .map_err(|err| UpdateError::Archive(err.to_string()))?;
        let name = file
            .name()
            .map_err(|err| UpdateError::Archive(err.to_string()))?
            .into_owned();
        if !file.is_file() || !name.ends_with(binary_name) {
            continue;
        }
        if file.size() > MAX_BINARY_BYTES {
            return Err(UpdateError::Archive(format!(
                "binary exceeds maximum allowed size of {MAX_BINARY_BYTES} bytes"
            )));
        }
        return read_limited(&mut file, MAX_BINARY_BYTES);
    }
    Err(UpdateError::Archive(format!(
        "binary '{binary_name}' not found in archive"
    )))
}

/// Extracts the named binary from an in-memory release archive. Nothing is
/// written to the filesystem; only the binary bytes are returned.
pub fn extract_binary_from_archive(
    bytes: &[u8],
    format: ArchiveFormat,
    binary_name: &str,
) -> Result<Vec<u8>, UpdateError> {
    match format {
        ArchiveFormat::TarGz => extract_from_tar_gz(bytes, binary_name),
        ArchiveFormat::Zip => extract_from_zip(bytes, binary_name),
    }
}

#[cfg(unix)]
pub fn replace_binary_at(exe: &Path, data: &[u8]) -> Result<(), UpdateError> {
    use std::fs::{OpenOptions, Permissions};
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

    if data.is_empty() {
        return Err(UpdateError::Replace(
            "refusing to write an empty binary".to_string(),
        ));
    }
    let parent = exe.parent().ok_or_else(|| {
        UpdateError::Replace(format!(
            "executable path {} has no parent directory",
            exe.display()
        ))
    })?;
    let file_name = exe
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            UpdateError::Replace("executable path has no valid file name".to_string())
        })?;
    let pid = std::process::id();
    let counter = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{file_name}.new.{pid}.{counter}"));

    let result = (|| -> Result<(), UpdateError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&temp_path)
            .map_err(UpdateError::Io)?;
        file.write_all(data).map_err(UpdateError::Io)?;
        file.sync_all().map_err(UpdateError::Io)?;
        drop(file);
        std::fs::set_permissions(&temp_path, Permissions::from_mode(0o755))
            .map_err(UpdateError::Io)?;
        std::fs::rename(&temp_path, exe).map_err(UpdateError::Io)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

#[cfg(windows)]
pub fn replace_binary_at(exe: &Path, data: &[u8]) -> Result<(), UpdateError> {
    use std::fs::OpenOptions;
    use std::io::Write;

    if data.is_empty() {
        return Err(UpdateError::Replace(
            "refusing to write an empty binary".to_string(),
        ));
    }
    let file_name = exe
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            UpdateError::Replace("executable path has no valid file name".to_string())
        })?;
    let old_path = exe.with_file_name(format!("{file_name}.old"));
    let _ = std::fs::remove_file(&old_path);
    std::fs::rename(exe, &old_path).map_err(|err| {
        UpdateError::Replace(format!("failed to move current binary aside: {err}"))
    })?;

    let write_result = (|| -> Result<(), UpdateError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(exe)
            .map_err(UpdateError::Io)?;
        file.write_all(data).map_err(UpdateError::Io)?;
        file.sync_all().map_err(UpdateError::Io)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = std::fs::remove_file(exe);
        let _ = std::fs::rename(&old_path, exe);
        return Err(UpdateError::Replace(format!(
            "failed to write new binary: {err}"
        )));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn replace_binary_at(_exe: &Path, _data: &[u8]) -> Result<(), UpdateError> {
    Err(UpdateError::Replace(
        "binary replacement is not supported on this platform".to_string(),
    ))
}

pub fn apply_update() -> Result<UpdateResult, UpdateError> {
    let spec = asset_for_current_platform()?;
    let release = latest_release()?;
    if !is_newer(&release.version, crate::VERSION) {
        return Ok(UpdateResult {
            updated: false,
            version: Some(crate::VERSION.to_string()),
            restart_required: false,
            restarting: false,
            message: format!("already up to date (v{})", crate::VERSION),
        });
    }
    let api_url = release_api_url();
    validate_download_url(&release.asset_url, &api_url)?;
    let checksums_url = release.checksums_url.as_deref().ok_or_else(|| {
        UpdateError::Archive("release is missing SHA256SUMS.txt; refusing unverified update".into())
    })?;
    validate_download_url(checksums_url, &api_url)?;
    let checksums_text = fetch_text(checksums_url)?;
    let expected_hash =
        parse_sha256sums(&checksums_text, &release.asset_name).ok_or_else(|| {
            UpdateError::Archive(format!(
                "SHA256SUMS.txt does not contain checksum for {}",
                release.asset_name
            ))
        })?;
    let archive_bytes = download_asset(&release.asset_url)?;
    verify_sha256(&archive_bytes, &expected_hash)?;
    let binary = extract_binary_from_archive(&archive_bytes, spec.format, spec.binary_name)?;
    if binary.is_empty() {
        return Err(UpdateError::Archive(
            "binary in release archive is empty".to_string(),
        ));
    }
    let exe = std::env::current_exe().map_err(|err| UpdateError::CurrentExe(err.to_string()))?;
    replace_binary_at(&exe, &binary)?;
    Ok(UpdateResult {
        updated: true,
        version: Some(release.version),
        restart_required: true,
        restarting: false,
        message: format!(
            "binary updated to {}; restart the rwaf service/task to apply",
            release.tag
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use zip::write::SimpleFileOptions;

    #[test]
    fn asset_for_platform_maps_all_supported_targets() {
        let cases = [
            (
                "linux",
                "x86_64",
                "gnu",
                "rwaf-x86_64-unknown-linux-gnu.tar.gz",
                ArchiveFormat::TarGz,
            ),
            (
                "linux",
                "x86_64",
                "musl",
                "rwaf-x86_64-unknown-linux-musl.tar.gz",
                ArchiveFormat::TarGz,
            ),
            (
                "linux",
                "aarch64",
                "gnu",
                "rwaf-aarch64-unknown-linux-gnu.tar.gz",
                ArchiveFormat::TarGz,
            ),
            (
                "linux",
                "aarch64",
                "musl",
                "rwaf-aarch64-unknown-linux-musl.tar.gz",
                ArchiveFormat::TarGz,
            ),
            (
                "linux",
                "arm",
                "gnu",
                "rwaf-armv7-unknown-linux-gnueabihf.tar.gz",
                ArchiveFormat::TarGz,
            ),
            (
                "linux",
                "arm",
                "musl",
                "rwaf-armv7-unknown-linux-musleabihf.tar.gz",
                ArchiveFormat::TarGz,
            ),
        ];
        for (os, arch, libc, expected, format) in cases {
            let spec = asset_for_platform(os, arch, libc).expect("supported linux target");
            assert_eq!(spec.archive_name, expected);
            assert_eq!(spec.binary_name, "rwaf");
            assert_eq!(spec.format, format);
        }
        let win = asset_for_platform("windows", "x86_64", "msvc").expect("windows supported");
        assert_eq!(win.archive_name, "rwaf-x86_64-pc-windows-msvc.zip");
        assert_eq!(win.binary_name, "rwaf.exe");
        assert_eq!(win.format, ArchiveFormat::Zip);
        assert!(matches!(
            asset_for_platform("macos", "aarch64", "unknown"),
            Err(UpdateError::UnsupportedPlatform(_))
        ));
    }

    #[test]
    fn asset_for_current_platform_matches_expected() {
        let spec = asset_for_current_platform().expect("current platform supported");
        let expected_libc = if cfg!(target_env = "musl") {
            "musl"
        } else {
            "gnu"
        };
        let expected = asset_for_platform(
            std::env::consts::OS,
            std::env::consts::ARCH,
            if cfg!(target_os = "windows") {
                "msvc"
            } else {
                expected_libc
            },
        )
        .expect("expected asset");
        assert_eq!(spec.archive_name, expected.archive_name);
        assert_eq!(spec.binary_name, expected.binary_name);
        assert_eq!(spec.format, expected.format);
    }

    #[test]
    fn is_newer_compares_numeric_versions() {
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(is_newer("v0.2.0-beta.1", "0.1.0"));
        assert!(!is_newer("0.2.0-rc1", "0.2.0"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("0.2.0", "0.2.0.1"));
    }

    const SAMPLE_RELEASE_JSON: &str = r#"{
        "tag_name": "v0.2.0",
        "html_url": "https://github.com/beyhano/rwaf/releases/tag/v0.2.0",
        "assets": [
            {
                "name": "rwaf-x86_64-unknown-linux-gnu.tar.gz",
                "browser_download_url": "https://example.test/rwaf-x86_64-unknown-linux-gnu.tar.gz"
            },
            {
                "name": "rwaf-x86_64-pc-windows-msvc.zip",
                "browser_download_url": "https://example.test/rwaf-x86_64-pc-windows-msvc.zip"
            }
        ]
    }"#;

    #[test]
    fn parse_release_json_selects_matching_asset() {
        let info = parse_release_json(SAMPLE_RELEASE_JSON, "rwaf-x86_64-unknown-linux-gnu.tar.gz")
            .expect("matching asset parses");
        assert_eq!(info.tag, "v0.2.0");
        assert_eq!(info.version, "0.2.0");
        assert_eq!(
            info.html_url,
            "https://github.com/beyhano/rwaf/releases/tag/v0.2.0"
        );
        assert_eq!(info.asset_name, "rwaf-x86_64-unknown-linux-gnu.tar.gz");
        assert_eq!(
            info.asset_url,
            "https://example.test/rwaf-x86_64-unknown-linux-gnu.tar.gz"
        );
    }

    #[test]
    fn parse_release_json_handles_missing_asset_and_invalid_json() {
        let err = parse_release_json(SAMPLE_RELEASE_JSON, "rwaf-unknown.tar.gz")
            .expect_err("missing asset must fail");
        assert!(matches!(err, UpdateError::NoAsset(_)));

        let err = parse_release_json("{not json", "rwaf").expect_err("invalid json must fail");
        assert!(matches!(err, UpdateError::Json(_)));
    }

    #[test]
    fn extract_binary_from_tar_gz_returns_entry_bytes() {
        let data = b"#!/bin/sh\necho rwaf\n";
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "rwaf", &data[..])
            .expect("append tar entry");
        let encoder = builder.into_inner().expect("finish tar builder");
        let archive_bytes = encoder.finish().expect("finish gzip stream");

        let extracted = extract_binary_from_archive(&archive_bytes, ArchiveFormat::TarGz, "rwaf")
            .expect("extract tar.gz binary");
        assert_eq!(extracted, data);
    }

    #[test]
    fn extract_binary_from_tar_gz_rejects_missing_binary() {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let data = b"other";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "README.txt", &data[..])
            .expect("append tar entry");
        let encoder = builder.into_inner().expect("finish tar builder");
        let archive_bytes = encoder.finish().expect("finish gzip stream");

        let err = extract_binary_from_archive(&archive_bytes, ArchiveFormat::TarGz, "rwaf")
            .expect_err("missing binary must fail");
        assert!(matches!(err, UpdateError::Archive(_)));
    }

    #[test]
    fn extract_binary_from_zip_returns_entry_bytes() {
        let data = b"MZ fake windows binary";
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default();
        writer
            .start_file("rwaf.exe", options)
            .expect("start zip entry");
        writer.write_all(data).expect("write zip entry");
        let cursor = writer.finish().expect("finish zip archive");
        let archive_bytes = cursor.into_inner();

        let extracted = extract_binary_from_archive(&archive_bytes, ArchiveFormat::Zip, "rwaf.exe")
            .expect("extract zip binary");
        assert_eq!(extracted, data);
    }

    #[test]
    fn extract_binary_from_zip_rejects_missing_binary() {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default();
        writer
            .start_file("README.txt", options)
            .expect("start zip entry");
        writer.write_all(b"hello").expect("write zip entry");
        let cursor = writer.finish().expect("finish zip archive");
        let archive_bytes = cursor.into_inner();

        let err = extract_binary_from_archive(&archive_bytes, ArchiveFormat::Zip, "rwaf.exe")
            .expect_err("missing binary must fail");
        assert!(matches!(err, UpdateError::Archive(_)));
    }

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|dur| dur.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "rwaf-update-{}-{}-{}-{}",
                std::process::id(),
                nanos,
                id,
                label
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    #[test]
    fn replace_binary_at_replaces_file_and_sets_executable_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new("replace");
        let target = dir.path.join("rwaf");
        fs::write(&target, b"old binary").expect("write old binary");

        let new_bytes = b"new binary contents";
        replace_binary_at(&target, new_bytes).expect("replace binary");

        assert_eq!(fs::read(&target).expect("read replaced binary"), new_bytes);
        let mode = fs::metadata(&target)
            .expect("stat replaced binary")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        let leftovers: Vec<_> = fs::read_dir(&dir.path)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(leftovers.len(), 1);
    }

    #[test]
    fn validates_download_urls_and_sha256_checksums() {
        let api = "https://api.github.com/repos/beyhano/rwaf/releases/latest";
        assert!(
            validate_download_url(
                "https://github.com/beyhano/rwaf/releases/download/v1.0.0/rwaf.tar.gz",
                api
            )
            .is_ok()
        );
        assert!(
            validate_download_url("https://objects.githubusercontent.com/abc/rwaf.tar.gz", api)
                .is_ok()
        );
        assert!(
            validate_download_url("http://github.com/beyhano/rwaf/releases/rwaf.tar.gz", api)
                .is_err()
        );
        assert!(validate_download_url("https://evil.example/rwaf.tar.gz", api).is_err());
        assert!(
            validate_download_url(
                "http://127.0.0.1:9999/rwaf.tar.gz",
                "http://127.0.0.1:9999/latest"
            )
            .is_ok()
        );

        let payload = b"rwaf-archive-bytes";
        let expected = sha256_hex(payload);
        let sums = format!(
            "{expected}  rwaf-x86_64-unknown-linux-gnu.tar.gz\n{}\n",
            "0".repeat(64) + "  other.tar.gz"
        );
        assert_eq!(
            parse_sha256sums(&sums, "rwaf-x86_64-unknown-linux-gnu.tar.gz").as_deref(),
            Some(expected.as_str())
        );
        assert!(parse_sha256sums(&sums, "missing.tar.gz").is_none());
        assert!(verify_sha256(payload, &expected).is_ok());
        assert!(verify_sha256(b"tampered", &expected).is_err());
    }
}
