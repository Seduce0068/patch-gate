use crate::{sha256_file, GateOutcome, Logger};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamKind {
    Git,
    Tarball,
    SourceArchive,
    NpmDir,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub schema_version: u32,
    pub upstream_name: String,
    pub upstream_kind: UpstreamKind,
    pub pinned_commit: Option<String>,
    pub pinned_sha256: Option<String>,
    pub verify_signature: bool,
    pub target_dir: Option<PathBuf>,
    pub target_dir_fallbacks: Vec<PathBuf>,
    pub spec_file: Option<PathBuf>,
    pub test_runner: Option<String>,
    pub apply_patch: bool,
    pub build_cmd: Option<Vec<String>>,
}

fn unquote(val: &str) -> String {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

fn strip_home_relative_prefix(raw: &str) -> Option<&str> {
    raw.strip_prefix("~/")
        .or_else(|| raw.strip_prefix("~\\"))
        .or_else(|| raw.strip_prefix("$HOME/"))
        .or_else(|| raw.strip_prefix("$HOME\\"))
        .or_else(|| raw.strip_prefix("${HOME}/"))
        .or_else(|| raw.strip_prefix("${HOME}\\"))
        .or_else(|| raw.strip_prefix("%USERPROFILE%/"))
        .or_else(|| raw.strip_prefix("%USERPROFILE%\\"))
}

fn join_cross_platform(base: &Path, rest: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for segment in rest.split(['/', '\\']) {
        if !segment.is_empty() {
            out.push(segment);
        }
    }
    out
}

fn expand_path_with_home(
    base_dir: &Path,
    raw: &str,
    home: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(rest) = strip_home_relative_prefix(raw) {
        let h = home.ok_or_else(|| {
            format!(
                "cannot expand home-relative path '{}': HOME/USERPROFILE is not set",
                raw
            )
        })?;
        return Ok(join_cross_platform(h, rest));
    }
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        Ok(p)
    } else {
        Ok(base_dir.join(p))
    }
}

fn expand_path(base_dir: &Path, raw: &str) -> Result<PathBuf, String> {
    let home = home_dir();
    expand_path_with_home(base_dir, raw, home.as_deref())
}

fn read_bounded_manifest(path: &Path) -> Result<String, String> {
    let pre_meta = fs::metadata(path)
        .map_err(|e| format!("failed to read manifest {}: {}", path.display(), e))?;
    if !pre_meta.is_file() {
        return Err(format!("manifest {} is not a regular file", path.display()));
    }
    let file = fs::File::open(path)
        .map_err(|e| format!("failed to read manifest {}: {}", path.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat manifest {}: {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!("manifest {} is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read manifest {}: {}", path.display(), e))?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_MANIFEST_BYTES
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("manifest {} is not valid UTF-8: {}", path.display(), e))
}

impl Manifest {
    /// Fail-closed parser for `manifest.toml` upstream integrity fields.
    /// Rejects unknown keys, mutable refs (non-40-char SHAs), and omitted `verify_signature`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = read_bounded_manifest(path)?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));

        let mut schema_version: Option<u32> = None;
        let mut upstream_name: Option<String> = None;
        let mut upstream_kind: Option<UpstreamKind> = None;
        let mut pinned_commit: Option<String> = None;
        let mut pinned_sha256: Option<String> = None;
        let mut verify_signature: Option<bool> = None;
        let mut target_dir: Option<PathBuf> = None;
        let mut target_dir_fallbacks: Vec<PathBuf> = Vec::new();
        let mut spec_file: Option<PathBuf> = None;
        let mut test_runner: Option<String> = None;
        let mut apply_patch: Option<bool> = None;
        let mut build_cmd: Option<Vec<String>> = None;
        let mut seen_repo = false;

        let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || (line.starts_with('[') && line.ends_with(']'))
            {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!(
                    "{}:{}: invalid syntax (expected key = value)",
                    path.display(),
                    idx + 1
                ));
            };
            let key = k.trim();
            let val = unquote(v);

            let dup_err = |k: &str| {
                format!(
                    "{}:{}: duplicate manifest key '{}' (fail-closed)",
                    path.display(),
                    idx + 1,
                    k
                )
            };

            match key {
                "schema_version" => {
                    if schema_version.is_some() {
                        return Err(dup_err(key));
                    }
                    let parsed: u32 = val.parse().map_err(|_| {
                        format!(
                            "{}:{}: schema_version must be integer",
                            path.display(),
                            idx + 1
                        )
                    })?;
                    if parsed != 1 {
                        return Err(format!(
                            "{}:{}: unsupported schema_version {} (expected 1)",
                            path.display(),
                            idx + 1,
                            parsed
                        ));
                    }
                    schema_version = Some(parsed);
                }
                "name" | "upstream_name" => {
                    if upstream_name.is_some() {
                        return Err(dup_err(key));
                    }
                    if val.is_empty() {
                        return Err(format!(
                            "{}:{}: {} must not be empty",
                            path.display(),
                            idx + 1,
                            key
                        ));
                    }
                    upstream_name = Some(val);
                }
                "kind" | "upstream_kind" => {
                    if upstream_kind.is_some() {
                        return Err(dup_err(key));
                    }
                    upstream_kind = Some(match val.as_str() {
                        "git" => UpstreamKind::Git,
                        "tarball" => UpstreamKind::Tarball,
                        "source_archive" => UpstreamKind::SourceArchive,
                        "npm_dir" => UpstreamKind::NpmDir,
                        other => {
                            return Err(format!(
                                "{}:{}: unsupported upstream kind '{}'",
                                path.display(),
                                idx + 1,
                                other
                            ));
                        }
                    });
                }
                "pinned_commit" => {
                    if pinned_commit.is_some() {
                        return Err(dup_err(key));
                    }
                    if !is_hex_len(&val, 40) {
                        return Err(format!(
                            "{}:{}: pinned_commit must be a full 40-char hex SHA (mutable tags/refs forbidden)",
                            path.display(),
                            idx + 1
                        ));
                    }
                    pinned_commit = Some(val.to_ascii_lowercase());
                }
                "pinned_sha256" => {
                    if pinned_sha256.is_some() {
                        return Err(dup_err(key));
                    }
                    if !is_hex_len(&val, 64) {
                        return Err(format!(
                            "{}:{}: pinned_sha256 must be a 64-char hex SHA-256",
                            path.display(),
                            idx + 1
                        ));
                    }
                    pinned_sha256 = Some(val.to_ascii_lowercase());
                }
                "verify_signature" => {
                    if verify_signature.is_some() {
                        return Err(dup_err(key));
                    }
                    verify_signature = Some(match val.as_str() {
                        "true" => true,
                        "false" => false,
                        other => {
                            return Err(format!(
                                "{}:{}: verify_signature must be true or false (got '{}')",
                                path.display(),
                                idx + 1,
                                other
                            ));
                        }
                    });
                }
                "target_dir" => {
                    if target_dir.is_some() {
                        return Err(dup_err(key));
                    }
                    if val.is_empty() {
                        return Err(format!(
                            "{}:{}: target_dir must not be empty",
                            path.display(),
                            idx + 1
                        ));
                    }
                    let expanded = expand_path(base_dir, &val)
                        .map_err(|e| format!("{}:{}: {}", path.display(), idx + 1, e))?;
                    target_dir = Some(expanded);
                }
                "target_dir_fallback" => {
                    if val.is_empty() {
                        return Err(format!(
                            "{}:{}: target_dir_fallback must not be empty",
                            path.display(),
                            idx + 1
                        ));
                    }
                    let expanded = expand_path(base_dir, &val)
                        .map_err(|e| format!("{}:{}: {}", path.display(), idx + 1, e))?;
                    target_dir_fallbacks.push(expanded);
                }
                "spec_file" => {
                    if spec_file.is_some() {
                        return Err(dup_err(key));
                    }
                    if val.is_empty() {
                        return Err(format!(
                            "{}:{}: spec_file must not be empty",
                            path.display(),
                            idx + 1
                        ));
                    }
                    let expanded = expand_path(base_dir, &val)
                        .map_err(|e| format!("{}:{}: {}", path.display(), idx + 1, e))?;
                    spec_file = Some(expanded);
                }
                "test_runner" => {
                    if test_runner.is_some() {
                        return Err(dup_err(key));
                    }
                    if val.is_empty() {
                        return Err(format!(
                            "{}:{}: test_runner must not be empty",
                            path.display(),
                            idx + 1
                        ));
                    }
                    test_runner = Some(val);
                }
                "apply_patch" => {
                    if apply_patch.is_some() {
                        return Err(dup_err(key));
                    }
                    apply_patch = Some(match val.as_str() {
                        "true" => true,
                        "false" => false,
                        other => {
                            return Err(format!(
                                "{}:{}: apply_patch must be true or false (got '{}')",
                                path.display(),
                                idx + 1,
                                other
                            ));
                        }
                    });
                }
                "build_cmd" => {
                    if build_cmd.is_some() {
                        return Err(dup_err(key));
                    }
                    let parts: Vec<String> =
                        val.split_whitespace().map(|s| s.to_string()).collect();
                    if parts.is_empty() {
                        return Err(format!(
                            "{}:{}: build_cmd must not be empty",
                            path.display(),
                            idx + 1
                        ));
                    }
                    let mut expanded = parts;
                    if let Some(first) = expanded.first_mut() {
                        if strip_home_relative_prefix(first).is_some() {
                            let expanded_bin = expand_path(base_dir, first)
                                .map_err(|e| format!("{}:{}: {}", path.display(), idx + 1, e))?;
                            *first = expanded_bin.display().to_string();
                        }
                    }
                    build_cmd = Some(expanded);
                }
                "repo" => {
                    if seen_repo {
                        return Err(dup_err(key));
                    }
                    seen_repo = true;
                }
                other => {
                    return Err(format!(
                        "{}:{}: unknown manifest key '{}' (fail-closed)",
                        path.display(),
                        idx + 1,
                        other
                    ));
                }
            }
        }

        let schema_version = schema_version
            .ok_or_else(|| format!("{}: missing required key 'schema_version'", path.display()))?;
        let upstream_name = upstream_name
            .ok_or_else(|| format!("{}: missing required key 'name'", path.display()))?;
        let upstream_kind = upstream_kind
            .ok_or_else(|| format!("{}: missing required key 'kind'", path.display()))?;
        let verify_signature = verify_signature.ok_or_else(|| {
            format!(
                "{}: missing required key 'verify_signature'",
                path.display()
            )
        })?;

        match upstream_kind {
            UpstreamKind::Git => {
                if pinned_commit.is_none() {
                    return Err(format!(
                        "{}: kind='git' requires 'pinned_commit'",
                        path.display()
                    ));
                }
            }
            UpstreamKind::Tarball | UpstreamKind::SourceArchive => {
                if verify_signature {
                    return Err(format!(
                        "{}: verify_signature = true is only supported for kind='git' (fail-closed)",
                        path.display()
                    ));
                }
                if pinned_sha256.is_none() {
                    return Err(format!(
                        "{}: archive kind requires 'pinned_sha256'",
                        path.display()
                    ));
                }
            }
            UpstreamKind::NpmDir => {
                if verify_signature {
                    return Err(format!(
                        "{}: verify_signature = true is only supported for kind='git' (fail-closed)",
                        path.display()
                    ));
                }
                if target_dir.is_none() {
                    return Err(format!(
                        "{}: kind='npm_dir' requires 'target_dir'",
                        path.display()
                    ));
                }
                if spec_file.is_none() {
                    return Err(format!(
                        "{}: kind='npm_dir' requires 'spec_file'",
                        path.display()
                    ));
                }
                if pinned_sha256.is_none() {
                    return Err(format!(
                        "{}: kind='npm_dir' requires 'pinned_sha256' (package.json hash)",
                        path.display()
                    ));
                }
            }
        }

        Ok(Self {
            schema_version,
            upstream_name,
            upstream_kind,
            pinned_commit,
            pinned_sha256,
            verify_signature,
            target_dir,
            target_dir_fallbacks,
            spec_file,
            test_runner,
            apply_patch: apply_patch.unwrap_or(true),
            build_cmd,
        })
    }

    /// Resolve the first existing target directory among `target_dir` and `target_dir_fallbacks`.
    pub fn resolve_target_dir(&self) -> Result<PathBuf, String> {
        let mut checked = Vec::new();
        if let Some(ref primary) = self.target_dir {
            if primary.is_dir() {
                return Ok(primary.clone());
            }
            checked.push(primary.display().to_string());
        }
        for fb in &self.target_dir_fallbacks {
            if fb.is_dir() {
                return Ok(fb.clone());
            }
            checked.push(fb.display().to_string());
        }
        Err(format!(
            "{}: target_dir not found (checked: {})",
            self.upstream_name,
            checked.join(", ")
        ))
    }
}

/// Gate 0: Verify upstream source integrity before running any patch/build/test gates.
/// - For `git`: verifies `HEAD^{commit}` equals `pinned_commit` and optionally runs `git verify-commit HEAD`.
/// - For `tarball` / `source_archive`: verifies archive SHA-256 equals `pinned_sha256`.
/// - For `npm_dir`: verifies `package.json` exists in the installed package directory and matches `pinned_sha256`.
pub fn gate0_verify_upstream(
    manifest: &Manifest,
    target_path: &Path,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    match manifest.upstream_kind {
        UpstreamKind::Git => {
            let expected_raw = manifest
                .pinned_commit
                .as_deref()
                .ok_or_else(|| "pinned_commit missing".to_string())?;
            if !is_hex_len(expected_raw, 40) {
                return Err(
                    "pinned_commit must be a full 40-char hex SHA (mutable tags/refs forbidden)"
                        .to_string(),
                );
            }
            let expected = expected_raw.to_ascii_lowercase();

            let rev = Command::new("git")
                .current_dir(target_path)
                .args(["rev-parse", "--verify", "HEAD^{commit}"])
                .output()
                .map_err(|e| format!("failed to execute git rev-parse: {}", e))?;
            if !rev.status.success() {
                let err = String::from_utf8_lossy(&rev.stderr).trim().to_string();
                return Err(format!("git rev-parse HEAD failed: {}", err));
            }
            let actual = String::from_utf8_lossy(&rev.stdout)
                .trim()
                .to_ascii_lowercase();
            if actual != expected {
                let msg = format!(
                    "{}: expected pinned_commit {}, actual HEAD {}",
                    manifest.upstream_name, expected, actual
                );
                logger.log(&format!("gate0: UPSTREAM_PIN_MISMATCH {}", msg));
                return Ok(GateOutcome::UpstreamPinMismatch(msg));
            }

            if manifest.verify_signature {
                let outcome = verify_commit_signature(
                    &manifest.upstream_name,
                    target_path,
                    &expected,
                    logger,
                )?;
                if !matches!(outcome, GateOutcome::Pass) {
                    return Ok(outcome);
                }
                logger.log("gate0: PASS git commit signature verified");
            }

            logger.log(&format!("gate0: PASS pinned_commit {}", expected));
            Ok(GateOutcome::Pass)
        }
        UpstreamKind::Tarball | UpstreamKind::SourceArchive => {
            if manifest.verify_signature {
                let msg = format!(
                    "{}: verify_signature is not supported for archive upstreams (fail-closed)",
                    manifest.upstream_name
                );
                logger.log(&format!("gate0: UPSTREAM_SIGNATURE_INVALID {}", msg));
                return Ok(GateOutcome::UpstreamSignatureInvalid(msg));
            }
            let expected_raw = manifest
                .pinned_sha256
                .as_deref()
                .ok_or_else(|| "pinned_sha256 missing".to_string())?;
            if !is_hex_len(expected_raw, 64) {
                return Err("pinned_sha256 must be a 64-char hex SHA-256".to_string());
            }
            let expected = expected_raw.to_ascii_lowercase();
            let actual = sha256_file(target_path)?;
            if actual != expected {
                let msg = format!(
                    "{}: expected pinned_sha256 {}, actual {}",
                    target_path.display(),
                    expected,
                    actual
                );
                logger.log(&format!("gate0: UPSTREAM_PIN_MISMATCH {}", msg));
                return Ok(GateOutcome::UpstreamPinMismatch(msg));
            }
            logger.log(&format!("gate0: PASS archive pinned_sha256 {}", expected));
            Ok(GateOutcome::Pass)
        }
        UpstreamKind::NpmDir => {
            if manifest.verify_signature {
                let msg = format!(
                    "{}: verify_signature is not supported for npm_dir upstreams (fail-closed)",
                    manifest.upstream_name
                );
                logger.log(&format!("gate0: UPSTREAM_SIGNATURE_INVALID {}", msg));
                return Ok(GateOutcome::UpstreamSignatureInvalid(msg));
            }
            let expected_raw = manifest
                .pinned_sha256
                .as_deref()
                .ok_or_else(|| "pinned_sha256 missing".to_string())?;
            if !is_hex_len(expected_raw, 64) {
                return Err("pinned_sha256 must be a 64-char hex SHA-256".to_string());
            }
            let expected = expected_raw.to_ascii_lowercase();
            let pkg_json = target_path.join("package.json");
            if !pkg_json.is_file() {
                let msg = format!(
                    "{}: package.json not found in {}",
                    manifest.upstream_name,
                    target_path.display()
                );
                logger.log(&format!("gate0: UPSTREAM_PIN_MISMATCH {}", msg));
                return Ok(GateOutcome::UpstreamPinMismatch(msg));
            }
            let actual = sha256_file(&pkg_json)?;
            if actual != expected {
                let msg = format!(
                    "{}: package.json expected pinned_sha256 {}, actual {}",
                    manifest.upstream_name, expected, actual
                );
                logger.log(&format!("gate0: UPSTREAM_PIN_MISMATCH {}", msg));
                return Ok(GateOutcome::UpstreamPinMismatch(msg));
            }
            logger.log(&format!(
                "gate0: PASS npm_dir package.json pinned_sha256 {}",
                expected
            ));
            Ok(GateOutcome::Pass)
        }
    }
}

/// Programs git may consult while verifying a commit signature. Repo-controlled
/// config must never be able to substitute them, so they are rejected when
/// present and pinned to trusted defaults on the verification command line.
const GPG_PROGRAM_KEYS: [&str; 3] = ["gpg.program", "gpg.x509.program", "gpg.ssh.program"];

/// List `gpg.*program` overrides in the effective git config of `target_path`
/// (local, global, system and included files), lowercased and deduplicated.
fn configured_gpg_program_overrides(target_path: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .current_dir(target_path)
        .args(["config", "--null", "--list"])
        .output()
        .map_err(|e| format!("failed to execute git config: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "git config --list failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let mut found = Vec::new();
    for entry in out.stdout.split(|b| *b == 0) {
        let key = entry.split(|b| *b == b'\n').next().unwrap_or(&[]);
        let key = String::from_utf8_lossy(key).to_ascii_lowercase();
        if GPG_PROGRAM_KEYS.contains(&key.as_str()) {
            found.push(key);
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// Verify the signature of `expected` without trusting any program configured
/// by the target repository. Returns `UpstreamSignatureInvalid` on rejection.
fn verify_commit_signature(
    upstream_name: &str,
    target_path: &Path,
    expected: &str,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    let overrides = configured_gpg_program_overrides(target_path)?;
    if !overrides.is_empty() {
        let msg = format!(
            "{}: refusing to verify {} with configured gpg program override(s): {}",
            upstream_name,
            expected,
            overrides.join(", ")
        );
        logger.log(&format!("gate0: UPSTREAM_SIGNATURE_INVALID {}", msg));
        return Ok(GateOutcome::UpstreamSignatureInvalid(msg));
    }

    let sig = Command::new("git")
        .current_dir(target_path)
        .args([
            "-c",
            "gpg.program=gpg",
            "-c",
            "gpg.x509.program=gpgsm",
            "-c",
            "gpg.ssh.program=ssh-keygen",
            "verify-commit",
            expected,
        ])
        .output()
        .map_err(|e| format!("failed to execute git verify-commit: {}", e))?;
    if !sig.status.success() {
        let err = String::from_utf8_lossy(&sig.stderr).trim().to_string();
        let msg = format!(
            "{}: git verify-commit {} failed ({})",
            upstream_name,
            expected,
            if err.is_empty() {
                "unsigned or untrusted commit"
            } else {
                &err
            }
        );
        logger.log(&format!("gate0: UPSTREAM_SIGNATURE_INVALID {}", msg));
        return Ok(GateOutcome::UpstreamSignatureInvalid(msg));
    }
    Ok(GateOutcome::Pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "patch-gate-manifest-test-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_manifest_load_rejects_oversized_and_non_regular() {
        let dir = temp_dir("bounds");
        // Directory is not a regular file
        let err_dir = Manifest::load(&dir).unwrap_err();
        assert!(err_dir.contains("not a regular file"), "got: {}", err_dir);

        // Oversized manifest (> MAX_MANIFEST_BYTES) is rejected
        let big = dir.join("big.toml");
        let payload = vec![b'#'; (MAX_MANIFEST_BYTES as usize) + 16];
        fs::write(&big, payload).unwrap();
        let err_big = Manifest::load(&big).unwrap_err();
        assert!(
            err_big.contains("exceeds maximum allowed size"),
            "got: {}",
            err_big
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_manifest_load_rejects_empty_name_and_duplicate_repo() {
        let dir = temp_dir("empty-dup");
        let empty_name = dir.join("empty_name.toml");
        fs::write(
            &empty_name,
            "schema_version = 1\nname = \"\"\nkind = \"git\"\npinned_commit = \"0123456789abcdef0123456789abcdef01234567\"\nverify_signature = false\n",
        )
        .unwrap();
        let err = Manifest::load(&empty_name).unwrap_err();
        assert!(err.contains("must not be empty"), "got: {}", err);

        let dup_repo = dir.join("dup_repo.toml");
        fs::write(
            &dup_repo,
            "schema_version = 1\nname = \"demo\"\nrepo = \"a\"\nrepo = \"b\"\nkind = \"git\"\npinned_commit = \"0123456789abcdef0123456789abcdef01234567\"\nverify_signature = false\n",
        )
        .unwrap();
        let err_dup = Manifest::load(&dup_repo).unwrap_err();
        assert!(
            err_dup.contains("duplicate manifest key"),
            "got: {}",
            err_dup
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_expand_path_with_home_fails_closed_when_unset() {
        let base = Path::new("/tmp/manifest-base");
        let home = Path::new("/home/tester");

        for raw in [
            "~/pkg",
            "~\\pkg",
            "$HOME/pkg",
            "$HOME\\pkg",
            "${HOME}/pkg",
            "${HOME}\\pkg",
            "%USERPROFILE%/pkg",
            "%USERPROFILE%\\pkg",
        ] {
            assert_eq!(
                expand_path_with_home(base, raw, Some(home)).unwrap(),
                home.join("pkg"),
                "failed to expand {raw}"
            );
        }
        assert_eq!(
            expand_path_with_home(base, "%USERPROFILE%\\a\\b/c", Some(home)).unwrap(),
            home.join("a").join("b").join("c")
        );
        assert_eq!(
            expand_path_with_home(base, "rel/spec", None).unwrap(),
            base.join("rel/spec")
        );

        for raw in [
            "~/pkg",
            "~\\pkg",
            "$HOME/pkg",
            "$HOME\\pkg",
            "${HOME}/pkg",
            "${HOME}\\pkg",
            "%USERPROFILE%/pkg",
            "%USERPROFILE%\\pkg",
        ] {
            let err = expand_path_with_home(base, raw, None).unwrap_err();
            assert!(
                err.contains("HOME/USERPROFILE is not set"),
                "expected fail-closed home error for {}, got: {}",
                raw,
                err
            );
        }
    }

    #[test]
    fn test_gate0_npm_dir_fails_closed_when_pin_missing_or_malformed() {
        let dir = temp_dir("npm-pin");
        fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        let mut logger = Logger::new(None).unwrap();

        let missing_pin = Manifest {
            schema_version: 1,
            upstream_name: "demo".to_string(),
            upstream_kind: UpstreamKind::NpmDir,
            pinned_commit: None,
            pinned_sha256: None,
            verify_signature: false,
            target_dir: Some(dir.clone()),
            target_dir_fallbacks: vec![],
            spec_file: None,
            test_runner: None,
            apply_patch: true,
            build_cmd: None,
        };
        let err = gate0_verify_upstream(&missing_pin, &dir, &mut logger).unwrap_err();
        assert!(err.contains("pinned_sha256 missing"), "got: {}", err);

        let bad_pin = Manifest {
            pinned_sha256: Some("not-a-sha256".to_string()),
            ..missing_pin
        };
        let err_bad = gate0_verify_upstream(&bad_pin, &dir, &mut logger).unwrap_err();
        assert!(err_bad.contains("64-char hex"), "got: {}", err_bad);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate0_git_and_archive_reject_malformed_programmatic_pins() {
        let dir = temp_dir("prog-pin");
        let mut logger = Logger::new(None).unwrap();

        let bad_git = Manifest {
            schema_version: 1,
            upstream_name: "demo".to_string(),
            upstream_kind: UpstreamKind::Git,
            pinned_commit: Some("--help".to_string()),
            pinned_sha256: None,
            verify_signature: true,
            target_dir: None,
            target_dir_fallbacks: vec![],
            spec_file: None,
            test_runner: None,
            apply_patch: true,
            build_cmd: None,
        };
        let err_git = gate0_verify_upstream(&bad_git, &dir, &mut logger).unwrap_err();
        assert!(err_git.contains("40-char hex"), "got: {}", err_git);

        let bad_tar = Manifest {
            upstream_kind: UpstreamKind::Tarball,
            pinned_commit: None,
            pinned_sha256: Some("short".to_string()),
            verify_signature: false,
            ..bad_git
        };
        let err_tar = gate0_verify_upstream(&bad_tar, &dir, &mut logger).unwrap_err();
        assert!(err_tar.contains("64-char hex"), "got: {}", err_tar);
        let _ = fs::remove_dir_all(&dir);
    }
}
