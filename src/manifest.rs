use crate::{sha256_file, GateOutcome, Logger};
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamKind {
    Git,
    Tarball,
    SourceArchive,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub schema_version: u32,
    pub upstream_name: String,
    pub upstream_kind: UpstreamKind,
    pub pinned_commit: Option<String>,
    pub pinned_sha256: Option<String>,
    pub verify_signature: bool,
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

impl Manifest {
    /// Fail-closed parser for `manifest.toml` upstream integrity fields.
    /// Rejects unknown keys, mutable refs (non-40-char SHAs), and omitted `verify_signature`.
    pub fn load(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read manifest {}: {}", path.display(), e))?;

        let mut schema_version: Option<u32> = None;
        let mut upstream_name: Option<String> = None;
        let mut upstream_kind: Option<UpstreamKind> = None;
        let mut pinned_commit: Option<String> = None;
        let mut pinned_sha256: Option<String> = None;
        let mut verify_signature: Option<bool> = None;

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

            match key {
                "schema_version" => {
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
                "name" | "upstream_name" => upstream_name = Some(val),
                "kind" | "upstream_kind" => {
                    upstream_kind = Some(match val.as_str() {
                        "git" => UpstreamKind::Git,
                        "tarball" => UpstreamKind::Tarball,
                        "source_archive" => UpstreamKind::SourceArchive,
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
                "repo" => {}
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
                if pinned_sha256.is_none() {
                    return Err(format!(
                        "{}: archive kind requires 'pinned_sha256'",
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
        })
    }
}

/// Gate 0: Verify upstream source integrity before running any patch/build/test gates.
/// - For `git`: verifies `HEAD^{commit}` equals `pinned_commit` and optionally runs `git verify-commit HEAD`.
/// - For `tarball` / `source_archive`: verifies archive SHA-256 equals `pinned_sha256`.
pub fn gate0_verify_upstream(
    manifest: &Manifest,
    target_path: &Path,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    match manifest.upstream_kind {
        UpstreamKind::Git => {
            let expected = manifest
                .pinned_commit
                .as_deref()
                .ok_or_else(|| "pinned_commit missing".to_string())?;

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
                let sig = Command::new("git")
                    .current_dir(target_path)
                    .args(["verify-commit", "HEAD"])
                    .output()
                    .map_err(|e| format!("failed to execute git verify-commit: {}", e))?;
                if !sig.status.success() {
                    let err = String::from_utf8_lossy(&sig.stderr).trim().to_string();
                    let msg = format!(
                        "{}: git verify-commit HEAD failed ({})",
                        manifest.upstream_name,
                        if err.is_empty() {
                            "unsigned or untrusted commit"
                        } else {
                            &err
                        }
                    );
                    logger.log(&format!("gate0: UPSTREAM_SIGNATURE_INVALID {}", msg));
                    return Ok(GateOutcome::UpstreamSignatureInvalid(msg));
                }
                logger.log("gate0: PASS git commit signature verified");
            }

            logger.log(&format!("gate0: PASS pinned_commit {}", expected));
            Ok(GateOutcome::Pass)
        }
        UpstreamKind::Tarball | UpstreamKind::SourceArchive => {
            let expected = manifest
                .pinned_sha256
                .as_deref()
                .ok_or_else(|| "pinned_sha256 missing".to_string())?;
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
    }
}
