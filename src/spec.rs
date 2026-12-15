use crate::{ProtectedFileSpec, WatchedFile};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_UPSTREAM_LOG_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct ParsedPatchSpec {
    pub id: String,
    pub patch_file: PathBuf,
    pub why: String,
    pub invariants: Vec<String>,
    pub watched_files: Vec<WatchedFile>,
    pub protected_files: Vec<ProtectedFileSpec>,
    pub retire_when: Option<String>,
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

fn ensure_contained(root: &Path, path: &Path) -> Result<PathBuf, String> {
    let canon_root = fs::canonicalize(root).map_err(|e| {
        format!(
            "cannot canonicalize spec directory {}: {}",
            root.display(),
            e
        )
    })?;
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("cannot canonicalize {}: {}", path.display(), e))?;
    if !canon.starts_with(&canon_root) {
        return Err(format!("path escapes patchset root: {}", path.display()));
    }
    Ok(canon)
}

impl ParsedPatchSpec {
    /// Fail-closed parser for simple line-oriented Patch Spec files.
    /// Supported keys:
    /// - `id = "..."` (required)
    /// - `patch_file = "..."` (required, resolved relative to spec directory)
    /// - `why = "..."`
    /// - `invariant = "..."` (repeatable)
    /// - `watch = "path/to/file:sym1,sym2"` (repeatable)
    /// - `contract_test = "path/to/test:sha256hex"` (repeatable)
    /// - `protected_file = "path/to/file:sha256hex"` (repeatable)
    /// - `retire_when = "..."`
    pub fn load(spec_path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(spec_path)
            .map_err(|e| format!("failed to read spec {}: {}", spec_path.display(), e))?;
        let base_dir = spec_path.parent().unwrap_or_else(|| Path::new("."));

        let mut id: Option<String> = None;
        let mut patch_file: Option<PathBuf> = None;
        let mut why = String::new();
        let mut invariants = Vec::new();
        let mut watched_files = Vec::new();
        let mut protected_files = Vec::new();
        let mut retire_when = None;

        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(format!(
                    "{}:{}: invalid syntax (expected key = value)",
                    spec_path.display(),
                    idx + 1
                ));
            };
            let key = k.trim();
            let val = unquote(v);

            match key {
                "id" => id = Some(val),
                "patch_file" => patch_file = Some(base_dir.join(val)),
                "why" => why = val,
                "invariant" => invariants.push(val),
                "retire_when" => retire_when = Some(val),
                "watch" => {
                    let Some((file, syms)) = val.split_once(':') else {
                        return Err(format!(
                            "{}:{}: watch must be 'file:sym1,sym2'",
                            spec_path.display(),
                            idx + 1
                        ));
                    };
                    let symbols: Vec<String> = syms
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if symbols.is_empty() {
                        return Err(format!(
                            "{}:{}: watch must list at least one symbol",
                            spec_path.display(),
                            idx + 1
                        ));
                    }
                    watched_files.push(WatchedFile {
                        file: file.trim().to_string(),
                        symbols,
                    });
                }
                "contract_test" | "protected_file" => {
                    let Some((path_str, sha)) = val.rsplit_once(':') else {
                        return Err(format!(
                            "{}:{}: {} must be 'path:sha256'",
                            spec_path.display(),
                            idx + 1,
                            key
                        ));
                    };
                    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(format!(
                            "{}:{}: {} sha256 must be 64 hex chars",
                            spec_path.display(),
                            idx + 1,
                            key
                        ));
                    }
                    protected_files.push(ProtectedFileSpec {
                        path: base_dir.join(path_str.trim()),
                        sha256: sha.to_ascii_lowercase(),
                    });
                }
                other => {
                    return Err(format!(
                        "{}:{}: unknown key '{}' (fail-closed)",
                        spec_path.display(),
                        idx + 1,
                        other
                    ));
                }
            }
        }

        let id = id.ok_or_else(|| format!("{}: missing required key 'id'", spec_path.display()))?;
        let patch_file = patch_file
            .ok_or_else(|| format!("{}: missing required key 'patch_file'", spec_path.display()))?;

        // Containment: declared paths must resolve inside the patchset root
        // (symlink escapes are rejected, not just lexical `..` escapes). Specs
        // conventionally live in a `specs/` subdirectory of the patchset.
        let root_dir = if base_dir.file_name().map(|n| n == "specs").unwrap_or(false) {
            base_dir.parent().unwrap_or(base_dir)
        } else {
            base_dir
        };
        let patch_file = ensure_contained(root_dir, &patch_file)?;
        for pf in &mut protected_files {
            pf.path = ensure_contained(root_dir, &pf.path)?;
        }

        Ok(Self {
            id,
            patch_file,
            why,
            invariants,
            watched_files,
            protected_files,
            retire_when,
        })
    }
}

/// Generate a size-bounded diagnostic bundle for human/AI patch repair on Gate 1-3 failure.
/// Note: `--3way` is used strictly for diagnostics here and never for automatic promotion.
pub fn prepare_fix_bundle(
    repo: &Path,
    old_ref: &str,
    new_ref: &str,
    spec: &ParsedPatchSpec,
    failure_reason: &str,
    out_md: &Path,
) -> Result<(), String> {
    let abs_patch = fs::canonicalize(&spec.patch_file)
        .map_err(|e| format!("patch not found {}: {}", spec.patch_file.display(), e))?;

    let threeway = Command::new("git")
        .current_dir(repo)
        .args(["apply", "--check", "--3way"])
        .arg(&abs_patch)
        .output()
        .map_err(|e| format!("failed to run git apply --check --3way: {}", e))?;
    let threeway_out = format!(
        "{}\n{}",
        String::from_utf8_lossy(&threeway.stdout).trim(),
        String::from_utf8_lossy(&threeway.stderr).trim()
    )
    .trim()
    .to_string();

    let range = format!("{}..{}", old_ref, new_ref);
    let mut log_args: Vec<&str> = vec!["log", "-p", &range, "--"];
    let watched_paths: Vec<&str> = spec.watched_files.iter().map(|w| w.file.as_str()).collect();
    log_args.extend(watched_paths.iter().copied());

    let mut upstream_log = if watched_paths.is_empty() {
        String::from("(no watched_files declared)")
    } else {
        let out = Command::new("git")
            .current_dir(repo)
            .args(&log_args)
            .output()
            .map_err(|e| format!("failed to run git log -p: {}", e))?;
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    if upstream_log.len() > MAX_UPSTREAM_LOG_BYTES {
        let mut cut = MAX_UPSTREAM_LOG_BYTES;
        while cut > 0 && !upstream_log.is_char_boundary(cut) {
            cut -= 1;
        }
        upstream_log.truncate(cut);
        upstream_log.push_str("\n... (truncated to 32 KiB limit)\n");
    }

    let mut md = String::new();
    md.push_str(&format!(
        "# Patch Repair Diagnostic Bundle: `{}`\n\n",
        spec.id
    ));
    md.push_str(&format!(
        "- **Upstream Range**: `{}` .. `{}`\n",
        old_ref, new_ref
    ));
    md.push_str(&format!("- **Failure Reason**: `{}`\n", failure_reason));
    md.push_str(&format!(
        "- **Patch File**: `{}`\n",
        spec.patch_file.display()
    ));
    if let Some(rw) = &spec.retire_when {
        md.push_str(&format!("- **Retire Condition**: {}\n", rw));
    }
    md.push_str("\n## Why\n\n");
    md.push_str(&format!("{}\n\n", spec.why));

    md.push_str("## Invariants (Must Preserve)\n\n");
    for inv in &spec.invariants {
        md.push_str(&format!("- {}\n", inv));
    }

    md.push_str("\n## Repair Guardrails (Fail-Closed)\n\n");
    md.push_str("- Do NOT modify protected files (contract tests, specs, manifests) without CODEOWNERS human approval.\n");
    md.push_str("- Even for ALREADY_UPSTREAMED_CANDIDATE, human confirmation is mandatory before retiring a patch.\n");
    md.push_str("- Re-run Gate 1 through Gate 3 in full after updating the patch.\n");

    md.push_str("\n## `git apply --check --3way` Diagnostic Probe (Non-Promoting)\n\n```text\n");
    md.push_str(&threeway_out);
    md.push_str("\n```\n\n## Upstream Commit History on Watched Files\n\n```diff\n");
    md.push_str(upstream_log.trim());
    md.push_str("\n```\n");

    if let Some(parent) = out_md.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create dir {}: {}", parent.display(), e))?;
    }
    fs::write(out_md, md).map_err(|e| {
        format!(
            "failed to write diagnostic bundle {}: {}",
            out_md.display(),
            e
        )
    })?;
    Ok(())
}
