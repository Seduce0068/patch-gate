use crate::{ProtectedFileSpec, WatchedFile};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static BUNDLE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const MAX_UPSTREAM_LOG_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone)]
pub struct ParsedPatchSpec {
    pub id: String,
    pub patch_file: PathBuf,
    pub why: String,
    pub invariants: Vec<String>,
    pub watched_files: Vec<WatchedFile>,
    pub protected_files: Vec<ProtectedFileSpec>,
    pub contract_tests: Vec<PathBuf>,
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

/// Lexically normalize a path (resolving `.` / `..` without touching the
/// filesystem) so containment can be checked without following symlinks.
fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a spec-declared path, requiring it to stay inside the patchset
/// tree. The containment root is the spec directory's parent when the spec
/// lives in a `specs/` subdirectory (the bundled layout, where
/// `../patches/...` is legitimate), otherwise the spec directory itself.
/// Absolute paths are rejected outright.
fn resolve_rel(base: &Path, raw: &str, what: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return Err(format!("{what} must be a relative path: {trimmed}"));
    }
    let in_specs_dir = base.file_name().map(|n| n == "specs").unwrap_or(false);
    let mut depth: i32 = if in_specs_dir { 1 } else { 0 };
    for c in rel.components() {
        match c {
            std::path::Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!("{what} escapes its patchset tree: {trimmed}"));
                }
            }
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(format!("{what} must be a relative path: {trimmed}"));
            }
            std::path::Component::CurDir => {}
        }
    }
    if depth <= 0 {
        return Err(format!(
            "{what} must point to a path inside its patchset tree: {trimmed}"
        ));
    }
    let root = if in_specs_dir {
        base.parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| base.to_path_buf())
    } else {
        base.to_path_buf()
    };
    let joined = normalize_lexical(&base.join(rel));
    let norm_root = normalize_lexical(&root);
    if !joined.starts_with(&norm_root) {
        return Err(format!("{what} escapes its patchset tree: {trimmed}"));
    }
    let root_for_canon = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        &root
    };
    if let (Ok(canon_root), Ok(canon_joined)) =
        (fs::canonicalize(root_for_canon), fs::canonicalize(&joined))
    {
        if !canon_joined.starts_with(&canon_root) {
            return Err(format!(
                "{what} symlink escapes its patchset tree: {trimmed}"
            ));
        }
    }
    Ok(joined)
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
        let mut why: Option<String> = None;
        let mut invariants = Vec::new();
        let mut watched_files = Vec::new();
        let mut protected_files = Vec::new();
        let mut contract_tests = Vec::new();
        let mut retire_when = None;

        let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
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
                "id" => {
                    if id.is_some() {
                        return Err(format!(
                            "{}:{}: duplicate key 'id' (fail-closed)",
                            spec_path.display(),
                            idx + 1
                        ));
                    }
                    id = Some(val);
                }
                "patch_file" => {
                    if patch_file.is_some() {
                        return Err(format!(
                            "{}:{}: duplicate key 'patch_file' (fail-closed)",
                            spec_path.display(),
                            idx + 1
                        ));
                    }
                    patch_file = Some(resolve_rel(base_dir, &val, "patch_file")?);
                }
                "why" => {
                    if why.is_some() {
                        return Err(format!(
                            "{}:{}: duplicate key 'why' (fail-closed)",
                            spec_path.display(),
                            idx + 1
                        ));
                    }
                    why = Some(val);
                }
                "invariant" => invariants.push(val),
                "retire_when" => {
                    if retire_when.is_some() {
                        return Err(format!(
                            "{}:{}: duplicate key 'retire_when' (fail-closed)",
                            spec_path.display(),
                            idx + 1
                        ));
                    }
                    retire_when = Some(val);
                }
                "watch" => {
                    let Some((file, syms)) = val.split_once(':') else {
                        return Err(format!(
                            "{}:{}: watch must be 'file:sym1,sym2'",
                            spec_path.display(),
                            idx + 1
                        ));
                    };
                    let watched = file.trim();
                    {
                        // Watch paths are repo-relative (resolved by Gate 2
                        // against the target repo), so only reject absolute
                        // paths and traversals that escape any base.
                        let mut depth: i32 = 0;
                        let mut escapes = false;
                        for c in Path::new(watched).components() {
                            match c {
                                std::path::Component::ParentDir => {
                                    depth -= 1;
                                    if depth < 0 {
                                        escapes = true;
                                    }
                                }
                                std::path::Component::Normal(_) => depth += 1,
                                std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                                    escapes = true
                                }
                                std::path::Component::CurDir => {}
                            }
                        }
                        if escapes {
                            return Err(format!(
                                "{}:{}: watch file must be a relative path that stays inside the repo: {}",
                                spec_path.display(),
                                idx + 1,
                                watched
                            ));
                        }
                    }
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
                    let resolved = resolve_rel(base_dir, path_str.trim(), key)?;
                    if key == "contract_test" {
                        contract_tests.push(resolved.clone());
                    }
                    protected_files.push(ProtectedFileSpec {
                        path: resolved,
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

        Ok(Self {
            id,
            patch_file,
            why: why.unwrap_or_default(),
            invariants,
            watched_files,
            protected_files,
            contract_tests,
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
    let abs_patch = crate::canonicalize_for_external_tool(&spec.patch_file)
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

    crate::validate_git_ref(old_ref, "old_ref")?;
    crate::validate_git_ref(new_ref, "new_ref")?;
    let range = format!("{}..{}", old_ref, new_ref);
    let mut log_args: Vec<&str> = vec![
        "log",
        "-p",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        &range,
        "--",
    ];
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

    if let Ok(meta) = fs::symlink_metadata(out_md) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write diagnostic bundle to symlink {} (fail-closed)",
                out_md.display()
            ));
        }
    }
    let parent = match out_md.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)
                .map_err(|e| format!("failed to create dir {}: {}", p.display(), e))?;
            p
        }
        _ => Path::new("."),
    };
    let seq = BUNDLE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        out_md
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("diag.md"),
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp bundle {}: {}", tmp_path.display(), e))?;
        f.write_all(md.as_bytes())
            .map_err(|e| format!("failed to write temp bundle {}: {}", tmp_path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync temp bundle {}: {}", tmp_path.display(), e))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, out_md) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to promote diagnostic bundle {}: {}",
            out_md.display(),
            e
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_rel_allows_sibling_patches_from_specs_dir() {
        let base = Path::new("/tmp/patchset/specs");
        assert_eq!(
            resolve_rel(base, "../patches/0001.patch", "patch_file").unwrap(),
            PathBuf::from("/tmp/patchset/patches/0001.patch")
        );
        assert!(resolve_rel(base, "../../etc/passwd", "patch_file").is_err());
        assert!(resolve_rel(base, "/etc/passwd", "patch_file").is_err());
        assert!(resolve_rel(base, "", "patch_file").is_err());
        assert!(resolve_rel(base, "..", "patch_file").is_err());

        // Relative spec paths (e.g. `0001.spec` -> base "", `specs/0001.spec` -> base "specs")
        // must also reject traversal instead of silently dropping leading `..`.
        assert!(resolve_rel(Path::new(""), "../etc/passwd", "patch_file").is_err());
        assert!(resolve_rel(Path::new(""), "../../etc/passwd", "patch_file").is_err());
        assert_eq!(
            resolve_rel(Path::new(""), "0001.patch", "patch_file").unwrap(),
            PathBuf::from("0001.patch")
        );
        assert!(resolve_rel(Path::new("specs"), "../../etc/passwd", "patch_file").is_err());
        assert_eq!(
            resolve_rel(Path::new("specs"), "../patches/0001.patch", "patch_file").unwrap(),
            PathBuf::from("patches/0001.patch")
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_rel_rejects_symlink_escape_outside_patchset_tree() {
        use std::os::unix::fs::symlink;
        use std::time::{SystemTime, UNIX_EPOCH};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "patch-gate-spec-test-{}-{}",
            std::process::id(),
            uniq
        ));
        let specs = root.join("specs");
        let inside = root.join("patches");
        let outside = std::env::temp_dir().join(format!(
            "patch-gate-spec-outside-{}-{}",
            std::process::id(),
            uniq
        ));
        std::fs::create_dir_all(&specs).unwrap();
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        // Symlink target is outside the patchset root -> must be rejected.
        let outside_patch = outside.join("0001.patch");
        std::fs::write(&outside_patch, b"outside").unwrap();
        let link = specs.join("escape.patch");
        symlink(&outside_patch, &link).unwrap();
        let err = resolve_rel(&specs, "escape.patch", "patch_file").unwrap_err();
        assert!(
            err.contains("symlink escapes its patchset tree"),
            "unexpected error: {err}"
        );

        // Symlink that resolves inside the patchset tree is allowed.
        let inside_patch = inside.join("0001.patch");
        std::fs::write(&inside_patch, b"inside").unwrap();
        let inside_link = specs.join("inside-link.patch");
        symlink(&inside_patch, &inside_link).unwrap();
        let resolved = resolve_rel(&specs, "inside-link.patch", "patch_file").unwrap();
        assert_eq!(resolved, specs.join("inside-link.patch"));

        let _ = std::fs::remove_file(&inside_link);
        let _ = std::fs::remove_file(&inside_patch);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&outside_patch);
        let _ = std::fs::remove_dir(&inside);
        let _ = std::fs::remove_dir(&specs);
        let _ = std::fs::remove_dir(&root);
        let _ = std::fs::remove_dir(&outside);
    }

    #[test]
    fn test_strip_windows_verbatim_prefix() {
        assert_eq!(
            crate::strip_windows_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\demo\0001.patch")),
            PathBuf::from(r"C:\Users\demo\0001.patch")
        );
        assert_eq!(
            crate::strip_windows_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\0001.patch")),
            PathBuf::from(r"\\server\share\0001.patch")
        );
        assert_eq!(
            crate::strip_windows_verbatim_prefix(PathBuf::from("/tmp/0001.patch")),
            PathBuf::from("/tmp/0001.patch")
        );
    }
}
