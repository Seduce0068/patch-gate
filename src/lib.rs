pub mod manifest;
pub mod spec;

use manifest::{gate0_verify_upstream, Manifest};
use spec::{prepare_fix_bundle, ParsedPatchSpec};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{self as unix_fs, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateOutcome {
    Pass,
    Conflict(String),
    AlreadyUpStreamedCandidate,
    WatchedSymbolTouched(Vec<String>),
    ProtectedFileModified(String),
    CommandFailed(String),
    LockBusy(String),
    CrossDeviceLink(String),
    ReadinessFailedRolledBack(String),
    UpstreamPinMismatch(String),
    UpstreamSignatureInvalid(String),
}

#[derive(Debug, Clone)]
pub struct ProtectedFileSpec {
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct WatchedFile {
    pub file: String,
    pub symbols: Vec<String>,
}

pub struct Logger {
    file: Option<fs::File>,
}

impl Logger {
    pub fn new(path: Option<&Path>) -> Result<Self, String> {
        let file = match path {
            Some(p) => {
                if let Ok(meta) = fs::symlink_metadata(p) {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing to open symlink log file {} (fail-closed)",
                            p.display()
                        ));
                    }
                }
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            format!(
                                "failed to create log parent dir {}: {}",
                                parent.display(),
                                e
                            )
                        })?;
                    }
                }
                Some(
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                        .map_err(|e| format!("failed to open log file {}: {}", p.display(), e))?,
                )
            }
            None => None,
        };
        Ok(Self { file })
    }

    pub fn log(&mut self, msg: &str) {
        if let Some(f) = self.file.as_mut() {
            let _ = writeln!(f, "{}", msg);
        }
    }
}

struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Pure-Rust SHA-256 (FIPS 180-4) with zero external dependencies.
fn sha256_compress(h: &mut [u32; 8], chunk: &[u8]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            chunk[i * 4],
            chunk[i * 4 + 1],
            chunk[i * 4 + 2],
            chunk[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        sha256_compress(&mut h, chunk);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("failed to open {}: {}", path.display(), e))?;
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;
    let mut total: u64 = 0;
    let mut chunk = [0u8; 8192];
    loop {
        let n = file
            .read(&mut chunk)
            .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        total = total.wrapping_add(n as u64);
        let mut data = &chunk[..n];
        if buf_len > 0 {
            let need = 64 - buf_len;
            let take = need.min(data.len());
            buf[buf_len..buf_len + take].copy_from_slice(&data[..take]);
            buf_len += take;
            data = &data[take..];
            if buf_len == 64 {
                sha256_compress(&mut h, &buf);
                buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            let mut b = [0u8; 64];
            b.copy_from_slice(block);
            sha256_compress(&mut h, &b);
            data = rest;
        }
        if !data.is_empty() {
            buf[..data.len()].copy_from_slice(data);
            buf_len = data.len();
        }
    }
    let bit_len = total.wrapping_mul(8);
    let mut last = buf[..buf_len].to_vec();
    last.push(0x80);
    while (last.len() % 64) != 56 {
        last.push(0x00);
    }
    last.extend_from_slice(&bit_len.to_be_bytes());
    for block in last.as_chunks::<64>().0 {
        sha256_compress(&mut h, block);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    Ok(out)
}

/// Gate 1: Strict patch check using `git apply --check` default context matching
/// (no `--3way`, `--ignore-space-change`, or `-C<n>` relaxation).
pub fn gate1_strict_apply(
    worktree: &Path,
    patch_file: &Path,
    apply_on_pass: bool,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    let abs_patch = fs::canonicalize(patch_file)
        .map_err(|e| format!("patch not found {}: {}", patch_file.display(), e))?;

    let check = Command::new("git")
        .current_dir(worktree)
        .args(["apply", "--check", "--verbose"])
        .arg(&abs_patch)
        .output()
        .map_err(|e| format!("failed to execute git apply --check: {}", e))?;

    if check.status.success() {
        logger.log(&format!("gate1: PASS strict check {}", abs_patch.display()));
        if apply_on_pass {
            let apply = Command::new("git")
                .current_dir(worktree)
                .args(["apply"])
                .arg(&abs_patch)
                .output()
                .map_err(|e| format!("failed to execute git apply: {}", e))?;
            if !apply.status.success() {
                let err = String::from_utf8_lossy(&apply.stderr).trim().to_string();
                return Ok(GateOutcome::Conflict(err));
            }
            logger.log(&format!("gate1: APPLIED {}", abs_patch.display()));
        }
        return Ok(GateOutcome::Pass);
    }

    let check_err = String::from_utf8_lossy(&check.stderr).trim().to_string();
    let reverse = Command::new("git")
        .current_dir(worktree)
        .args(["apply", "--reverse", "--check"])
        .arg(&abs_patch)
        .output()
        .map_err(|e| format!("failed to execute git apply --reverse --check: {}", e))?;

    if reverse.status.success() {
        logger.log(&format!(
            "gate1: ALREADY_UPSTREAMED_CANDIDATE {}",
            abs_patch.display()
        ));
        return Ok(GateOutcome::AlreadyUpStreamedCandidate);
    }

    logger.log(&format!(
        "gate1: CONFLICT {} -> {}",
        abs_patch.display(),
        check_err
    ));
    Ok(GateOutcome::Conflict(check_err))
}

pub(crate) fn validate_git_ref(git_ref: &str, label: &str) -> Result<(), String> {
    if git_ref.is_empty()
        || git_ref.starts_with('-')
        || git_ref.contains("..")
        || git_ref.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "invalid {label} '{}': must be non-empty, must not start with '-', contain '..', or include whitespace/control chars",
            git_ref
        ));
    }
    Ok(())
}

/// Gate 2: Text-level diff intersection against `watched_symbols`.
pub fn gate2_watched_symbols(
    repo: &Path,
    old_ref: &str,
    new_ref: &str,
    watched: &[WatchedFile],
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    validate_git_ref(old_ref, "old_ref")?;
    validate_git_ref(new_ref, "new_ref")?;
    let mut touched = Vec::new();
    let range = format!("{}..{}", old_ref, new_ref);

    for wf in watched {
        let output = Command::new("git")
            .current_dir(repo)
            .args([
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "-U0",
                &range,
                "--",
                &wf.file,
            ])
            .output()
            .map_err(|e| format!("failed to execute git diff: {}", e))?;

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(format!("git diff failed for {}: {}", wf.file, err));
        }

        let diff_text = String::from_utf8_lossy(&output.stdout);
        for line in diff_text.lines() {
            if line.starts_with("+++") || line.starts_with("---") {
                continue;
            }
            if line.starts_with('+') || line.starts_with('-') || line.starts_with("@@") {
                for sym in &wf.symbols {
                    if line.contains(sym.as_str()) {
                        let hit = format!("{}:{}", wf.file, sym);
                        if !touched.contains(&hit) {
                            touched.push(hit);
                        }
                    }
                }
            }
        }
    }

    if touched.is_empty() {
        logger.log("gate2: PASS no watched symbol touched");
        Ok(GateOutcome::Pass)
    } else {
        logger.log(&format!("gate2: WATCHED_SYMBOL_TOUCHED {:?}", touched));
        Ok(GateOutcome::WatchedSymbolTouched(touched))
    }
}

/// Gate 3a: Verify all protected files (contract tests, specs, manifests) match pinned SHA-256.
pub fn gate3_verify_protected_hashes(
    specs: &[ProtectedFileSpec],
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    for spec in specs {
        let actual = sha256_file(&spec.path)?;
        if !actual.eq_ignore_ascii_case(&spec.sha256) {
            let msg = format!(
                "{}: expected {}, actual {}",
                spec.path.display(),
                spec.sha256,
                actual
            );
            logger.log(&format!("gate3: PROTECTED_FILE_MODIFIED {}", msg));
            return Ok(GateOutcome::ProtectedFileModified(msg));
        }
    }
    logger.log("gate3: PASS protected file hashes verified");
    Ok(GateOutcome::Pass)
}

/// Gate 3b: Run a build, contract test, or regression command inside sandbox/worktree.
pub fn gate3_run_command(
    worktree: &Path,
    program: &str,
    args: &[&str],
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    let output = Command::new(program)
        .current_dir(worktree)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run {}: {}", program, e))?;

    if output.status.success() {
        logger.log(&format!("gate3: PASS command {} {:?}", program, args));
        Ok(GateOutcome::Pass)
    } else {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let out = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !err.is_empty() { err } else { out };
        logger.log(&format!("gate3: COMMAND_FAILED {} -> {}", program, detail));
        Ok(GateOutcome::CommandFailed(detail))
    }
}

/// Gate 4: Exclusive lock + same-filesystem check (`st_dev`) + atomic symlink swap (`rename(2)`),
/// rolling back on readiness check failure.
pub fn gate4_atomic_promote(
    current_link: &Path,
    new_target: &Path,
    lock_file: &Path,
    readiness: Option<(&str, &[&str])>,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    let raw_parent = current_link
        .parent()
        .ok_or_else(|| format!("invalid symlink path: {}", current_link.display()))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create parent {}: {}", parent.display(), e))?;

    if let Some(lp) = lock_file.parent() {
        if !lp.as_os_str().is_empty() {
            fs::create_dir_all(lp)
                .map_err(|e| format!("failed to create lock parent {}: {}", lp.display(), e))?;
        }
    }
    let _lock = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_file)
    {
        Ok(mut f) => {
            let _ = writeln!(f, "pid={}", std::process::id());
            LockGuard {
                path: lock_file.to_path_buf(),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let msg = format!("lock file already exists: {}", lock_file.display());
            logger.log(&format!("gate4: LOCK_BUSY {}", msg));
            return Ok(GateOutcome::LockBusy(msg));
        }
        Err(e) => {
            return Err(format!(
                "failed to create lock {}: {}",
                lock_file.display(),
                e
            ))
        }
    };

    let parent_dev = fs::metadata(parent)
        .map_err(|e| format!("stat parent failed: {}", e))?
        .dev();
    let target_dev = fs::metadata(new_target)
        .map_err(|e| format!("stat target {} failed: {}", new_target.display(), e))?
        .dev();
    if parent_dev != target_dev {
        let msg = format!(
            "parent dev {} != target dev {} ({})",
            parent_dev,
            target_dev,
            new_target.display()
        );
        logger.log(&format!("gate4: CROSS_DEVICE_LINK {}", msg));
        return Ok(GateOutcome::CrossDeviceLink(msg));
    }

    let prev_target = match fs::symlink_metadata(current_link) {
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to replace non-symlink path {} (fail-closed)",
                    current_link.display()
                ));
            }
            Some(fs::read_link(current_link).map_err(|e| {
                format!(
                    "failed to read existing symlink {}: {}",
                    current_link.display(),
                    e
                )
            })?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(format!(
                "failed to stat current link {}: {}",
                current_link.display(),
                e
            ))
        }
    };
    let tmp_seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_link = parent.join(format!(
        ".{}.tmp.{}.{}",
        current_link
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("current"),
        std::process::id(),
        tmp_seq
    ));

    unix_fs::symlink(new_target, &tmp_link)
        .map_err(|e| format!("failed to create tmp symlink: {}", e))?;
    if let Err(e) = fs::rename(&tmp_link, current_link) {
        let _ = fs::remove_file(&tmp_link);
        return Err(format!("atomic rename failed: {}", e));
    }
    logger.log(&format!(
        "gate4: SWITCHED {} -> {}",
        current_link.display(),
        new_target.display()
    ));

    if let Some((prog, args)) = readiness {
        let hc = Command::new(prog).args(args).output();
        let ok = hc.as_ref().map(|o| o.status.success()).unwrap_or(false);
        if !ok {
            let reason = match hc {
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if !err.is_empty() {
                        err
                    } else {
                        out
                    }
                }
                Err(e) => e.to_string(),
            };
            if let Some(prev) = prev_target {
                let rb_seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let rb_tmp =
                    parent.join(format!(".rollback.tmp.{}.{}", std::process::id(), rb_seq));
                unix_fs::symlink(&prev, &rb_tmp)
                    .map_err(|e| format!("rollback symlink failed: {}", e))?;
                if let Err(e) = fs::rename(&rb_tmp, current_link) {
                    let _ = fs::remove_file(&rb_tmp);
                    return Err(format!("rollback rename failed: {}", e));
                }
                logger.log(&format!("gate4: ROLLED_BACK -> {}", prev.display()));
            } else {
                match fs::remove_file(current_link) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "rollback remove_file {} failed: {}",
                            current_link.display(),
                            e
                        ));
                    }
                }
                logger.log(&format!(
                    "gate4: ROLLED_BACK_REMOVED {}",
                    current_link.display()
                ));
            }
            return Ok(GateOutcome::ReadinessFailedRolledBack(reason));
        }
    }

    logger.log("gate4: PASS atomic promote");
    Ok(GateOutcome::Pass)
}

/// Orchestrate Gate 0 (optional manifest pin/sig) -> Gate 3a (protected hashes)
/// -> Gate 1 (strict apply) -> Gate 2 (watched symbols).
pub fn run_spec_check(
    repo: &Path,
    old_ref: &str,
    new_ref: &str,
    spec: &ParsedPatchSpec,
    manifest_opt: Option<&Manifest>,
    diagnostic_out: Option<&Path>,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    if let Some(mf) = manifest_opt {
        let g0 = gate0_verify_upstream(mf, repo, logger)?;
        if g0 != GateOutcome::Pass {
            if let Some(out) = diagnostic_out {
                prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g0), out)?;
            }
            return Ok(g0);
        }
    }

    let g3 = gate3_verify_protected_hashes(&spec.protected_files, logger)?;
    if g3 != GateOutcome::Pass {
        if let Some(out) = diagnostic_out {
            prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g3), out)?;
        }
        return Ok(g3);
    }

    let g1 = gate1_strict_apply(repo, &spec.patch_file, false, logger)?;
    if g1 != GateOutcome::Pass {
        if let Some(out) = diagnostic_out {
            prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g1), out)?;
        }
        return Ok(g1);
    }

    let g2 = gate2_watched_symbols(repo, old_ref, new_ref, &spec.watched_files, logger)?;
    if g2 != GateOutcome::Pass {
        if let Some(out) = diagnostic_out {
            prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g2), out)?;
        }
        return Ok(g2);
    }

    Ok(GateOutcome::Pass)
}

/// Orchestrate Gate 0 (npm_dir package presence/pin) -> Gate 3a (protected contract test hashes)
/// -> Gate 1 (strict patch apply / idempotent reverse check) -> Gate 3b (execute contract tests).
pub fn run_npm_dir_manifest_check(
    manifest: &Manifest,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    if manifest.upstream_kind != manifest::UpstreamKind::NpmDir {
        return Err(format!(
            "{}: standalone `check --manifest` requires kind = \"npm_dir\" (git manifests require `<repo> <old_ref> <new_ref> <spec_file>`)",
            manifest.upstream_name
        ));
    }

    let target_dir = manifest.resolve_target_dir()?;
    let g0 = gate0_verify_upstream(manifest, &target_dir, logger)?;
    if g0 != GateOutcome::Pass {
        return Ok(g0);
    }

    let spec_path = manifest
        .spec_file
        .as_deref()
        .ok_or_else(|| format!("{}: missing spec_file in manifest", manifest.upstream_name))?;
    let spec = ParsedPatchSpec::load(spec_path)?;

    let g3 = gate3_verify_protected_hashes(&spec.protected_files, logger)?;
    if g3 != GateOutcome::Pass {
        return Ok(g3);
    }

    let g1 = gate1_strict_apply(&target_dir, &spec.patch_file, manifest.apply_patch, logger)?;
    let newly_applied = match g1 {
        GateOutcome::Pass => true,
        GateOutcome::AlreadyUpStreamedCandidate if manifest.apply_patch => {
            logger.log("gate1: patch already present in npm_dir; verifying contract tests");
            false
        }
        other => return Ok(other),
    };

    let rollback_patch = |logger: &mut Logger, stage: &str, rebuild: bool| -> Result<(), String> {
        let abs_patch = fs::canonicalize(&spec.patch_file).map_err(|e| {
            let err = format!(
                "failed to canonicalize patch {} for rollback after {stage}: {e}",
                spec.patch_file.display()
            );
            logger.log(&format!("gate1: ROLLBACK_FAILED {err}"));
            err
        })?;
        let rev = Command::new("git")
            .current_dir(&target_dir)
            .args(["apply", "--reverse"])
            .arg(&abs_patch)
            .output()
            .map_err(|e| {
                let err = format!("failed to execute git apply --reverse after {stage}: {e}");
                logger.log(&format!("gate1: ROLLBACK_FAILED {err}"));
                err
            })?;
        if !rev.status.success() {
            let stderr = String::from_utf8_lossy(&rev.stderr).trim().to_string();
            let err = format!(
                "git apply --reverse failed after {stage} (exit={:?}): {}",
                rev.status.code(),
                stderr
            );
            logger.log(&format!("gate1: ROLLBACK_FAILED {err}"));
            return Err(err);
        }
        logger.log(&format!("gate1: ROLLED_BACK patch after {stage} failure"));
        if rebuild {
            if let Some(ref cmd_parts) = manifest.build_cmd {
                match Command::new(&cmd_parts[0])
                    .args(&cmd_parts[1..])
                    .current_dir(&target_dir)
                    .output()
                {
                    Ok(bo) if bo.status.success() => {
                        logger.log("gate1: REBUILT target_dir after patch rollback");
                    }
                    Ok(bo) => {
                        let stderr = String::from_utf8_lossy(&bo.stderr).trim().to_string();
                        let err = format!(
                            "post-rollback build_cmd `{}` failed (exit={:?}): {}",
                            cmd_parts.join(" "),
                            bo.status.code(),
                            stderr
                        );
                        logger.log(&format!("gate1: ROLLBACK_REBUILD_FAILED {err}"));
                        return Err(err);
                    }
                    Err(e) => {
                        let err = format!(
                            "failed to execute post-rollback build_cmd '{}': {e}",
                            cmd_parts[0]
                        );
                        logger.log(&format!("gate1: ROLLBACK_REBUILD_FAILED {err}"));
                        return Err(err);
                    }
                }
            }
        }
        Ok(())
    };

    let mut build_ran = false;
    if newly_applied && manifest.apply_patch {
        if let Some(ref cmd_parts) = manifest.build_cmd {
            logger.log(&format!(
                "gate1: running build_cmd `{}` in {}",
                cmd_parts.join(" "),
                target_dir.display()
            ));
            let out = match Command::new(&cmd_parts[0])
                .args(&cmd_parts[1..])
                .current_dir(&target_dir)
                .output()
            {
                Ok(o) => o,
                Err(e) => {
                    let rb_res = rollback_patch(logger, "build_cmd", false);
                    let base = format!("failed to run build_cmd '{}': {}", cmd_parts[0], e);
                    return match rb_res {
                        Ok(()) => Err(base),
                        Err(rb_err) => Err(format!("{base}; rollback also failed: {rb_err}")),
                    };
                }
            };
            if !out.status.success() {
                let rb_res = rollback_patch(logger, "build_cmd", false);
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                let msg = format!(
                    "build_cmd `{}` failed (exit={:?}): {}",
                    cmd_parts.join(" "),
                    out.status.code(),
                    detail
                );
                logger.log(&format!("gate1: COMMAND_FAILED {}", msg));
                if let Err(rb_err) = rb_res {
                    return Err(format!(
                        "{msg}; rollback failed (target_dir dirty): {rb_err}"
                    ));
                }
                return Ok(GateOutcome::CommandFailed(msg));
            }
            build_ran = true;
            logger.log("gate1: PASS build_cmd");
        }
    }

    let runner = manifest.test_runner.as_deref().unwrap_or("node");
    for test_path in &spec.contract_tests {
        logger.log(&format!(
            "gate3: running contract test {} {} {}",
            runner,
            test_path.display(),
            target_dir.display()
        ));
        let out = match Command::new(runner)
            .arg(test_path)
            .arg(&target_dir)
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                let base = format!("failed to run contract test runner '{}': {}", runner, e);
                if newly_applied && manifest.apply_patch {
                    if let Err(rb_err) = rollback_patch(logger, "contract_test", build_ran) {
                        return Err(format!("{base}; rollback also failed: {rb_err}"));
                    }
                }
                return Err(base);
            }
        };
        if !out.status.success() {
            let rb_res = if newly_applied && manifest.apply_patch {
                rollback_patch(logger, "contract_test", build_ran)
            } else {
                Ok(())
            };
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            let msg = format!(
                "contract test {} failed (exit={:?}): {}",
                test_path.display(),
                out.status.code(),
                detail
            );
            logger.log(&format!("gate3: COMMAND_FAILED {}", msg));
            if let Err(rb_err) = rb_res {
                return Err(format!(
                    "{msg}; rollback failed (target_dir dirty): {rb_err}"
                ));
            }
            return Ok(GateOutcome::CommandFailed(msg));
        }
    }

    logger.log("gate3: PASS all contract tests");
    Ok(GateOutcome::Pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("patch-gate-test-{}-{}", name, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn init_sample_repo(dir: &Path) -> (String, PathBuf) {
        run_git(dir, &["init", "-q"]);
        run_git(dir, &["config", "user.name", "Test"]);
        run_git(dir, &["config", "user.email", "test@example.invalid"]);
        fs::write(
            dir.join("client.rs"),
            "pub const DEFAULT_TIMEOUT_MS: u64 = 5000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
        )
        .unwrap();
        run_git(dir, &["add", "client.rs"]);
        run_git(dir, &["commit", "-q", "-m", "v1"]);
        let v1 = run_git(dir, &["rev-parse", "HEAD"]);

        fs::write(
            dir.join("client.rs"),
            "pub const DEFAULT_TIMEOUT_MS: u64 = 30000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
        )
        .unwrap();
        let diff = run_git(dir, &["diff"]);
        let patch_path = dir.join("0001-timeout.patch");
        fs::write(&patch_path, format!("{}\n", diff)).unwrap();
        run_git(dir, &["checkout", "--", "client.rs"]);
        (v1, patch_path)
    }

    #[test]
    fn test_sha256_known_vector() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_gate0_manifest_pin_and_signature_verification() {
        let dir = unique_tmp_dir("gate0");
        let (v1, _patch) = init_sample_repo(&dir);
        let mut logger = Logger::new(None).unwrap();

        // 1. Mutable tag / short SHA must be rejected fail-closed by parser
        let bad_mf = dir.join("bad.toml");
        fs::write(
            &bad_mf,
            "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"v1.2.3\"\nverify_signature = false\n",
        )
        .unwrap();
        assert!(Manifest::load(&bad_mf).is_err());

        // 2. Omitted verify_signature must be rejected fail-closed
        let missing_sig = dir.join("missing-sig.toml");
        fs::write(
            &missing_sig,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"{}\"\n",
                v1
            ),
        )
        .unwrap();
        assert!(Manifest::load(&missing_sig).is_err());

        // 3. Valid pinned_commit with verify_signature = false -> PASS
        let valid_mf = dir.join("manifest.toml");
        fs::write(
            &valid_mf,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"{}\"\nverify_signature = false\n",
                v1
            ),
        )
        .unwrap();
        let mf = Manifest::load(&valid_mf).unwrap();
        assert_eq!(
            gate0_verify_upstream(&mf, &dir, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        // 4. Unsigned commit with verify_signature = true -> UpstreamSignatureInvalid
        let strict_sig_mf = dir.join("strict-sig.toml");
        fs::write(
            &strict_sig_mf,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"{}\"\nverify_signature = true\n",
                v1
            ),
        )
        .unwrap();
        let mf_sig = Manifest::load(&strict_sig_mf).unwrap();
        assert!(matches!(
            gate0_verify_upstream(&mf_sig, &dir, &mut logger).unwrap(),
            GateOutcome::UpstreamSignatureInvalid(_)
        ));

        // 5. Commit moves (tag drift / unexpected commit) -> UpstreamPinMismatch
        fs::write(dir.join("EXTRA.md"), "moved\n").unwrap();
        run_git(&dir, &["add", "EXTRA.md"]);
        run_git(&dir, &["commit", "-q", "-m", "v2 moved"]);
        assert!(matches!(
            gate0_verify_upstream(&mf, &dir, &mut logger).unwrap(),
            GateOutcome::UpstreamPinMismatch(_)
        ));

        // 6. Tarball SHA-256 verification (Pass & Mismatch)
        let tar = dir.join("upstream.tar.gz");
        fs::write(&tar, b"fake-tarball-payload").unwrap();
        let tar_sha = sha256_file(&tar).unwrap();
        let tar_mf_path = dir.join("tar.toml");
        fs::write(
            &tar_mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo-tar\"\nkind = \"tarball\"\npinned_sha256 = \"{}\"\nverify_signature = false\n",
                tar_sha
            ),
        )
        .unwrap();
        let tar_mf = Manifest::load(&tar_mf_path).unwrap();
        assert_eq!(
            gate0_verify_upstream(&tar_mf, &tar, &mut logger).unwrap(),
            GateOutcome::Pass
        );
        fs::write(&tar, b"tampered-tarball-payload").unwrap();
        assert!(matches!(
            gate0_verify_upstream(&tar_mf, &tar, &mut logger).unwrap(),
            GateOutcome::UpstreamPinMismatch(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate1_pass_conflict_and_already_upstreamed_candidate() {
        let dir = unique_tmp_dir("gate1");
        let (_v1, patch) = init_sample_repo(&dir);
        let mut logger = Logger::new(None).unwrap();

        assert_eq!(
            gate1_strict_apply(&dir, &patch, false, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        fs::write(
            dir.join("client.rs"),
            "pub const DEFAULT_TIMEOUT_MS: u64 = 30000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
        )
        .unwrap();
        run_git(&dir, &["commit", "-aq", "-m", "v2 upstreamed"]);
        assert_eq!(
            gate1_strict_apply(&dir, &patch, false, &mut logger).unwrap(),
            GateOutcome::AlreadyUpStreamedCandidate
        );

        fs::write(
            dir.join("client.rs"),
            "pub const DEFAULT_TIMEOUT_MS: u64 = 10000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
        )
        .unwrap();
        run_git(&dir, &["commit", "-aq", "-m", "v3 diverged"]);
        assert!(matches!(
            gate1_strict_apply(&dir, &patch, false, &mut logger).unwrap(),
            GateOutcome::Conflict(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate2_watched_symbol_touched() {
        let dir = unique_tmp_dir("gate2");
        let (v1, _patch) = init_sample_repo(&dir);
        let mut logger = Logger::new(None).unwrap();

        fs::write(dir.join("README.md"), "# docs\n").unwrap();
        run_git(&dir, &["add", "README.md"]);
        run_git(&dir, &["commit", "-q", "-m", "docs"]);
        let v2 = run_git(&dir, &["rev-parse", "HEAD"]);

        let watched = vec![WatchedFile {
            file: "client.rs".to_string(),
            symbols: vec!["DEFAULT_TIMEOUT_MS".to_string()],
        }];
        assert_eq!(
            gate2_watched_symbols(&dir, &v1, &v2, &watched, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        fs::write(
            dir.join("client.rs"),
            "pub const DEFAULT_TIMEOUT_MS: u64 = 8000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
        )
        .unwrap();
        run_git(&dir, &["commit", "-aq", "-m", "change timeout"]);
        let v3 = run_git(&dir, &["rev-parse", "HEAD"]);

        assert_eq!(
            gate2_watched_symbols(&dir, &v1, &v3, &watched, &mut logger).unwrap(),
            GateOutcome::WatchedSymbolTouched(vec!["client.rs:DEFAULT_TIMEOUT_MS".to_string()])
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate3_protected_file_tamper_detection() {
        let dir = unique_tmp_dir("gate3");
        let test_file = dir.join("contract_test.sh");
        fs::write(&test_file, "#!/bin/sh\nexit 0\n").unwrap();
        let expected_hash = sha256_file(&test_file).unwrap();
        let mut logger = Logger::new(None).unwrap();

        let specs = vec![ProtectedFileSpec {
            path: test_file.clone(),
            sha256: expected_hash,
        }];
        assert_eq!(
            gate3_verify_protected_hashes(&specs, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        fs::write(&test_file, "#!/bin/sh\n# weakened\nexit 0\n").unwrap();
        assert!(matches!(
            gate3_verify_protected_hashes(&specs, &mut logger).unwrap(),
            GateOutcome::ProtectedFileModified(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate4_atomic_promote_lock_and_rollback() {
        let dir = unique_tmp_dir("gate4");
        let rel_v1 = dir.join("releases/v1");
        let rel_v2 = dir.join("releases/v2");
        let rel_v3 = dir.join("releases/v3-bad");
        fs::create_dir_all(&rel_v1).unwrap();
        fs::create_dir_all(&rel_v2).unwrap();
        fs::create_dir_all(&rel_v3).unwrap();

        let current = dir.join("current");
        let lock = dir.join(".promote.lock");
        let mut logger = Logger::new(None).unwrap();

        assert_eq!(
            gate4_atomic_promote(&current, &rel_v1, &lock, Some(("true", &[])), &mut logger)
                .unwrap(),
            GateOutcome::Pass
        );
        assert_eq!(fs::read_link(&current).unwrap(), rel_v1);
        assert!(!lock.exists());

        fs::write(&lock, "pid=999999\n").unwrap();
        assert!(matches!(
            gate4_atomic_promote(&current, &rel_v2, &lock, Some(("true", &[])), &mut logger)
                .unwrap(),
            GateOutcome::LockBusy(_)
        ));
        fs::remove_file(&lock).unwrap();

        assert_eq!(
            gate4_atomic_promote(&current, &rel_v2, &lock, Some(("true", &[])), &mut logger)
                .unwrap(),
            GateOutcome::Pass
        );
        assert_eq!(fs::read_link(&current).unwrap(), rel_v2);

        assert!(matches!(
            gate4_atomic_promote(&current, &rel_v3, &lock, Some(("false", &[])), &mut logger)
                .unwrap(),
            GateOutcome::ReadinessFailedRolledBack(_)
        ));
        assert_eq!(fs::read_link(&current).unwrap(), rel_v2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_spec_parser_fail_closed_and_e2e_prepare_fix() {
        let dir = unique_tmp_dir("spec-e2e");
        let (v1, _patch) = init_sample_repo(&dir);
        let contract = dir.join("0001_timeout_test.sh");
        fs::write(&contract, "#!/bin/sh\nexit 0\n").unwrap();
        let c_hash = sha256_file(&contract).unwrap();

        let bad_spec = dir.join("bad.spec");
        fs::write(
            &bad_spec,
            "id = \"x\"\npatch_file = \"0001-timeout.patch\"\nunknown_key = \"1\"\n",
        )
        .unwrap();
        assert!(ParsedPatchSpec::load(&bad_spec).is_err());

        let spec_path = dir.join("0001.spec");
        fs::write(
            &spec_path,
            format!(
                "id = \"0001-timeout\"\n\
                 patch_file = \"0001-timeout.patch\"\n\
                 why = \"Extend timeout to 30s\"\n\
                 invariant = \"DEFAULT_TIMEOUT_MS == 30000\"\n\
                 watch = \"client.rs:DEFAULT_TIMEOUT_MS\"\n\
                 contract_test = \"0001_timeout_test.sh:{}\"\n\
                 retire_when = \"Upstream adds config override\"\n",
                c_hash
            ),
        )
        .unwrap();
        let spec = ParsedPatchSpec::load(&spec_path).unwrap();
        let mut logger = Logger::new(None).unwrap();

        fs::write(dir.join("NOTES.md"), "release notes\n").unwrap();
        run_git(&dir, &["add", "NOTES.md"]);
        run_git(&dir, &["commit", "-q", "-m", "v2 unrelated"]);
        let v2 = run_git(&dir, &["rev-parse", "HEAD"]);
        assert_eq!(
            run_spec_check(&dir, &v1, &v2, &spec, None, None, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        fs::write(
            dir.join("client.rs"),
            "pub const DEFAULT_TIMEOUT_MS: u64 = 12000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
        )
        .unwrap();
        run_git(
            &dir,
            &["commit", "-aq", "-m", "v3 upstream changed timeout"],
        );
        let v3 = run_git(&dir, &["rev-parse", "HEAD"]);

        let diag = dir.join("out/diag.md");
        let outcome =
            run_spec_check(&dir, &v1, &v3, &spec, None, Some(&diag), &mut logger).unwrap();
        assert!(matches!(outcome, GateOutcome::Conflict(_)));

        let bundle = fs::read_to_string(&diag).unwrap();
        assert!(bundle.contains("0001-timeout"));
        assert!(bundle.contains("Extend timeout to 30s"));
        assert!(bundle.contains("Do NOT modify protected files"));
        assert!(bundle.contains("v3 upstream changed timeout"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_npm_dir_manifest_apply_idempotent_and_fail_closed() {
        let dir = unique_tmp_dir("npm-dir");
        let pkg_dir = dir.join("pkg");
        let ps_dir = dir.join("patchset");
        fs::create_dir_all(pkg_dir.join("lib")).unwrap();
        fs::create_dir_all(ps_dir.join("patches")).unwrap();
        fs::create_dir_all(ps_dir.join("specs")).unwrap();
        fs::create_dir_all(ps_dir.join("tests")).unwrap();

        fs::write(pkg_dir.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
        let pkg_sha = sha256_file(&pkg_dir.join("package.json")).unwrap();
        fs::write(
            pkg_dir.join("lib/index.js"),
            "const cookie = 'HttpOnly; SameSite=Strict';\n",
        )
        .unwrap();
        fs::write(
            ps_dir.join("patches/0001-lax.patch"),
            "--- a/lib/index.js\n+++ b/lib/index.js\n@@ -1 +1 @@\n-const cookie = 'HttpOnly; SameSite=Strict';\n+const cookie = 'HttpOnly; SameSite=Lax';\n",
        )
        .unwrap();

        let test_script = ps_dir.join("tests/check.sh");
        fs::write(
            &test_script,
            "#!/bin/sh\ngrep -q 'SameSite=Lax' \"$1/lib/index.js\"\n",
        )
        .unwrap();
        let test_sha = sha256_file(&test_script).unwrap();

        fs::write(
            ps_dir.join("specs/0001-lax.spec"),
            format!(
                "id = \"0001-lax\"\npatch_file = \"../patches/0001-lax.patch\"\nwhy = \"Use SameSite=Lax\"\ncontract_test = \"../tests/check.sh:{}\"\n",
                test_sha
            ),
        )
        .unwrap();

        let mf_path = ps_dir.join("manifest.toml");
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\nverify_signature = false\ntarget_dir = \"{}\"\ntarget_dir_fallback = \"{}\"\nspec_file = \"specs/0001-lax.spec\"\ntest_runner = \"sh\"\napply_patch = true\npinned_sha256 = \"{}\"\n",
                dir.join("missing-primary").display(),
                pkg_dir.display(),
                pkg_sha
            ),
        )
        .unwrap();

        let mf = Manifest::load(&mf_path).unwrap();
        let mut logger = Logger::new(None).unwrap();

        // 1. Fresh apply via fallback dir + contract test PASS
        assert_eq!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::Pass
        );
        assert!(fs::read_to_string(pkg_dir.join("lib/index.js"))
            .unwrap()
            .contains("SameSite=Lax"));

        // 2. Idempotent second run (patch already present) + contract test PASS
        assert_eq!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        // 3. Tampered contract test -> ProtectedFileModified (fail-closed)
        fs::write(&test_script, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(matches!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::ProtectedFileModified(_)
        ));

        // Restore valid contract test and simulate upstream conflict
        fs::write(
            &test_script,
            "#!/bin/sh\ngrep -q 'SameSite=Lax' \"$1/lib/index.js\"\n",
        )
        .unwrap();
        fs::write(
            pkg_dir.join("lib/index.js"),
            "const cookie = 'rewritten';\n",
        )
        .unwrap();
        assert!(matches!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::Conflict(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_npm_dir_manifest_build_cmd_runs_on_fresh_apply() {
        let dir = unique_tmp_dir("npm-build");
        let pkg_dir = dir.join("pkg");
        let ps_dir = dir.join("patchset");
        fs::create_dir_all(pkg_dir.join("src")).unwrap();
        fs::create_dir_all(pkg_dir.join("lib")).unwrap();
        fs::create_dir_all(ps_dir.join("patches")).unwrap();
        fs::create_dir_all(ps_dir.join("specs")).unwrap();
        fs::create_dir_all(ps_dir.join("tests")).unwrap();

        fs::write(pkg_dir.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
        let pkg_sha = sha256_file(&pkg_dir.join("package.json")).unwrap();
        fs::write(pkg_dir.join("src/index.ts"), "export const v = 1;\n").unwrap();
        fs::write(pkg_dir.join("lib/client.js"), "exports.v = 1;\n").unwrap();
        fs::write(
            ps_dir.join("patches/0001-v2.patch"),
            "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1 +1 @@\n-export const v = 1;\n+export const v = 2;\n",
        )
        .unwrap();

        let test_script = ps_dir.join("tests/check.sh");
        fs::write(
            &test_script,
            "#!/bin/sh\ngrep -q 'exports.v = 2' \"$1/lib/client.js\"\n",
        )
        .unwrap();
        let test_sha = sha256_file(&test_script).unwrap();

        fs::write(
            ps_dir.join("specs/0001-v2.spec"),
            format!(
                "id = \"0001-v2\"\npatch_file = \"../patches/0001-v2.patch\"\nwhy = \"Bump v to 2\"\ncontract_test = \"../tests/check.sh:{}\"\n",
                test_sha
            ),
        )
        .unwrap();

        let mf_path = ps_dir.join("manifest.toml");
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001-v2.spec\"\nbuild_cmd = \"sh -c cp\\ src/index.ts\\ lib/client.js\"\ntest_runner = \"sh\"\napply_patch = true\n",
                pkg_dir.display()
            ),
        )
        .unwrap();

        // Use a valid whitespace-separated build_cmd without escaped spaces
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001-v2.spec\"\nbuild_cmd = \"sh -c echo\\ exports.v=2>lib/client.js\"\ntest_runner = \"sh\"\napply_patch = true\n",
                pkg_dir.display()
            ),
        )
        .unwrap();

        // Actually write a tiny build script in ps_dir to avoid shell quoting issues
        let build_sh = ps_dir.join("build.sh");
        fs::write(
            &build_sh,
            "#!/bin/sh\necho 'exports.v = 2;' > lib/client.js\n",
        )
        .unwrap();
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001-v2.spec\"\nbuild_cmd = \"sh {}\"\ntest_runner = \"sh\"\napply_patch = true\npinned_sha256 = \"{}\"\n",
                pkg_dir.display(),
                build_sh.display(),
                pkg_sha
            ),
        )
        .unwrap();

        let mf = Manifest::load(&mf_path).unwrap();
        let mut logger = Logger::new(None).unwrap();
        assert_eq!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate3_uppercase_sha256_accepted() {
        let dir = unique_tmp_dir("gate3-upper");
        let f = dir.join("file.txt");
        fs::write(&f, "hello").unwrap();
        let upper = sha256_file(&f).unwrap().to_ascii_uppercase();
        let mut logger = Logger::new(None).unwrap();
        let specs = vec![ProtectedFileSpec {
            path: f,
            sha256: upper,
        }];
        assert_eq!(
            gate3_verify_protected_hashes(&specs, &mut logger).unwrap(),
            GateOutcome::Pass
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate4_initial_promote_readiness_failure_removes_symlink() {
        let dir = unique_tmp_dir("gate4-init-rb");
        let rel_bad = dir.join("releases/v1-bad");
        fs::create_dir_all(&rel_bad).unwrap();
        let current = dir.join("current");
        let lock = dir.join(".promote.lock");
        let mut logger = Logger::new(None).unwrap();

        assert!(matches!(
            gate4_atomic_promote(&current, &rel_bad, &lock, Some(("false", &[])), &mut logger)
                .unwrap(),
            GateOutcome::ReadinessFailedRolledBack(_)
        ));
        assert!(fs::symlink_metadata(&current).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_npm_dir_protected_file_hashed_but_not_executed_as_contract_test() {
        let dir = unique_tmp_dir("npm-protected-non-test");
        let pkg_dir = dir.join("pkg");
        let ps_dir = dir.join("patchset");
        fs::create_dir_all(pkg_dir.join("lib")).unwrap();
        fs::create_dir_all(ps_dir.join("patches")).unwrap();
        fs::create_dir_all(ps_dir.join("specs")).unwrap();
        fs::create_dir_all(ps_dir.join("tests")).unwrap();

        fs::write(pkg_dir.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
        fs::write(pkg_dir.join("lib/index.js"), "const x = 1;\n").unwrap();
        fs::write(
            ps_dir.join("patches/0001.patch"),
            "--- a/lib/index.js\n+++ b/lib/index.js\n@@ -1 +1 @@\n-const x = 1;\n+const x = 2;\n",
        )
        .unwrap();

        let test_script = ps_dir.join("tests/check.sh");
        fs::write(
            &test_script,
            "#!/bin/sh\ngrep -q 'x = 2' \"$1/lib/index.js\"\n",
        )
        .unwrap();
        let test_sha = sha256_file(&test_script).unwrap();

        let protected_data = ps_dir.join("tests/fixture.json");
        fs::write(&protected_data, "{\"not_a_shell_script\": true}\n").unwrap();
        let data_sha = sha256_file(&protected_data).unwrap();

        fs::write(
            ps_dir.join("specs/0001.spec"),
            format!(
                "id = \"0001\"\npatch_file = \"../patches/0001.patch\"\nwhy = \"test\"\ncontract_test = \"../tests/check.sh:{}\"\nprotected_file = \"../tests/fixture.json:{}\"\n",
                test_sha, data_sha
            ),
        )
        .unwrap();

        let pkg_sha = sha256_file(&pkg_dir.join("package.json")).unwrap();
        let mf_path = ps_dir.join("manifest.toml");
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\npinned_sha256 = \"{}\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001.spec\"\ntest_runner = \"sh\"\napply_patch = true\n",
                pkg_sha,
                pkg_dir.display()
            ),
        )
        .unwrap();

        let mf = Manifest::load(&mf_path).unwrap();
        let mut logger = Logger::new(None).unwrap();
        assert_eq!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        // Tampering with protected_file must still be caught fail-closed
        fs::write(&protected_data, "{\"tampered\": true}\n").unwrap();
        assert!(matches!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::ProtectedFileModified(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_duplicate_keys_and_ref_injection_fail_closed() {
        let dir = unique_tmp_dir("fail-closed-hardening");
        let (v1, _patch) = init_sample_repo(&dir);
        let mut logger = Logger::new(None).unwrap();

        // Duplicate verify_signature in manifest.toml must be rejected fail-closed
        let dup_mf = dir.join("dup.toml");
        fs::write(
            &dup_mf,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"{}\"\nverify_signature = true\nverify_signature = false\n",
                v1
            ),
        )
        .unwrap();
        assert!(Manifest::load(&dup_mf).is_err());

        // Duplicate patch_file in spec must be rejected fail-closed
        let dup_spec = dir.join("dup.spec");
        fs::write(
            &dup_spec,
            "id = \"0001\"\npatch_file = \"0001-timeout.patch\"\npatch_file = \"0001-timeout.patch\"\n",
        )
        .unwrap();
        assert!(ParsedPatchSpec::load(&dup_spec).is_err());

        // Option-like git refs must be rejected in Gate 2 and prepare_fix_bundle
        let watched = vec![WatchedFile {
            file: "client.rs".to_string(),
            symbols: vec!["DEFAULT_TIMEOUT_MS".to_string()],
        }];
        assert!(
            gate2_watched_symbols(&dir, "--output=/tmp/pwn", &v1, &watched, &mut logger).is_err()
        );
        assert!(gate2_watched_symbols(&dir, &v1, "--stat", &watched, &mut logger).is_err());

        // Symlink inside patchset tree pointing outside must be rejected
        let ps_dir = dir.join("ps");
        fs::create_dir_all(ps_dir.join("specs")).unwrap();
        fs::create_dir_all(ps_dir.join("patches")).unwrap();
        let outside = dir.join("outside.patch");
        fs::write(&outside, "secret").unwrap();
        unix_fs::symlink(&outside, ps_dir.join("patches/escape.patch")).unwrap();
        let sym_spec = ps_dir.join("specs/0001.spec");
        fs::write(
            &sym_spec,
            "id = \"0001\"\npatch_file = \"../patches/escape.patch\"\n",
        )
        .unwrap();
        assert!(ParsedPatchSpec::load(&sym_spec).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_npm_dir_build_cmd_failure_rolls_back_patch_for_clean_retry() {
        let dir = unique_tmp_dir("npm-build-rollback");
        let pkg_dir = dir.join("pkg");
        let ps_dir = dir.join("patchset");
        fs::create_dir_all(pkg_dir.join("src")).unwrap();
        fs::create_dir_all(pkg_dir.join("lib")).unwrap();
        fs::create_dir_all(ps_dir.join("patches")).unwrap();
        fs::create_dir_all(ps_dir.join("specs")).unwrap();
        fs::create_dir_all(ps_dir.join("tests")).unwrap();

        fs::write(pkg_dir.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
        let pkg_sha = sha256_file(&pkg_dir.join("package.json")).unwrap();
        fs::write(pkg_dir.join("src/index.ts"), "export const v = 1;\n").unwrap();
        fs::write(pkg_dir.join("lib/client.js"), "exports.v = 1;\n").unwrap();
        fs::write(
            ps_dir.join("patches/0001-v2.patch"),
            "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1 +1 @@\n-export const v = 1;\n+export const v = 2;\n",
        )
        .unwrap();

        let test_script = ps_dir.join("tests/check.sh");
        fs::write(
            &test_script,
            "#!/bin/sh\ngrep -q 'exports.v = 2' \"$1/lib/client.js\"\n",
        )
        .unwrap();
        let test_sha = sha256_file(&test_script).unwrap();

        fs::write(
            ps_dir.join("specs/0001-v2.spec"),
            format!(
                "id = \"0001-v2\"\npatch_file = \"../patches/0001-v2.patch\"\nwhy = \"Bump v\"\ncontract_test = \"../tests/check.sh:{}\"\n",
                test_sha
            ),
        )
        .unwrap();

        // Build script fails on first run unless marker exists
        let marker = dir.join("allow-build");
        let build_sh = ps_dir.join("build.sh");
        fs::write(
            &build_sh,
            format!(
                "#!/bin/sh\n[ -f \"{}\" ] || exit 1\necho 'exports.v = 2;' > lib/client.js\n",
                marker.display()
            ),
        )
        .unwrap();

        let mf_path = ps_dir.join("manifest.toml");
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\npinned_sha256 = \"{}\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001-v2.spec\"\nbuild_cmd = \"sh {}\"\ntest_runner = \"sh\"\napply_patch = true\n",
                pkg_sha,
                pkg_dir.display(),
                build_sh.display()
            ),
        )
        .unwrap();

        let mf = Manifest::load(&mf_path).unwrap();
        let mut logger = Logger::new(None).unwrap();

        // 1. Build fails -> patch must be rolled back so src/index.ts stays at v = 1
        assert!(matches!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::CommandFailed(_)
        ));
        assert!(fs::read_to_string(pkg_dir.join("src/index.ts"))
            .unwrap()
            .contains("v = 1"));

        // 2. Fix transient build issue -> retry re-applies patch, runs build_cmd, and passes!
        fs::write(&marker, "ok").unwrap();
        assert_eq!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::Pass
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate0_rejects_verify_signature_for_non_git_upstreams() {
        let dir = unique_tmp_dir("gate0-non-git-sig");
        let tar = dir.join("upstream.tar.gz");
        fs::write(&tar, b"payload").unwrap();
        let tar_sha = sha256_file(&tar).unwrap();

        let tar_mf = dir.join("tar.toml");
        fs::write(
            &tar_mf,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo-tar\"\nkind = \"tarball\"\npinned_sha256 = \"{}\"\nverify_signature = true\n",
                tar_sha
            ),
        )
        .unwrap();
        assert!(Manifest::load(&tar_mf).is_err());

        // Programmatically constructed non-git manifest with verify_signature = true must also fail closed.
        let mut logger = Logger::new(None).unwrap();
        let mf = Manifest {
            schema_version: 1,
            upstream_name: "demo-tar".to_string(),
            upstream_kind: manifest::UpstreamKind::Tarball,
            pinned_commit: None,
            pinned_sha256: Some(tar_sha),
            verify_signature: true,
            target_dir: None,
            target_dir_fallbacks: Vec::new(),
            spec_file: None,
            test_runner: None,
            apply_patch: true,
            build_cmd: None,
        };
        assert!(matches!(
            gate0_verify_upstream(&mf, &tar, &mut logger).unwrap(),
            GateOutcome::UpstreamSignatureInvalid(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_npm_dir_contract_test_failure_rolls_back_patch() {
        let dir = unique_tmp_dir("npm-contract-rollback");
        let pkg_dir = dir.join("pkg");
        let ps_dir = dir.join("patchset");
        fs::create_dir_all(pkg_dir.join("lib")).unwrap();
        fs::create_dir_all(ps_dir.join("patches")).unwrap();
        fs::create_dir_all(ps_dir.join("specs")).unwrap();
        fs::create_dir_all(ps_dir.join("tests")).unwrap();

        fs::write(pkg_dir.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
        let pkg_sha = sha256_file(&pkg_dir.join("package.json")).unwrap();
        fs::write(pkg_dir.join("lib/index.js"), "const v = 1;\n").unwrap();
        fs::write(
            ps_dir.join("patches/0001.patch"),
            "--- a/lib/index.js\n+++ b/lib/index.js\n@@ -1 +1 @@\n-const v = 1;\n+const v = 2;\n",
        )
        .unwrap();

        let test_script = ps_dir.join("tests/fail.sh");
        fs::write(
            &test_script,
            "#!/bin/sh\necho 'contract failed' >&2\nexit 1\n",
        )
        .unwrap();
        let test_sha = sha256_file(&test_script).unwrap();

        fs::write(
            ps_dir.join("specs/0001.spec"),
            format!(
                "id = \"0001\"\npatch_file = \"../patches/0001.patch\"\nwhy = \"test\"\ncontract_test = \"../tests/fail.sh:{}\"\n",
                test_sha
            ),
        )
        .unwrap();

        let mf_path = ps_dir.join("manifest.toml");
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\npinned_sha256 = \"{}\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001.spec\"\ntest_runner = \"sh\"\napply_patch = true\n",
                pkg_sha,
                pkg_dir.display()
            ),
        )
        .unwrap();

        let mf = Manifest::load(&mf_path).unwrap();
        let mut logger = Logger::new(None).unwrap();

        assert!(matches!(
            run_npm_dir_manifest_check(&mf, &mut logger).unwrap(),
            GateOutcome::CommandFailed(_)
        ));
        // Newly applied patch must be rolled back on contract test failure.
        assert_eq!(
            fs::read_to_string(pkg_dir.join("lib/index.js")).unwrap(),
            "const v = 1;\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_gate4_rejects_non_symlink_current_and_captures_stdout_reason() {
        let dir = unique_tmp_dir("gate4-hardening");
        let rel_v1 = dir.join("releases/v1");
        fs::create_dir_all(&rel_v1).unwrap();
        let current = dir.join("current");
        let lock = dir.join(".promote.lock");
        let mut logger = Logger::new(None).unwrap();

        // Non-symlink regular file at current_link must be rejected fail-closed.
        fs::write(&current, "not a symlink").unwrap();
        assert!(gate4_atomic_promote(&current, &rel_v1, &lock, None, &mut logger).is_err());
        assert_eq!(fs::read_to_string(&current).unwrap(), "not a symlink");
        fs::remove_file(&current).unwrap();

        // Readiness failure that prints only to stdout must still populate reason.
        let outcome = gate4_atomic_promote(
            &current,
            &rel_v1,
            &lock,
            Some(("sh", &["-c", "echo unhealthy-stdout; exit 1"])),
            &mut logger,
        )
        .unwrap();
        match outcome {
            GateOutcome::ReadinessFailedRolledBack(reason) => {
                assert!(
                    reason.contains("unhealthy-stdout"),
                    "expected stdout reason, got: {reason}"
                );
            }
            other => panic!("expected ReadinessFailedRolledBack, got {:?}", other),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_validate_git_ref_rejects_range_and_whitespace() {
        assert!(validate_git_ref("HEAD..HEAD~1", "old_ref").is_err());
        assert!(validate_git_ref("main branch", "new_ref").is_err());
        assert!(validate_git_ref("v1.0.0\n", "new_ref").is_err());
        assert!(validate_git_ref("HEAD~1", "old_ref").is_ok());
    }

    #[test]
    fn test_gate2_deterministic_under_color_and_ext_diff_gitconfig() {
        let dir = unique_tmp_dir("gate2-gitconfig");
        let (v1, _patch) = init_sample_repo(&dir);
        let mut logger = Logger::new(None).unwrap();

        fs::write(
            dir.join("client.rs"),
            "pub const DEFAULT_TIMEOUT_MS: u64 = 9000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
        )
        .unwrap();
        run_git(&dir, &["commit", "-aq", "-m", "change timeout"]);
        let v2 = run_git(&dir, &["rev-parse", "HEAD"]);

        // Poison repo git config with color.diff=always and an external diff driver
        run_git(&dir, &["config", "color.diff", "always"]);
        run_git(&dir, &["config", "diff.external", "true"]);

        let watched = vec![WatchedFile {
            file: "client.rs".to_string(),
            symbols: vec!["DEFAULT_TIMEOUT_MS".to_string()],
        }];
        assert_eq!(
            gate2_watched_symbols(&dir, &v1, &v2, &watched, &mut logger).unwrap(),
            GateOutcome::WatchedSymbolTouched(vec!["client.rs:DEFAULT_TIMEOUT_MS".to_string()])
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_logger_and_diagnostic_bundle_reject_symlinks_and_create_parents() {
        let dir = unique_tmp_dir("symlink-guard");
        let (v1, _patch) = init_sample_repo(&dir);

        // Logger::new creates missing parent directories for regular log paths
        let nested_log = dir.join("logs/sub/gate.log");
        let mut logger = Logger::new(Some(&nested_log)).unwrap();
        logger.log("hello");
        drop(logger);
        assert!(fs::read_to_string(&nested_log).unwrap().contains("hello"));

        // Logger::new rejects symlinks fail-closed without clobbering the target
        let victim = dir.join("victim.txt");
        fs::write(&victim, "original").unwrap();
        let sym_log = dir.join("log.link");
        unix_fs::symlink(&victim, &sym_log).unwrap();
        assert!(Logger::new(Some(&sym_log)).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original");

        // prepare_fix_bundle rejects symlinks fail-closed without clobbering the target
        let spec_path = dir.join("0001.spec");
        fs::write(
            &spec_path,
            "id = \"0001\"\npatch_file = \"0001-timeout.patch\"\nwhy = \"test\"\n",
        )
        .unwrap();
        let spec = ParsedPatchSpec::load(&spec_path).unwrap();
        let sym_out = dir.join("diag.link");
        unix_fs::symlink(&victim, &sym_out).unwrap();
        assert!(prepare_fix_bundle(&dir, &v1, &v1, &spec, "Conflict", &sym_out).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_npm_dir_rollback_failure_fails_closed() {
        let dir = unique_tmp_dir("npm-rb-fail");
        let pkg_dir = dir.join("pkg");
        let ps_dir = dir.join("patchset");
        fs::create_dir_all(pkg_dir.join("src")).unwrap();
        fs::create_dir_all(ps_dir.join("patches")).unwrap();
        fs::create_dir_all(ps_dir.join("specs")).unwrap();
        fs::create_dir_all(ps_dir.join("tests")).unwrap();

        fs::write(pkg_dir.join("package.json"), "{\"name\":\"demo\"}\n").unwrap();
        let pkg_sha = sha256_file(&pkg_dir.join("package.json")).unwrap();
        fs::write(pkg_dir.join("src/index.ts"), "export const v = 1;\n").unwrap();
        fs::write(
            ps_dir.join("patches/0001.patch"),
            "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1 +1 @@\n-export const v = 1;\n+export const v = 2;\n",
        )
        .unwrap();

        let test_script = ps_dir.join("tests/check.sh");
        fs::write(&test_script, "#!/bin/sh\nexit 0\n").unwrap();
        let test_sha = sha256_file(&test_script).unwrap();
        fs::write(
            ps_dir.join("specs/0001.spec"),
            format!(
                "id = \"0001\"\npatch_file = \"../patches/0001.patch\"\nwhy = \"test\"\ncontract_test = \"../tests/check.sh:{}\"\n",
                test_sha
            ),
        )
        .unwrap();

        // Build script corrupts the patched file before failing, making git apply --reverse fail
        let build_sh = ps_dir.join("build.sh");
        fs::write(
            &build_sh,
            "#!/bin/sh\necho 'export const v = 999;' > src/index.ts\nexit 1\n",
        )
        .unwrap();

        let mf_path = ps_dir.join("manifest.toml");
        fs::write(
            &mf_path,
            format!(
                "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\npinned_sha256 = \"{}\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001.spec\"\nbuild_cmd = \"sh {}\"\ntest_runner = \"sh\"\napply_patch = true\n",
                pkg_sha,
                pkg_dir.display(),
                build_sh.display()
            ),
        )
        .unwrap();

        let mf = Manifest::load(&mf_path).unwrap();
        let log_file = dir.join("gate.log");
        let mut logger = Logger::new(Some(&log_file)).unwrap();
        let err = run_npm_dir_manifest_check(&mf, &mut logger).unwrap_err();
        assert!(
            err.contains("rollback failed"),
            "expected fail-closed rollback error, got: {err}"
        );
        drop(logger);
        let log_text = fs::read_to_string(&log_file).unwrap();
        assert!(log_text.contains("gate1: ROLLBACK_FAILED"));

        let _ = fs::remove_dir_all(&dir);
    }
}
