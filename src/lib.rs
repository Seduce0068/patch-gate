#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod manifest;
pub mod spec;

use manifest::{gate0_verify_upstream, Manifest};
use spec::{prepare_fix_bundle, ParsedPatchSpec};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{self as unix_fs, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[cfg(unix)]
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
const PROCESS_GROUP_TERM_GRACE: Duration = Duration::from_millis(200);
#[cfg(unix)]
const PROCESS_GROUP_KILL_REAP_GRACE: Duration = Duration::from_millis(500);
const PIPE_DRAIN_MIN_GRACE: Duration = Duration::from_millis(100);
const PIPE_DRAIN_AFTER_KILL_GRACE: Duration = Duration::from_millis(500);

/// Default timeout for Gate 1 build and post-rollback rebuild command execution.
pub const DEFAULT_GATE1_BUILD_TIMEOUT: Duration = Duration::from_secs(300);

/// Default timeout for Gate 3 command execution (build / contract tests).
pub const DEFAULT_GATE3_COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

/// Default timeout for Gate 4 readiness check execution.
pub const DEFAULT_GATE4_READINESS_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Reject output paths that are unsafe to write: symlink target, directory, or
/// any symlinked ancestor in the parent chain (fail-closed).
pub fn validate_output_path_no_symlink(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(format!(
            "invalid {label} path {} (must be a file path)",
            path.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write {label} to symlink {} (fail-closed)",
                path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "refusing to write {label} to directory {} (fail-closed)",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent() {
        for anc in parent.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            match fs::symlink_metadata(anc) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing to traverse symlink parent directory {} for {label} {} (fail-closed)",
                            anc.display(),
                            path.display()
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "failed to inspect parent directory {} for {label} {}: {} (fail-closed)",
                        anc.display(),
                        path.display(),
                        e
                    ));
                }
            }
        }
    }
    Ok(())
}

pub struct Logger {
    file: Option<fs::File>,
}

impl Logger {
    pub fn new(path: Option<&Path>) -> Result<Self, String> {
        let file = match path {
            Some(p) => {
                validate_output_path_no_symlink(p, "log file")?;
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

#[cfg(unix)]
struct LockGuard {
    file: fs::File,
}

#[cfg(unix)]
impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

enum CommandRunResult {
    Exited(std::process::Output),
    TimedOut,
}

struct PipeReader {
    rx: mpsc::Receiver<Vec<u8>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PipeReader {
    fn spawn<R: std::io::Read + Send + 'static>(pipe: Option<R>) -> Self {
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut reader) = pipe {
                let _ = reader.read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        Self {
            rx,
            handle: Some(handle),
        }
    }

    fn collect_until(&mut self, deadline: Instant) -> Option<Vec<u8>> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.rx.recv_timeout(remaining) {
            Ok(buf) => {
                if let Some(handle) = self.handle.take() {
                    let _ = handle.join();
                }
                Some(buf)
            }
            Err(_) => None,
        }
    }
}

#[cfg(unix)]
fn signal_process_group(pgid: u32, signal: &str) -> Option<bool> {
    if pgid == 0 {
        return None;
    }
    let target = format!("-{pgid}");
    for bin in ["kill", "/bin/kill", "/usr/bin/kill"] {
        match Command::new(bin)
            .args(["-s", signal, "--", &target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => return Some(status.success()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

#[cfg(unix)]
fn process_group_alive(pgid: u32) -> bool {
    matches!(signal_process_group(pgid, "0"), Some(true))
}

#[cfg(unix)]
fn terminate_child_and_group(child: &mut std::process::Child, already_reaped: bool) {
    let pgid = child.id();
    let mut reaped = already_reaped;
    let poll_interval = Duration::from_millis(10);

    let _ = signal_process_group(pgid, "TERM");

    let term_deadline = Instant::now() + PROCESS_GROUP_TERM_GRACE;
    loop {
        if !reaped && matches!(child.try_wait(), Ok(Some(_))) {
            reaped = true;
        }
        if reaped && !process_group_alive(pgid) {
            return;
        }
        let now = Instant::now();
        if now >= term_deadline {
            break;
        }
        std::thread::sleep(poll_interval.min(term_deadline.saturating_duration_since(now)));
    }

    let _ = signal_process_group(pgid, "KILL");
    if !reaped {
        let _ = child.kill();
        let _ = child.wait();
    }

    let kill_deadline = Instant::now() + PROCESS_GROUP_KILL_REAP_GRACE;
    while process_group_alive(pgid) {
        let now = Instant::now();
        if now >= kill_deadline {
            break;
        }
        std::thread::sleep(poll_interval.min(kill_deadline.saturating_duration_since(now)));
    }
}

#[cfg(not(unix))]
fn terminate_child_and_group(child: &mut std::process::Child, already_reaped: bool) {
    if !already_reaped {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<CommandRunResult, std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdout_reader = PipeReader::spawn(child.stdout.take());
    let mut stderr_reader = PipeReader::spawn(child.stderr.take());

    let start = Instant::now();
    let poll_interval = Duration::from_millis(10);

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let remaining = timeout.saturating_sub(start.elapsed());
                let drain_deadline = Instant::now() + remaining.max(PIPE_DRAIN_MIN_GRACE);
                let stdout = stdout_reader.collect_until(drain_deadline);
                let stderr = stderr_reader.collect_until(drain_deadline);
                match (stdout, stderr) {
                    (Some(stdout), Some(stderr)) => {
                        return Ok(CommandRunResult::Exited(std::process::Output {
                            status,
                            stdout,
                            stderr,
                        }));
                    }
                    (stdout_opt, stderr_opt) => {
                        terminate_child_and_group(&mut child, true);
                        let cleanup_deadline = Instant::now() + PIPE_DRAIN_AFTER_KILL_GRACE;
                        if stdout_opt.is_none() {
                            let _ = stdout_reader.collect_until(cleanup_deadline);
                        }
                        if stderr_opt.is_none() {
                            let _ = stderr_reader.collect_until(cleanup_deadline);
                        }
                        return Ok(CommandRunResult::TimedOut);
                    }
                }
            }
            Ok(None) => {
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    terminate_child_and_group(&mut child, false);
                    let cleanup_deadline = Instant::now() + PIPE_DRAIN_AFTER_KILL_GRACE;
                    let _ = stdout_reader.collect_until(cleanup_deadline);
                    let _ = stderr_reader.collect_until(cleanup_deadline);
                    return Ok(CommandRunResult::TimedOut);
                }
                let remaining = timeout.saturating_sub(elapsed);
                std::thread::sleep(poll_interval.min(remaining));
            }
            Err(e) => {
                terminate_child_and_group(&mut child, false);
                let cleanup_deadline = Instant::now() + PIPE_DRAIN_AFTER_KILL_GRACE;
                let _ = stdout_reader.collect_until(cleanup_deadline);
                let _ = stderr_reader.collect_until(cleanup_deadline);
                return Err(e);
            }
        }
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

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path;
    };
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{}", unc));
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

pub(crate) fn canonicalize_for_external_tool(path: &Path) -> std::io::Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    #[cfg(windows)]
    {
        Ok(strip_windows_verbatim_prefix(canon))
    }
    #[cfg(not(windows))]
    {
        Ok(canon)
    }
}

fn git_with_fsmonitor_disabled(current_dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(current_dir)
        .args(["-c", "core.fsmonitor=false"]);
    cmd
}

fn git_apply_cmd(current_dir: &Path, disable_autocrlf: bool) -> Command {
    let mut cmd = git_with_fsmonitor_disabled(current_dir);
    if disable_autocrlf {
        cmd.args(["-c", "core.autocrlf=false"]);
    }
    cmd
}

/// Gate 1: Strict patch check using `git apply --check` default context matching
/// (no `--3way`, `--ignore-space-change`, or `-C<n>` relaxation).
pub fn gate1_strict_apply(
    worktree: &Path,
    patch_file: &Path,
    apply_on_pass: bool,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    gate1_strict_apply_inner(worktree, patch_file, apply_on_pass, false, logger)
}

fn gate1_strict_apply_inner(
    worktree: &Path,
    patch_file: &Path,
    apply_on_pass: bool,
    disable_autocrlf: bool,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    let abs_patch = canonicalize_for_external_tool(patch_file)
        .map_err(|e| format!("patch not found {}: {}", patch_file.display(), e))?;

    let check = git_apply_cmd(worktree, disable_autocrlf)
        .args(["apply", "--check", "--verbose"])
        .arg(&abs_patch)
        .output()
        .map_err(|e| format!("failed to execute git apply --check: {}", e))?;

    if check.status.success() {
        logger.log(&format!("gate1: PASS strict check {}", abs_patch.display()));
        if apply_on_pass {
            let apply = git_apply_cmd(worktree, disable_autocrlf)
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
    let reverse = git_apply_cmd(worktree, disable_autocrlf)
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
        // INVARIANT: `git diff` exits 0 when the pathspec matches nothing, so a
        // watched path missing from both ends of the range must fail closed.
        let mut missing = Vec::new();
        for git_ref in [old_ref, new_ref] {
            let output = git_with_fsmonitor_disabled(repo)
                .args(["cat-file", "-e", &format!("{}:{}", git_ref, wf.file)])
                .output()
                .map_err(|e| format!("failed to execute git cat-file: {}", e))?;
            if !output.status.success() {
                missing.push(format!(
                    "{}: {}",
                    git_ref,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        }
        if missing.len() == 2 {
            return Err(format!(
                "watched file {} does not exist in {} or {}: {}",
                wf.file,
                old_ref,
                new_ref,
                missing.join("; ")
            ));
        }

        let output = git_with_fsmonitor_disabled(repo)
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
        let mut in_hunk = false;
        for line in diff_text.lines() {
            if line.starts_with("diff --git") {
                in_hunk = false;
                continue;
            }
            if line.starts_with("@@") {
                in_hunk = true;
            } else if !in_hunk && (line.starts_with("+++") || line.starts_with("---")) {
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

/// Gate 3b: Run a build, contract test, or regression command inside sandbox/worktree
/// with [`DEFAULT_GATE3_COMMAND_TIMEOUT`].
pub fn gate3_run_command(
    worktree: &Path,
    program: &str,
    args: &[&str],
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    gate3_run_command_with_timeout(
        worktree,
        program,
        args,
        DEFAULT_GATE3_COMMAND_TIMEOUT,
        logger,
    )
}

/// Gate 3b: Run a build, contract test, or regression command inside sandbox/worktree
/// with an explicit timeout. Exceeding the timeout kills and reaps the child process
/// and returns [`GateOutcome::CommandFailed`].
pub fn gate3_run_command_with_timeout(
    worktree: &Path,
    program: &str,
    args: &[&str],
    timeout: Duration,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    let mut cmd = Command::new(program);
    cmd.current_dir(worktree).args(args);
    match run_command_with_timeout(&mut cmd, timeout)
        .map_err(|e| format!("failed to run {}: {}", program, e))?
    {
        CommandRunResult::Exited(output) => {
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
        CommandRunResult::TimedOut => {
            let detail = format!(
                "command `{}` timed out after {}ms",
                program,
                timeout.as_millis()
            );
            logger.log(&format!("gate3: COMMAND_TIMED_OUT {}", detail));
            Ok(GateOutcome::CommandFailed(detail))
        }
    }
}

/// Gate 4: Exclusive OS file lock (`flock`) + same-filesystem check (`st_dev`) + atomic symlink
/// swap (`rename(2)`), rolling back on readiness check failure or timeout
/// ([`DEFAULT_GATE4_READINESS_TIMEOUT`]).
pub fn gate4_atomic_promote(
    current_link: &Path,
    new_target: &Path,
    lock_file: &Path,
    readiness: Option<(&str, &[&str])>,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    gate4_atomic_promote_with_timeout(
        current_link,
        new_target,
        lock_file,
        readiness,
        DEFAULT_GATE4_READINESS_TIMEOUT,
        logger,
    )
}

/// Gate 4: Exclusive OS file lock (`flock`) + same-filesystem check (`st_dev`) + atomic symlink
/// swap (`rename(2)`), rolling back on readiness check failure or timeout.
/// On non-Unix platforms this fails closed with an explicit unsupported-platform error.
#[cfg(unix)]
pub fn gate4_atomic_promote_with_timeout(
    current_link: &Path,
    new_target: &Path,
    lock_file: &Path,
    readiness: Option<(&str, &[&str])>,
    readiness_timeout: Duration,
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
    if let Ok(meta) = fs::symlink_metadata(lock_file) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to use symlink lock file {} (fail-closed)",
                lock_file.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "refusing to use directory as lock file {} (fail-closed)",
                lock_file.display()
            ));
        }
    }
    let mut lock_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_file)
        .map_err(|e| format!("failed to open lock {}: {}", lock_file.display(), e))?;
    match lock_handle.try_lock() {
        Ok(()) => {
            let _ = lock_handle.set_len(0);
            let _ = writeln!(lock_handle, "pid={}", std::process::id());
        }
        Err(fs::TryLockError::WouldBlock) => {
            let msg = format!(
                "lock file is held by another process: {}",
                lock_file.display()
            );
            logger.log(&format!("gate4: LOCK_BUSY {}", msg));
            return Ok(GateOutcome::LockBusy(msg));
        }
        Err(fs::TryLockError::Error(e)) => {
            return Err(format!("failed to lock {}: {}", lock_file.display(), e));
        }
    }
    // INVARIANT: Keep the lock file on disk instead of unlinking on drop to avoid
    // the classic flock+unlink inode race; the OS releases the flock on close/SIGKILL.
    let _lock = LockGuard { file: lock_handle };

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
        let mut cmd = Command::new(prog);
        cmd.args(args);
        let failure_reason = match run_command_with_timeout(&mut cmd, readiness_timeout) {
            Ok(CommandRunResult::Exited(o)) if o.status.success() => None,
            Ok(CommandRunResult::Exited(o)) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
                Some(if !err.is_empty() { err } else { out })
            }
            Ok(CommandRunResult::TimedOut) => {
                let reason = format!(
                    "readiness command `{}` timed out after {}ms",
                    prog,
                    readiness_timeout.as_millis()
                );
                logger.log(&format!("gate4: READINESS_TIMED_OUT {}", reason));
                Some(reason)
            }
            Err(e) => Some(e.to_string()),
        };
        if let Some(reason) = failure_reason {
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

/// Gate 4 fail-closed stub on non-Unix platforms (atomic symlink promotion requires Unix).
#[cfg(not(unix))]
pub fn gate4_atomic_promote_with_timeout(
    _current_link: &Path,
    _new_target: &Path,
    _lock_file: &Path,
    _readiness: Option<(&str, &[&str])>,
    _readiness_timeout: Duration,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    let msg = "gate4 atomic symlink promotion requires a Unix platform (fail-closed)".to_string();
    logger.log(&format!("gate4: UNSUPPORTED_PLATFORM {msg}"));
    Err(msg)
}

/// Orchestrate Gate 0 (optional manifest pin/sig) -> Gate 3a (protected hashes)
/// -> Gate 1 (strict apply) -> Gate 2 (watched symbols).
/// Returns both the `GateOutcome` and the path of the diagnostic bundle only if
/// this invocation actually generated one.
pub fn run_spec_check_with_diag(
    repo: &Path,
    old_ref: &str,
    new_ref: &str,
    spec: &ParsedPatchSpec,
    manifest_opt: Option<&Manifest>,
    diagnostic_out: Option<&Path>,
    logger: &mut Logger,
) -> Result<(GateOutcome, Option<PathBuf>), String> {
    if let Some(mf) = manifest_opt {
        let g0 = gate0_verify_upstream(mf, repo, logger)?;
        if g0 != GateOutcome::Pass {
            let generated = if let Some(out) = diagnostic_out {
                prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g0), out)?;
                Some(out.to_path_buf())
            } else {
                None
            };
            return Ok((g0, generated));
        }
    }

    let g3 = gate3_verify_protected_hashes(&spec.protected_files, logger)?;
    if g3 != GateOutcome::Pass {
        let generated = if let Some(out) = diagnostic_out {
            prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g3), out)?;
            Some(out.to_path_buf())
        } else {
            None
        };
        return Ok((g3, generated));
    }

    let g1 = gate1_strict_apply(repo, &spec.patch_file, false, logger)?;
    if g1 != GateOutcome::Pass {
        let generated = if let Some(out) = diagnostic_out {
            prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g1), out)?;
            Some(out.to_path_buf())
        } else {
            None
        };
        return Ok((g1, generated));
    }

    let g2 = gate2_watched_symbols(repo, old_ref, new_ref, &spec.watched_files, logger)?;
    if g2 != GateOutcome::Pass {
        let generated = if let Some(out) = diagnostic_out {
            prepare_fix_bundle(repo, old_ref, new_ref, spec, &format!("{:?}", g2), out)?;
            Some(out.to_path_buf())
        } else {
            None
        };
        return Ok((g2, generated));
    }

    Ok((GateOutcome::Pass, None))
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
    run_spec_check_with_diag(
        repo,
        old_ref,
        new_ref,
        spec,
        manifest_opt,
        diagnostic_out,
        logger,
    )
    .map(|(outcome, _)| outcome)
}

/// Orchestrate Gate 0 (npm_dir package presence/pin) -> Gate 3a (protected contract test hashes)
/// -> Gate 1 (strict patch apply / idempotent reverse check + build_cmd) -> Gate 3b (execute contract tests)
/// with [`DEFAULT_GATE1_BUILD_TIMEOUT`] and [`DEFAULT_GATE3_COMMAND_TIMEOUT`].
pub fn run_npm_dir_manifest_check(
    manifest: &Manifest,
    logger: &mut Logger,
) -> Result<GateOutcome, String> {
    run_npm_dir_manifest_check_with_timeout(
        manifest,
        DEFAULT_GATE1_BUILD_TIMEOUT,
        DEFAULT_GATE3_COMMAND_TIMEOUT,
        logger,
    )
}

/// Orchestrate Gate 0 (npm_dir package presence/pin) -> Gate 3a (protected contract test hashes)
/// -> Gate 1 (strict patch apply / idempotent reverse check + build_cmd) -> Gate 3b (execute contract tests)
/// with explicit timeouts for Gate 1 (`build_cmd` and post-rollback rebuild) and Gate 3b (contract tests).
pub fn run_npm_dir_manifest_check_with_timeout(
    manifest: &Manifest,
    build_timeout: Duration,
    contract_timeout: Duration,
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

    let g1 = gate1_strict_apply_inner(
        &target_dir,
        &spec.patch_file,
        manifest.apply_patch,
        true,
        logger,
    )?;
    let newly_applied = match g1 {
        GateOutcome::Pass => true,
        GateOutcome::AlreadyUpStreamedCandidate if manifest.apply_patch => {
            logger.log("gate1: patch already present in npm_dir; verifying contract tests");
            false
        }
        other => return Ok(other),
    };

    let rollback_patch = |logger: &mut Logger, stage: &str, rebuild: bool| -> Result<(), String> {
        let abs_patch = canonicalize_for_external_tool(&spec.patch_file).map_err(|e| {
            let err = format!(
                "failed to canonicalize patch {} for rollback after {stage}: {e}",
                spec.patch_file.display()
            );
            logger.log(&format!("gate1: ROLLBACK_FAILED {err}"));
            err
        })?;
        let mut rev_cmd = git_apply_cmd(&target_dir, true);
        rev_cmd.args(["apply", "--reverse"]).arg(&abs_patch);
        match run_command_with_timeout(&mut rev_cmd, build_timeout) {
            Ok(CommandRunResult::Exited(rev)) if rev.status.success() => {}
            Ok(CommandRunResult::Exited(rev)) => {
                let stderr = String::from_utf8_lossy(&rev.stderr).trim().to_string();
                let err = format!(
                    "git apply --reverse failed after {stage} (exit={:?}): {}",
                    rev.status.code(),
                    stderr
                );
                logger.log(&format!("gate1: ROLLBACK_FAILED {err}"));
                return Err(err);
            }
            Ok(CommandRunResult::TimedOut) => {
                let err = format!(
                    "git apply --reverse timed out after {}ms after {stage}",
                    build_timeout.as_millis()
                );
                logger.log(&format!("gate1: ROLLBACK_TIMED_OUT {err}"));
                return Err(err);
            }
            Err(e) => {
                let err = format!("failed to execute git apply --reverse after {stage}: {e}");
                logger.log(&format!("gate1: ROLLBACK_FAILED {err}"));
                return Err(err);
            }
        }
        logger.log(&format!("gate1: ROLLED_BACK patch after {stage} failure"));
        if rebuild {
            if let Some(ref cmd_parts) = manifest.build_cmd {
                let mut cmd = Command::new(&cmd_parts[0]);
                cmd.args(&cmd_parts[1..]).current_dir(&target_dir);
                match run_command_with_timeout(&mut cmd, build_timeout) {
                    Ok(CommandRunResult::Exited(bo)) if bo.status.success() => {
                        logger.log("gate1: REBUILT target_dir after patch rollback");
                    }
                    Ok(CommandRunResult::Exited(bo)) => {
                        let stderr = String::from_utf8_lossy(&bo.stderr).trim().to_string();
                        let stdout = String::from_utf8_lossy(&bo.stdout).trim().to_string();
                        let detail = if !stderr.is_empty() { stderr } else { stdout };
                        let err = format!(
                            "post-rollback build_cmd `{}` failed (exit={:?}): {}",
                            cmd_parts.join(" "),
                            bo.status.code(),
                            detail
                        );
                        logger.log(&format!("gate1: ROLLBACK_REBUILD_FAILED {err}"));
                        return Err(err);
                    }
                    Ok(CommandRunResult::TimedOut) => {
                        let err = format!(
                            "post-rollback build_cmd `{}` timed out after {}ms",
                            cmd_parts.join(" "),
                            build_timeout.as_millis()
                        );
                        logger.log(&format!("gate1: ROLLBACK_REBUILD_TIMED_OUT {err}"));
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
            let mut cmd = Command::new(&cmd_parts[0]);
            cmd.args(&cmd_parts[1..]).current_dir(&target_dir);
            let run_res = match run_command_with_timeout(&mut cmd, build_timeout) {
                Ok(r) => r,
                Err(e) => {
                    let rb_res = rollback_patch(logger, "build_cmd", false);
                    let base = format!("failed to run build_cmd '{}': {}", cmd_parts[0], e);
                    return match rb_res {
                        Ok(()) => Err(base),
                        Err(rb_err) => Err(format!("{base}; rollback also failed: {rb_err}")),
                    };
                }
            };
            let fail_info = match run_res {
                CommandRunResult::Exited(out) if out.status.success() => None,
                CommandRunResult::Exited(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    let detail = if !stderr.is_empty() { stderr } else { stdout };
                    Some((
                        "gate1: COMMAND_FAILED",
                        format!(
                            "build_cmd `{}` failed (exit={:?}): {}",
                            cmd_parts.join(" "),
                            out.status.code(),
                            detail
                        ),
                    ))
                }
                CommandRunResult::TimedOut => Some((
                    "gate1: COMMAND_TIMED_OUT",
                    format!(
                        "build_cmd `{}` timed out after {}ms",
                        cmd_parts.join(" "),
                        build_timeout.as_millis()
                    ),
                )),
            };
            if let Some((log_tag, msg)) = fail_info {
                let rb_res = rollback_patch(logger, "build_cmd", false);
                logger.log(&format!("{log_tag} {msg}"));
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
        let mut cmd = Command::new(runner);
        cmd.arg(test_path).arg(&target_dir);
        let run_res = match run_command_with_timeout(&mut cmd, contract_timeout) {
            Ok(r) => r,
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
        let fail_msg = match run_res {
            CommandRunResult::Exited(out) if out.status.success() => None,
            CommandRunResult::Exited(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                Some(format!(
                    "contract test {} failed (exit={:?}): {}",
                    test_path.display(),
                    out.status.code(),
                    detail
                ))
            }
            CommandRunResult::TimedOut => Some(format!(
                "contract test {} timed out after {}ms",
                test_path.display(),
                contract_timeout.as_millis()
            )),
        };
        if let Some(msg) = fail_msg {
            let rb_res = if newly_applied && manifest.apply_patch {
                rollback_patch(logger, "contract_test", build_ran)
            } else {
                Ok(())
            };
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
mod tests;
