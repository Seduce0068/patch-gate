use patch_gate::{
    gate3_run_command_with_timeout, gate4_atomic_promote, gate4_atomic_promote_with_timeout,
    GateOutcome, Logger,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs as unix_fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "patch-gate-lock-timeout-{}-{}-{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Helper invoked as a child process by `test_gate4_flock_recovers_after_sigkill`.
/// Holds an exclusive OS flock on `PATCH_GATE_LOCK_HELPER_PATH` and signals readiness on stdout.
#[test]
fn helper_hold_flock_until_killed() {
    let Ok(lock_path) = std::env::var("PATCH_GATE_LOCK_HELPER_PATH") else {
        return;
    };
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    f.try_lock().unwrap();
    let _ = f.set_len(0);
    let _ = writeln!(f, "pid={}", std::process::id());
    println!("LOCKED");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn test_gate4_flock_recovers_after_sigkill() {
    let dir = unique_tmp_dir("sigkill");
    let rel_v1 = dir.join("releases/v1");
    fs::create_dir_all(&rel_v1).unwrap();
    let current = dir.join("current");
    let lock = dir.join(".promote.lock");
    let mut logger = Logger::new(None).unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args(["--exact", "helper_hold_flock_until_killed", "--nocapture"])
        .env("PATCH_GATE_LOCK_HELPER_PATH", &lock)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait for the child to acquire the flock and print LOCKED.
    let mut child_stdout = child.stdout.take().unwrap();
    let mut buf = [0u8; 64];
    let mut collected = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !collected.contains("LOCKED") {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for child to acquire flock"
        );
        let n = std::io::Read::read(&mut child_stdout, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        collected.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(collected.contains("LOCKED"), "child did not signal LOCKED");

    // While child holds flock, gate4 must fail closed with LockBusy.
    assert!(matches!(
        gate4_atomic_promote(&current, &rel_v1, &lock, None, &mut logger).unwrap(),
        GateOutcome::LockBusy(_)
    ));

    // Terminate the child abruptly with SIGKILL (Drop does not run in child).
    child.kill().unwrap();
    let _ = child.wait().unwrap();

    // Lock file still exists on disk, but the OS released the flock on SIGKILL.
    assert!(lock.exists());
    assert_eq!(
        gate4_atomic_promote(&current, &rel_v1, &lock, None, &mut logger).unwrap(),
        GateOutcome::Pass
    );
    assert_eq!(fs::read_link(&current).unwrap(), rel_v1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gate4_rejects_symlink_lock_file() {
    let dir = unique_tmp_dir("symlink-lock");
    let rel_v1 = dir.join("releases/v1");
    fs::create_dir_all(&rel_v1).unwrap();
    let current = dir.join("current");
    let victim = dir.join("victim.txt");
    fs::write(&victim, "untouched").unwrap();
    let sym_lock = dir.join(".promote.lock");
    unix_fs::symlink(&victim, &sym_lock).unwrap();
    let mut logger = Logger::new(None).unwrap();

    let err = gate4_atomic_promote(&current, &rel_v1, &sym_lock, None, &mut logger).unwrap_err();
    assert!(err.contains("symlink"), "unexpected error: {err}");
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gate3_run_command_timeout_kills_child_and_fails() {
    let dir = unique_tmp_dir("gate3-timeout");
    let mut logger = Logger::new(None).unwrap();

    // Fast command passes.
    assert_eq!(
        gate3_run_command_with_timeout(&dir, "true", &[], Duration::from_secs(5), &mut logger)
            .unwrap(),
        GateOutcome::Pass
    );

    // Slow command exceeding timeout is killed/reaped promptly and returns CommandFailed.
    let start = Instant::now();
    let outcome = gate3_run_command_with_timeout(
        &dir,
        "sleep",
        &["10"],
        Duration::from_millis(150),
        &mut logger,
    )
    .unwrap();
    let elapsed = start.elapsed();

    match outcome {
        GateOutcome::CommandFailed(msg) => {
            assert!(
                msg.contains("timed out"),
                "expected timeout message, got: {msg}"
            );
        }
        other => panic!("expected CommandFailed on timeout, got {:?}", other),
    }
    assert!(
        elapsed < Duration::from_secs(3),
        "timed out command took too long to abort: {:?}",
        elapsed
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gate4_readiness_timeout_rolls_back_and_releases_lock() {
    let dir = unique_tmp_dir("gate4-timeout");
    let rel_v1 = dir.join("releases/v1");
    let rel_v2 = dir.join("releases/v2-hang");
    let rel_v3 = dir.join("releases/v3-good");
    fs::create_dir_all(&rel_v1).unwrap();
    fs::create_dir_all(&rel_v2).unwrap();
    fs::create_dir_all(&rel_v3).unwrap();

    let current = dir.join("current");
    let lock = dir.join(".promote.lock");
    let mut logger = Logger::new(None).unwrap();

    // Establish v1 as current.
    assert_eq!(
        gate4_atomic_promote(&current, &rel_v1, &lock, Some(("true", &[])), &mut logger).unwrap(),
        GateOutcome::Pass
    );
    assert_eq!(fs::read_link(&current).unwrap(), rel_v1);

    // Promote v2 with a hanging readiness check -> must time out, roll back to v1, and release lock.
    let start = Instant::now();
    let outcome = gate4_atomic_promote_with_timeout(
        &current,
        &rel_v2,
        &lock,
        Some(("sleep", &["10"])),
        Duration::from_millis(150),
        &mut logger,
    )
    .unwrap();
    let elapsed = start.elapsed();

    match outcome {
        GateOutcome::ReadinessFailedRolledBack(reason) => {
            assert!(
                reason.contains("timed out"),
                "expected timeout reason, got: {reason}"
            );
        }
        other => panic!(
            "expected ReadinessFailedRolledBack on timeout, got {:?}",
            other
        ),
    }
    assert!(
        elapsed < Duration::from_secs(3),
        "readiness timeout took too long: {:?}",
        elapsed
    );
    assert_eq!(fs::read_link(&current).unwrap(), rel_v1);

    // Lock must be released so subsequent promote to v3 succeeds.
    assert_eq!(
        gate4_atomic_promote(&current, &rel_v3, &lock, Some(("true", &[])), &mut logger).unwrap(),
        GateOutcome::Pass
    );
    assert_eq!(fs::read_link(&current).unwrap(), rel_v3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gate4_initial_promote_readiness_timeout_removes_symlink_and_releases_lock() {
    let dir = unique_tmp_dir("gate4-init-timeout");
    let rel_v1 = dir.join("releases/v1-hang");
    fs::create_dir_all(&rel_v1).unwrap();
    let current = dir.join("current");
    let lock = dir.join(".promote.lock");
    let mut logger = Logger::new(None).unwrap();

    let outcome = gate4_atomic_promote_with_timeout(
        &current,
        &rel_v1,
        &lock,
        Some(("sleep", &["10"])),
        Duration::from_millis(150),
        &mut logger,
    )
    .unwrap();

    assert!(matches!(
        outcome,
        GateOutcome::ReadinessFailedRolledBack(ref msg) if msg.contains("timed out")
    ));
    assert!(fs::symlink_metadata(&current).is_err());

    // Lock must be released.
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    probe.try_lock().unwrap();
    drop(probe);

    let _ = fs::remove_dir_all(&dir);
}
