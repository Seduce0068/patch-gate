#![cfg(unix)]

use patch_gate::{
    gate3_run_command_with_timeout, gate4_atomic_promote, gate4_atomic_promote_with_timeout,
    manifest::Manifest, run_npm_dir_manifest_check_with_timeout, sha256_file, GateOutcome, Logger,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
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

#[cfg(unix)]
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

#[test]
fn test_gate1_build_cmd_timeout_kills_child_and_rolls_back_patch() {
    let dir = unique_tmp_dir("gate1-build-timeout");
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
        ps_dir.join("patches/0001-v2.patch"),
        "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1 +1 @@\n-export const v = 1;\n+export const v = 2;\n",
    )
    .unwrap();

    let test_script = ps_dir.join("tests/check.sh");
    fs::write(&test_script, "#!/bin/sh\nexit 0\n").unwrap();
    let test_sha = sha256_file(&test_script).unwrap();
    fs::write(
        ps_dir.join("specs/0001-v2.spec"),
        format!(
            "id = \"0001-v2\"\npatch_file = \"../patches/0001-v2.patch\"\nwhy = \"Bump v\"\ncontract_test = \"../tests/check.sh:{}\"\n",
            test_sha
        ),
    )
    .unwrap();

    let mf_path = ps_dir.join("manifest.toml");
    fs::write(
        &mf_path,
        format!(
            "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"npm_dir\"\npinned_sha256 = \"{}\"\nverify_signature = false\ntarget_dir = \"{}\"\nspec_file = \"specs/0001-v2.spec\"\nbuild_cmd = \"sleep 10\"\ntest_runner = \"sh\"\napply_patch = true\n",
            pkg_sha,
            pkg_dir.display()
        ),
    )
    .unwrap();

    let mf = Manifest::load(&mf_path).unwrap();
    let log_file = dir.join("gate.log");
    let mut logger = Logger::new(Some(&log_file)).unwrap();

    let start = Instant::now();
    let outcome = run_npm_dir_manifest_check_with_timeout(
        &mf,
        Duration::from_millis(150),
        Duration::from_secs(5),
        &mut logger,
    )
    .unwrap();
    let elapsed = start.elapsed();

    match outcome {
        GateOutcome::CommandFailed(msg) => {
            assert!(
                msg.contains("build_cmd `sleep 10` timed out after 150ms"),
                "unexpected timeout message: {msg}"
            );
        }
        other => panic!(
            "expected CommandFailed on build_cmd timeout, got {:?}",
            other
        ),
    }
    assert!(
        elapsed < Duration::from_secs(3),
        "timed out build_cmd took too long to abort: {:?}",
        elapsed
    );
    // Patch must be rolled back after build_cmd timeout.
    assert!(fs::read_to_string(pkg_dir.join("src/index.ts"))
        .unwrap()
        .contains("v = 1"));

    drop(logger);
    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(
        log_text.contains("gate1: ROLLED_BACK patch after build_cmd failure"),
        "expected rollback log, got:\n{log_text}"
    );
    assert!(
        log_text.contains("gate1: COMMAND_TIMED_OUT build_cmd `sleep 10` timed out after 150ms"),
        "expected timeout log, got:\n{log_text}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gate1_post_rollback_rebuild_timeout_fails_closed() {
    let dir = unique_tmp_dir("gate1-rebuild-timeout");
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

    // Contract test fails so rollback + post-rollback rebuild is triggered.
    let test_script = ps_dir.join("tests/check.sh");
    fs::write(&test_script, "#!/bin/sh\nexit 1\n").unwrap();
    let test_sha = sha256_file(&test_script).unwrap();
    fs::write(
        ps_dir.join("specs/0001-v2.spec"),
        format!(
            "id = \"0001-v2\"\npatch_file = \"../patches/0001-v2.patch\"\nwhy = \"Bump v\"\ncontract_test = \"../tests/check.sh:{}\"\n",
            test_sha
        ),
    )
    .unwrap();

    // Succeeds on first run, then hangs via `exec sleep 10` on post-rollback rebuild.
    let marker = dir.join("first-build-done");
    let build_sh = ps_dir.join("build.sh");
    fs::write(
        &build_sh,
        format!(
            "#!/bin/sh\nif [ -f \"{}\" ]; then\n  exec sleep 10\nfi\ntouch \"{}\"\necho 'exports.v = 2;' > lib/client.js\n",
            marker.display(),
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
    let log_file = dir.join("gate.log");
    let mut logger = Logger::new(Some(&log_file)).unwrap();

    let start = Instant::now();
    let err = run_npm_dir_manifest_check_with_timeout(
        &mf,
        Duration::from_secs(1),
        Duration::from_secs(5),
        &mut logger,
    )
    .unwrap_err();
    let elapsed = start.elapsed();

    assert!(
        err.contains("rollback failed"),
        "expected fail-closed rollback error, got: {err}"
    );
    assert!(
        err.contains("post-rollback build_cmd") && err.contains("timed out after 1000ms"),
        "expected post-rollback build_cmd timeout detail, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "timed out post-rollback rebuild took too long to abort: {:?}",
        elapsed
    );
    // Source patch was rolled back before rebuild hung.
    assert!(fs::read_to_string(pkg_dir.join("src/index.ts"))
        .unwrap()
        .contains("v = 1"));

    drop(logger);
    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(
        log_text.contains("gate1: ROLLBACK_REBUILD_TIMED_OUT post-rollback build_cmd"),
        "expected rebuild timeout log, got:\n{log_text}"
    );
    assert!(
        log_text.contains("timed out after 1000ms"),
        "expected timeout ms in log, got:\n{log_text}"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn pid_is_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-s", "0", "--", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn test_gate1_build_cmd_timeout_kills_descendant_process_group_and_keeps_rollback_clean() {
    let dir = unique_tmp_dir("gate1-descendant-timeout");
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
        ps_dir.join("patches/0001-v2.patch"),
        "--- a/src/index.ts\n+++ b/src/index.ts\n@@ -1 +1 @@\n-export const v = 1;\n+export const v = 2;\n",
    )
    .unwrap();

    let test_script = ps_dir.join("tests/check.sh");
    fs::write(&test_script, "#!/bin/sh\nexit 0\n").unwrap();
    let test_sha = sha256_file(&test_script).unwrap();
    fs::write(
        ps_dir.join("specs/0001-v2.spec"),
        format!(
            "id = \"0001-v2\"\npatch_file = \"../patches/0001-v2.patch\"\nwhy = \"Bump v\"\ncontract_test = \"../tests/check.sh:{}\"\n",
            test_sha
        ),
    )
    .unwrap();

    let grandchild_pid_file = dir.join("grandchild.pid");
    let dirty_marker = pkg_dir.join("dirty.txt");
    let build_sh = ps_dir.join("build.sh");
    // Non-exec shell spawns a grandchild subshell inheriting stdout/stderr and ignoring SIGTERM.
    // If the grandchild survives timeout, it would mutate target_dir after rollback.
    fs::write(
        &build_sh,
        format!(
            "#!/bin/sh\n(\n  trap '' TERM\n  echo \"grandchild-stdout\"\n  echo \"grandchild-stderr\" >&2\n  sleep 1\n  echo \"mutated-after-rollback\" > \"{}\"\n  sleep 10\n) &\nGRANDCHILD_PID=$!\necho \"$GRANDCHILD_PID\" > \"{}\"\nwait \"$GRANDCHILD_PID\"\n",
            dirty_marker.display(),
            grandchild_pid_file.display()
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

    let start = Instant::now();
    let outcome = run_npm_dir_manifest_check_with_timeout(
        &mf,
        Duration::from_millis(300),
        Duration::from_secs(5),
        &mut logger,
    )
    .unwrap();
    let elapsed = start.elapsed();

    match outcome {
        GateOutcome::CommandFailed(msg) => {
            assert!(
                msg.contains("timed out after 300ms"),
                "expected timeout message, got: {msg}"
            );
        }
        other => panic!(
            "expected CommandFailed on build_cmd timeout, got {:?}",
            other
        ),
    }
    assert!(
        elapsed < Duration::from_secs(3),
        "timed out build_cmd with descendant took too long to abort: {:?}",
        elapsed
    );

    let grandchild_pid: u32 = fs::read_to_string(&grandchild_pid_file)
        .expect("grandchild.pid should have been written before timeout")
        .trim()
        .parse()
        .expect("grandchild.pid should contain a valid PID");
    assert!(
        !pid_is_alive(grandchild_pid),
        "grandchild PID {grandchild_pid} survived timeout"
    );

    // Wait past the grandchild's 1s sleep to confirm no surviving process mutates target_dir.
    std::thread::sleep(Duration::from_millis(800));
    assert!(
        !dirty_marker.exists(),
        "target_dir was mutated after rollback: {} exists",
        dirty_marker.display()
    );
    assert!(fs::read_to_string(pkg_dir.join("src/index.ts"))
        .unwrap()
        .contains("v = 1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gate3_normal_exit_with_pipe_holding_descendant_fails_closed() {
    let dir = unique_tmp_dir("gate3-pipe-descendant");
    let grandchild_pid_file = dir.join("grandchild.pid");
    let mut logger = Logger::new(None).unwrap();

    let script = format!(
        "(sleep 10) & echo $! > \"{}\"; exit 0",
        grandchild_pid_file.display()
    );

    let start = Instant::now();
    let outcome = gate3_run_command_with_timeout(
        &dir,
        "sh",
        &["-c", &script],
        Duration::from_millis(250),
        &mut logger,
    )
    .unwrap();
    let elapsed = start.elapsed();

    match outcome {
        GateOutcome::CommandFailed(msg) => {
            assert!(
                msg.contains("timed out"),
                "expected fail-closed timeout message, got: {msg}"
            );
        }
        other => panic!(
            "expected CommandFailed when descendant holds pipe open, got {:?}",
            other
        ),
    }
    assert!(
        elapsed < Duration::from_secs(3),
        "pipe-holding descendant blocked too long: {:?}",
        elapsed
    );

    let grandchild_pid: u32 = fs::read_to_string(&grandchild_pid_file)
        .expect("grandchild.pid should have been written")
        .trim()
        .parse()
        .expect("grandchild.pid should contain a valid PID");
    assert!(
        !pid_is_alive(grandchild_pid),
        "pipe-holding descendant PID {grandchild_pid} survived fail-closed cleanup"
    );

    let _ = fs::remove_dir_all(&dir);
}
