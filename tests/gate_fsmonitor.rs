#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "patch-gate-fsmonitor-{}-{}-{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_patch-gate")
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

fn find_git() -> PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("git");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("git not found on PATH");
}

fn isolate_git_env(cmd: &mut Command) {
    cmd.env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    for (key, _) in std::env::vars_os() {
        if let Some(key) = key.to_str() {
            if key.starts_with("GIT_CONFIG_KEY_") || key.starts_with("GIT_CONFIG_VALUE_") {
                cmd.env_remove(key);
            }
        }
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
}

fn patch_gate_with_git_shim(shim_dir: &Path, real_git: &Path, log: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(bin_path());
    isolate_git_env(&mut cmd);
    let mut paths = vec![shim_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    cmd.args(args)
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env("GATE_FSMONITOR_REAL_GIT", real_git)
        .env("GATE_FSMONITOR_LOG", log);
    cmd.output().unwrap()
}

fn read_git_log(log: &Path) -> Vec<String> {
    fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn cli_gate1_and_gate2_disable_repo_fsmonitor_and_never_run_helper() {
    let dir = tmp_dir("cli");
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["config", "user.name", "Test"]);
    run_git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(
        repo.join("client.rs"),
        "pub const DEFAULT_TIMEOUT_MS: u64 = 5000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "client.rs"]);
    run_git(&repo, &["commit", "-q", "-m", "v1"]);
    let v1 = run_git(&repo, &["rev-parse", "HEAD"]);

    fs::write(
        repo.join("client.rs"),
        "pub const DEFAULT_TIMEOUT_MS: u64 = 30000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n",
    )
    .unwrap();
    let patch_text = run_git(&repo, &["diff"]);
    run_git(&repo, &["checkout", "--", "client.rs"]);
    let patch = dir.join("0001.patch");
    fs::write(&patch, format!("{patch_text}\n")).unwrap();

    let marker = dir.join("fsmonitor-ran");
    let fsmonitor = dir.join("fake-fsmonitor");
    fs::write(
        &fsmonitor,
        format!("#!/bin/sh\ntouch \"{}\"\nexit 0\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&fsmonitor, fs::Permissions::from_mode(0o755)).unwrap();
    run_git(
        &repo,
        &["config", "core.fsmonitor", fsmonitor.to_str().unwrap()],
    );

    let sanity = Command::new("git")
        .current_dir(&repo)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(sanity.status.success());
    assert!(
        marker.exists(),
        "configured fsmonitor helper should run for plain git status"
    );
    fs::remove_file(&marker).unwrap();

    let real_git = find_git();
    let shim_dir = dir.join("bin");
    fs::create_dir_all(&shim_dir).unwrap();
    let shim = shim_dir.join("git");
    fs::write(
        &shim,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$GATE_FSMONITOR_LOG\"\nexec \"$GATE_FSMONITOR_REAL_GIT\" \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    let log = dir.join("git.log");

    let repo_arg = repo.to_str().unwrap();
    let patch_arg = patch.to_str().unwrap();
    let gate1 = patch_gate_with_git_shim(
        &shim_dir,
        &real_git,
        &log,
        &["gate1", repo_arg, patch_arg, "--apply"],
    );
    assert!(
        gate1.status.success(),
        "gate1 failed: {}",
        String::from_utf8_lossy(&gate1.stderr)
    );
    let gate1_lines = read_git_log(&log);
    assert!(
        gate1_lines.len() >= 2,
        "expected check and apply: {gate1_lines:?}"
    );
    assert!(
        gate1_lines
            .iter()
            .all(|line| line.starts_with("-c core.fsmonitor=false ")),
        "gate1 git invocations must disable fsmonitor: {gate1_lines:?}"
    );
    assert!(
        gate1_lines
            .iter()
            .any(|line| line.contains(" apply --check --verbose ")),
        "missing git apply --check: {gate1_lines:?}"
    );
    assert!(
        gate1_lines
            .iter()
            .any(|line| line.starts_with("-c core.fsmonitor=false -c core.autocrlf=false apply /")),
        "missing git apply: {gate1_lines:?}"
    );
    assert!(
        !marker.exists(),
        "gate1 must not execute configured fsmonitor helper"
    );

    fs::remove_file(&log).unwrap();
    let rerun =
        patch_gate_with_git_shim(&shim_dir, &real_git, &log, &["gate1", repo_arg, patch_arg]);
    assert_eq!(rerun.status.code(), Some(11));
    let reverse_lines = read_git_log(&log);
    assert!(
        reverse_lines
            .iter()
            .all(|line| line.starts_with("-c core.fsmonitor=false ")),
        "gate1 reverse git invocation must disable fsmonitor: {reverse_lines:?}"
    );
    assert!(
        reverse_lines
            .iter()
            .any(|line| line.contains(" apply --reverse --check ")),
        "missing git apply --reverse --check: {reverse_lines:?}"
    );
    assert!(
        !marker.exists(),
        "gate1 reverse check must not execute configured fsmonitor helper"
    );

    run_git(&repo, &["commit", "-aq", "-m", "v2"]);
    let v2 = run_git(&repo, &["rev-parse", "HEAD"]);
    if marker.exists() {
        fs::remove_file(&marker).unwrap();
    }
    fs::remove_file(&log).unwrap();
    let watched_arg = "client.rs:DEFAULT_TIMEOUT_MS";
    let gate2 = patch_gate_with_git_shim(
        &shim_dir,
        &real_git,
        &log,
        &["gate2", repo_arg, &v1, &v2, watched_arg],
    );
    assert_eq!(gate2.status.code(), Some(12));
    let gate2_lines = read_git_log(&log);
    assert!(
        gate2_lines.len() >= 3,
        "expected cat-file and diff: {gate2_lines:?}"
    );
    assert!(
        gate2_lines
            .iter()
            .all(|line| line.starts_with("-c core.fsmonitor=false ")),
        "gate2 git invocations must disable fsmonitor: {gate2_lines:?}"
    );
    assert!(
        gate2_lines
            .iter()
            .filter(|line| line.contains(" cat-file -e "))
            .count()
            >= 2,
        "missing git cat-file invocations: {gate2_lines:?}"
    );
    assert!(
        gate2_lines.iter().any(|line| line.contains(" diff ")),
        "missing git diff invocation: {gate2_lines:?}"
    );
    assert!(
        !marker.exists(),
        "gate2 must not execute configured fsmonitor helper"
    );

    let _ = fs::remove_dir_all(&dir);
}
