use patch_gate::sha256_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "patch-gate-autocrlf-{}-{}-{}",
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

fn write_autocrlf_true_config(dir: &Path) -> PathBuf {
    let cfg = dir.join("gitconfig");
    fs::write(&cfg, "[core]\n\tautocrlf = true\n").unwrap();
    cfg
}

fn isolate_git_env(cmd: &mut Command, global_cfg: &Path) {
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
    cmd.env("GIT_CONFIG_GLOBAL", global_cfg)
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
}

fn run_git(dir: &Path, global_cfg: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    isolate_git_env(&mut cmd, global_cfg);
    let out = cmd.current_dir(dir).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn cli_gate1_git_crlf_worktree_with_lf_patch_passes_under_autocrlf_true() {
    let dir = tmp_dir("git-crlf");
    let global_cfg = write_autocrlf_true_config(&dir);
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();

    run_git(&repo, &global_cfg, &["init", "-q"]);
    run_git(&repo, &global_cfg, &["config", "user.name", "Test"]);
    run_git(
        &repo,
        &global_cfg,
        &["config", "user.email", "test@example.invalid"],
    );
    run_git(&repo, &global_cfg, &["config", "core.autocrlf", "true"]);

    // Commit LF source; Git will store LF in the object database.
    fs::write(repo.join("client.rs"), "const v = 1;\nconst ok = true;\n").unwrap();
    run_git(&repo, &global_cfg, &["add", "client.rs"]);
    run_git(&repo, &global_cfg, &["commit", "-q", "-m", "v1"]);

    // Re-checkout so the worktree file uses CRLF line endings under core.autocrlf=true.
    fs::remove_file(repo.join("client.rs")).unwrap();
    run_git(&repo, &global_cfg, &["checkout", "--", "client.rs"]);
    assert_eq!(
        fs::read_to_string(repo.join("client.rs")).unwrap(),
        "const v = 1;\r\nconst ok = true;\r\n",
        "expected CRLF worktree checkout under core.autocrlf=true"
    );

    let patch = dir.join("0001-lf.patch");
    fs::write(
        &patch,
        "--- a/client.rs\n+++ b/client.rs\n@@ -1,2 +1,2 @@\n-const v = 1;\n+const v = 2;\n const ok = true;\n",
    )
    .unwrap();

    let mut cmd = Command::new(bin_path());
    isolate_git_env(&mut cmd, &global_cfg);
    let out = cmd
        .args([
            "gate1",
            repo.to_str().unwrap(),
            patch.to_str().unwrap(),
            "--apply",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "gate1 must succeed on CRLF git worktree with LF patch under core.autocrlf=true\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(repo.join("client.rs")).unwrap(),
        "const v = 2;\r\nconst ok = true;\r\n",
        "expected CRLF preserved after git apply"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_npm_dir_lf_rollback_preserves_lf_under_autocrlf_true() {
    let dir = tmp_dir("npm-lf-rollback");
    let global_cfg = write_autocrlf_true_config(&dir);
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

    let mut cmd = Command::new(bin_path());
    isolate_git_env(&mut cmd, &global_cfg);
    let out = cmd
        .args(["check", "--manifest"])
        .arg(&mf_path)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(14),
        "npm_dir contract test failure must roll back cleanly (exit 14) under core.autocrlf=true\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(pkg_dir.join("lib/index.js")).unwrap(),
        "const v = 1;\n",
        "npm_dir rollback must preserve LF line endings under core.autocrlf=true"
    );

    let _ = fs::remove_dir_all(&dir);
}
