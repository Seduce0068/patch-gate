use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "patch-gate-e2e-{}-{}-{}",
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

#[test]
fn cli_gate3_hash_writes_0600_summary_and_rejects_symlink_victim() {
    let dir = tmp_dir("gate3");
    let target = dir.join("protected.txt");
    fs::write(&target, b"hello-patch-gate\n").unwrap();

    let hash_out = Command::new(bin_path())
        .args(["hash-file"])
        .arg(&target)
        .output()
        .unwrap();
    assert!(hash_out.status.success());
    let expected_sha = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();

    // 1. Normal PASS writes 0600 summary JSON
    let summary = dir.join("summary.json");
    let pass_out = Command::new(bin_path())
        .args(["gate3-hash"])
        .arg(&target)
        .arg(&expected_sha)
        .arg("--summary-json")
        .arg(&summary)
        .output()
        .unwrap();
    assert_eq!(pass_out.status.code(), Some(0));
    let text = fs::read_to_string(&summary).unwrap();
    assert!(text.contains("\"status\":\"pass\""));
    assert!(text.contains("\"exit_code\":0"));
    assert!(text.contains("\"diag_path\":null"));
    #[cfg(unix)]
    {
        let mode = fs::metadata(&summary).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Symlink target is rejected (exit 2) and victim file is untouched
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, "DO_NOT_OVERWRITE").unwrap();
        let link = dir.join("summary-link.json");
        symlink(&victim, &link).unwrap();

        let sym_out = Command::new(bin_path())
            .args(["gate3-hash"])
            .arg(&target)
            .arg(&expected_sha)
            .arg("--summary-json")
            .arg(&link)
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(2));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "DO_NOT_OVERWRITE");
    }

    // 3. Early exit 2 (check without --manifest) overwrites stale PASS summary with exit_code: 2
    let err_out = Command::new(bin_path())
        .args(["check", "--summary-json"])
        .arg(&summary)
        .output()
        .unwrap();
    assert_eq!(err_out.status.code(), Some(2));
    let overwritten = fs::read_to_string(&summary).unwrap();
    assert!(
        overwritten.contains("\"status\":\"error\""),
        "got: {overwritten}"
    );
    assert!(
        overwritten.contains("\"exit_code\":2"),
        "got: {overwritten}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_rejects_npm_dir_verify_signature_with_exit_2() {
    let dir = tmp_dir("npm-sig");
    let manifest = dir.join("manifest.toml");
    fs::write(
        &manifest,
        format!(
            "schema_version = 1\n[upstream]\nname = \"demo-npm\"\nkind = \"npm_dir\"\npinned_sha256 = \"{}\"\nverify_signature = true\ntarget_dir = \"{}\"\nspec_file = \"specs/0001.spec\"\n",
            "0".repeat(64),
            dir.display()
        ),
    )
    .unwrap();

    let out = Command::new(bin_path())
        .args(["check", "--manifest"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("verify_signature = true is only supported for kind='git'"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_check_pass_does_not_report_stale_diag_out_and_rejects_path_collision() {
    let dir = tmp_dir("check-diag");
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();

    let git_raw = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    git_raw(&["init", "-b", "main"]);
    git_raw(&["config", "user.name", "Test"]);
    git_raw(&["config", "user.email", "test@users.noreply.github.com"]);
    fs::write(repo.join("app.txt"), "line1\nline2\n").unwrap();
    git_raw(&["add", "app.txt"]);
    git_raw(&["commit", "-m", "init"]);
    let head = git_raw(&["rev-parse", "HEAD"]).trim().to_string();

    // Create a clean patch preserving trailing newline
    fs::write(repo.join("app.txt"), "line1\nline2-patched\n").unwrap();
    let patch_text = git_raw(&["diff"]);
    git_raw(&["checkout", "--", "app.txt"]);
    let patch_path = dir.join("0001.patch");
    fs::write(&patch_path, &patch_text).unwrap();

    let manifest_path = dir.join("manifest.toml");
    fs::write(
        &manifest_path,
        format!(
            "schema_version = 1\n\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"{head}\"\nverify_signature = false\n"
        ),
    )
    .unwrap();

    let spec_path = dir.join("0001.spec");
    fs::write(
        &spec_path,
        "id = \"0001-demo\"\npatch_file = \"0001.patch\"\nwhy = \"test\"\ninvariant = \"keep\"\nretire_when = \"upstream merges\"\n",
    )
    .unwrap();

    // Place a stale file at --diag-out before running PASS check
    let diag_out = dir.join("stale-diag.md");
    fs::write(&diag_out, "STALE_DIAG").unwrap();
    let summary = dir.join("summary.json");

    let out = Command::new(bin_path())
        .args(["check"])
        .arg(&repo)
        .arg(&head)
        .arg(&head)
        .arg(&spec_path)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--diag-out")
        .arg(&diag_out)
        .arg("--summary-json")
        .arg(&summary)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary_body = fs::read_to_string(&summary).unwrap();
    assert!(summary_body.contains("\"status\":\"pass\""));
    assert!(
        summary_body.contains("\"diag_path\":null"),
        "PASS must not point to stale diag file: {summary_body}"
    );

    // Path collision between --diag-out and --summary-json is rejected with exit 2
    let collide_out = Command::new(bin_path())
        .args(["check"])
        .arg(&repo)
        .arg(&head)
        .arg(&head)
        .arg(&spec_path)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--diag-out")
        .arg(&summary)
        .arg("--summary-json")
        .arg(&summary)
        .output()
        .unwrap();
    assert_eq!(collide_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&collide_out.stderr).contains("--summary-json and --diag-out"));

    let _ = fs::remove_dir_all(&dir);
}
