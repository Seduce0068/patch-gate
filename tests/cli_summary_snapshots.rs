//! Zero-dependency deterministic YAML snapshot tests for `patch-gate` CLI
//! summary JSON contracts across Gate 0-4 PASS / FAIL / ERROR paths.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SNAP_SEQ: AtomicU64 = AtomicU64::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_patch-gate")
}

fn tmp_dir(tag: &str) -> PathBuf {
    let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "patch-gate-snap-{}-{}-{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn yaml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(esc) = chars.next() {
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
            }
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

fn extract_json_int_field(json: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let rest = json[start..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<i64>().ok()
}

fn normalize_path_token(raw: &str, dir: &Path) -> String {
    let dir_str = dir.to_string_lossy();
    raw.replace(dir_str.as_ref(), "<TMP_DIR>")
}

fn capture_summary_case(label: &str, exit_code: i32, summary_json: &str, dir: &Path) -> String {
    let status = extract_json_string_field(summary_json, "status").unwrap_or_default();
    let json_exit = extract_json_int_field(summary_json, "exit_code").unwrap_or(-1);
    let schema_version =
        extract_json_string_field(summary_json, "schema_version").unwrap_or_default();
    let gate = extract_json_string_field(summary_json, "gate").unwrap_or_default();
    let outcome = extract_json_string_field(summary_json, "outcome").unwrap_or_default();
    let diag_is_null = summary_json.contains("\"diag_path\":null");
    let diag_path =
        extract_json_string_field(summary_json, "diag_path").map(|p| normalize_path_token(&p, dir));

    let mut out = String::new();
    let _ = writeln!(out, "{label}:");
    let _ = writeln!(out, "  process_exit_code: {exit_code}");
    let _ = writeln!(out, "  summary_status: {}", yaml_quote(&status));
    let _ = writeln!(out, "  summary_exit_code: {json_exit}");
    let _ = writeln!(out, "  schema_version: {}", yaml_quote(&schema_version));
    let _ = writeln!(out, "  gate: {}", yaml_quote(&gate));
    let _ = writeln!(out, "  outcome: {}", yaml_quote(&outcome));
    let _ = writeln!(out, "  diag_path_is_null: {diag_is_null}");
    if let Some(dp) = diag_path {
        let _ = writeln!(out, "  diag_path: {}", yaml_quote(&dp));
    }
    out
}

fn snapshot_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("snapshots")
        .join(format!("{name}.snap.yaml"))
}

fn assert_semantic_snapshot(name: &str, actual: &str) {
    let path = snapshot_path(name);
    if std::env::var("UPDATE_SNAPSHOTS").ok().as_deref() == Some("1") {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create snapshot directory");
        }
        fs::write(&path, actual).expect("write golden snapshot");
        return;
    }

    let expected = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "missing golden snapshot {} ({err}); run with UPDATE_SNAPSHOTS=1 to generate",
            path.display()
        )
    });
    assert_eq!(
        actual, expected,
        "semantic CLI summary snapshot mismatch for {name} (run with UPDATE_SNAPSHOTS=1 to update)"
    );
}

#[test]
fn semantic_snapshot_gate3_hash_and_error_summary() {
    let dir = tmp_dir("gate3-and-error");
    let target = dir.join("protected.txt");
    fs::write(&target, b"hello-patch-gate-snapshot\n").expect("write target");

    let hash_out = Command::new(bin_path())
        .args(["hash-file"])
        .arg(&target)
        .output()
        .expect("run hash-file");
    assert!(hash_out.status.success());
    let expected_sha = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();

    let summary_pass = dir.join("summary-pass.json");
    let pass_out = Command::new(bin_path())
        .args(["gate3-hash"])
        .arg(&target)
        .arg(&expected_sha)
        .arg("--summary-json")
        .arg(&summary_pass)
        .output()
        .expect("run gate3-hash pass");
    let pass_json = fs::read_to_string(&summary_pass).expect("read pass summary");

    let summary_mismatch = dir.join("summary-mismatch.json");
    let bad_sha = "0".repeat(64);
    let mismatch_out = Command::new(bin_path())
        .args(["gate3-hash"])
        .arg(&target)
        .arg(&bad_sha)
        .arg("--summary-json")
        .arg(&summary_mismatch)
        .output()
        .expect("run gate3-hash mismatch");
    let mismatch_json = fs::read_to_string(&summary_mismatch).expect("read mismatch summary");

    let summary_err = dir.join("summary-err.json");
    let err_out = Command::new(bin_path())
        .args(["check", "--summary-json"])
        .arg(&summary_err)
        .output()
        .expect("run check missing manifest");
    let err_json = fs::read_to_string(&summary_err).expect("read error summary");

    let mut yaml = String::new();
    yaml.push_str(&capture_summary_case(
        "gate3_hash_pass",
        pass_out.status.code().unwrap_or(-1),
        &pass_json,
        &dir,
    ));
    yaml.push_str(&capture_summary_case(
        "gate3_hash_mismatch",
        mismatch_out.status.code().unwrap_or(-1),
        &mismatch_json,
        &dir,
    ));
    yaml.push_str(&capture_summary_case(
        "check_missing_manifest",
        err_out.status.code().unwrap_or(-1),
        &err_json,
        &dir,
    ));

    let _ = fs::remove_dir_all(&dir);
    assert!(
        !yaml.contains("patch-gate-snap-"),
        "raw temp path leaked into snapshot:\n{yaml}"
    );
    assert_semantic_snapshot("gate3_hash_and_error_summary", &yaml);
}

#[test]
fn semantic_snapshot_check_pass_and_conflict_summary() {
    let dir = tmp_dir("check-pass-conflict");
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).expect("create repo");

    let git_raw = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .expect("run git");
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
    fs::write(repo.join("app.txt"), "line1\nline2\n").expect("write app.txt");
    git_raw(&["add", "app.txt"]);
    git_raw(&["commit", "-m", "init"]);
    let head = git_raw(&["rev-parse", "HEAD"]).trim().to_string();

    fs::write(repo.join("app.txt"), "line1\nline2-patched\n").expect("write patched app.txt");
    let patch_text = git_raw(&["diff"]);
    git_raw(&["checkout", "--", "app.txt"]);

    let patch_path = dir.join("0001.patch");
    fs::write(&patch_path, &patch_text).expect("write patch");

    let manifest_path = dir.join("manifest.toml");
    fs::write(
        &manifest_path,
        format!(
            "schema_version = 1\n\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"{head}\"\nverify_signature = false\n"
        ),
    )
    .expect("write manifest");

    let spec_path = dir.join("0001.spec");
    fs::write(
        &spec_path,
        "id = \"0001-demo\"\npatch_file = \"0001.patch\"\nwhy = \"test\"\ninvariant = \"keep\"\nretire_when = \"upstream merges\"\n",
    )
    .expect("write spec");

    let diag_pass = dir.join("diag-pass.md");
    let summary_pass = dir.join("summary-pass.json");
    let pass_out = Command::new(bin_path())
        .args(["check"])
        .arg(&repo)
        .arg(&head)
        .arg(&head)
        .arg(&spec_path)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--diag-out")
        .arg(&diag_pass)
        .arg("--summary-json")
        .arg(&summary_pass)
        .output()
        .expect("run check pass");
    let pass_json = fs::read_to_string(&summary_pass).expect("read check pass summary");

    // Introduce a conflicting commit so Gate 2 patch check fails and writes diag-fail.md
    fs::write(repo.join("app.txt"), "line1\nline2-upstream-conflict\n").expect("write conflict");
    git_raw(&["add", "app.txt"]);
    git_raw(&["commit", "-m", "upstream conflict"]);
    let conflict_head = git_raw(&["rev-parse", "HEAD"]).trim().to_string();

    let diag_fail = dir.join("diag-fail.md");
    let summary_fail = dir.join("summary-fail.json");
    let fail_out = Command::new(bin_path())
        .args(["check"])
        .arg(&repo)
        .arg(&head)
        .arg(&conflict_head)
        .arg(&spec_path)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--diag-out")
        .arg(&diag_fail)
        .arg("--summary-json")
        .arg(&summary_fail)
        .output()
        .expect("run check fail");
    let fail_json = fs::read_to_string(&summary_fail).expect("read check fail summary");

    let mut yaml = String::new();
    yaml.push_str(&capture_summary_case(
        "check_pass",
        pass_out.status.code().unwrap_or(-1),
        &pass_json,
        &dir,
    ));
    yaml.push_str(&capture_summary_case(
        "check_conflict_fail",
        fail_out.status.code().unwrap_or(-1),
        &fail_json,
        &dir,
    ));

    let _ = fs::remove_dir_all(&dir);
    assert!(
        !yaml.contains("patch-gate-snap-"),
        "raw temp path leaked into snapshot:\n{yaml}"
    );
    assert_semantic_snapshot("check_pass_and_conflict_summary", &yaml);
}

#[test]
fn semantic_snapshot_detects_exit_code_and_status_regressions() {
    let dir = tmp_dir("regression-check");
    let pass_case = capture_summary_case(
        "case",
        0,
        r#"{"schema_version":"1","gate":"gate3-hash","outcome":"pass","status":"pass","exit_code":0,"diag_path":null}"#,
        &dir,
    );
    let fail_case = capture_summary_case(
        "case",
        1,
        r#"{"schema_version":"1","gate":"gate3-hash","outcome":"pass","status":"fail","exit_code":1,"diag_path":null}"#,
        &dir,
    );
    let _ = fs::remove_dir_all(&dir);
    assert_ne!(pass_case, fail_case);
    assert!(pass_case.contains("summary_status: \"pass\""));
    assert!(fail_case.contains("summary_status: \"fail\""));
}
