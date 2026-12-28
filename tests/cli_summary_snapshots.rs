//! Zero-dependency deterministic YAML snapshot tests for selected `patch-gate`
//! CLI `--summary-json` schema and exit-code contracts.
//!
//! Covered paths:
//! - `gate3-hash` PASS and Gate 3 `PROTECTED_FILE_MODIFIED` FAIL
//! - full `check` PASS
//! - `check` missing-manifest ERROR
//! - `check` Gate 0 `UPSTREAM_PIN_MISMATCH` FAIL (exit 18, with diagnostic path)
//!
//! This is a representative subset; it does not exhaustively cover every
//! Gate 0-4 outcome.

use std::fmt::Write as _;
use std::fs;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};

static SNAP_SEQ: AtomicU64 = AtomicU64::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_patch-gate")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "patch-gate-snap-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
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

fn patch_gate_command() -> Command {
    let mut cmd = Command::new(bin_path());
    isolate_git_env(&mut cmd);
    cmd
}

fn exit_code(status: &ExitStatus, label: &str) -> i32 {
    status
        .code()
        .unwrap_or_else(|| panic!("{label} terminated without an exit code"))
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    String(String),
    Int(i64),
    Null,
}

struct JsonParser<'a> {
    rest: &'a str,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { rest: input }
    }

    fn skip_ws(&mut self) {
        self.rest = self
            .rest
            .trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    }

    fn peek(&mut self) -> Option<char> {
        self.rest.chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.rest.chars().next()?;
        self.rest = &self.rest[ch.len_utf8()..];
        Some(ch)
    }

    fn expect_char(&mut self, expected: char) -> Result<(), String> {
        self.skip_ws();
        match self.bump() {
            Some(ch) if ch == expected => Ok(()),
            Some(ch) => Err(format!("expected '{expected}', found '{ch}'")),
            None => Err(format!("expected '{expected}', reached end of input")),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some('"') {
            return Err("expected JSON string".to_string());
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err("unterminated JSON string".to_string()),
                Some('"') => return Ok(out),
                Some('\\') => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| "unterminated JSON escape".to_string())?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.parse_hex4()?;
                            if (0xd800..=0xdbff).contains(&code) {
                                if self.bump() != Some('\\') || self.bump() != Some('u') {
                                    return Err(
                                        "unpaired high surrogate in JSON string".to_string()
                                    );
                                }
                                let low = self.parse_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("invalid low surrogate in JSON string".to_string());
                                }
                                let scalar = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    "invalid unicode scalar in JSON string".to_string()
                                })?;
                                out.push(ch);
                            } else if (0xdc00..=0xdfff).contains(&code) {
                                return Err("unpaired low surrogate in JSON string".to_string());
                            } else {
                                let ch = char::from_u32(code).ok_or_else(|| {
                                    "invalid unicode scalar in JSON string".to_string()
                                })?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid JSON escape '\\{other}'")),
                    }
                }
                Some(ch) if (ch as u32) < 0x20 => {
                    return Err("unescaped control character in JSON string".to_string());
                }
                Some(ch) => out.push(ch),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let ch = self
                .bump()
                .ok_or_else(|| "truncated \\u escape in JSON string".to_string())?;
            let digit = ch
                .to_digit(16)
                .ok_or_else(|| format!("invalid hex digit '{ch}' in \\u escape"))?;
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_int(&mut self) -> Result<i64, String> {
        self.skip_ws();
        let token_len = self
            .rest
            .find(|ch: char| ch.is_ascii_whitespace() || ch == ',' || ch == '}')
            .unwrap_or(self.rest.len());
        if token_len == 0 {
            return Err("expected JSON integer".to_string());
        }
        let token = &self.rest[..token_len];
        self.rest = &self.rest[token_len..];
        let digits = token.strip_prefix('-').unwrap_or(token);
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(format!("invalid JSON integer literal '{token}'"));
        }
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(format!("invalid JSON integer literal '{token}'"));
        }
        token
            .parse::<i64>()
            .map_err(|err| format!("JSON integer literal '{token}' out of range: {err}"))
    }

    fn expect_literal(&mut self, literal: &str) -> Result<(), String> {
        if self.rest.starts_with(literal) {
            self.rest = &self.rest[literal.len()..];
            Ok(())
        } else {
            Err(format!("expected JSON literal '{literal}'"))
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some('"') => Ok(JsonValue::String(self.parse_string()?)),
            Some('n') => {
                self.expect_literal("null")?;
                Ok(JsonValue::Null)
            }
            Some(ch) if ch == '-' || ch.is_ascii_digit() => Ok(JsonValue::Int(self.parse_int()?)),
            Some(other) => Err(format!(
                "unsupported or malformed JSON value starting with '{other}'"
            )),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }
}

fn parse_json_object_fields(json: &str) -> Result<Vec<(String, JsonValue)>, String> {
    let mut parser = JsonParser::new(json);
    parser.expect_char('{')?;
    parser.skip_ws();
    let mut fields = Vec::new();
    if parser.peek() == Some('}') {
        parser.bump();
    } else {
        loop {
            parser.skip_ws();
            if parser.peek() != Some('"') {
                return Err("expected JSON object key string".to_string());
            }
            let key = parser.parse_string()?;
            parser.expect_char(':')?;
            let value = parser.parse_value()?;
            if fields.iter().any(|(existing, _)| existing == &key) {
                return Err(format!("duplicate JSON field '{key}'"));
            }
            fields.push((key, value));
            parser.skip_ws();
            match parser.bump() {
                Some(',') => continue,
                Some('}') => break,
                Some(ch) => return Err(format!("expected ',' or '}}', found '{ch}'")),
                None => return Err("unterminated JSON object".to_string()),
            }
        }
    }
    parser.skip_ws();
    if parser.peek().is_some() {
        return Err("unexpected trailing content after JSON object".to_string());
    }
    Ok(fields)
}

struct SummaryFields {
    status: String,
    exit_code: i64,
    schema_version: String,
    gate: String,
    outcome: String,
    diag_path: Option<String>,
}

fn summary_string_field(fields: &[(String, JsonValue)], key: &str) -> Result<String, String> {
    let value = fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| format!("missing required JSON field '{key}'"))?;
    match value {
        JsonValue::String(value) => Ok(value.clone()),
        other => Err(format!(
            "JSON field '{key}' must be a string, found {other:?}"
        )),
    }
}

fn summary_int_field(fields: &[(String, JsonValue)], key: &str) -> Result<i64, String> {
    let value = fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| format!("missing required JSON field '{key}'"))?;
    match value {
        JsonValue::Int(value) => Ok(*value),
        other => Err(format!(
            "JSON field '{key}' must be an integer, found {other:?}"
        )),
    }
}

fn parse_summary_fields(json: &str) -> Result<SummaryFields, String> {
    let fields = parse_json_object_fields(json)?;
    let diag_value = fields
        .iter()
        .find(|(name, _)| name == "diag_path")
        .map(|(_, value)| value)
        .ok_or_else(|| "missing required JSON field 'diag_path'".to_string())?;
    let diag_path = match diag_value {
        JsonValue::Null => None,
        JsonValue::String(path) => Some(path.clone()),
        other => {
            return Err(format!(
                "JSON field 'diag_path' must be a string or null, found {other:?}"
            ))
        }
    };
    Ok(SummaryFields {
        status: summary_string_field(&fields, "status")?,
        exit_code: summary_int_field(&fields, "exit_code")?,
        schema_version: summary_string_field(&fields, "schema_version")?,
        gate: summary_string_field(&fields, "gate")?,
        outcome: summary_string_field(&fields, "outcome")?,
        diag_path,
    })
}

fn normalize_path_token(raw: &str, dir: &Path) -> String {
    let raw = raw.replace('\\', "/");
    let dir_str = dir.to_string_lossy().replace('\\', "/");
    raw.replace(dir_str.as_str(), "<TMP_DIR>")
}

fn capture_summary_case(label: &str, exit_code: i32, summary_json: &str, dir: &Path) -> String {
    let fields = parse_summary_fields(summary_json).unwrap_or_else(|err| {
        panic!("invalid summary JSON for case '{label}': {err}\n{summary_json}")
    });
    let diag_is_null = fields.diag_path.is_none();
    let diag_path = fields
        .diag_path
        .as_deref()
        .map(|path| normalize_path_token(path, dir));

    let mut out = String::new();
    let _ = writeln!(out, "{label}:");
    let _ = writeln!(out, "  process_exit_code: {exit_code}");
    let _ = writeln!(out, "  summary_status: {}", yaml_quote(&fields.status));
    let _ = writeln!(out, "  summary_exit_code: {}", fields.exit_code);
    let _ = writeln!(
        out,
        "  schema_version: {}",
        yaml_quote(&fields.schema_version)
    );
    let _ = writeln!(out, "  gate: {}", yaml_quote(&fields.gate));
    let _ = writeln!(out, "  outcome: {}", yaml_quote(&fields.outcome));
    let _ = writeln!(out, "  diag_path_is_null: {diag_is_null}");
    if let Some(dp) = diag_path {
        let _ = writeln!(out, "  diag_path: {}", yaml_quote(&dp));
    }
    out
}

fn snapshot_path(name: &str) -> PathBuf {
    validate_snapshot_name(name).unwrap_or_else(|err| panic!("invalid snapshot name: {err}"));
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("snapshots")
        .join(format!("{name}.snap.yaml"))
}

fn snapshot_updates_requested() -> bool {
    std::env::var("UPDATE_SNAPSHOTS").ok().as_deref() == Some("1")
}

fn validate_snapshot_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("snapshot name must not be empty".to_string());
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(format!(
            "snapshot name '{name}' must be a single path component of ASCII letters, digits, '_' or '-'"
        ));
    }
    Ok(())
}

fn snapshot_update_blocker(name: &str, ci_set: bool) -> Result<(), String> {
    validate_snapshot_name(name)?;
    if ci_set {
        return Err(format!(
            "refusing UPDATE_SNAPSHOTS=1 for snapshot '{name}' while CI is set"
        ));
    }
    Ok(())
}

fn write_snapshot_atomic(path: &Path, contents: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("snapshot path has no parent: {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create snapshot directory {}: {err}",
            parent.display()
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid snapshot path {}", path.display()))?;
    let seq = SNAP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}-{}", std::process::id(), seq));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        std::io::Write::write_all(&mut file, contents.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temporary snapshot {}: {err}",
            tmp_path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace snapshot {} with {}: {err}",
            path.display(),
            tmp_path.display()
        ));
    }
    Ok(())
}

fn assert_semantic_snapshot(name: &str, actual: &str) {
    let path = snapshot_path(name);
    if snapshot_updates_requested() {
        let ci_set = std::env::var_os("CI").is_some();
        snapshot_update_blocker(name, ci_set).unwrap_or_else(|err| panic!("{err}"));
        write_snapshot_atomic(&path, actual).unwrap_or_else(|err| panic!("{err}"));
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
    let dir = TempDir::new("gate3-and-error");
    let target = dir.join("protected.txt");
    fs::write(&target, b"hello-patch-gate-snapshot\n").expect("write target");

    let hash_out = patch_gate_command()
        .args(["hash-file"])
        .arg(&target)
        .output()
        .expect("run hash-file");
    assert!(hash_out.status.success());
    let expected_sha = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();

    let summary_pass = dir.join("summary-pass.json");
    let pass_out = patch_gate_command()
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
    let mismatch_out = patch_gate_command()
        .args(["gate3-hash"])
        .arg(&target)
        .arg(&bad_sha)
        .arg("--summary-json")
        .arg(&summary_mismatch)
        .output()
        .expect("run gate3-hash mismatch");
    let mismatch_json = fs::read_to_string(&summary_mismatch).expect("read mismatch summary");

    let summary_err = dir.join("summary-err.json");
    let err_out = patch_gate_command()
        .args(["check", "--summary-json"])
        .arg(&summary_err)
        .output()
        .expect("run check missing manifest");
    let err_json = fs::read_to_string(&summary_err).expect("read error summary");

    let mut yaml = String::new();
    yaml.push_str(&capture_summary_case(
        "gate3_hash_pass",
        exit_code(&pass_out.status, "gate3-hash pass"),
        &pass_json,
        &dir,
    ));
    yaml.push_str(&capture_summary_case(
        "gate3_hash_mismatch",
        exit_code(&mismatch_out.status, "gate3-hash mismatch"),
        &mismatch_json,
        &dir,
    ));
    yaml.push_str(&capture_summary_case(
        "check_missing_manifest",
        exit_code(&err_out.status, "check missing manifest"),
        &err_json,
        &dir,
    ));

    assert!(
        !yaml.contains("patch-gate-snap-"),
        "raw temp path leaked into snapshot:\n{yaml}"
    );
    assert_semantic_snapshot("gate3_hash_and_error_summary", &yaml);
}

#[test]
fn semantic_snapshot_check_pass_and_conflict_summary() {
    let dir = TempDir::new("check-pass-conflict");
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).expect("create repo");

    let git_raw = |args: &[&str]| {
        let mut cmd = Command::new("git");
        cmd.current_dir(&repo)
            .args(["-c", "commit.gpgsign=false"])
            .args(args);
        isolate_git_env(&mut cmd);
        let out = cmd.output().expect("run git");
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
    let pass_out = patch_gate_command()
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

    // Advance upstream HEAD so Gate 0 detects that the pinned commit no longer
    // matches and fails with UPSTREAM_PIN_MISMATCH (exit 18), writing diag-fail.md.
    // This exercises the Gate 0 pin check, not a Gate 2 patch conflict.
    fs::write(repo.join("app.txt"), "line1\nline2-upstream-advanced\n")
        .expect("write upstream advance");
    git_raw(&["add", "app.txt"]);
    git_raw(&["commit", "-m", "upstream advance"]);
    let mismatched_head = git_raw(&["rev-parse", "HEAD"]).trim().to_string();

    let diag_fail = dir.join("diag-fail.md");
    let summary_fail = dir.join("summary-fail.json");
    let fail_out = patch_gate_command()
        .args(["check"])
        .arg(&repo)
        .arg(&head)
        .arg(&mismatched_head)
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
        exit_code(&pass_out.status, "check pass"),
        &pass_json,
        &dir,
    ));
    yaml.push_str(&capture_summary_case(
        "check_upstream_pin_mismatch_fail",
        exit_code(&fail_out.status, "check upstream pin mismatch"),
        &fail_json,
        &dir,
    ));

    assert!(
        !yaml.contains("patch-gate-snap-"),
        "raw temp path leaked into snapshot:\n{yaml}"
    );
    assert_semantic_snapshot("check_pass_and_conflict_summary", &yaml);
}

#[test]
fn semantic_snapshot_detects_exit_code_and_status_regressions() {
    let dir = TempDir::new("regression-check");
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
    assert_ne!(pass_case, fail_case);
    assert!(pass_case.contains("summary_status: \"pass\""));
    assert!(fail_case.contains("summary_status: \"fail\""));
}

#[test]
fn snapshot_update_guard_rejects_ci_and_invalid_names() {
    assert!(snapshot_update_blocker("check_pass_and_conflict_summary", false).is_ok());
    assert!(snapshot_update_blocker("check_pass_and_conflict_summary", true).is_err());
    for invalid in ["", ".", "..", "../escape", "dir/name", "dir\\name"] {
        assert!(
            snapshot_update_blocker(invalid, false).is_err(),
            "expected invalid snapshot name {invalid:?} to be rejected"
        );
    }
}

#[test]
fn normalize_path_token_uses_forward_slashes_for_windows_paths() {
    assert_eq!(
        normalize_path_token(
            "patch-gate-snap-win\\diag-fail.md",
            Path::new("patch-gate-snap-win")
        ),
        "<TMP_DIR>/diag-fail.md"
    );
}

#[test]
fn summary_json_parser_rejects_missing_or_malformed_required_fields() {
    let valid = r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":0,"outcome":"PASS","summary":"PASS","diag_path":null}"#;
    let parsed = parse_summary_fields(valid).expect("parse valid summary");
    assert_eq!(parsed.status, "pass");
    assert_eq!(parsed.exit_code, 0);
    assert_eq!(parsed.schema_version, "1");
    assert_eq!(parsed.gate, "check");
    assert_eq!(parsed.outcome, "PASS");
    assert!(parsed.diag_path.is_none());

    let malformed = [
        // Missing required fields.
        r#"{"gate":"check","status":"pass","exit_code":0,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","status":"pass","exit_code":0,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","exit_code":0,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":0,"diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":0,"outcome":"PASS"}"#,
        // Malformed required field types or JSON syntax.
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":"0","outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":1,"gate":"check","status":"pass","exit_code":0,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":0,"outcome":"PASS","diag_path":123}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":0,"outcome":"PASS","diag_path":null"#,
        r#"{"schema_version":"1","gate":"check","status":"unterminated,"exit_code":0,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","status":"fail","exit_code":0,"outcome":"PASS","diag_path":null}"#,
        // Leading zeros are not valid JSON integers.
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":01,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":00,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":-00,"outcome":"PASS","diag_path":null}"#,
        r#"{"schema_version":"1","gate":"check","status":"pass","exit_code":-01,"outcome":"PASS","diag_path":null}"#,
    ];
    for json in malformed {
        assert!(
            parse_summary_fields(json).is_err(),
            "expected rejection: {json}"
        );
    }
}

#[test]
fn snapshot_atomic_writer_replaces_file_without_leaving_temp_files() {
    let dir = TempDir::new("atomic-write");
    let path = dir.join("sample.snap.yaml");
    fs::write(&path, "old\n").expect("write initial snapshot");
    write_snapshot_atomic(&path, "new\n").expect("atomic snapshot update");
    assert_eq!(fs::read_to_string(&path).expect("read snapshot"), "new\n");
    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read temp dir")
        .map(|entry| entry.expect("dir entry").file_name())
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].to_string_lossy(), "sample.snap.yaml");
}
