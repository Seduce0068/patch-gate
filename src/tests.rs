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

#[cfg(unix)]
fn add_bogus_signature_commit(dir: &Path) -> String {
    let raw = run_git(dir, &["cat-file", "commit", "HEAD"]);
    let mut signed = String::new();
    let mut body_started = false;
    for line in raw.lines() {
        if !body_started && line.is_empty() {
            signed.push_str(
                "gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEE0123456789ABCDEF0123456789ABCDEF01234567\n =abcd\n -----END PGP SIGNATURE-----\n\n",
            );
            body_started = true;
        } else {
            signed.push_str(line);
            signed.push('\n');
        }
    }
    assert!(
        body_started,
        "commit object must have a header/body separator"
    );

    let mut child = Command::new("git")
        .current_dir(dir)
        .args(["hash-object", "-t", "commit", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(signed.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git hash-object failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    run_git(dir, &["update-ref", "HEAD", &sha]);
    sha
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
fn test_sha256_file_known_vectors() {
    // For size n the input is n bytes of `(0..n).map(|i| (i % 251) as u8)`. The
    // digests below were produced independently of this crate:
    //   for n in 0 1 55 56 57 63 64 65 127 128 191 8191 8192 8193 100000; do
    //     python3 gen.py "$n" > "vec-$n.bin"; sha256sum "vec-$n.bin"
    //   done
    // where gen.py writes `bytes(i % 251 for i in range(int(sys.argv[1])))` to stdout.
    #[rustfmt::skip]
    const VECTORS: &[(usize, &str)] = &[
        (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (1, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"),
        (55, "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59"),
        (56, "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562"),
        (57, "2fe741af801cc238602ac0ec6a7b0c3a8a87c7fc7d7f02a3fe03d1c12eac4d8f"),
        (63, "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488"),
        (64, "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108"),
        (65, "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781"),
        (127, "92ca0fa6651ee2f97b884b7246a562fa71250fedefe5ebf270d31c546bfea976"),
        (128, "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5"),
        (191, "d280f473c251cb75c91880ea0eca2a2f1cda3152bef54a38c4a3aedad615c819"),
        (8191, "a7ff4cc384f150c0763c051418a0084ded32bfa5863717ab5f35d3f43a5ffe1c"),
        (8192, "25df2449b2e5a35fea14e02a7158e283801a1069c9f84631b9a9dacb2f809a7f"),
        (8193, "7e3691790cd64b19d4edb1a80e988214515abeb53aa0f34ffbfe4b4bf405d120"),
        (100000, "cd2df694e424bc7968cc37f47751019e5ca0cd1bdf2e479ea537c3a1c32ee1aa"),
    ];
    let dir = unique_tmp_dir("sha256-file-vectors");
    let path = dir.join("vector.bin");
    let mut failures = Vec::new();
    for &(len, expected) in VECTORS {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data).unwrap();
        let actual = sha256_file(&path).unwrap();
        if actual != expected {
            failures.push(format!(
                "{} bytes: expected {}, got {}",
                len, expected, actual
            ));
        }
    }
    let _ = fs::remove_dir_all(&dir);
    assert!(
        failures.is_empty(),
        "sha256_file mismatches: {:#?}",
        failures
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
fn test_gate2_missing_watch_path_fails_closed() {
    let dir = unique_tmp_dir("gate2-missing-path");
    let (v1, _patch) = init_sample_repo(&dir);
    let mut logger = Logger::new(None).unwrap();

    fs::write(dir.join("README.md"), "# docs\n").unwrap();
    run_git(&dir, &["add", "README.md"]);
    run_git(&dir, &["commit", "-q", "-m", "docs"]);
    let v2 = run_git(&dir, &["rev-parse", "HEAD"]);

    let missing = vec![WatchedFile {
        file: "does-not-exist.rs".to_string(),
        symbols: vec!["ANY".to_string()],
    }];
    let err = gate2_watched_symbols(&dir, &v1, &v2, &missing, &mut logger).unwrap_err();
    assert!(
        err.contains("does-not-exist.rs"),
        "unexpected error: {}",
        err
    );

    let one_sided = vec![WatchedFile {
        file: "README.md".to_string(),
        symbols: vec!["ANY".to_string()],
    }];
    assert_eq!(
        gate2_watched_symbols(&dir, &v1, &v2, &one_sided, &mut logger).unwrap(),
        GateOutcome::Pass
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_gate2_added_line_starting_with_plus_plus_is_not_skipped_as_header() {
    let dir = unique_tmp_dir("gate2-plusplus");
    let (v1, _patch) = init_sample_repo(&dir);
    let mut logger = Logger::new(None).unwrap();

    fs::write(
        dir.join("client.rs"),
        "pub const DEFAULT_TIMEOUT_MS: u64 = 5000;\npub fn connect() -> u64 { DEFAULT_TIMEOUT_MS }\n++counter;\n",
    )
    .unwrap();
    run_git(&dir, &["commit", "-aq", "-m", "append ++ line"]);
    let v2 = run_git(&dir, &["rev-parse", "HEAD"]);

    let watched = vec![WatchedFile {
        file: "client.rs".to_string(),
        symbols: vec!["counter".to_string()],
    }];
    assert_eq!(
        gate2_watched_symbols(&dir, &v1, &v2, &watched, &mut logger).unwrap(),
        GateOutcome::WatchedSymbolTouched(vec!["client.rs:counter".to_string()])
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_gate1_and_gate2_do_not_execute_configured_fsmonitor() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("gate-fsmonitor");
    let (v1, patch) = init_sample_repo(&dir);
    let marker = dir.join("fsmonitor-ran");
    let helper = dir.join("fake-fsmonitor");
    fs::write(
        &helper,
        format!("#!/bin/sh\ntouch \"{}\"\nexit 0\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
    run_git(
        &dir,
        &["config", "core.fsmonitor", helper.to_str().unwrap()],
    );

    let sanity = Command::new("git")
        .current_dir(&dir)
        .args(["status", "--porcelain"])
        .output()
        .unwrap();
    assert!(
        sanity.status.success(),
        "plain git status failed: {}",
        String::from_utf8_lossy(&sanity.stderr)
    );
    assert!(
        marker.exists(),
        "configured fsmonitor helper should run for plain git status"
    );
    fs::remove_file(&marker).unwrap();

    let mut logger = Logger::new(None).unwrap();
    assert_eq!(
        gate1_strict_apply(&dir, &patch, false, &mut logger).unwrap(),
        GateOutcome::Pass
    );
    assert!(
        !marker.exists(),
        "gate1 must not execute configured fsmonitor helper"
    );

    fs::write(dir.join("client.rs"), "changed\n").unwrap();
    run_git(&dir, &["commit", "-aq", "-m", "v2"]);
    let v2 = run_git(&dir, &["rev-parse", "HEAD"]);
    if marker.exists() {
        fs::remove_file(&marker).unwrap();
    }
    let watched = vec![WatchedFile {
        file: "client.rs".to_string(),
        symbols: vec!["changed".to_string()],
    }];
    assert_eq!(
        gate2_watched_symbols(&dir, &v1, &v2, &watched, &mut logger).unwrap(),
        GateOutcome::WatchedSymbolTouched(vec!["client.rs:changed".to_string()])
    );
    assert!(
        !marker.exists(),
        "gate2 must not execute configured fsmonitor helper"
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

#[cfg(unix)]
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
        gate4_atomic_promote(&current, &rel_v1, &lock, Some(("true", &[])), &mut logger).unwrap(),
        GateOutcome::Pass
    );
    assert_eq!(fs::read_link(&current).unwrap(), rel_v1);
    let probe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock)
        .unwrap();
    probe.try_lock().unwrap();
    drop(probe);

    // An active OS flock held by another handle must return LockBusy.
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock)
        .unwrap();
    held.try_lock().unwrap();
    assert!(matches!(
        gate4_atomic_promote(&current, &rel_v2, &lock, Some(("true", &[])), &mut logger).unwrap(),
        GateOutcome::LockBusy(_)
    ));
    drop(held);

    // A stale lock file left behind without an active flock (e.g. after SIGKILL) must recover.
    fs::write(&lock, "pid=999999\n").unwrap();
    assert_eq!(
        gate4_atomic_promote(&current, &rel_v2, &lock, Some(("true", &[])), &mut logger).unwrap(),
        GateOutcome::Pass
    );
    assert_eq!(fs::read_link(&current).unwrap(), rel_v2);

    assert!(matches!(
        gate4_atomic_promote(&current, &rel_v3, &lock, Some(("false", &[])), &mut logger).unwrap(),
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
    let outcome = run_spec_check(&dir, &v1, &v3, &spec, None, Some(&diag), &mut logger).unwrap();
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

#[cfg(unix)]
#[test]
fn test_gate4_initial_promote_readiness_failure_removes_symlink() {
    let dir = unique_tmp_dir("gate4-init-rb");
    let rel_bad = dir.join("releases/v1-bad");
    fs::create_dir_all(&rel_bad).unwrap();
    let current = dir.join("current");
    let lock = dir.join(".promote.lock");
    let mut logger = Logger::new(None).unwrap();

    assert!(matches!(
        gate4_atomic_promote(&current, &rel_bad, &lock, Some(("false", &[])), &mut logger).unwrap(),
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
    assert!(gate2_watched_symbols(&dir, "--output=/tmp/pwn", &v1, &watched, &mut logger).is_err());
    assert!(gate2_watched_symbols(&dir, &v1, "--stat", &watched, &mut logger).is_err());

    // Symlink inside patchset tree pointing outside must be rejected
    #[cfg(unix)]
    {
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
    }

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

#[cfg(unix)]
#[test]
fn test_gate0_rejects_repo_configured_gpg_programs() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_tmp_dir("gate0-gpg-program");
    init_sample_repo(&dir);
    let signed = add_bogus_signature_commit(&dir);
    let mut logger = Logger::new(None).unwrap();

    let marker = dir.join("fake-gpg-ran");
    let fake_gpg = dir.join("fake-gpg");
    fs::write(
        &fake_gpg,
        format!(
            "#!/bin/sh\necho ran > \"{}\"\n\
             echo '[GNUPG:] NEWSIG'\n\
             echo '[GNUPG:] KEY_CONSIDERED 0123456789ABCDEF0123456789ABCDEF01234567 0'\n\
             echo '[GNUPG:] SIG_ID abcdef 2026-01-01 1797954382'\n\
             echo '[GNUPG:] GOODSIG 0123456789ABCDEF Fake User <fake@example.invalid>'\n\
             echo '[GNUPG:] VALIDSIG 0123456789ABCDEF0123456789ABCDEF01234567 2026-01-01 1797954382 0 4 0 1 10 00 0123456789ABCDEF0123456789ABCDEF01234567'\n\
             echo '[GNUPG:] TRUST_ULTIMATE 0 pgp'\n\
             echo 'gpg: Good signature from \"Fake User\"'\n\
             cat >/dev/null\n\
             exit 0\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_gpg, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_arg = format!("gpg.program={}", fake_gpg.display());
    let sanity = Command::new("git")
        .current_dir(&dir)
        .args(["-c", fake_arg.as_str(), "verify-commit", &signed])
        .output()
        .unwrap();
    assert!(
        sanity.status.success(),
        "fake gpg should satisfy plain git verify-commit: {}",
        String::from_utf8_lossy(&sanity.stderr)
    );
    assert!(
        marker.exists(),
        "fake gpg should have run for the sanity check"
    );
    fs::remove_file(&marker).unwrap();

    let mf_path = dir.join("signed.toml");
    fs::write(
        &mf_path,
        format!(
            "schema_version = 1\n[upstream]\nname = \"demo\"\nkind = \"git\"\npinned_commit = \"{}\"\nverify_signature = true\n",
            signed
        ),
    )
    .unwrap();
    let mf = Manifest::load(&mf_path).unwrap();

    for key in ["gpg.program", "gpg.x509.program", "gpg.ssh.program"] {
        run_git(&dir, &["config", key, fake_gpg.to_str().unwrap()]);
        match gate0_verify_upstream(&mf, &dir, &mut logger).unwrap() {
            GateOutcome::UpstreamSignatureInvalid(msg) => {
                assert!(msg.contains(key), "expected {} in message: {}", key, msg);
            }
            other => panic!(
                "expected UpstreamSignatureInvalid for {}, got {:?}",
                key, other
            ),
        }
        assert!(
            !marker.exists(),
            "configured program for {} must never be executed",
            key
        );
        run_git(&dir, &["config", "--unset", key]);
    }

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

    let npm_mf = dir.join("npm.toml");
    fs::write(
        &npm_mf,
        format!(
            "schema_version = 1\n[upstream]\nname = \"demo-npm\"\nkind = \"npm_dir\"\npinned_sha256 = \"{}\"\nverify_signature = true\ntarget_dir = \"{}\"\nspec_file = \"specs/0001.spec\"\n",
            "0".repeat(64),
            dir.display()
        ),
    )
    .unwrap();
    let npm_err = Manifest::load(&npm_mf).unwrap_err();
    assert!(
        npm_err.contains("verify_signature = true is only supported for kind='git'"),
        "unexpected npm_dir verify_signature error: {npm_err}"
    );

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

#[cfg(unix)]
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

    // Logger::new and prepare_fix_bundle reject symlinks fail-closed without clobbering the target
    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, "original").unwrap();
        let sym_log = dir.join("log.link");
        unix_fs::symlink(&victim, &sym_log).unwrap();
        assert!(Logger::new(Some(&sym_log)).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original");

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
    }
    #[cfg(not(unix))]
    let _ = v1;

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

#[cfg(not(unix))]
#[test]
fn test_gate4_fails_closed_on_non_unix() {
    let dir = unique_tmp_dir("gate4-non-unix");
    let current = dir.join("current");
    let target = dir.join("v1");
    let lock = dir.join(".promote.lock");
    let mut logger = Logger::new(None).unwrap();

    let err = gate4_atomic_promote(&current, &target, &lock, None, &mut logger).unwrap_err();
    assert!(
        err.contains("requires a Unix platform"),
        "expected fail-closed non-Unix error, got: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_strip_windows_verbatim_prefix() {
    assert_eq!(
        strip_windows_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\demo\0001.patch")),
        PathBuf::from(r"C:\Users\demo\0001.patch")
    );
    assert_eq!(
        strip_windows_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\0001.patch")),
        PathBuf::from(r"\\server\share\0001.patch")
    );
    assert_eq!(
        strip_windows_verbatim_prefix(PathBuf::from("/tmp/0001.patch")),
        PathBuf::from("/tmp/0001.patch")
    );
}
