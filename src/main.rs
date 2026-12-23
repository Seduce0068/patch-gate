#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use patch_gate::manifest::{gate0_verify_upstream, Manifest};
use patch_gate::spec::{prepare_fix_bundle, ParsedPatchSpec};
use patch_gate::{
    gate1_strict_apply, gate2_watched_symbols, gate3_verify_protected_hashes, gate4_atomic_promote,
    run_npm_dir_manifest_check, run_spec_check, sha256_file, GateOutcome, Logger,
    ProtectedFileSpec, WatchedFile,
};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "Usage:
  patch-gate hash-file <path>
  patch-gate gate0 <manifest_file> <repo_or_archive_path> [--summary-json <json_path>] [--log-file <path>]
  patch-gate check --manifest <manifest_file> [--summary-json <json_path>] [--log-file <path>]
  patch-gate check <repo> <old_ref> <new_ref> <spec_file> --manifest <manifest_file> [--diag-out <md_path>] [--summary-json <json_path>] [--log-file <path>]
  patch-gate prepare-fix <repo> <old_ref> <new_ref> <spec_file> <reason> <out_md>
  patch-gate gate1 <worktree> <patch_file> [--apply] [--summary-json <json_path>] [--log-file <path>]
  patch-gate gate2 <repo> <old_ref> <new_ref> <file:sym1,sym2> [--summary-json <json_path>] [--log-file <path>]
  patch-gate gate3-hash <protected_file> <expected_sha256> [--summary-json <json_path>] [--log-file <path>]
  patch-gate gate4 <current_link> <new_target> <lock_file> [--summary-json <json_path>] [--log-file <path>]"
    );
}

const KNOWN_FLAGS: &[&str] = &[
    "--log-file",
    "--diag-out",
    "--manifest",
    "--apply",
    "--summary-json",
];

const SUMMARY_JSON_SUBCMDS: &[&str] = &["gate0", "check", "gate1", "gate2", "gate3-hash", "gate4"];

fn extract_opt(args: &mut Vec<String>, flag: &str) -> Result<Option<PathBuf>, String> {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        if pos + 1 >= args.len() {
            return Err(format!("missing value for {flag}"));
        }
        let val = &args[pos + 1];
        if val.is_empty() || KNOWN_FLAGS.contains(&val.as_str()) {
            return Err(format!("missing value for {flag}"));
        }
        let p = PathBuf::from(args.remove(pos + 1));
        args.remove(pos);
        if args.iter().any(|a| a == flag) {
            return Err(format!("duplicate option {flag}"));
        }
        return Ok(Some(p));
    }
    Ok(None)
}

fn extract_flag(args: &mut Vec<String>, flag: &str) -> Result<bool, String> {
    if let Some(pos) = args.iter().position(|a| a == flag) {
        args.remove(pos);
        if args.iter().any(|a| a == flag) {
            return Err(format!("duplicate option {flag}"));
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

fn validate_subcommand_opts(
    subcmd: &str,
    positional_len: usize,
    has_manifest: bool,
    has_diag_out: bool,
    has_summary_json: bool,
) -> Result<(), String> {
    if has_manifest && subcmd != "check" {
        return Err(format!(
            "--manifest is not supported for subcommand '{subcmd}'"
        ));
    }
    if has_diag_out && !(subcmd == "check" && positional_len == 5) {
        return Err(
            "--diag-out is only supported for `check <repo> <old_ref> <new_ref> <spec_file> --manifest <manifest_file>`"
                .to_string(),
        );
    }
    if has_summary_json && !SUMMARY_JSON_SUBCMDS.contains(&subcmd) {
        return Err(format!(
            "--summary-json is not supported for subcommand '{subcmd}'"
        ));
    }
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn outcome_parts(outcome: &GateOutcome) -> (u8, &'static str, &'static str, String) {
    match outcome {
        GateOutcome::Pass => (0, "pass", "PASS", "PASS".to_string()),
        GateOutcome::Conflict(msg) => (10, "fail", "CONFLICT", msg.clone()),
        GateOutcome::AlreadyUpStreamedCandidate => (
            11,
            "fail",
            "ALREADY_UPSTREAMED_CANDIDATE",
            "ALREADY_UPSTREAMED_CANDIDATE".to_string(),
        ),
        GateOutcome::WatchedSymbolTouched(syms) => {
            (12, "fail", "WATCHED_SYMBOL_TOUCHED", syms.join(", "))
        }
        GateOutcome::ProtectedFileModified(msg) => {
            (13, "fail", "PROTECTED_FILE_MODIFIED", msg.clone())
        }
        GateOutcome::CommandFailed(msg) => (14, "fail", "COMMAND_FAILED", msg.clone()),
        GateOutcome::ReadinessFailedRolledBack(msg) => {
            (15, "fail", "READINESS_FAILED_ROLLED_BACK", msg.clone())
        }
        GateOutcome::LockBusy(msg) => (16, "fail", "LOCK_BUSY", msg.clone()),
        GateOutcome::CrossDeviceLink(msg) => (17, "fail", "CROSS_DEVICE_LINK", msg.clone()),
        GateOutcome::UpstreamPinMismatch(msg) => (18, "fail", "UPSTREAM_PIN_MISMATCH", msg.clone()),
        GateOutcome::UpstreamSignatureInvalid(msg) => {
            (19, "fail", "UPSTREAM_SIGNATURE_INVALID", msg.clone())
        }
    }
}

fn format_summary_json(gate: &str, outcome: &GateOutcome, diag_path: Option<&Path>) -> String {
    let (code, status, outcome_name, summary) = outcome_parts(outcome);
    let diag_json = match diag_path {
        Some(p) => format!("\"{}\"", json_escape(&p.display().to_string())),
        None => "null".to_string(),
    };
    format!(
        "{{\"schema_version\":\"1\",\"gate\":\"{}\",\"status\":\"{}\",\"exit_code\":{},\"outcome\":\"{}\",\"summary\":\"{}\",\"diag_path\":{}}}\n",
        json_escape(gate),
        status,
        code,
        outcome_name,
        json_escape(&summary),
        diag_json
    )
}

fn write_summary_json(
    path: &Path,
    gate: &str,
    outcome: &GateOutcome,
    diag_out: Option<&Path>,
) -> Result<(), String> {
    let existing_diag = diag_out.filter(|p| p.exists());
    let payload = format_summary_json(gate, outcome, existing_diag);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create parent dir for summary json {}: {}",
                    path.display(),
                    e
                )
            })?;
        }
    }
    fs::write(path, payload)
        .map_err(|e| format!("failed to write summary json {}: {}", path.display(), e))
}

fn report(
    gate: &str,
    outcome: GateOutcome,
    summary_json: Option<&Path>,
    diag_out: Option<&Path>,
) -> ExitCode {
    if let Some(summary_path) = summary_json {
        if let Err(e) = write_summary_json(summary_path, gate, &outcome, diag_out) {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    }
    match outcome {
        GateOutcome::Pass => {
            println!("PASS");
            ExitCode::SUCCESS
        }
        GateOutcome::Conflict(msg) => {
            eprintln!("CONFLICT: {}", msg);
            ExitCode::from(10)
        }
        GateOutcome::AlreadyUpStreamedCandidate => {
            eprintln!("ALREADY_UPSTREAMED_CANDIDATE");
            ExitCode::from(11)
        }
        GateOutcome::WatchedSymbolTouched(syms) => {
            eprintln!("WATCHED_SYMBOL_TOUCHED: {}", syms.join(", "));
            ExitCode::from(12)
        }
        GateOutcome::ProtectedFileModified(msg) => {
            eprintln!("PROTECTED_FILE_MODIFIED: {}", msg);
            ExitCode::from(13)
        }
        GateOutcome::CommandFailed(msg) => {
            eprintln!("COMMAND_FAILED: {}", msg);
            ExitCode::from(14)
        }
        GateOutcome::ReadinessFailedRolledBack(msg) => {
            eprintln!("READINESS_FAILED_ROLLED_BACK: {}", msg);
            ExitCode::from(15)
        }
        GateOutcome::LockBusy(msg) => {
            eprintln!("LOCK_BUSY: {}", msg);
            ExitCode::from(16)
        }
        GateOutcome::CrossDeviceLink(msg) => {
            eprintln!("CROSS_DEVICE_LINK: {}", msg);
            ExitCode::from(17)
        }
        GateOutcome::UpstreamPinMismatch(msg) => {
            eprintln!("UPSTREAM_PIN_MISMATCH: {}", msg);
            ExitCode::from(18)
        }
        GateOutcome::UpstreamSignatureInvalid(msg) => {
            eprintln!("UPSTREAM_SIGNATURE_INVALID: {}", msg);
            ExitCode::from(19)
        }
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let log_file = match extract_opt(&mut args, "--log-file") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    };
    let diag_out = match extract_opt(&mut args, "--diag-out") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    };
    let manifest_opt = match extract_opt(&mut args, "--manifest") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    };
    let summary_json = match extract_opt(&mut args, "--summary-json") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    };
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }

    if let Err(e) = validate_subcommand_opts(
        args[0].as_str(),
        args.len(),
        manifest_opt.is_some(),
        diag_out.is_some(),
        summary_json.is_some(),
    ) {
        eprintln!("ERROR: {}", e);
        return ExitCode::from(2);
    }

    let mut logger = match Logger::new(log_file.as_deref()) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    };

    match args[0].as_str() {
        "hash-file" if args.len() == 2 => match sha256_file(Path::new(&args[1])) {
            Ok(h) => {
                println!("{}", h);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                ExitCode::from(2)
            }
        },
        "gate0" if args.len() == 3 => match Manifest::load(Path::new(&args[1])) {
            Ok(mf) => match gate0_verify_upstream(&mf, Path::new(&args[2]), &mut logger) {
                Ok(out) => report("gate0", out, summary_json.as_deref(), None),
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    ExitCode::from(2)
                }
            },
            Err(e) => {
                eprintln!("MANIFEST_ERROR: {}", e);
                ExitCode::from(2)
            }
        },
        "check" if args.len() == 1 => {
            let Some(ref mp) = manifest_opt else {
                usage();
                return ExitCode::from(2);
            };
            match Manifest::load(mp) {
                Ok(mf) => match run_npm_dir_manifest_check(&mf, &mut logger) {
                    Ok(out) => report("check", out, summary_json.as_deref(), None),
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        ExitCode::from(2)
                    }
                },
                Err(e) => {
                    eprintln!("MANIFEST_ERROR: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "check" if args.len() == 5 => {
            let Some(manifest_path) = manifest_opt.as_ref() else {
                eprintln!("ERROR: check requires --manifest <manifest_file> (Gate 0 upstream verification)");
                return ExitCode::from(2);
            };
            let loaded_manifest = match Manifest::load(manifest_path) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("MANIFEST_ERROR: {}", e);
                    return ExitCode::from(2);
                }
            };
            match ParsedPatchSpec::load(Path::new(&args[4])) {
                Ok(spec) => match run_spec_check(
                    Path::new(&args[1]),
                    &args[2],
                    &args[3],
                    &spec,
                    Some(&loaded_manifest),
                    diag_out.as_deref(),
                    &mut logger,
                ) {
                    Ok(out) => report("check", out, summary_json.as_deref(), diag_out.as_deref()),
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        ExitCode::from(2)
                    }
                },
                Err(e) => {
                    eprintln!("SPEC_ERROR: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "prepare-fix" if args.len() == 7 => match ParsedPatchSpec::load(Path::new(&args[4])) {
            Ok(spec) => match prepare_fix_bundle(
                Path::new(&args[1]),
                &args[2],
                &args[3],
                &spec,
                &args[5],
                Path::new(&args[6]),
            ) {
                Ok(()) => {
                    println!("WROTE {}", args[6]);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    ExitCode::from(2)
                }
            },
            Err(e) => {
                eprintln!("SPEC_ERROR: {}", e);
                ExitCode::from(2)
            }
        },
        "gate1" => {
            let apply = match extract_flag(&mut args, "--apply") {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    return ExitCode::from(2);
                }
            };
            if args.len() != 3 {
                usage();
                return ExitCode::from(2);
            }
            match gate1_strict_apply(Path::new(&args[1]), Path::new(&args[2]), apply, &mut logger) {
                Ok(out) => report("gate1", out, summary_json.as_deref(), None),
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "gate2" if args.len() == 5 => {
            let mut parts = args[4].splitn(2, ':');
            let file = parts.next().unwrap_or_default().trim().to_string();
            let symbols: Vec<String> = parts
                .next()
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            if file.is_empty() || symbols.is_empty() {
                eprintln!("ERROR: gate2 requires <file:sym1,sym2> with non-empty file and symbols");
                return ExitCode::from(2);
            }
            let watched = vec![WatchedFile { file, symbols }];
            match gate2_watched_symbols(
                Path::new(&args[1]),
                &args[2],
                &args[3],
                &watched,
                &mut logger,
            ) {
                Ok(out) => report("gate2", out, summary_json.as_deref(), None),
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "gate3-hash" if args.len() == 3 => {
            let specs = vec![ProtectedFileSpec {
                path: PathBuf::from(&args[1]),
                sha256: args[2].clone(),
            }];
            match gate3_verify_protected_hashes(&specs, &mut logger) {
                Ok(out) => report("gate3-hash", out, summary_json.as_deref(), None),
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    ExitCode::from(2)
                }
            }
        }
        "gate4" if args.len() == 4 => match gate4_atomic_promote(
            Path::new(&args[1]),
            Path::new(&args[2]),
            Path::new(&args[3]),
            None,
            &mut logger,
        ) {
            Ok(out) => report("gate4", out, summary_json.as_deref(), None),
            Err(e) => {
                eprintln!("ERROR: {}", e);
                ExitCode::from(2)
            }
        },
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_opt_rejects_empty_known_flag_and_duplicates() {
        let mut args = vec![
            "check".into(),
            "--log-file".into(),
            "--manifest".into(),
            "m.toml".into(),
        ];
        let err = extract_opt(&mut args, "--log-file").unwrap_err();
        assert!(err.contains("missing value for --log-file"), "got: {}", err);

        let mut args_empty = vec!["check".into(), "--manifest".into(), "".into()];
        let err_empty = extract_opt(&mut args_empty, "--manifest").unwrap_err();
        assert!(
            err_empty.contains("missing value for --manifest"),
            "got: {}",
            err_empty
        );

        let mut args_dup = vec![
            "check".into(),
            "--manifest".into(),
            "a.toml".into(),
            "--manifest".into(),
            "b.toml".into(),
        ];
        let err_dup = extract_opt(&mut args_dup, "--manifest").unwrap_err();
        assert!(
            err_dup.contains("duplicate option --manifest"),
            "got: {}",
            err_dup
        );

        let mut args_sum = vec![
            "check".into(),
            "--summary-json".into(),
            "--log-file".into(),
            "x.log".into(),
        ];
        let err_sum = extract_opt(&mut args_sum, "--summary-json").unwrap_err();
        assert!(
            err_sum.contains("missing value for --summary-json"),
            "got: {}",
            err_sum
        );
    }

    #[test]
    fn test_extract_flag_rejects_duplicate() {
        let mut args = vec![
            "gate1".into(),
            "wt".into(),
            "p.patch".into(),
            "--apply".into(),
            "--apply".into(),
        ];
        let err = extract_flag(&mut args, "--apply").unwrap_err();
        assert!(err.contains("duplicate option --apply"), "got: {}", err);

        let mut ok_args = vec![
            "gate1".into(),
            "wt".into(),
            "p.patch".into(),
            "--apply".into(),
        ];
        assert!(extract_flag(&mut ok_args, "--apply").unwrap());
        assert_eq!(ok_args.len(), 3);
    }

    #[test]
    fn test_validate_subcommand_opts_rejects_unsupported_flags() {
        assert!(validate_subcommand_opts("check", 1, true, false, true).is_ok());
        assert!(validate_subcommand_opts("check", 5, true, true, true).is_ok());
        assert!(validate_subcommand_opts("gate3-hash", 3, false, false, true).is_ok());

        let err_manifest = validate_subcommand_opts("gate0", 3, true, false, false).unwrap_err();
        assert!(
            err_manifest.contains("--manifest is not supported"),
            "got: {}",
            err_manifest
        );

        let err_diag_npm = validate_subcommand_opts("check", 1, true, true, false).unwrap_err();
        assert!(
            err_diag_npm.contains("--diag-out is only supported"),
            "got: {}",
            err_diag_npm
        );

        let err_diag_gate4 = validate_subcommand_opts("gate4", 4, false, true, false).unwrap_err();
        assert!(
            err_diag_gate4.contains("--diag-out is only supported"),
            "got: {}",
            err_diag_gate4
        );

        let err_sum_hash =
            validate_subcommand_opts("hash-file", 2, false, false, true).unwrap_err();
        assert!(
            err_sum_hash.contains("--summary-json is not supported"),
            "got: {}",
            err_sum_hash
        );

        let err_sum_prep =
            validate_subcommand_opts("prepare-fix", 7, false, false, true).unwrap_err();
        assert!(
            err_sum_prep.contains("--summary-json is not supported"),
            "got: {}",
            err_sum_prep
        );
    }

    #[test]
    fn test_json_escape_handles_special_and_control_chars() {
        let raw = "a\"b\\c\nd\re\tf\u{0007}日本語";
        assert_eq!(json_escape(raw), "a\\\"b\\\\c\\nd\\re\\tf\\u0007日本語");
    }

    #[test]
    fn test_format_summary_json_pass_and_fail_with_diag() {
        let pass_json = format_summary_json("check", &GateOutcome::Pass, None);
        assert_eq!(
            pass_json,
            "{\"schema_version\":\"1\",\"gate\":\"check\",\"status\":\"pass\",\"exit_code\":0,\"outcome\":\"PASS\",\"summary\":\"PASS\",\"diag_path\":null}\n"
        );

        let fail_json = format_summary_json(
            "check",
            &GateOutcome::ProtectedFileModified("hash \"mismatch\"\nline2".to_string()),
            Some(Path::new("diag/out.md")),
        );
        assert_eq!(
            fail_json,
            "{\"schema_version\":\"1\",\"gate\":\"check\",\"status\":\"fail\",\"exit_code\":13,\"outcome\":\"PROTECTED_FILE_MODIFIED\",\"summary\":\"hash \\\"mismatch\\\"\\nline2\",\"diag_path\":\"diag/out.md\"}\n"
        );

        let sym_json = format_summary_json(
            "gate2",
            &GateOutcome::WatchedSymbolTouched(vec!["foo".into(), "bar".into()]),
            None,
        );
        assert!(sym_json.contains("\"exit_code\":12"));
        assert!(sym_json.contains("\"outcome\":\"WATCHED_SYMBOL_TOUCHED\""));
        assert!(sym_json.contains("\"summary\":\"foo, bar\""));
    }
}
