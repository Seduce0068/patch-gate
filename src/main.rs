#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use patch_gate::manifest::{gate0_verify_upstream, Manifest};
use patch_gate::spec::{prepare_fix_bundle, ParsedPatchSpec};
use patch_gate::{
    gate1_strict_apply, gate2_watched_symbols, gate3_verify_protected_hashes, gate4_atomic_promote,
    run_npm_dir_manifest_check, run_spec_check, sha256_file, GateOutcome, Logger,
    ProtectedFileSpec, WatchedFile,
};
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn usage() {
    eprintln!(
        "Usage:
  patch-gate hash-file <path>
  patch-gate gate0 <manifest_file> <repo_or_archive_path> [--log-file <path>]
  patch-gate check --manifest <manifest_file> [--log-file <path>]
  patch-gate check <repo> <old_ref> <new_ref> <spec_file> --manifest <manifest_file> [--diag-out <md_path>] [--log-file <path>]
  patch-gate prepare-fix <repo> <old_ref> <new_ref> <spec_file> <reason> <out_md>
  patch-gate gate1 <worktree> <patch_file> [--apply] [--log-file <path>]
  patch-gate gate2 <repo> <old_ref> <new_ref> <file:sym1,sym2> [--log-file <path>]
  patch-gate gate3-hash <protected_file> <expected_sha256> [--log-file <path>]
  patch-gate gate4 <current_link> <new_target> <lock_file> [--log-file <path>]"
    );
}

const KNOWN_FLAGS: &[&str] = &["--log-file", "--diag-out", "--manifest", "--apply"];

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
    Ok(())
}

fn report(outcome: GateOutcome) -> ExitCode {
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
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }

    if let Err(e) = validate_subcommand_opts(
        args[0].as_str(),
        args.len(),
        manifest_opt.is_some(),
        diag_out.is_some(),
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
                Ok(out) => report(out),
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
                    Ok(out) => report(out),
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
                    Ok(out) => report(out),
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
                Ok(out) => report(out),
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
                Ok(out) => report(out),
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
                Ok(out) => report(out),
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
            Ok(out) => report(out),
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
        assert!(validate_subcommand_opts("check", 1, true, false).is_ok());
        assert!(validate_subcommand_opts("check", 5, true, true).is_ok());

        let err_manifest = validate_subcommand_opts("gate0", 3, true, false).unwrap_err();
        assert!(
            err_manifest.contains("--manifest is not supported"),
            "got: {}",
            err_manifest
        );

        let err_diag_npm = validate_subcommand_opts("check", 1, true, true).unwrap_err();
        assert!(
            err_diag_npm.contains("--diag-out is only supported"),
            "got: {}",
            err_diag_npm
        );

        let err_diag_gate4 = validate_subcommand_opts("gate4", 4, false, true).unwrap_err();
        assert!(
            err_diag_gate4.contains("--diag-out is only supported"),
            "got: {}",
            err_diag_gate4
        );
    }
}
