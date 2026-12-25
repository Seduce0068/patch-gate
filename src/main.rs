#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use patch_gate::manifest::{gate0_verify_upstream, Manifest};
use patch_gate::spec::{prepare_fix_bundle, ParsedPatchSpec};
use patch_gate::{
    gate1_strict_apply, gate2_watched_symbols, gate3_verify_protected_hashes, gate4_atomic_promote,
    run_npm_dir_manifest_check, run_spec_check_with_diag, sha256_file, GateOutcome, Logger,
    ProtectedFileSpec, WatchedFile,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

static SUMMARY_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_SUMMARY_CHARS: usize = 1024;

const USAGE: &str = "Usage:
  patch-gate hash-file <path>
  patch-gate gate0 <manifest_file> <repo_or_archive_path> [--summary-json <json_path>] [--log-file <path>]
  patch-gate check --manifest <manifest_file> [--summary-json <json_path>] [--log-file <path>]
  patch-gate check <repo> <old_ref> <new_ref> <spec_file> --manifest <manifest_file> [--diag-out <md_path>] [--summary-json <json_path>] [--log-file <path>]
  patch-gate prepare-fix <repo> <old_ref> <new_ref> <spec_file> <reason> <out_md>
  patch-gate gate1 <worktree> <patch_file> [--apply] [--summary-json <json_path>] [--log-file <path>]
  patch-gate gate2 <repo> <old_ref> <new_ref> <file:sym1,sym2> [--summary-json <json_path>] [--log-file <path>]
  patch-gate gate3-hash <protected_file> <expected_sha256> [--summary-json <json_path>] [--log-file <path>]
  patch-gate gate4 <current_link> <new_target> <lock_file> [--summary-json <json_path>] [--log-file <path>]
  patch-gate -h | --help | help
  patch-gate -V | --version";

fn usage() {
    eprintln!("{USAGE}");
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

fn normalize_path_for_collision(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    normalized
}

fn paths_collide(a: &Path, b: &Path) -> bool {
    a == b || normalize_path_for_collision(a) == normalize_path_for_collision(b)
}

fn validate_subcommand_opts(
    subcmd: &str,
    positional_len: usize,
    has_manifest: bool,
    diag_out: Option<&Path>,
    summary_json: Option<&Path>,
    log_file: Option<&Path>,
) -> Result<(), String> {
    if has_manifest && subcmd != "check" {
        return Err(format!(
            "--manifest is not supported for subcommand '{subcmd}'"
        ));
    }
    if diag_out.is_some() && !(subcmd == "check" && positional_len == 5) {
        return Err(
            "--diag-out is only supported for `check <repo> <old_ref> <new_ref> <spec_file> --manifest <manifest_file>`"
                .to_string(),
        );
    }
    if summary_json.is_some() && !SUMMARY_JSON_SUBCMDS.contains(&subcmd) {
        return Err(format!(
            "--summary-json is not supported for subcommand '{subcmd}'"
        ));
    }
    if let (Some(sum), Some(diag)) = (summary_json, diag_out) {
        if paths_collide(sum, diag) {
            return Err(format!(
                "--summary-json and --diag-out must not point to the same path ({})",
                sum.display()
            ));
        }
    }
    if let (Some(sum), Some(log)) = (summary_json, log_file) {
        if paths_collide(sum, log) {
            return Err(format!(
                "--summary-json and --log-file must not point to the same path ({})",
                sum.display()
            ));
        }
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

fn truncate_summary(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_string();
    }
    let suffix = "... [truncated]";
    let keep = max_chars.saturating_sub(suffix.len());
    let prefix: String = s.chars().take(keep).collect();
    format!("{prefix}{suffix}")
}

struct OutcomeInfo {
    code: u8,
    status: &'static str,
    name: &'static str,
    summary: String,
    is_pass: bool,
    detail: Option<String>,
}

fn outcome_info(outcome: &GateOutcome) -> OutcomeInfo {
    match outcome {
        GateOutcome::Pass => OutcomeInfo {
            code: 0,
            status: "pass",
            name: "PASS",
            summary: "PASS".to_string(),
            is_pass: true,
            detail: None,
        },
        GateOutcome::Conflict(msg) => OutcomeInfo {
            code: 10,
            status: "fail",
            name: "CONFLICT",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
        GateOutcome::AlreadyUpStreamedCandidate => OutcomeInfo {
            code: 11,
            status: "fail",
            name: "ALREADY_UPSTREAMED_CANDIDATE",
            summary: "ALREADY_UPSTREAMED_CANDIDATE".to_string(),
            is_pass: false,
            detail: None,
        },
        GateOutcome::WatchedSymbolTouched(syms) => {
            let joined = syms.join(", ");
            OutcomeInfo {
                code: 12,
                status: "fail",
                name: "WATCHED_SYMBOL_TOUCHED",
                summary: joined.clone(),
                is_pass: false,
                detail: Some(joined),
            }
        }
        GateOutcome::ProtectedFileModified(msg) => OutcomeInfo {
            code: 13,
            status: "fail",
            name: "PROTECTED_FILE_MODIFIED",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
        GateOutcome::CommandFailed(msg) => OutcomeInfo {
            code: 14,
            status: "fail",
            name: "COMMAND_FAILED",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
        GateOutcome::ReadinessFailedRolledBack(msg) => OutcomeInfo {
            code: 15,
            status: "fail",
            name: "READINESS_FAILED_ROLLED_BACK",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
        GateOutcome::LockBusy(msg) => OutcomeInfo {
            code: 16,
            status: "fail",
            name: "LOCK_BUSY",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
        GateOutcome::CrossDeviceLink(msg) => OutcomeInfo {
            code: 17,
            status: "fail",
            name: "CROSS_DEVICE_LINK",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
        GateOutcome::UpstreamPinMismatch(msg) => OutcomeInfo {
            code: 18,
            status: "fail",
            name: "UPSTREAM_PIN_MISMATCH",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
        GateOutcome::UpstreamSignatureInvalid(msg) => OutcomeInfo {
            code: 19,
            status: "fail",
            name: "UPSTREAM_SIGNATURE_INVALID",
            summary: msg.clone(),
            is_pass: false,
            detail: Some(msg.clone()),
        },
    }
}

fn format_summary_record(
    gate: &str,
    status: &str,
    exit_code: u8,
    outcome_name: &str,
    summary: &str,
    diag_path: Option<&Path>,
) -> String {
    let bounded = truncate_summary(summary, MAX_SUMMARY_CHARS);
    let diag_json = match diag_path {
        Some(p) => format!("\"{}\"", json_escape(&p.display().to_string())),
        None => "null".to_string(),
    };
    format!(
        "{{\"schema_version\":\"1\",\"gate\":\"{}\",\"status\":\"{}\",\"exit_code\":{},\"outcome\":\"{}\",\"summary\":\"{}\",\"diag_path\":{}}}\n",
        json_escape(gate),
        status,
        exit_code,
        json_escape(outcome_name),
        json_escape(&bounded),
        diag_json
    )
}

fn format_summary_json(gate: &str, outcome: &GateOutcome, diag_path: Option<&Path>) -> String {
    let info = outcome_info(outcome);
    format_summary_record(
        gate,
        info.status,
        info.code,
        info.name,
        &info.summary,
        diag_path,
    )
}

fn validate_summary_json_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(format!(
            "invalid summary json path {} (must be a file path)",
            path.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write summary json to symlink {} (fail-closed)",
                path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "refusing to write summary json to directory {} (fail-closed)",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent() {
        for anc in parent.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(anc) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to traverse symlink parent directory {} for summary json {} (fail-closed)",
                        anc.display(),
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn write_summary_json_payload(path: &Path, payload: &str) -> Result<(), String> {
    validate_summary_json_path(path)?;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p).map_err(|e| {
                format!(
                    "failed to create parent dir for summary json {}: {}",
                    path.display(),
                    e
                )
            })?;
            p
        }
        _ => Path::new("."),
    };

    let seq = SUMMARY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("summary.json"),
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp_path).map_err(|e| {
            format!(
                "failed to create temp summary json {}: {}",
                tmp_path.display(),
                e
            )
        })?;
        f.write_all(payload.as_bytes()).map_err(|e| {
            format!(
                "failed to write temp summary json {}: {}",
                tmp_path.display(),
                e
            )
        })?;
        f.sync_all().map_err(|e| {
            format!(
                "failed to sync temp summary json {}: {}",
                tmp_path.display(),
                e
            )
        })?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = validate_summary_json_path(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to promote summary json {}: {}",
            path.display(),
            e
        ));
    }
    Ok(())
}

fn write_summary_json(
    path: &Path,
    gate: &str,
    outcome: &GateOutcome,
    generated_diag: Option<&Path>,
) -> Result<(), String> {
    let payload = format_summary_json(gate, outcome, generated_diag);
    write_summary_json_payload(path, &payload)
}

fn write_summary_json_error(
    path: &Path,
    gate: &str,
    outcome_name: &str,
    msg: &str,
) -> Result<(), String> {
    let payload = format_summary_record(gate, "error", 2, outcome_name, msg, None);
    write_summary_json_payload(path, &payload)
}

fn fail_exit2(gate: &str, outcome_name: &str, msg: &str, summary_json: Option<&Path>) -> ExitCode {
    eprintln!("{}: {}", outcome_name, msg);
    if let Some(summary_path) = summary_json {
        if let Err(e) = write_summary_json_error(summary_path, gate, outcome_name, msg) {
            eprintln!("ERROR: {}", e);
        }
    }
    ExitCode::from(2)
}

fn report(
    gate: &str,
    outcome: GateOutcome,
    summary_json: Option<&Path>,
    generated_diag: Option<&Path>,
) -> ExitCode {
    let info = outcome_info(&outcome);
    if info.is_pass {
        println!("{}", info.name);
    } else if let Some(ref detail) = info.detail {
        eprintln!("{}: {}", info.name, detail);
    } else {
        eprintln!("{}", info.name);
    }

    if let Some(summary_path) = summary_json {
        if let Err(e) = write_summary_json(summary_path, gate, &outcome, generated_diag) {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    }
    if info.code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(info.code)
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.len() == 1 {
        match args[0].as_str() {
            "-h" | "--help" | "help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("patch-gate {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => {}
        }
    }
    let summary_json = match extract_opt(&mut args, "--summary-json") {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    };
    let gate_hint = args
        .first()
        .map(String::as_str)
        .unwrap_or("cli")
        .to_string();

    let log_file = match extract_opt(&mut args, "--log-file") {
        Ok(v) => v,
        Err(e) => return fail_exit2(&gate_hint, "ERROR", &e, summary_json.as_deref()),
    };
    let diag_out = match extract_opt(&mut args, "--diag-out") {
        Ok(v) => v,
        Err(e) => return fail_exit2(&gate_hint, "ERROR", &e, summary_json.as_deref()),
    };
    let manifest_opt = match extract_opt(&mut args, "--manifest") {
        Ok(v) => v,
        Err(e) => return fail_exit2(&gate_hint, "ERROR", &e, summary_json.as_deref()),
    };
    if args.is_empty() {
        usage();
        return fail_exit2(
            "cli",
            "ERROR",
            "missing subcommand",
            summary_json.as_deref(),
        );
    }

    let subcmd = args[0].clone();
    if let Err(e) = validate_subcommand_opts(
        subcmd.as_str(),
        args.len(),
        manifest_opt.is_some(),
        diag_out.as_deref(),
        summary_json.as_deref(),
        log_file.as_deref(),
    ) {
        let write_target = if SUMMARY_JSON_SUBCMDS.contains(&subcmd.as_str()) {
            summary_json.as_deref()
        } else {
            None
        };
        return fail_exit2(&subcmd, "ERROR", &e, write_target);
    }

    if let Some(ref sum_path) = summary_json {
        if let Err(e) = validate_summary_json_path(sum_path) {
            eprintln!("ERROR: {}", e);
            return ExitCode::from(2);
        }
    }

    let mut logger = match Logger::new(log_file.as_deref()) {
        Ok(l) => l,
        Err(e) => return fail_exit2(&subcmd, "ERROR", &e, summary_json.as_deref()),
    };

    match subcmd.as_str() {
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
                Err(e) => fail_exit2("gate0", "ERROR", &e, summary_json.as_deref()),
            },
            Err(e) => fail_exit2("gate0", "MANIFEST_ERROR", &e, summary_json.as_deref()),
        },
        "check" if args.len() == 1 => {
            let Some(ref mp) = manifest_opt else {
                usage();
                return fail_exit2(
                    "check",
                    "ERROR",
                    "check requires --manifest <manifest_file>",
                    summary_json.as_deref(),
                );
            };
            match Manifest::load(mp) {
                Ok(mf) => match run_npm_dir_manifest_check(&mf, &mut logger) {
                    Ok(out) => report("check", out, summary_json.as_deref(), None),
                    Err(e) => fail_exit2("check", "ERROR", &e, summary_json.as_deref()),
                },
                Err(e) => fail_exit2("check", "MANIFEST_ERROR", &e, summary_json.as_deref()),
            }
        }
        "check" if args.len() == 5 => {
            let Some(manifest_path) = manifest_opt.as_ref() else {
                return fail_exit2(
                    "check",
                    "ERROR",
                    "check requires --manifest <manifest_file> (Gate 0 upstream verification)",
                    summary_json.as_deref(),
                );
            };
            let loaded_manifest = match Manifest::load(manifest_path) {
                Ok(m) => m,
                Err(e) => {
                    return fail_exit2("check", "MANIFEST_ERROR", &e, summary_json.as_deref());
                }
            };
            match ParsedPatchSpec::load(Path::new(&args[4])) {
                Ok(spec) => match run_spec_check_with_diag(
                    Path::new(&args[1]),
                    &args[2],
                    &args[3],
                    &spec,
                    Some(&loaded_manifest),
                    diag_out.as_deref(),
                    &mut logger,
                ) {
                    Ok((out, generated_diag)) => report(
                        "check",
                        out,
                        summary_json.as_deref(),
                        generated_diag.as_deref(),
                    ),
                    Err(e) => fail_exit2("check", "ERROR", &e, summary_json.as_deref()),
                },
                Err(e) => fail_exit2("check", "SPEC_ERROR", &e, summary_json.as_deref()),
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
                Err(e) => return fail_exit2("gate1", "ERROR", &e, summary_json.as_deref()),
            };
            if args.len() != 3 {
                usage();
                return fail_exit2(
                    "gate1",
                    "ERROR",
                    "invalid arguments for gate1",
                    summary_json.as_deref(),
                );
            }
            match gate1_strict_apply(Path::new(&args[1]), Path::new(&args[2]), apply, &mut logger) {
                Ok(out) => report("gate1", out, summary_json.as_deref(), None),
                Err(e) => fail_exit2("gate1", "ERROR", &e, summary_json.as_deref()),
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
                return fail_exit2(
                    "gate2",
                    "ERROR",
                    "gate2 requires <file:sym1,sym2> with non-empty file and symbols",
                    summary_json.as_deref(),
                );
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
                Err(e) => fail_exit2("gate2", "ERROR", &e, summary_json.as_deref()),
            }
        }
        "gate3-hash" if args.len() == 3 => {
            let specs = vec![ProtectedFileSpec {
                path: PathBuf::from(&args[1]),
                sha256: args[2].clone(),
            }];
            match gate3_verify_protected_hashes(&specs, &mut logger) {
                Ok(out) => report("gate3-hash", out, summary_json.as_deref(), None),
                Err(e) => fail_exit2("gate3-hash", "ERROR", &e, summary_json.as_deref()),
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
            Err(e) => fail_exit2("gate4", "ERROR", &e, summary_json.as_deref()),
        },
        _ => {
            usage();
            fail_exit2(
                &subcmd,
                "ERROR",
                "invalid subcommand or argument count",
                summary_json.as_deref(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let seq = SUMMARY_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "patch-gate-main-test-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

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
    fn test_validate_subcommand_opts_rejects_unsupported_and_colliding_paths() {
        assert!(validate_subcommand_opts(
            "check",
            1,
            true,
            None,
            Some(Path::new("summary.json")),
            None
        )
        .is_ok());
        assert!(validate_subcommand_opts(
            "check",
            5,
            true,
            Some(Path::new("diag.md")),
            Some(Path::new("summary.json")),
            Some(Path::new("run.log"))
        )
        .is_ok());

        let err_manifest =
            validate_subcommand_opts("gate0", 3, true, None, None, None).unwrap_err();
        assert!(err_manifest.contains("--manifest is not supported"));

        let err_diag_npm =
            validate_subcommand_opts("check", 1, true, Some(Path::new("d.md")), None, None)
                .unwrap_err();
        assert!(err_diag_npm.contains("--diag-out is only supported"));

        let err_sum_hash =
            validate_subcommand_opts("hash-file", 2, false, None, Some(Path::new("s.json")), None)
                .unwrap_err();
        assert!(err_sum_hash.contains("--summary-json is not supported"));

        let err_collide_diag = validate_subcommand_opts(
            "check",
            5,
            true,
            Some(Path::new("./same.out")),
            Some(Path::new("same.out")),
            None,
        )
        .unwrap_err();
        assert!(err_collide_diag.contains("--summary-json and --diag-out"));

        let err_collide_log = validate_subcommand_opts(
            "gate3-hash",
            3,
            false,
            None,
            Some(Path::new("same.log")),
            Some(Path::new("./same.log")),
        )
        .unwrap_err();
        assert!(err_collide_log.contains("--summary-json and --log-file"));
    }

    #[test]
    fn test_json_escape_handles_special_and_control_chars() {
        let raw = "a\"b\\c\nd\re\tf\u{0007}日本語";
        assert_eq!(json_escape(raw), "a\\\"b\\\\c\\nd\\re\\tf\\u0007日本語");
    }

    #[test]
    fn test_truncate_summary_respects_char_limit_and_utf8() {
        let long = "あ".repeat(MAX_SUMMARY_CHARS + 50);
        let truncated = truncate_summary(&long, MAX_SUMMARY_CHARS);
        assert!(truncated.ends_with("... [truncated]"));
        assert!(truncated.chars().count() <= MAX_SUMMARY_CHARS);
    }

    #[test]
    fn test_all_gate_outcome_variants_map_consistently() {
        let cases: Vec<(GateOutcome, u8, &str, &str)> = vec![
            (GateOutcome::Pass, 0, "pass", "PASS"),
            (GateOutcome::Conflict("c".into()), 10, "fail", "CONFLICT"),
            (
                GateOutcome::AlreadyUpStreamedCandidate,
                11,
                "fail",
                "ALREADY_UPSTREAMED_CANDIDATE",
            ),
            (
                GateOutcome::WatchedSymbolTouched(vec!["s".into()]),
                12,
                "fail",
                "WATCHED_SYMBOL_TOUCHED",
            ),
            (
                GateOutcome::ProtectedFileModified("p".into()),
                13,
                "fail",
                "PROTECTED_FILE_MODIFIED",
            ),
            (
                GateOutcome::CommandFailed("cmd".into()),
                14,
                "fail",
                "COMMAND_FAILED",
            ),
            (
                GateOutcome::ReadinessFailedRolledBack("rb".into()),
                15,
                "fail",
                "READINESS_FAILED_ROLLED_BACK",
            ),
            (GateOutcome::LockBusy("lb".into()), 16, "fail", "LOCK_BUSY"),
            (
                GateOutcome::CrossDeviceLink("xd".into()),
                17,
                "fail",
                "CROSS_DEVICE_LINK",
            ),
            (
                GateOutcome::UpstreamPinMismatch("pm".into()),
                18,
                "fail",
                "UPSTREAM_PIN_MISMATCH",
            ),
            (
                GateOutcome::UpstreamSignatureInvalid("si".into()),
                19,
                "fail",
                "UPSTREAM_SIGNATURE_INVALID",
            ),
        ];
        for (outcome, expected_code, expected_status, expected_name) in cases {
            let info = outcome_info(&outcome);
            assert_eq!(info.code, expected_code);
            assert_eq!(info.status, expected_status);
            assert_eq!(info.name, expected_name);
            let json = format_summary_json("check", &outcome, None);
            assert!(json.contains(&format!("\"exit_code\":{expected_code}")));
            assert!(json.contains(&format!("\"outcome\":\"{expected_name}\"")));
        }
    }

    #[test]
    fn test_write_summary_json_atomic_0600_and_rejects_dir_and_symlinks() {
        let dir = unique_tmp_dir("write");
        let summary_path = dir.join("nested").join("summary.json");
        write_summary_json(&summary_path, "check", &GateOutcome::Pass, None).unwrap();
        let body = fs::read_to_string(&summary_path).unwrap();
        assert!(body.contains("\"exit_code\":0"));
        #[cfg(unix)]
        {
            let mode = fs::metadata(&summary_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "summary json must be mode 0600");
        }

        // Reject directory target
        let err_dir = write_summary_json(&dir, "check", &GateOutcome::Pass, None).unwrap_err();
        assert!(err_dir.contains("directory"));

        // Reject symlink target and leave victim untouched
        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            fs::write(&victim, "KEEP_ME").unwrap();
            let link = dir.join("summary-link.json");
            symlink(&victim, &link).unwrap();
            let err_link =
                write_summary_json(&link, "check", &GateOutcome::Pass, None).unwrap_err();
            assert!(err_link.contains("symlink"));
            assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP_ME");

            // Reject symlink parent directory
            let real_parent = dir.join("real-parent");
            fs::create_dir_all(&real_parent).unwrap();
            let sym_parent = dir.join("sym-parent");
            symlink(&real_parent, &sym_parent).unwrap();
            let under_sym = sym_parent.join("out.json");
            let err_parent =
                write_summary_json(&under_sym, "check", &GateOutcome::Pass, None).unwrap_err();
            assert!(err_parent.contains("symlink parent"));
            assert!(!real_parent.join("out.json").exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
