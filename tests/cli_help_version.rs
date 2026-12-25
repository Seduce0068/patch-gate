use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_patch-gate")
}

#[test]
fn cli_help_flags_exit_zero_and_write_usage_to_stdout() {
    for arg in ["-h", "--help", "help"] {
        let out = Command::new(bin_path()).arg(arg).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "arg={arg}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stdout.contains("Usage:"), "arg={arg}, stdout={stdout}");
        assert!(
            stdout.contains("patch-gate gate0"),
            "arg={arg}, stdout={stdout}"
        );
        assert!(
            stdout.contains("patch-gate -h | --help | help"),
            "arg={arg}, stdout={stdout}"
        );
        assert!(
            stdout.contains("patch-gate -V | --version"),
            "arg={arg}, stdout={stdout}"
        );
        assert!(stderr.is_empty(), "arg={arg}, stderr={stderr}");
    }
}

#[test]
fn cli_version_flags_exit_zero_and_write_version_to_stdout() {
    let expected = format!("patch-gate {}\n", env!("CARGO_PKG_VERSION"));
    for arg in ["-V", "--version"] {
        let out = Command::new(bin_path()).arg(arg).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "arg={arg}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stdout, expected, "arg={arg}");
        assert!(stderr.is_empty(), "arg={arg}, stderr={stderr}");
    }
}

#[test]
fn cli_no_args_and_invalid_subcommand_exit_two_and_write_to_stderr() {
    let no_args = Command::new(bin_path()).output().unwrap();
    assert_eq!(no_args.status.code(), Some(2));
    assert!(no_args.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&no_args.stderr);
    assert!(stderr.contains("Usage:"), "stderr={stderr}");
    assert!(stderr.contains("missing subcommand"), "stderr={stderr}");

    for args in [
        &["nonexistent-subcommand"][..],
        &["--unknown-flag"][..],
        &["-h", "extra"][..],
        &["--version", "extra"][..],
    ] {
        let out = Command::new(bin_path()).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        assert!(out.stdout.is_empty(), "args={args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("Usage:"), "args={args:?}, stderr={stderr}");
        assert!(
            stderr.contains("invalid subcommand or argument count"),
            "args={args:?}, stderr={stderr}"
        );
    }
}
