use patch_gate::{validate_output_path_no_symlink, Logger};
use std::fs;

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "patch-gate-test-{}-{}-{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

#[cfg(unix)]
#[test]
fn rejects_symlink_target_file() {
    let d = tmp("sym-target");
    let real = d.join("real.log");
    fs::write(&real, "x").unwrap();
    let link = d.join("link.log");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let err = validate_output_path_no_symlink(&link, "log file").unwrap_err();
    assert!(
        err.contains("refusing to write log file to symlink"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn rejects_symlink_parent_dir() {
    let d = tmp("sym-parent");
    let real_dir = d.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = d.join("linkdir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    let target = link_dir.join("out.json");
    let err = validate_output_path_no_symlink(&target, "summary json").unwrap_err();
    assert!(
        err.contains("refusing to traverse symlink parent directory"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn logger_rejects_symlink_parent_dir() {
    let d = tmp("logger-sym-parent");
    let real_dir = d.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = d.join("linkdir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    let target = link_dir.join("gate.log");
    let err = match Logger::new(Some(&target)) {
        Ok(_) => panic!("expected fail-closed"),
        Err(e) => e,
    };
    assert!(
        err.contains("refusing to traverse symlink parent directory"),
        "{err}"
    );
}

#[test]
fn accepts_normal_path() {
    let d = tmp("normal");
    let target = d.join("ok.log");
    validate_output_path_no_symlink(&target, "log file").unwrap();
    let mut logger = Logger::new(Some(&target)).unwrap();
    logger.log("hello");
    let body = fs::read_to_string(&target).unwrap();
    assert!(body.contains("hello"));
}
