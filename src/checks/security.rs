//! Real-kernel suite with explicit rootfs configuration. The Python driver handles prerequisites,
//! delegation, disposable fixtures, bounded probes, and the JSON report.
use std::{env, path::Path, process::Command};

#[test]
fn real_kernel_security_suite() {
    let rootfs = env::var_os("WISP_TEST_ROOTFS")
        .expect("set WISP_TEST_ROOTFS to a trusted unpacked Alpine rootfs");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/checks/security.py");
    let mut command = Command::new("python3");
    command.arg(script).arg("--rootfs").arg(rootfs)
        .arg("--binary").arg(env!("CARGO_BIN_EXE_wisp"));
    if let Some(parent) = env::var_os("WISP_TEST_CGROUP") {
        command.arg("--cgroup-parent").arg(parent);
    }
    if let Some(report) = env::var_os("WISP_SECURITY_REPORT") {
        command.arg("--report").arg(report);
    }
    let status = command.status().expect("could not execute Python security driver");
    assert!(status.success(), "security suite failed with {status}; inspect its JSON report and output");
}
