//! Versions of Wisp's machine-readable formats, documented in PROTOCOL.md.
//!
//! Every JSON object Wisp writes for programs carries `"schema"` (its format
//! version) and `"kind"` (which object it is). Within one schema version Wisp
//! only adds fields, so clients must ignore fields they do not know. Removing
//! or renaming a field, changing its type or meaning, or removing a `status`
//! value bumps that format's schema version.

/// `--report` / `--stats-json` run reports (`kind` `run`), and the session
/// summary written when a session ends (`kind` `session`).
pub const REPORT: u32 = 1;
/// One session command result (`kind` `command`).
pub const COMMAND: u32 = 1;
/// The request lines `wisp session` reads.
pub const SESSION_INPUT: u32 = 1;
/// The `wisp import` summary (`kind` `import`).
pub const IMPORT: u32 = 1;
/// `wisp-image.json` written by `wisp import`.
pub const IMAGE_CONFIG: u32 = 1;
/// `wisp --version --json` itself (`kind` `version`).
pub const VERSION: u32 = 1;

/// The `wisp doctor --json` report (`kind` `doctor`).
pub const DOCTOR: u32 = 1;

/// Optional features this build has, for clients that need one before using
/// it. Names are only ever added.
pub const FEATURES: &[&str] = &[
    "detached-session",
    "doctor",
    "eval",
    "export",
    "export-rootfs",
    "image-config",
    "import",
    "import-sandbox",
    "input",
    "loopback",
    "net-proxy",
    "session",
    "setup",
];

fn arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "unknown"
    }
}

/// The `wisp --version --json` line.
pub fn version_json(version: &str) -> String {
    let mut out = format!("{{\"schema\":{VERSION},\"kind\":\"version\",\"version\":");
    crate::report::push_json_str(&mut out, version);
    out.push_str(",\"arch\":");
    crate::report::push_json_str(&mut out, arch());
    out.push_str(&format!(
        ",\"schemas\":{{\"report\":{REPORT},\"command\":{COMMAND},\"session_input\":{SESSION_INPUT},\
\"import\":{IMPORT},\"image_config\":{IMAGE_CONFIG},\"version\":{VERSION},\"doctor\":{DOCTOR}}},\"features\":["
    ));
    for (i, feature) in FEATURES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        crate::report::push_json_str(&mut out, feature);
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_json_matches_the_documented_example() {
        let golden = include_str!("../protocol/examples/version.json").trim_end();
        let actual = version_json("0.1.0").replace(&format!("\"arch\":\"{}\"", arch()), "\"arch\":\"x86_64\"");
        assert_eq!(actual, golden);
        crate::json::parse(&actual).unwrap();
    }

    #[test]
    fn features_are_sorted_and_unique() {
        assert!(FEATURES.windows(2).all(|w| w[0] < w[1]));
    }
}
