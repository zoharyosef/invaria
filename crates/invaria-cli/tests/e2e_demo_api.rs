#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

use serde_json::Value;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn demo_api_binary() -> PathBuf {
    static BIN_PATH: OnceLock<PathBuf> = OnceLock::new();
    BIN_PATH
        .get_or_init(|| {
            let invaria_exe = PathBuf::from(env!("CARGO_BIN_EXE_invaria"));
            let dir = invaria_exe
                .parent()
                .expect("invaria binary must have parent dir");
            let exe_name = if cfg!(windows) {
                "demo-api.exe"
            } else {
                "demo-api"
            };
            let candidate = dir.join(exe_name);
            if !candidate.exists() {
                let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .and_then(Path::parent)
                    .expect("workspace root");
                let cargo_bin =
                    std::env::var_os("CARGO").unwrap_or_else(|| std::ffi::OsString::from("cargo"));
                let status = Command::new(cargo_bin)
                    .current_dir(workspace_root)
                    .args(["build", "--quiet", "-p", "demo-api"])
                    .status()
                    .expect("failed to build demo-api");
                assert!(status.success(), "cargo build -p demo-api failed");
            }
            assert!(
                candidate.exists(),
                "expected demo-api binary at {}",
                candidate.display()
            );
            candidate
        })
        .clone()
}

fn spawn_demo_api(patched: bool) -> (ChildGuard, String) {
    let bin = demo_api_binary();
    let mut cmd = Command::new(bin);
    cmd.args(["--port", "0"]);
    if patched {
        cmd.arg("--patched");
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::inherit());

    let mut child = cmd.spawn().expect("spawn demo-api");
    let stdout = child.stdout.take().expect("demo-api stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("read startup line from demo-api");

    let prefix = "demo-api listening on ";
    let rest = line
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("unexpected demo-api startup line: {line}"));
    let url = rest
        .split_whitespace()
        .next()
        .expect("listening URL")
        .to_string();

    (ChildGuard(child), url)
}

fn run_invaria_verify(base_url: &str, json_out: &Path, sarif_out: &Path) -> std::process::Output {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let config_path = workspace_root.join("examples/demo-api/invariants.yaml");

    Command::new(env!("CARGO_BIN_EXE_invaria"))
        .current_dir(workspace_root)
        .env("INVARIA_BASE_URL", base_url)
        .env("DEMO_TOKEN_TENANT_A", "demo-token-tenant-a")
        .env("DEMO_TOKEN_TENANT_B", "demo-token-tenant-b")
        .args(["verify", "--config"])
        .arg(&config_path)
        .arg("--json")
        .arg(json_out)
        .arg("--sarif")
        .arg(sarif_out)
        .output()
        .expect("execute invaria verify")
}

#[test]
fn e2e_vulnerable_demo_api_detects_all_three_violations_without_secret_leaks() {
    let (_guard, base_url) = spawn_demo_api(false);
    let tmp = tempfile::tempdir().expect("tempdir");
    let json_path = tmp.path().join("report.json");
    let sarif_path = tmp.path().join("report.sarif");

    let output = run_invaria_verify(&base_url, &json_path, &sarif_path);
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 for vulnerable demo-api, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let json_raw = std::fs::read_to_string(&json_path).expect("read json");
    let sarif_raw = std::fs::read_to_string(&sarif_path).expect("read sarif");

    for text in [&*stdout, &*stderr, &json_raw, &sarif_raw] {
        assert!(!text.contains("demo-token-tenant-a"), "secret A leaked");
        assert!(!text.contains("demo-token-tenant-b"), "secret B leaked");
    }

    let json_val: Value = serde_json::from_str(&json_raw).expect("valid json");
    assert_eq!(json_val["total_violations"], 3);

    let sarif_val: Value = serde_json::from_str(&sarif_raw).expect("valid sarif");
    let results = sarif_val["runs"][0]["results"]
        .as_array()
        .expect("sarif results array");
    assert_eq!(results.len(), 3);

    let rule_ids: Vec<&str> = results
        .iter()
        .filter_map(|r| r["ruleId"].as_str())
        .collect();
    assert!(rule_ids.contains(&"INV-001"));
    assert!(rule_ids.contains(&"INV-002"));
    assert!(rule_ids.contains(&"INV-003"));

    for result in results {
        let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("artifactLocation.uri");
        assert_eq!(uri, "examples/demo-api/invariants.yaml");
        assert!(!uri.starts_with('/'));
        assert!(!uri.contains(':'));
    }
}

#[test]
fn e2e_patched_demo_api_passes_with_zero_violations() {
    let (_guard, base_url) = spawn_demo_api(true);
    let tmp = tempfile::tempdir().expect("tempdir");
    let json_path = tmp.path().join("report.json");
    let sarif_path = tmp.path().join("report.sarif");

    let output = run_invaria_verify(&base_url, &json_path, &sarif_path);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit code 0 for patched demo-api, stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json_val: Value = serde_json::from_str(&std::fs::read_to_string(&json_path).expect("json"))
        .expect("valid json");
    assert_eq!(json_val["total_violations"], 0);

    let sarif_val: Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).expect("sarif"))
            .expect("valid sarif");
    assert_eq!(
        sarif_val["runs"][0]["results"].as_array().map(Vec::len),
        Some(0)
    );
}
