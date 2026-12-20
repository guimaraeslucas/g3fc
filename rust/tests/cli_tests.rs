#![cfg(feature = "cli")]

use std::fs;
use std::process::Command;

use g3fc::ArchiveInfo;
use tempfile::TempDir;

fn g3fc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_g3fc")
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(g3fc_bin()).args(args).output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn cli_commands_and_flags_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let f1 = tmp.path().join("one.txt");
    let f2 = tmp.path().join("two.txt");
    fs::write(&f1, b"first file content").unwrap();
    fs::write(&f2, b"second file content").unwrap();

    let arc = tmp.path().join("cli.g3fc");
    let out_dir = tmp.path().join("extracted");
    let info_json = tmp.path().join("info.json");
    let got_out = tmp.path().join("got_two.txt");

    let arc_s = arc.to_str().unwrap();
    let f1_s = f1.to_str().unwrap();
    let f2_s = f2.to_str().unwrap();
    let out_s = out_dir.to_str().unwrap();
    let info_s = info_json.to_str().unwrap();
    let got_s = got_out.to_str().unwrap();

    let (code, ver, _) = run_cli(&["V"]);
    assert_eq!(code, 0);
    assert!(ver.contains("G3PIX G3FC Archiver 2.0"));

    let (code, help_create, _) = run_cli(&["h", "create"]);
    assert_eq!(code, 0);
    assert!(help_create.contains("--fec-scheme"));
    assert!(help_create.contains("--fec-shard-size"));

    let (code, help_ext, _) = run_cli(&["extract", "--help"]);
    assert_eq!(code, 0);
    assert!(help_ext.contains("--max-ratio"));

    for removed in [
        "del",
        "rm",
        "compact",
        "undelete",
        "xs",
        "extract-single",
        "hide",
        "unhide",
    ] {
        let (code, _, _) = run_cli(&[removed]);
        assert_eq!(code, 2, "removed alias {removed} should fail with exit 2");
    }

    let (code, _, _) = run_cli(&[
        "create",
        "-o",
        arc_s,
        "--fec-scheme",
        "none",
        "--fec-data",
        "4",
        f1_s,
    ]);
    assert_eq!(code, 1);

    let (code, _, err) = run_cli(&[
        "c",
        "-o",
        arc_s,
        "-p",
        "clipw",
        "--kdf-memory",
        "65536",
        "--kdf-iterations",
        "3",
        "--kdf-parallelism",
        "1",
        "--fec-scheme",
        "rs-cauchy",
        "--fec-data",
        "4",
        "--fec-parity",
        "2",
        "--fec-shard-size",
        "4KiB",
        f1_s,
    ]);
    assert_eq!(code, 0, "create stderr: {err}");

    let (code, _, err) = run_cli(&["a", "-p", "clipw", arc_s, f2_s]);
    assert_eq!(code, 0, "add stderr: {err}");

    let (code, info_raw, err) = run_cli(&["i", "-p", "clipw", "--json", arc_s]);
    assert_eq!(code, 0, "info stderr: {err}");
    let parsed: ArchiveInfo = serde_json::from_str(&info_raw).unwrap();
    assert_eq!(parsed.fec_data_shards, Some(4));
    assert_eq!(parsed.fec_parity_shards, Some(2));
    assert_eq!(parsed.fec_scheme, "rs-gf256-cauchy");

    let (code, _, err) = run_cli(&["info", "-p", "clipw", "-o", info_s, arc_s]);
    assert_eq!(code, 0, "info -o stderr: {err}");
    assert!(info_json.exists());

    let (code, _, _) = run_cli(&["s", "-p", "clipw", "--set", "hidden", arc_s, "one.txt"]);
    assert_eq!(code, 0);
    let (_, visible, _) = run_cli(&["l", "-p", "clipw", arc_s]);
    assert!(!visible.contains("one.txt"));
    let (_, with_hidden, _) = run_cli(&["l", "-p", "clipw", "--show-hidden", "--details", arc_s]);
    assert!(with_hidden.contains("one.txt"));
    let (code, _, _) = run_cli(&["status", "-p", "clipw", "--set", "normal", arc_s, "one.txt"]);
    assert_eq!(code, 0);

    let (code, found, _) = run_cli(&["f", "-p", "clipw", "--regex", arc_s, r"^two\.txt$"]);
    assert_eq!(code, 0);
    assert!(found.contains("two.txt") && !found.contains("one.txt"));

    let (code, got_stdout, _) = run_cli(&["g", "-p", "clipw", arc_s, "two.txt"]);
    assert_eq!(code, 0);
    assert_eq!(got_stdout, "second file content");

    let (code, _, _) = run_cli(&["get", "-p", "clipw", "-o", got_s, arc_s, "two.txt"]);
    assert_eq!(code, 0);
    assert_eq!(fs::read(&got_out).unwrap(), b"second file content");

    assert_eq!(run_cli(&["d", "-p", "clipw", arc_s, "one.txt"]).0, 0);
    assert_eq!(run_cli(&["r", "-p", "clipw", arc_s, "one.txt"]).0, 0);
    assert_eq!(run_cli(&["d", "-p", "clipw", arc_s, "one.txt"]).0, 0);
    assert_eq!(run_cli(&["p", "-p", "clipw", arc_s]).0, 0);

    let (code, ver_out, _) = run_cli(&["v", "-p", "clipw", arc_s]);
    assert_eq!(code, 0);
    assert!(ver_out.contains("valid=true"));

    let (code, _, _) = run_cli(&[
        "x",
        "-o",
        out_s,
        "-p",
        "clipw",
        "--max-file-size",
        "5B",
        arc_s,
    ]);
    assert_eq!(code, 1);

    let (code, _, err) = run_cli(&["x", "-o", out_s, "-p", "clipw", arc_s]);
    assert_eq!(code, 0, "extract stderr: {err}");
    assert_eq!(
        fs::read(out_dir.join("two.txt")).unwrap(),
        b"second file content"
    );
    assert!(!out_dir.join("one.txt").exists());

    let mut raw = fs::read(&arc).unwrap();
    raw[10] ^= 0xFF;
    fs::write(&arc, &raw).unwrap();
    let (code, rep_out, err) = run_cli(&["R", "-p", "clipw", arc_s]);
    assert_eq!(code, 0, "repair stderr: {err}");
    assert!(rep_out.contains("header=true"));

    let fec_auto = tmp.path().join("fec_auto.g3fc");
    let fec_auto_s = fec_auto.to_str().unwrap();
    let (code, _, err) = run_cli(&[
        "c",
        "-o",
        fec_auto_s,
        "--fec-data",
        "5",
        "--fec-parity",
        "2",
        f1_s,
    ]);
    assert_eq!(code, 0, "fec auto stderr: {err}");
    let (code, auto_info_raw, _) = run_cli(&["i", "--json", fec_auto_s]);
    assert_eq!(code, 0);
    let auto_info: ArchiveInfo = serde_json::from_str(&auto_info_raw).unwrap();
    assert_eq!(auto_info.fec_scheme, "rs-gf256-cauchy");
    assert_eq!(auto_info.fec_data_shards, Some(5));
    assert_eq!(auto_info.fec_parity_shards, Some(2));
}
