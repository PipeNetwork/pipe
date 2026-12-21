//! The private selection is also a safety switch for older CLI builds.
use std::process::Command;

#[cfg(feature = "private-storage")]
#[test]
fn format_probe_does_not_open_or_initialize_a_profile() {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pipe"))
        .env_clear()
        .env("PIPE_STORAGE_POLICY", home.path().join("absent"))
        .env("PIPE_STORAGE_HOME", home.path().join("absent"))
        .args(["--no-input", "node", "storage", "compatibility"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"private_storage_v1\":true}\n");
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn private_profile_cannot_use_legacy_storage() {
    let root = tempfile::tempdir().unwrap();
    // Check selectors independently, including a private candidate with no
    // policy or profile variables at all.
    for selector in [
        Some("PIPE_STORAGE_POLICY"),
        Some("PIPE_STORAGE_HOME"),
        Some("PIPE_STORAGE_PASSPHRASE_FILE"),
        Some("PIPE_STORAGE_RELAY_ONLY"),
        #[cfg(feature = "private-storage")]
        None,
    ] {
        for args in [
            vec!["s3", "setup"],
            vec!["s3", "ls"],
            vec!["s3", "credential", "create"],
            vec!["storage", "setup"],
            vec!["storage", "bucket", "list"],
            vec![
                "profile",
                "create",
                "test",
                "--s3-endpoint",
                "https://example.org",
            ],
            vec!["profile", "set", "--bucket", "test"],
            vec!["init"],
            vec!["upload-file", "missing", "s3://test/missing"],
            vec!["sync", "missing", "s3://test/"],
            #[cfg(not(any(feature = "private-storage", all(unix, feature = "p2p-lab"))))]
            vec!["storage", "init"],
        ] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_pipe"));
            cmd.env_clear();
            if let Some(key) = selector {
                cmd.env(key, root.path().join("missing"));
            }
            let output = cmd
                .env("PIPE_CLI_STATE_DIR", root.path().join("state"))
                .env("HOME", root.path())
                .args(["--no-input", "--yes"])
                .args(&args)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("legacy storage is on hold"),
                "{selector:?} {args:?}"
            );
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        }
    }
}

#[cfg(feature = "private-storage")]
#[test]
fn private_help_isolated_and_review_file_does_not_conflict_with_global_output() {
    use clap::Parser;
    use pipe::Cli;
    let id = "01".repeat(32);
    for subcommand in ["create", "set"] {
        let help = Command::new(env!("CARGO_BIN_EXE_pipe"))
            .args(["profile", subcommand, "--help"])
            .output()
            .unwrap();
        assert!(help.status.success());
        let help = String::from_utf8(help.stdout).unwrap().to_lowercase();
        assert!(help.contains("--control-api-url"));
        assert!(!help.contains("bucket") && !help.contains("s3-endpoint"));
    }
    let _ = Cli::try_parse_from([
        "pipe",
        "--output",
        "json",
        "storage",
        "migrate",
        "request",
        "original",
        "--record",
        &id,
        "--host",
        &id,
        "--request",
        "record.json",
    ])
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pipe"))
        .args(["storage", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let (help, _) = text.split_once("Options:").expect("missing global options");
    for cmd in [
        "upload", "download", "login", "init", "pair", "migrate", "search", "resume",
    ] {
        assert!(help.contains(cmd), "{cmd}");
    }
    for cmd in ["s3", "bucket", "credential", "managed-", "webhooks"] {
        assert!(!help.to_lowercase().contains(cmd), "{cmd}");
    }
}
