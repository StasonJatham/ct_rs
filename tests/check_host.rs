use std::process::Command;

#[test]
fn offline_checks_classify_hosts_and_assert_expectations() {
    let output = Command::new(env!("CARGO_BIN_EXE_ct_rs"))
        .args([
            "-r",
            "examples/rules.txt",
            "--check-host",
            "EDGE123.example",
            "--expect-match",
            "*.EXAMPLE.NET.",
            "--expect-miss",
            "otherexample.net",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "MATCH EDGE123.example\nMATCH *.EXAMPLE.NET.\nMISS otherexample.net\n"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_ct_rs"))
        .args(["-r", "examples/rules.txt", "--expect-miss", "example.net"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("MATCH example.net (expected MISS)"));
}

#[test]
fn offline_checks_reject_ip_addresses_as_inputs() {
    let output = Command::new(env!("CARGO_BIN_EXE_ct_rs"))
        .args(["-r", "examples/rules.txt", "--check-host", "192.0.2.1"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("use a hostname instead of an IP address")
    );
}
