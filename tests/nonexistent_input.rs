//! A missing input file must be reported as an error, not silently analyzed as empty data.

use std::path::Path;
use std::process::Command;

#[test]
fn missing_input_file_fails_with_an_error() {
    let missing_path = Path::new("/nonexistent/binwalk-cli-test-file");
    let output = Command::new(env!("CARGO_BIN_EXE_binwalk"))
        .arg(missing_path)
        .output()
        .expect("failed to run binwalk");

    assert!(
        !output.status.success(),
        "binwalk should fail for a missing input file"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Failed to read") && stderr.contains(&missing_path.display().to_string()),
        "expected a read error mentioning the missing path, got: {stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("signatures"),
        "binwalk should not report analysis results for a missing file"
    );
}

#[test]
fn missing_input_file_with_extraction_fails_without_creating_output_directory() {
    let workdir = tempfile::tempdir().unwrap();
    let output_directory = workdir.path().join("extractions");
    let missing_path = workdir.path().join("missing.bin");

    let output = Command::new(env!("CARGO_BIN_EXE_binwalk"))
        .args(["-e", "-d"])
        .arg(&output_directory)
        .arg(&missing_path)
        .output()
        .expect("failed to run binwalk");

    assert!(
        !output.status.success(),
        "binwalk should fail for a missing input file"
    );
    assert!(
        !output_directory.exists(),
        "extraction directory should not be created when the input file is missing"
    );
}
