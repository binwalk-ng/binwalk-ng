mod common;

#[test]
fn integration_test() {
    const SIGNATURE_TYPE: &str = "erofs";
    const INPUT_FILE_NAME: &str = "erofs.image";
    common::integration_test(SIGNATURE_TYPE, INPUT_FILE_NAME);
}

#[test]
fn compressed_integration_test() {
    const SIGNATURE_TYPE: &str = "erofs";
    const INPUT_FILE_NAME: &str = "erofs.compressed.image";
    common::integration_test(SIGNATURE_TYPE, INPUT_FILE_NAME);
}

#[test]
fn compressed_extraction_test() {
    // The sample image was built with `mkfs.erofs -zlz4hc,12` over the shared
    // sample tree (see tests/testdata/scripts/generate_samples.py). Extracting
    // it exercises the crate's streaming reader over compressed inodes.
    common::extract_and_verify("erofs", "erofs.compressed.image", |output_directory| {
        let root = output_directory.join("erofs-root");
        let readme =
            std::fs::read(root.join("readme.txt")).expect("extracted readme.txt should exist");
        assert_eq!(readme, common::reference_payload());

        let install = std::fs::read(root.join("docs").join("install.txt"))
            .expect("extracted docs/install.txt should exist");
        assert_eq!(install, b"installed documentation\n".repeat(20));
    });
}
