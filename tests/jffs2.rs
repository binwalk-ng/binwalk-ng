mod common;

#[test]
fn integration_test() {
    const SIGNATURE_TYPE: &str = "jffs2";
    const INPUT_FILE_NAME: &str = "jffs2.image";
    common::integration_test(SIGNATURE_TYPE, INPUT_FILE_NAME);
}

#[test]
fn extraction_test() {
    // The sample image was built with `mkfs.jffs2 -r` over the shared sample
    // tree (see tests/testdata/scripts/generate_samples.py): `readme.txt` at
    // the filesystem root holds the reference payload, and `docs/install.txt`
    // sits in a subdirectory. Extraction is internal, so the filesystem
    // contents land directly in the extraction directory.
    common::extract_and_verify("jffs2", "jffs2.image", |output_directory| {
        let readme = std::fs::read(output_directory.join("readme.txt"))
            .expect("extracted readme.txt should exist at the extraction root");
        assert_eq!(readme, common::reference_payload());

        let install = std::fs::read(output_directory.join("docs").join("install.txt"))
            .expect("extracted docs/install.txt should exist");
        assert_eq!(install, b"installed documentation\n".repeat(20));
    });
}
