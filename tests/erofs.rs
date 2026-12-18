mod common;

#[test]
fn integration_test() {
    const SIGNATURE_TYPE: &str = "erofs";
    const INPUT_FILE_NAME: &str = "erofs.image";
    common::integration_test(SIGNATURE_TYPE, INPUT_FILE_NAME);
}
