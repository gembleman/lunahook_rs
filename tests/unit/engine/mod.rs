use super::{Architecture, ScanEvidence, ScanRange};

#[test]
fn module_tag_matching_is_case_insensitive_and_path_safe() {
    let range = ScanRange::new(0x1000, [0xcc], true)
        .unwrap()
        .with_module(r"C:\sample\VM60.DLL");
    assert!(range.is_module("vm60.dll"));
    assert!(!range.is_module("rvmm.dll"));
    let untagged = ScanEvidence::new(
        Architecture::X86,
        [ScanRange::new(0x2000, [0xcc], true).unwrap()],
    );
    assert_eq!(untagged.ranges()[0].module(), None);
}
