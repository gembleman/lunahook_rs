use super::*;
use crate::engine::test_support::{assert_wrong_arch, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_both_file_all_evidence() {
    let adapter = Ages7Adapter::new();
    let both = DetectionEvidence::new(Architecture::X64, ["obb/pack.bin", "erc_nospfx.dll"]);
    assert_eq!(adapter.detect(&both), DetectionResult::Match);

    let cased = DetectionEvidence::new(Architecture::X64, ["OBB\\PACK.BIN", "ERC_NOSPFX.DLL"]);
    assert_eq!(adapter.detect(&cased), DetectionResult::Match);

    let one_only = DetectionEvidence::new(Architecture::X64, ["obb/pack.bin"]);
    assert_eq!(adapter.detect(&one_only), DetectionResult::NoMatch);

    let wrong_second = DetectionEvidence::new(Architecture::X64, ["obb/pack.bin", "other.dll"]);
    assert_eq!(adapter.detect(&wrong_second), DetectionResult::NoMatch);

    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn x86_is_explicitly_unsupported() {
    let input = DetectionEvidence::new(Architecture::X86, ["obb/pack.bin", "erc_nospfx.dll"]);
    assert_wrong_arch(
        Ages7Adapter::new().detect(&input),
        Architecture::X64,
        Architecture::X86,
    );
}

#[test]
fn part1_hooks_raw_match_and_enclosing_function_with_distinct_names() {
    let adapter = Ages7Adapter::new();

    let mut bytes = vec![0x41u8; 0x60];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x20..0x20 + AGES7_1_SIGNATURE.len()].copy_from_slice(&AGES7_1_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x1020);
    assert_eq!(candidates[0].config.name, "Ages7_1");
    assert_eq!(candidates[1].address, 0x1010);
    assert_eq!(candidates[1].config.name, "Ages7_3");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING
            .union(HookType::CODEC_UTF8)
            .union(HookType::NO_CONTEXT)
    );
}

#[test]
fn part3_hooks_match_plus_3() {
    let mut bytes = vec![0x41u8; 0x40];
    bytes[0x10..0x10 + AGES7_3_SIGNATURE.len()].copy_from_slice(&AGES7_3_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = Ages7Adapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1000 + 0x10 + 3);
    assert_eq!(candidates[0].config.name, "Ages7_4");
}

#[test]
fn h4_runs_only_when_all_three_parts_failed() {
    let mut bytes = vec![0x41u8; 0x80];
    bytes[0x10..0x10 + AGES7_5_SIGNATURE.len()].copy_from_slice(&AGES7_5_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = Ages7Adapter::new().discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1000 + 0x10 + 33);
    assert_eq!(candidates[0].config.name, "Ages7_5");
}

#[test]
fn all_parts_concatenate_when_each_matches() {
    let mut bytes = vec![0x41u8; 0x100];
    bytes[0x0c] = 0xc3;
    bytes[0x0d] = 0xcc;
    bytes[0x0e] = 0xcc;
    bytes[0x0f] = 0xcc;
    bytes[0x10..0x10 + AGES7_1_SIGNATURE.len()].copy_from_slice(&AGES7_1_SIGNATURE);
    bytes[0x30..0x30 + AGES7_2_SIGNATURE.len()].copy_from_slice(&AGES7_2_SIGNATURE);
    bytes[0x50..0x50 + AGES7_3_SIGNATURE.len()].copy_from_slice(&AGES7_3_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = Ages7Adapter::new().discover(&input).candidates().to_vec();
    assert!(!candidates.is_empty());
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();

    assert_eq!(
        names,
        ["Ages7_1", "Ages7_3", "Ages7_2", "Ages7_3", "Ages7_4"]
    );
    assert_eq!(candidates[1].address, 0x1010);
    assert_eq!(candidates[3].address, 0x1010);
    assert_eq!(candidates[4].address, 0x1000 + 0x50 + 3);

    assert!(!names.contains(&"Ages7_5"));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn ages7_5_text_fun_concatenates_name_and_transformed_text() {
    use crate::context::X64HookContext;

    let name: &[u8] = b"na\\wme\0";
    let text: &[u8] = b"line1\\w\\p\\nline2\0";
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.r8 = name.as_ptr() as usize;
    context.rdi = text.as_ptr() as usize;

    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"stale");
    let mut split = Some(0x1234);

    ages7_5_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(
        buffer.as_bytes(),
        b"na\\wme"
            .iter()
            .chain(b"line1\nline2")
            .copied()
            .collect::<Vec<u8>>()
            .as_slice()
    );

    assert_eq!(split, Some(0x1234));
}
