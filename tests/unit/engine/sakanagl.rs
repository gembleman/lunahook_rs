use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(base: usize, bytes: Vec<u8>) -> ScanRange {
    ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module(SakanaglAdapter::MODULE)
}

#[test]
fn scan_detect_requires_sakanagl_module() {
    let tagged = ScanRange::new(0x4000, [0x90], true)
        .unwrap()
        .with_module("SAKANAGL.DLL");
    let input = ScanEvidence::new(Architecture::X64, [tagged]);
    assert_eq!(
        SakanaglAdapter::new().detect_with_scan(&input),
        DetectionResult::Match
    );
    let unrelated = ScanEvidence::new(
        Architecture::X64,
        [ScanRange::new(0x5000, [0x90], true)
            .unwrap()
            .with_module("other.dll")],
    );
    assert_eq!(
        SakanaglAdapter::new().detect_with_scan(&unrelated),
        DetectionResult::NoMatch
    );
    let loaded_only =
        ScanEvidence::new(Architecture::X64, []).with_loaded_modules([SakanaglAdapter::MODULE]);
    assert_eq!(
        SakanaglAdapter::new().detect_with_scan(&loaded_only),
        DetectionResult::Match
    );
}

#[test]
fn module_ranges_are_sorted_and_merged() {
    let left = ScanRange::new(0x7000, [0x90], true)
        .unwrap()
        .with_module(SakanaglAdapter::MODULE);
    let right = ScanRange::new(0x7001, [0x91], true)
        .unwrap()
        .with_module(SakanaglAdapter::MODULE);
    let input = ScanEvidence::new(Architecture::X64, [right, left]);
    let merged = merged_module_ranges(&input);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].bytes.as_slice(), [0x90, 0x91]);
}

#[test]
fn module_ranges_stop_at_first_non_executable_or_gap() {
    let first = ScanRange::new(0x2000, [0x90], true)
        .unwrap()
        .with_module_base(SakanaglAdapter::MODULE, 0x1000);
    let non_exec = ScanRange::new(0x2001, [0x91], false)
        .unwrap()
        .with_module_base(SakanaglAdapter::MODULE, 0x1000);
    let later = ScanRange::new(0x2002, [0x92], true)
        .unwrap()
        .with_module_base(SakanaglAdapter::MODULE, 0x1000);
    let input = ScanEvidence::new(Architecture::X64, [later, non_exec, first.clone()]);
    let merged = merged_module_ranges(&input);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].bytes.as_slice(), [0x90]);

    let gap = ScanRange::new(0x2003, [0x93], true)
        .unwrap()
        .with_module_base(SakanaglAdapter::MODULE, 0x1000);
    let input = ScanEvidence::new(Architecture::X64, [gap, first.clone()]);
    let merged = merged_module_ranges(&input);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].bytes.as_slice(), [0x90]);
}

#[test]
fn discover_ignores_signature_in_unrelated_module() {
    let mut bytes = vec![0x41; 0x4000];
    bytes[0x100..0x100 + SAKANAGL_SIGNATURE.len()].copy_from_slice(SAKANAGL_SIGNATURE);
    let range = ScanRange::new(0x8000, bytes, true)
        .unwrap()
        .with_module("other.dll");
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        SakanaglAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_skips_module_header_page() {
    let range = ScanRange::new(0x1100, SAKANAGL_SIGNATURE.to_vec(), true)
        .unwrap()
        .with_module_base(SakanaglAdapter::MODULE, 0x1000);
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        SakanaglAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_ignores_non_executable_sakanagl_range() {
    let range = ScanRange::new(0x2000, SAKANAGL_SIGNATURE.to_vec(), false)
        .unwrap()
        .with_module(SakanaglAdapter::MODULE);
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        SakanaglAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

fn evidence_with_signature(base: usize, sig_off: usize) -> ScanEvidence {
    let mut bytes = vec![0x41; 0x4000];
    bytes[sig_off..sig_off + SAKANAGL_SIGNATURE.len()].copy_from_slice(SAKANAGL_SIGNATURE);
    ScanEvidence::new(Architecture::X64, [executable(base, bytes)])
}

#[test]
fn detect_is_documented_no_match_for_the_custom_module_probe() {
    let adapter = SakanaglAdapter::new();
    let input = DetectionEvidence::new(Architecture::X64, ["sakanagl.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
    let x86 = DetectionEvidence::new(Architecture::X86, ["sakanagl.dll"]);
    assert_wrong_arch(adapter.detect(&x86), Architecture::X64, Architecture::X86);
}

#[test]
fn discover_reports_the_two_chained_hooks() {
    let adapter = SakanaglAdapter::new();
    let base = 0x100000usize;
    let input = evidence_with_signature(base, 0x2000);
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x2000 + SAVE_OFFSET);
    assert_eq!(candidates[1].address, base + 0x2000 + EMIT_OFFSET);
    assert_eq!(candidates[0].config.name, "sakanagldll");
}

#[test]
fn discover_is_no_match_without_the_signature() {
    let adapter = SakanaglAdapter::new();
    let input = ScanEvidence::new(
        Architecture::X64,
        [executable(0x100000, vec![0x41; 0x4000])],
    );
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
}

static SAVED_STR_TEST_GUARD: Mutex<()> = Mutex::new(());

#[test]
#[cfg(target_arch = "x86_64")]
fn save_and_emit_text_funs_share_the_slot() {
    let _guard = SAVED_STR_TEST_GUARD.lock().unwrap();
    let units: Vec<u32> = vec![0x41, 0x1F600, 0x306F];
    let buffer_ptr = units.as_ptr();
    let r8_slot: *const u32 = buffer_ptr;

    let mut save_ctx: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    save_ctx.r8 = &raw const r8_slot as usize;
    let mut buf = FilterBuffer::new();
    let mut split = None;
    let hp = HookParam::new(0);
    sakanagl_save_text_fun(&save_ctx, &hp, &mut buf, &mut split);
    assert!(*SAVED_STR.lock().unwrap() == (&raw const r8_slot as usize));

    let mut emit_ctx: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    emit_ctx.rax = units.len();
    sakanagl_emit_text_fun(&emit_ctx, &hp, &mut buf, &mut split);
    let mut expected = Vec::new();
    for u in &units {
        expected.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(buf.as_bytes(), expected);

    buf.clear();
    *SAVED_STR.lock().unwrap() = 0;
    sakanagl_emit_text_fun(&emit_ctx, &hp, &mut buf, &mut split);
    assert!(buf.is_empty());
    *SAVED_STR.lock().unwrap() = &raw const r8_slot as usize;
    buf.clear();
    emit_ctx.rax = 0;
    sakanagl_emit_text_fun(&emit_ctx, &hp, &mut buf, &mut split);
    assert!(buf.is_empty());

    *SAVED_STR.lock().unwrap() = 0;
}

#[test]
fn sakanagl_embed_writes_length_and_new_buffer_pointer() {
    use crate::engine::config::{EmbedOp, Register};

    let _guard = SAVED_STR_TEST_GUARD.lock().unwrap();
    *SAVED_STR.lock().unwrap() = 0x1234;
    let context: crate::context::HookContext = unsafe { std::mem::zeroed() };

    let mut translated = Vec::new();
    for unit in [0x41u32, 0x1F600] {
        translated.extend_from_slice(&unit.to_le_bytes());
    }
    translated.extend_from_slice(&[0, 0, 0, 0]);
    translated.extend_from_slice(&0x99u32.to_le_bytes());

    let write = sakanagl_embed_callback(&HookConfig::sakanagl_emit(), &context, &translated)
        .expect("write");
    let mut expected_buffer = Vec::new();
    for unit in [0x41u32, 0x1F600] {
        expected_buffer.extend_from_slice(&unit.to_le_bytes());
    }
    expected_buffer.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        write.ops,
        vec![
            EmbedOp::RegisterValue {
                register: Register::Rax,
                value: 2,
            },
            EmbedOp::PointerToMemory {
                slot_address: 0x1234,
                buffer: expected_buffer,
            },
        ]
    );

    *SAVED_STR.lock().unwrap() = 0;
}

#[test]
fn sakanagl_embed_skips_when_no_str_is_saved() {
    let _guard = SAVED_STR_TEST_GUARD.lock().unwrap();
    *SAVED_STR.lock().unwrap() = 0;
    let context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    assert!(sakanagl_embed_callback(&HookConfig::sakanagl_emit(), &context, &[0u8; 8]).is_none());
}

#[test]
fn sakanagl_is_registered_for_embed_write_back() {
    assert!(HookConfig::sakanagl_emit().embed_fun().is_some());
    assert!(HookConfig::sakanagl_save().embed_fun().is_none());
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"sakanagldll"));
}
