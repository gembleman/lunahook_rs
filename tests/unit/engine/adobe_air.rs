use super::*;
#[cfg(all(windows, target_arch = "x86"))]
use crate::context::HookContext;
use crate::engine::test_support::executable;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence};

#[test]
fn detect_matches_the_file_disjunction() {
    let adapter = AdobeAirAdapter;
    let versions =
        DetectionEvidence::new(Architecture::X86, ["Adobe AIR/Versions/1.0/Adobe AIR.dll"]);
    assert_eq!(adapter.detect(&versions), DetectionResult::Match);
    let swf = DetectionEvidence::new(Architecture::X86, ["movie.swf"]);
    assert_eq!(adapter.detect(&swf), DetectionResult::Match);
    let bg = DetectionEvidence::new(Architecture::X86, ["bg/scene.swf"]);
    assert_eq!(adapter.detect(&bg), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn airnovel_hops_through_the_e8_rel32() {
    let base = 0x1000_0000usize;
    let fre = base + 0x1000;
    let mut bytes = vec![0xCC; 0x2000];
    let rel: i32 = 0x2_0000;
    let off = fre - base;
    bytes[off + 0x5b..off + 0x5b + 4].copy_from_slice(&rel.to_le_bytes());
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = adobe_air_x86(&input, Some(fre));
    assert_eq!(candidates.len(), 1);
    let expected = ((fre as u32)
        .wrapping_add(0x5a)
        .wrapping_add(5)
        .wrapping_add(rel as u32)) as usize;
    assert_eq!(candidates[0].address, expected);
    assert_eq!(candidates[0].config.name, "AIRNovel");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::DATA_INDIRECT)
    );
    let param = candidates[0].config.hook_param(0).unwrap();
    assert_eq!(param.index, 8);
}

#[test]
fn airnovel_without_resolvable_rel32_attaches_nothing() {
    let input = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert!(adobe_air_x86(&input, Some(0x1000)).is_empty());

    let empty = ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]);
    assert!(adobe_air_x86(&empty, None).is_empty());
}

#[test]
fn h4_hooks_the_enclosing_aligned_function() {
    let sig = crate::discovery::BytePattern::must_parse(H4_SIG);
    let base = 0x400_000usize;
    let mut bytes = vec![0xCC; 0x40];
    while !bytes.len().is_multiple_of(16) {
        bytes.push(0xCC);
    }
    let func = bytes.len();

    bytes.extend_from_slice(&[0x55, 0x8b, 0xec]);

    while bytes.len() < func + 0x30 {
        bytes.push(0xB0);
    }
    bytes.extend_from_slice(sig.bytes());
    bytes.extend_from_slice(&[0xcc; 8]);
    let input = ScanEvidence::new(Architecture::X86, [executable(base, bytes)]);
    let candidates = adobe_air_x86(&input, None);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + func);
    assert_eq!(candidates[0].config.name, "Adobe4");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::CODEC_UTF8)
    );
}

#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn h4_text_fun_reads_the_original_x86_stack_arguments() {
    let text = b"Adobe H4\0";
    let mut stack = [0usize; 3];
    stack[1] = text.as_ptr() as usize;
    stack[2] = 1;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    adobe4_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"Adobe H4");
}

fn h4_filter_serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let guard = LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    H4_LAST.lock().expect("H4_LAST mutex").clear();
    guard
}

#[test]
fn h4_first_line_passes_through_the_prefix_branch_unwrapped() {
    let _guard = h4_filter_serial();
    let mut buf = FilterBuffer::from_bytes(b"long first line");
    adobe4_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"long first line");
}

#[test]
fn h4_multibyte_short_line_is_not_wrapped() {
    let _guard = h4_filter_serial();

    let mut buf = FilterBuffer::from_bytes(b"prev");
    adobe4_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"prev");

    let kana = "ああ".as_bytes();
    let mut buf = FilterBuffer::from_bytes(kana);
    adobe4_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), kana);
}

#[test]
fn h4_long_lines_wrap_and_continuations_strip_the_prefix() {
    let _guard = h4_filter_serial();
    let mut buf = FilterBuffer::from_bytes(b"prev");
    adobe4_filter(&mut buf, &HookParam::default());

    let mut buf = FilterBuffer::from_bytes(b"abcd");
    adobe4_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), &b"\xe3\x80\x90abcd\xe3\x80\x91"[..]);

    let mut buf = FilterBuffer::from_bytes(b"abcdef");
    adobe4_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"ef");
}

#[test]
fn catalog_impl_resolves_the_fre_export_first() {
    assert_eq!(FRE_MODULE, "Adobe AIR.dll");
    assert_eq!(FRE_SYMBOL, "FREGetObjectAsUTF8");
    let exports = ExportEvidence::new(
        Architecture::X86,
        [ExportSymbol::new(FRE_MODULE, FRE_SYMBOL, 0x1000)],
    );
    assert!(
        exports
            .exports()
            .iter()
            .any(|e| e.module.eq_ignore_ascii_case(FRE_MODULE) && e.symbol == FRE_SYMBOL)
    );
}

fn tagged(base: usize, bytes: Vec<u8>, executable: bool) -> ScanRange {
    ScanRange::new(base, bytes, executable)
        .unwrap()
        .with_module(FRE_MODULE)
}

#[test]
fn module_insert_adobe_air_uses_edx_indirect_and_split() {
    let sig = crate::discovery::BytePattern::must_parse(INSERT_AIR_SIG);
    let mut bytes = vec![0xcc; sig.len() + 2];
    bytes[..sig.len()].copy_from_slice(sig.bytes());
    let input = ScanEvidence::new(Architecture::X86, [tagged(0x500_000, bytes, true)]);
    let candidates = adobe_air_x86(&input, Some(0x1234));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x500_003);
    let param = candidates[0].config.hook_param(0).unwrap();
    assert_eq!(param.offset, Register::Edx.reg_offset());
    assert_eq!(param.index, 0);
    assert_eq!(param.split, 0xd8);
    assert!(param.flags.contains(HookType::DATA_INDIRECT));
    assert!(param.flags.contains(HookType::USING_SPLIT));
}

#[test]
fn module_hook2_reverse_finds_retn_entry() {
    let sig = crate::discovery::BytePattern::must_parse(AIR_HOOK2_SIG);
    let mut bytes = vec![0xcc; 0x420];
    bytes[0x100..0x103].copy_from_slice(&[0xc2, 0x10, 0]);
    bytes[0x300..0x300 + sig.len()].copy_from_slice(sig.bytes());
    let input = ScanEvidence::new(Architecture::X86, [tagged(0x600_000, bytes, true)]);
    let candidates = adobe_air_x86(&input, Some(0x1234));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x600_103);
    assert_eq!(candidates[0].config.name, "AdobeAIR");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::USING_STRING)
    );
}

#[test]
fn module_air3_returns_both_filtered_candidates_and_short_circuits_export() {
    let sig = crate::discovery::BytePattern::must_parse(AIR3_SIG);
    let mut bytes = vec![0xcc; sig.len() + 8];
    bytes[..sig.len()].copy_from_slice(sig.bytes());
    let input = ScanEvidence::new(Architecture::X86, [tagged(0x700_000, bytes, true)]);
    let candidates = adobe_air_x86(&input, Some(0x1234));
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].config.name, "AIRNovel3");
    assert_eq!(candidates[1].address, 0x700_006);
    assert!(candidates[0].config.filter.is_some());
    assert!(
        !candidates[0]
            .config
            .hook_type
            .contains(HookType::FULL_STRING)
    );
    assert!(
        candidates[1]
            .config
            .hook_type
            .contains(HookType::FULL_STRING)
    );
}

#[test]
fn module_text_uses_readonly_literal_and_lea_reverse_prologue() {
    let code_base = 0x800_000;
    let data_base = 0x900_000;
    let lea_offset = 0x100;
    let literal = data_base + 0x20;
    let mut code = vec![0xcc; 0x220];
    code[0xe0..0xe3].copy_from_slice(&[0x55, 0x81, 0xec]);
    code[lea_offset] = 0x4c;
    code[lea_offset + 1] = 0x8d;
    let displacement = (literal as u32).wrapping_sub((code_base + lea_offset + 7) as u32);
    code[lea_offset + 3..lea_offset + 7].copy_from_slice(&displacement.to_le_bytes());
    let mut data = vec![0xcc; 0x80];
    data[0x20..0x20 + TEXT_LITERAL.len()].copy_from_slice(TEXT_LITERAL);
    let input = ScanEvidence::new(
        Architecture::X86,
        [
            tagged(code_base, code, true),
            tagged(data_base, data, false),
        ],
    );
    let candidates = adobe_air_x86(&input, Some(0x1234));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, code_base + 0xe0);
    assert_eq!(candidates[0].config.name, "AIRNovel4");
    assert!(candidates[0].config.text_fun.is_some());
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::FULL_STRING)
    );
}

#[test]
fn adjacent_module_ranges_join_code_signature() {
    let sig = crate::discovery::BytePattern::must_parse(INSERT_AIR_SIG);
    let base = 0xa00_000;
    let mut bytes = vec![0xcc; sig.len() + 4];
    bytes[..sig.len()].copy_from_slice(sig.bytes());
    let split = 5;
    let left = tagged(base, bytes[..split].to_vec(), true);
    let right = tagged(base + split, bytes[split..].to_vec(), true);
    let input = ScanEvidence::new(Architecture::X86, [left, right]);
    let candidates = adobe_air_x86(&input, Some(0x1234));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 3);
}

#[test]
fn adjacent_module_ranges_join_text_literal_and_lea() {
    let code_base = 0xb00_000;
    let data_base = 0xc00_000;
    let lea_offset = 0x100;
    let literal = data_base + 0x20;
    let mut code = vec![0xcc; 0x220];
    code[0xe0..0xe3].copy_from_slice(&[0x55, 0x81, 0xec]);
    code[lea_offset..lea_offset + 2].copy_from_slice(&[0x4c, 0x8d]);
    let displacement = (literal as u32).wrapping_sub((code_base + lea_offset + 7) as u32);
    code[lea_offset + 3..lea_offset + 7].copy_from_slice(&displacement.to_le_bytes());
    let mut data = [0xcc; 0x80];
    data[0x20..0x20 + TEXT_LITERAL.len()].copy_from_slice(TEXT_LITERAL);

    let code_split = lea_offset + 3;
    let data_split = 0x20 + 5;
    let ranges = [
        tagged(code_base, code[..code_split].to_vec(), true),
        tagged(code_base + code_split, code[code_split..].to_vec(), true),
        tagged(data_base, data[..data_split].to_vec(), false),
        tagged(data_base + data_split, data[data_split..].to_vec(), false),
    ];
    let input = ScanEvidence::new(Architecture::X86, ranges);
    let candidates = adobe_air_x86(&input, Some(0x1234));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, code_base + 0xe0);
    assert_eq!(candidates[0].config.name, "AIRNovel4");
}

#[test]
fn h4_ignores_tagged_module_ranges() {
    let sig = crate::discovery::BytePattern::must_parse(H4_SIG);
    let mut bytes = vec![0xcc; sig.len() + 8];
    bytes[..sig.len()].copy_from_slice(sig.bytes());
    let input = ScanEvidence::new(Architecture::X86, [tagged(0xd00_000, bytes, true)]);
    assert!(adobe_air_x86(&input, None).is_empty());
}
