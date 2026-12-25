use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence, ScanRange};

#[test]
fn detect_matches_ypf_and_rejects_noblesse() {
    let adapter = YurisAdapter;

    let input_ypf = DetectionEvidence::new(Architecture::X86, vec!["data.ypf"]);
    assert_eq!(adapter.detect(&input_ypf), DetectionResult::Match);

    let input_pac = DetectionEvidence::new(Architecture::X86, vec!["pac/main.ypf"]);
    assert_eq!(adapter.detect(&input_pac), DetectionResult::Match);

    let input_noblesse =
        DetectionEvidence::new(Architecture::X86, vec!["data.ypf", "noblesse.exe"]);
    assert_eq!(adapter.detect(&input_noblesse), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["data.ypf"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_yuris4_signature() {
    let adapter = YurisAdapter;
    let mut code = vec![0x90; 0x20];
    let sig_bytes = [
        0x52, 0x68, 0x00, 0x42, 0x5C, 0x00, 0xFF, 0x15, 0x11, 0x22, 0x33, 0x44, 0x83, 0xC4, 0x0C,
        0xEB, 0x5F, 0xFF, 0x35, 0x55, 0x66, 0x77, 0x88, 0x52,
    ];
    code.extend_from_slice(&sig_bytes);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "YU-RIS4");
    assert_eq!(candidates[0].address, 0x00400020 + 12);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Edx)
    );
}

#[test]
fn discover_full_locates_textout_call_for_yuris2() {
    let adapter = YurisAdapter;
    let textout_target = 0x77011000;
    let mut code = vec![0x90; 0x1000];
    let call_off = 0x10;
    let slot_off = 0x80;
    let base = 0x00400000usize;

    code[call_off] = 0xFF;
    code[call_off + 1] = 0x15;
    code[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    code[slot_off..slot_off + 4].copy_from_slice(&(textout_target as u32).to_le_bytes());

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            TEXTOUT_MODULE,
            TEXTOUT_SYMBOL,
            textout_target,
        )],
    );

    let res = adapter.discover_full(&input, Some(&exports));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "YU-RIS2");
    assert_eq!(candidates[0].address, 0x00400010);
}

#[test]
fn yuris5_hooks_the_real_prologue_on_ecx() {
    let adapter = YurisAdapter;
    let mut code = vec![0x90; 0x10];
    let off = code.len();
    code.extend_from_slice(crate::discovery::BytePattern::must_parse(YURIS5_SIG).bytes());
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let s5: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "YU-RIS5")
        .collect();
    assert_eq!(s5.len(), 1);
    assert_eq!(s5[0].address, 0x00400000 + off);
    let hp = s5[0].config.hook_param(s5[0].address).unwrap();
    assert_eq!(hp.offset, -12);
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
}

#[test]
fn yuris6_resolves_the_index_through_the_checkbefore_probe() {
    let adapter = YurisAdapter;
    let base = 0x00400000usize;
    let build = |disp: u8| {
        let mut code = vec![0x41; 0x80];
        let check_off = 0x20;
        let check = crate::discovery::BytePattern::must_parse(YURIS6_CHECKBEFORE)
            .bytes()
            .to_vec();
        assert_eq!(check.len(), YURIS6_CHECK_LEN);
        code[check_off..check_off + check.len()].copy_from_slice(&check);
        code[check_off + 2] = disp;
        let sig_off = check_off + check.len();
        code[sig_off..sig_off + crate::discovery::BytePattern::must_parse(YURIS6_SIG).len()]
            .copy_from_slice(crate::discovery::BytePattern::must_parse(YURIS6_SIG).bytes());
        ScanRange::new(base, code, true).unwrap()
    };

    let range = build(0x77);
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let s6: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "YU-RIS6")
        .collect();
    assert_eq!(s6.len(), 1);
    let hp = s6[0].config.hook_param(s6[0].address).unwrap();
    assert_eq!(hp.index, 0x77);

    let mut code = vec![0x41; 0x80];
    code[0x40..0x40 + crate::discovery::BytePattern::must_parse(YURIS6_SIG).len()]
        .copy_from_slice(crate::discovery::BytePattern::must_parse(YURIS6_SIG).bytes());
    let range = ScanRange::new(base, code, true).unwrap();
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let s6: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "YU-RIS6")
        .collect();
    let hp = s6[0].config.hook_param(s6[0].address).unwrap();
    assert_eq!(hp.index, YURIS6_DEFAULT_INDEX as i32);
}

#[test]
fn yuris7_gates_on_edi_and_clamps_to_two_bytes() {
    use crate::context::HookContext;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    let text = b"ab\0";
    let storage = text.as_ptr() as usize;
    let stack: [usize; 2] = [0, 0];
    set_context_registers(&mut context, storage, 0x70);
    context.stack = stack.as_ptr() as *mut usize;
    let hp = HookParam::default();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    yuris7_text_fun(&context, &hp, &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"ab".to_vec());
    assert_eq!(split, Some(0x70));

    set_context_registers(&mut context, storage, 0x10);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    yuris7_text_fun(&context, &hp, &mut buffer, &mut split);
    assert!(buffer.as_bytes().is_empty());

    let bg = b"BG\0";
    set_context_registers(&mut context, bg.as_ptr() as usize, 0x60);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    yuris7_text_fun(&context, &hp, &mut buffer, &mut split);
    assert!(buffer.as_bytes().is_empty());
}

#[cfg(target_arch = "x86_64")]
fn set_context_registers(context: &mut HookContext, edx_storage: usize, edi: usize) {
    context.rdx = edx_storage;
    context.rdi = edi;
}
#[cfg(target_arch = "x86")]
fn set_context_registers(context: &mut HookContext, edx_storage: usize, edi: usize) {
    context.edx = edx_storage;
    context.edi = edi;
}

#[test]
fn yuris8_hooks_the_trailing_e8_and_yields_yuris9() {
    let adapter = YurisAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(YURIS8_SIG)
        .bytes()
        .to_vec();
    assert_eq!(sig.len(), 44);
    let off = 0x100;
    code[off..off + sig.len()].copy_from_slice(&sig);

    let e8_disp = off + YURIS8_E8 + 1;
    let call_site = base + off + YURIS8_E8;
    let target = base + 0x300;
    let rel = (target as i64 - (call_site as i64 + 5)) as i32;
    code[e8_disp..e8_disp + 4].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let s8: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "yuris8")
        .collect();
    assert_eq!(s8.len(), 1);
    assert_eq!(s8[0].address, base + off + YURIS8_E8);
    let s9: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "yuris9")
        .collect();
    assert_eq!(s9.len(), 1);
    assert_eq!(s9[0].address, target);
    let hp = s9[0].config.hook_param(target).unwrap();
    assert!(hp.flags.contains(HookType::FULL_STRING));
    assert!(hp.text_fun.is_some());
}

#[test]
fn codepagechecker_detects_the_international_push() {
    let adapter = YurisAdapter;
    let wcmb = 0x7700_1234usize;
    let mut code = vec![0x41; 0x100];
    let probe_off = 0x40;
    code[probe_off..probe_off + 7].copy_from_slice(&[0x68, 0xa4, 0x03, 0x00, 0x00, 0xff, 0x15]);
    code[probe_off + 7..probe_off + 11].copy_from_slice(&(wcmb as u32).to_le_bytes());
    let range = ScanRange::new(0x00400000, code, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(adapter.codepagechecker(&input, Some(wcmb)), 65001);

    let other = ScanRange::new(0x00400000, vec![0x41; 0x100], true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![other]);
    assert_eq!(adapter.codepagechecker(&input, Some(wcmb)), 0);
}

#[test]
fn yuris6_filter_dedupes_then_strips_the_ruby_spans() {
    let mut hp = HookParam::default();

    let line = b"x\x81\x83AB\x81\x5ECD\x81\x84y=z";
    let mut buf = FilterBuffer::from_bytes(line);
    yuris6_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"xABy-z".to_vec());

    hp.codepage = 65001;
    let wide_line = b"\xE2\x89\xAAAB\xEF\xBC\x8FCD\xE2\x89\xABz".to_vec();
    let mut buf = FilterBuffer::from_bytes(&wide_line);
    yuris6_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"ABz".to_vec());
}
