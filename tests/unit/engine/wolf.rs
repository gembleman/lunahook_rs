use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_wolf_files_and_guruguru_dll() {
    let adapter = WolfAdapter;

    let input_wolf = DetectionEvidence::new(Architecture::X86, vec!["data.wolf"]);
    assert_eq!(adapter.detect(&input_wolf), DetectionResult::Match);

    let input_cdatabase =
        DetectionEvidence::new(Architecture::X86, vec!["data/basicdata/cdatabase.dat"]);
    assert_eq!(adapter.detect(&input_cdatabase), DetectionResult::Match);

    let input_dll = DetectionEvidence::new(Architecture::X86, vec!["GuruGuruSMF4.dll"]);
    assert_eq!(adapter.detect(&input_dll), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["data.wolf"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_wolf3_and_wolf4_signatures() {
    let adapter = WolfAdapter;
    let mut code = vec![0x90; 0x10];

    let sig3 = [
        0xC7, 0x45, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x8B, 0x45, 0x94, 0x83, 0xE0, 0x01,
    ];
    let offset3 = code.len();
    code.extend_from_slice(&sig3);
    code.extend_from_slice(&[0x90; 0x40]);

    let sig4 = [
        0xC6, 0x45, 0xFC, 0x29, 0x8B, 0x8D, 0xE0, 0xEF, 0xFF, 0xFF, 0xE8, 0x11, 0x22, 0x33, 0x44,
        0x50, 0x8B, 0x4D, 0xE8, 0x2B, 0x4D, 0xEC,
    ];
    let offset4 = code.len();
    code.extend_from_slice(&sig4);
    code.extend_from_slice(&[0x90; 0x40]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);

    assert_eq!(candidates[0].config.name, "WolfRPG_String_Copy");
    assert_eq!(candidates[0].address, 0x00400000 + offset3 + 41);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Eax)
    );
    assert_eq!(
        candidates[0].config.extraction.indirect,
        Indirection::Indirect { index: 4 }
    );

    assert_eq!(candidates[1].config.name, "WolfRPG4");
    assert_eq!(candidates[1].address, 0x00400000 + offset4 + 16);
}

#[test]
fn hook5_prefers_the_matching_hook5_1_push_chain() {
    let adapter = WolfAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x2000];

    code[0x11fc..0x1200].copy_from_slice(&[0xcc; 4]);
    let fn_addr = base + 0x1200;
    let probe5: Vec<u8> = crate::discovery::BytePattern::must_parse(WOLF5_SIG)
        .bytes()
        .to_vec();
    code[0x1300..0x1300 + probe5.len()].copy_from_slice(&probe5);

    let sig51_off = 0x1600;
    let mut sig51 = vec![0x6a, 0x01];
    sig51.extend_from_slice(&[0x68, 1, 2, 3, 4]);
    sig51.extend_from_slice(&[0x68, 5, 6, 7, 8]);
    sig51.extend_from_slice(&[0x6a, 0x01, 0x6a, 0x00, 0xff, 0x77, 0x10, 0xff, 0x77, 0x18]);
    sig51.push(0xe8);
    assert_eq!(sig51.len(), WOLF5_1_E8 + 1);
    code[sig51_off..sig51_off + sig51.len()].copy_from_slice(&sig51);
    let call_site = base + sig51_off + WOLF5_1_E8;
    let rel = (fn_addr as i64 - (call_site as i64 + 5)) as i32;
    code[sig51_off + sig51.len()..sig51_off + sig51.len() + 4].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let w51: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "Wolf5_1")
        .collect();
    assert_eq!(w51.len(), 1);
    assert_eq!(w51[0].address, base + sig51_off + WOLF5_1_E8);
    let hp = w51[0].config.hook_param(w51[0].address).unwrap();
    assert_eq!(hp.offset, 28);

    assert!(!candidates.iter().any(|c| c.config.name == "Wolf5"));
}

#[test]
fn wolf7_guru_wolf8_and_wolf10_arms_fire() {
    let adapter = WolfAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x3000];

    let sig7 = crate::discovery::BytePattern::must_parse(WOLF7_SIG)
        .bytes()
        .to_vec();
    assert_eq!(sig7.len(), 42);
    code[0x100..0x100 + sig7.len()].copy_from_slice(&sig7);

    code[0x3ec..0x3f0].copy_from_slice(&[0xcc; 4]);
    let guru = crate::discovery::BytePattern::must_parse(GURU_SIG)
        .bytes()
        .to_vec();
    assert_eq!(guru.len(), 71);
    code[0x400..0x400 + guru.len()].copy_from_slice(&guru);

    let sig8 = crate::discovery::BytePattern::must_parse(WOLF8_SIG)
        .bytes()
        .to_vec();
    assert_eq!(sig8.len(), 47);
    code[0x600..0x600 + sig8.len()].copy_from_slice(&sig8);

    code[0x7bc..0x7c0].copy_from_slice(&[0xcc; 4]);
    let sig10 = crate::discovery::BytePattern::must_parse(WOLF10_SIG)
        .bytes()
        .to_vec();
    assert_eq!(sig10.len(), 39);
    code[0x800..0x800 + sig10.len()].copy_from_slice(&sig10);

    let range = ScanRange::new(base, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();

    let w7: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "Wolf7")
        .collect();
    assert_eq!(w7.len(), 1);
    assert_eq!(w7[0].address, base + 0x100 + 31);

    let guru: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "GuruGuruSMF4_2")
        .collect();
    assert_eq!(guru.len(), 1);

    assert_eq!(guru[0].address, base + 0x3f0);

    let w8: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "wolf8")
        .collect();
    assert_eq!(w8.len(), 1);
    assert_eq!(w8[0].address, base + 0x600);

    let w10: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "wolf10")
        .collect();
    assert_eq!(w10.len(), 1);
    assert_eq!(w10[0].address, base + 0x7c0);
    assert!(w10[0].config.text_fun.is_some());
    assert!(w10[0].config.hook_type.contains(HookType::CODEC_UTF16));
}

#[test]
fn embed_wolf_region_copies_translation_and_reports_new_size() {
    let (region, new_size) = embed_wolf_region(b"hi\0", 3, 10).expect("region");
    assert_eq!(region, b"hi\0".to_vec());
    assert_eq!(new_size, 2 + 3);
}

#[test]
fn embed_wolf_region_clamps_copy_to_capacity() {
    let (region, new_size) = embed_wolf_region(b"abcdef\0", 0, 3).expect("region");
    assert_eq!(region, b"abc".to_vec());
    assert_eq!(new_size, 6);
}

#[test]
fn embed_wolf_region_rejects_nonpositive_capacity() {
    assert!(embed_wolf_region(b"hi\0", 5, 0).is_none());
    assert!(embed_wolf_region(b"hi\0", 5, -1).is_none());
}

#[test]
fn wolf_glyph_trigger_request_targets_get_glyph_outline_w() {
    let request = wolf_glyph_trigger_request();
    assert_eq!(request.module, GLYPH_W_MODULE);
    assert_eq!(request.function, GLYPH_W_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineW");
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn wolf_glyph_trigger_filter_clears_fps_suffix() {
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_utf16(&wide("12.3 FPS"));
    wolf_glyph_trigger_filter(&mut buf, &hp);
    assert!(buf.is_empty());
}

#[test]
fn wolf_glyph_trigger_filter_clears_ver_prefix_either_case() {
    let hp = HookParam::default();
    let mut lower = FilterBuffer::from_utf16(&wide("ver 1.0.0"));
    wolf_glyph_trigger_filter(&mut lower, &hp);
    assert!(lower.is_empty());

    let mut upper = FilterBuffer::from_utf16(&wide("VER 1.0.0"));
    wolf_glyph_trigger_filter(&mut upper, &hp);
    assert!(upper.is_empty());
}

#[test]
fn wolf_glyph_trigger_filter_keeps_first_occurrence_and_dedups_repeat() {
    let hp = HookParam::default();
    let text = wide("wolf_glyph_trigger_filter_dedup_unique_marker_line");

    let mut first = FilterBuffer::from_utf16(&text);
    wolf_glyph_trigger_filter(&mut first, &hp);
    assert_eq!(first.as_utf16().into_owned(), text);

    let mut second = FilterBuffer::from_utf16(&text);
    wolf_glyph_trigger_filter(&mut second, &hp);
    assert!(second.is_empty());
}

mod wolf_trigger_chain {
    use super::*;
    use crate::context::HookContext;

    fn align_up(value: usize, align: usize) -> usize {
        (value + align - 1) & !(align - 1)
    }

    fn context_with_retaddr(retaddr_slot: &mut usize) -> HookContext {
        let mut hook: HookContext = unsafe { std::mem::zeroed() };
        hook.stack = retaddr_slot as *mut usize;
        hook
    }

    #[test]
    fn installs_candidate_through_full_reverse_xref_chain() {
        let len = 0x700000usize;
        let mut memory = vec![0u8; len];
        let raw_base = memory.as_mut_ptr() as usize;

        let addr1 = align_up(raw_base + 0x300000, 16);
        let marker1 = addr1 - raw_base - 4;
        memory[marker1..marker1 + 4].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);
        let retaddr = addr1 + 8;

        let c1 = addr1 + 0x50000;
        let rel1 = (addr1 as i64 - (c1 as i64 + 5)) as i32;
        let c1_off = c1 - raw_base;
        memory[c1_off] = 0xe8;
        memory[c1_off + 1..c1_off + 5].copy_from_slice(&rel1.to_le_bytes());

        let addr2 = c1 - 0x100;
        let marker2 = addr2 - raw_base - 4;
        memory[marker2..marker2 + 4].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

        let c2a = addr2 + 0x30000;
        let rel2a = (addr2 as i64 - (c2a as i64 + 5)) as i32;
        let c2a_off = c2a - raw_base;
        memory[c2a_off] = 0xe8;
        memory[c2a_off + 1..c2a_off + 5].copy_from_slice(&rel2a.to_le_bytes());

        let c2b = addr2 - 0x20000;
        let rel2b = (addr2 as i64 - (c2b as i64 + 5)) as i32;
        let c2b_off = c2b - raw_base;
        memory[c2b_off] = 0xe8;
        memory[c2b_off + 1..c2b_off + 5].copy_from_slice(&rel2b.to_le_bytes());

        let funcstart_addr = c2b - 0x50;
        let funcstart_off = funcstart_addr - raw_base;
        memory[funcstart_off..funcstart_off + 3].copy_from_slice(&[0x55, 0x8b, 0xec]);

        let mut retaddr_slot = retaddr;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = wolf_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, funcstart_addr);
        assert_eq!(candidates[0].config.name, "GuruGuruSMF4");
        assert!(candidates[0].config.filter.is_some());
    }

    #[test]
    fn misses_when_no_enclosing_function_for_retaddr() {
        let memory = vec![0u8; 0x900];
        let base = memory.as_ptr() as usize;
        let retaddr = base + 0x850;

        let mut retaddr_slot = retaddr;
        let mut hook = context_with_retaddr(&mut retaddr_slot);
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = wolf_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }
}
