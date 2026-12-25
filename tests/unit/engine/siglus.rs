use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_siglus_files() {
    let adapter = SiglusAdapter;
    let input_exe = DetectionEvidence::new(Architecture::X86, vec!["SiglusEngine.exe"]);
    assert_eq!(adapter.detect(&input_exe), DetectionResult::Match);

    let input_dat = DetectionEvidence::new(Architecture::X86, vec!["Gameexe.dat"]);
    assert_eq!(adapter.detect(&input_dat), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.exe"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["SiglusEngine.exe"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_siglus3_signature() {
    let adapter = SiglusAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x8B, 0x12, 0x8B, 0x4D, 0x08, 0x66, 0x8B, 0x45, 0x10, 0x66, 0x89, 0x04, 0x4A,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "SiglusEngine3");
    assert_eq!(candidates[0].address, 0x00400000 + off + 9);
}

#[test]
fn siglus4_hooks_past_the_call_with_the_textunion_reader() {
    let adapter = SiglusAdapter;
    let mut code = vec![0x90; 0x10];
    let sig = [
        0xC7, 0x47, 0x14, 0x07, 0x00, 0x00, 0x00, 0xC7, 0x47, 0x10, 0x00, 0x00, 0x00, 0x00, 0x66,
        0x89, 0x0F, 0x8B, 0xCF, 0x50, 0xE8,
    ];
    assert_eq!(sig.len(), 21);
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let s4: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "SiglusEngine4")
        .collect();
    assert_eq!(s4.len(), 1);
    assert_eq!(s4[0].address, 0x00400000 + off as usize + 25);
    let param = s4[0].config.hook_param(s4[0].address).unwrap();
    assert!(param.flags.contains(HookType::NO_CONTEXT));
    assert!(param.flags.contains(HookType::CODEC_UTF16));
    assert!(param.text_fun.is_some());
    assert!(param.filter_fun.is_some());
}

#[test]
fn other_hook_lands_on_the_e8_itself() {
    let adapter = SiglusAdapter;
    let mut code = vec![0x90; 0x10];
    let sig = crate::discovery::BytePattern::must_parse(SIGLUS4_PROBE)
        .bytes()
        .to_vec();
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let mut out = Vec::new();
    assert!(
        adapter.discover_other_hook(&ScanEvidence::new(Architecture::X86, vec![range]), &mut out)
    );
    assert_eq!(out[0].address, 0x00400000 + off as usize + 20);
    assert_eq!(out[0].config.name, "EmbedSiglus2");
}

#[cfg(target_arch = "x86")]
fn other_hook_text_union() -> [u8; 24] {
    let mut text_union = [0u8; 24];
    text_union[0..2].copy_from_slice(&0x75c5u16.to_le_bytes());
    text_union[2..4].copy_from_slice(&0x9662u16.to_le_bytes());
    text_union[0x10..0x14].copy_from_slice(&2u32.to_le_bytes());
    text_union[0x14..0x18].copy_from_slice(&7u32.to_le_bytes());
    text_union
}

#[cfg(target_arch = "x86")]
#[test]
fn other_hook_drops_the_scenario_thread() {
    let text_union = other_hook_text_union();

    let mut stack = [0usize; 4];
    stack[0] = text_union.as_ptr() as usize;
    stack[3] = 0;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    other_hook_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
}

#[cfg(target_arch = "x86")]
#[test]
fn other_hook_marks_a_name_thread() {
    let text_union = other_hook_text_union();

    let mark = 0x54u32;
    let mut stack = [0usize; 4];
    stack[0] = text_union.as_ptr() as usize;
    stack[3] = (&raw const mark) as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    other_hook_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_utf16(), &[0x75c5, 0x9662][..]);
    assert_eq!(split, Some(2));
}

#[cfg(target_arch = "x86")]
#[test]
fn other_hook_marks_an_other_thread() {
    let text_union = other_hook_text_union();

    let mark = 0x12u32;
    let mut stack = [0usize; 4];
    stack[0] = text_union.as_ptr() as usize;
    stack[3] = (&raw const mark) as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    other_hook_text_fun(&context, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_utf16(), &[0x75c5, 0x9662][..]);
    assert_eq!(split, Some(3));
}

#[test]
fn siglus2_accepts_both_probes_and_fixes_the_split() {
    let build = |probe: &[u8]| {
        let mut code = vec![0x90; 0x10];
        code.extend_from_slice(probe);
        code.extend_from_slice(&[0x90; 0x20]);
        ScanRange::new(0x00400000, code, true).expect("range")
    };
    let mut out = Vec::new();
    assert!(SiglusAdapter::scan_siglus2(
        &ScanEvidence::new(Architecture::X86, vec![build(&[0x3B, 0xD7, 0x75, 0x4B])]),
        &mut out
    ));
    let param = out[0].config.hook_param(out[0].address).unwrap();
    assert_eq!(param.offset, -32);
    assert!(param.flags.contains(HookType::FIXING_SPLIT));

    let mut out = Vec::new();
    assert!(SiglusAdapter::scan_siglus2(
        &ScanEvidence::new(
            Architecture::X86,
            vec![build(&[0x81, 0xFE, 0x0C, 0x30, 0x00, 0x00])]
        ),
        &mut out
    ));
    assert_eq!(out[0].config.name, "SiglusEngine2");
}

#[test]
fn siglus1_walks_back_to_the_push_minus_one() {
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x200];
    let sig_off = 0x100;
    code[sig_off..sig_off + 7]
        .copy_from_slice(crate::discovery::BytePattern::must_parse(SIGLUS1_SIG).bytes());
    let push_off = sig_off - 0x20;
    code[push_off..push_off + 2].copy_from_slice(&[0x6a, 0xff]);
    let range = ScanRange::new(base, code, true).expect("range");
    let mut out = Vec::new();
    assert!(SiglusAdapter::scan_siglus1(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        &mut out
    ));
    assert_eq!(out[0].address, base + push_off);
    assert_eq!(out[0].config.name, "SiglusEngine");
    assert!(out[0].config.text_fun.is_some());
}

#[test]
fn scenario_hook_walks_back_for_the_prologue() {
    let adapter = SiglusAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x1000];

    let decoy_off = 0x100;
    code[decoy_off..decoy_off + 4].copy_from_slice(&[0x55, 0x8b, 0xec, 0x6a]);

    let prologue_off = 0x600;
    code[prologue_off..prologue_off + 4].copy_from_slice(&[0x55, 0x8b, 0xec, 0x6a]);
    code[prologue_off + 4] = 0xff;

    let probe_off = 0x900;
    code[probe_off..probe_off + 4].copy_from_slice(&[0x3b, 0xd7, 0x75, 0x4b]);
    let range = ScanRange::new(base, code, true).expect("range");
    let mut out = Vec::new();
    assert!(
        adapter.discover_scenario(&ScanEvidence::new(Architecture::X86, vec![range]), &mut out)
    );
    assert_eq!(out[0].address, base + prologue_off);
    assert_eq!(out[0].config.name, "EmbedSiglus");

    assert_eq!(
        out[0].config.extraction.source,
        ExtractionSource::Register(Register::Ecx)
    );
    assert!(
        out[0]
            .config
            .hook_type
            .contains(HookType::EMBED_INSERT_SPACE_AFTER_UNENCODABLE)
    );
}

#[test]
fn h3_pair_requires_both_halves_and_reads_the_frame_byte() {
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x1000];

    code[0x11c..0x120].copy_from_slice(&[0xcc; 4]);
    let t_sig = crate::discovery::BytePattern::must_parse(H3T_SIG)
        .bytes()
        .to_vec();
    code[0x140..0x140 + t_sig.len()].copy_from_slice(&t_sig);

    let n_sig_off = 0x300;
    let mut n_sig = crate::discovery::BytePattern::must_parse(H3N_SIG)
        .bytes()
        .to_vec();
    assert_eq!(n_sig.len(), 41);
    n_sig[H3N_EBPOFF_BYTE] = 0xF0;
    code[n_sig_off..n_sig_off + n_sig.len()].copy_from_slice(&n_sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let mut pair = Vec::new();
    assert!(SiglusAdapter::scan_h3t(&input, &mut pair));
    assert!(SiglusAdapter::scan_h3n(&input, &mut pair));
    assert_eq!(pair[0].address, base + 0x120);
    assert_eq!(pair[0].config.name, "EmbedSiglus2");
    assert_eq!(pair[1].address, base + n_sig_off);
    assert_eq!(pair[1].config.name, "EmbedSiglus2_1");
    assert_eq!(pair[1].config.extraction.padding, 0);
    assert_eq!(
        H3N_EBP_OFFSET.load(std::sync::atomic::Ordering::Relaxed),
        0x10
    );

    let mut bare_bytes = vec![0x41; 0x800];
    let mut n_only = crate::discovery::BytePattern::must_parse(H3N_SIG)
        .bytes()
        .to_vec();
    n_only[H3N_EBPOFF_BYTE] = 0xF0;
    bare_bytes[0x400..0x400 + n_only.len()].copy_from_slice(&n_only);
    let bare_range = ScanRange::new(base, bare_bytes, true).unwrap();
    let mut pair = Vec::new();
    assert!(!SiglusAdapter::scan_h3t(
        &ScanEvidence::new(Architecture::X86, vec![bare_range]),
        &mut pair
    ));
}

#[test]
fn siglus4_filter_strips_the_nli_marker() {
    let mut buf = FilterBuffer::from_bytes(b"NNLIabcNLIdef");
    siglus4_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"Nabcdef".to_vec());
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_siglus_type1_rewrites_the_ecx_object_in_place() {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = 0x1000;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = 0x1000;
    }
    let config = HookConfig::embed_siglus(ExtractionSource::Register(Register::Ecx));
    let translated = utf16_bytes("ab");
    let write = embed_siglus_embed_callback(&config, &context, &translated).expect("write");
    let mut expected_inline = translated.clone();
    expected_inline.extend_from_slice(&[0, 0]);
    assert_eq!(
        write.ops[0],
        crate::engine::config::EmbedOp::InPlace {
            address: 0x1000,
            bytes: expected_inline,
        }
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_siglus_type2_reads_the_stack_slot_for_the_object_address() {
    let mut stack = [0usize; 4];
    stack[1] = 0x2000;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let config = HookConfig::embed_siglus(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))));
    let translated = utf16_bytes("ab");
    let write = embed_siglus_embed_callback(&config, &context, &translated).expect("write");
    match &write.ops[0] {
        crate::engine::config::EmbedOp::InPlace { address, .. } => assert_eq!(*address, 0x2000),
        other => panic!("expected InPlace, got {other:?}"),
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_siglus2_other_hook_reads_stack_slot_zero() {
    let mut stack = [0usize; 4];
    stack[0] = 0x3000;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let translated = utf16_bytes("cd");
    let write =
        embed_siglus2_other_embed_callback(&HookConfig::embed_siglus2(), &context, &translated)
            .expect("write");
    match &write.ops[0] {
        crate::engine::config::EmbedOp::InPlace { address, .. } => assert_eq!(*address, 0x3000),
        other => panic!("expected InPlace, got {other:?}"),
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_siglus2_h3t_reads_ecx_directly() {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = 0x4000;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = 0x4000;
    }
    let translated = utf16_bytes("ef");
    let write =
        embed_siglus2_h3t_embed_callback(&HookConfig::h3t(), &context, &translated).expect("write");
    match &write.ops[0] {
        crate::engine::config::EmbedOp::InPlace { address, .. } => assert_eq!(*address, 0x4000),
        other => panic!("expected InPlace, got {other:?}"),
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_siglus2_1_subtracts_ebpoff_from_ebp() {
    H3N_EBP_OFFSET.store(0x10, std::sync::atomic::Ordering::Relaxed);

    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ebp = 0x5010;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rbp = 0x5010;
    }
    let config = HookConfig::h3n();
    let translated = utf16_bytes("gh");
    let write = embed_siglus2_1_embed_callback(&config, &context, &translated).expect("write");
    match &write.ops[0] {
        crate::engine::config::EmbedOp::InPlace { address, .. } => assert_eq!(*address, 0x5000),
        other => panic!("expected InPlace, got {other:?}"),
    }
}

#[test]
fn siglus_embed_names_are_registered() {
    for name in ["EmbedSiglus", "EmbedSiglus2", "EmbedSiglus2_1"] {
        assert!(
            HookConfig::EMBED_FUN_NAMES.contains(&name),
            "{name}이 EMBED_FUN_NAMES에 있어야 한다"
        );
    }
    assert!(
        HookConfig::embed_siglus(ExtractionSource::Register(Register::Ecx))
            .embed_fun()
            .is_some()
    );
    assert!(HookConfig::embed_siglus2().embed_fun().is_some());
    assert!(HookConfig::h3t().embed_fun().is_some());
    assert!(HookConfig::h3n().embed_fun().is_some());
}
