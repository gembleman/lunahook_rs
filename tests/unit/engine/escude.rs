use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

#[test]
fn detect_matches_configure_cfg_and_gfx_bin() {
    let adapter = EscudeAdapter;
    let input_match = DetectionEvidence::new(Architecture::X86, vec!["configure.cfg", "gfx.bin"]);
    assert_eq!(adapter.detect(&input_match), DetectionResult::Match);

    let input_cfg_only = DetectionEvidence::new(Architecture::X86, vec!["configure.cfg"]);
    assert_eq!(adapter.detect(&input_cfg_only), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["configure.cfg", "gfx.bin"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_resolves_the_imul_probe_to_its_function_head() {
    let adapter = EscudeAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x400];

    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);

    let sig = [0x76, 0x0a, 0x49, 0x0f, 0xaf, 0x48, 0x0c];
    code[0x120..0x127].copy_from_slice(&sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);

    let hp: HookParam = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(candidates[0].config.name, "Escude");
    assert!(hp.flags.contains(HookType::USING_SPLIT));
    assert!(hp.flags.contains(HookType::NO_CONTEXT));
    assert!(hp.flags.contains(HookType::EMBED_DYNA_SJIS));
    assert!(candidates[0].config.text_fun.is_some());

    assert!(candidates[0].config.split.is_none());
}

#[test]
fn filter_replaces_r_tag_with_newline_and_collapses_ruby() {
    let mut buf = FilterBuffer::from_bytes(b"line<r>next<ruby x='y'>base</ruby>!");
    escude_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"line\nnextbase!");
}

#[test]
fn escudeltrim_strips_one_leading_ascii_tag_only() {
    let storage = b"<tag>text";
    let addr = storage.as_ptr() as usize;
    assert_eq!(
        escudeltrim(addr),
        addr + b"<tag>".len(),
        "the byte after the first '>'"
    );

    let plain = b"text";
    assert_eq!(
        escudeltrim(plain.as_ptr() as usize),
        plain.as_ptr() as usize
    );

    let open = b"<tag";
    assert_eq!(escudeltrim(open.as_ptr() as usize), open.as_ptr() as usize);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_recomputes_prefix_from_the_current_arg_text() {
    let text = b"<r>hello\0";
    let mut arg = [0u8; 0x20 + std::mem::size_of::<usize>()];
    let text_ptr = text.as_ptr() as usize;
    arg[0x20..0x20 + std::mem::size_of::<usize>()].copy_from_slice(&text_ptr.to_ne_bytes());

    let mut slots = [0usize; 2];
    slots[1] = arg.as_ptr() as usize;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let write = escude_embed_callback(&HookConfig::escude(), &context, b"translated\0")
        .expect("embed result");
    let expected_slot = arg.as_ptr() as usize + 0x20;
    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: b"<r>translated\0".to_vec(),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn embed_skips_when_arg_pointer_is_invalid() {
    let mut slots = [0usize; 2];
    slots[1] = usize::MAX;
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    assert!(escude_embed_callback(&HookConfig::escude(), &context, b"translated\0").is_none());
}
