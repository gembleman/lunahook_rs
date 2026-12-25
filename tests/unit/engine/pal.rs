use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_dll_pal() {
    let adapter = PalAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["dll/Pal.dll"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["Pal.dll"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn old_hooks_the_cmp_at_plus_eight() {
    let adapter = PalAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(OLD_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100 + 8);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -8);
            assert_eq!(param.split, 0);
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.flags.contains(HookType::DATA_INDIRECT));
            assert!(param.flags.contains(HookType::USING_SPLIT));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn new2_hooks_the_match_on_stack2() {
    let adapter = PalAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(NEW2_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 8);
            assert!(param.flags.contains(HookType::USING_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn new1_hooks_the_sub_esp_78_variant() {
    let adapter = PalAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(NEW1_SIG)
        .bytes()
        .to_vec();
    bytes[0x180..0x180 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            let new1: Vec<_> = candidates
                .iter()
                .filter(|c| c.address == 0x10000 + 0x180)
                .collect();
            assert_eq!(new1.len(), 1);
            let param = new1[0].config.hook_param(new1[0].address).unwrap();
            assert_eq!(param.offset, 8);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::EMBED_ABLE));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.text_fun.is_some());
            assert!(param.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn redcheris_resolves_to_the_enclosing_function_on_edx() {
    let adapter = PalAdapter;
    let base = 0x10000usize;
    let mut bytes = vec![0x41; 0x400];
    bytes[0x11c..0x120].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let sig = crate::discovery::BytePattern::must_parse(REDCHERIS_SIG)
        .bytes()
        .to_vec();
    bytes[0x140..0x140 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(base, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            let gate: Vec<_> = candidates
                .iter()
                .filter(|c| c.config.name == "Pal" && c.address == base + 0x120)
                .collect();
            assert_eq!(gate.len(), 1);
            let config = gate[0].config;
            let param = config.hook_param(gate[0].address).unwrap();
            assert_eq!(param.offset, -16);
            assert!(param.flags.contains(HookType::EMBED_AFTER_NEW));
            assert_eq!(config.line_separator, &[0x3c_u16, 0x62, 0x72, 0x3e][..]);
            assert!(param.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn ruby_remove_keeps_span_inner_text() {
    let mut buf = FilterBuffer::from_bytes(b"x<r size=2>AB</r>y<c>CD</c>z<s t>EF</s>!");
    pal_ruby_remove(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"xAByCDzEF!".to_vec());

    let mut open = FilterBuffer::from_bytes(b"a<c b>c");
    pal_ruby_remove(&mut open, &HookParam::default());
    assert_eq!(open.as_bytes(), b"a<c b>c".to_vec());
}

#[test]
fn new1_text_fun_trims_the_control_spans() {
    use crate::context::HookContext;
    let mut context: HookContext = unsafe { std::mem::zeroed() };

    let line = b"<c 12>\x82\xa0\x82\xa2</c>\0";
    let storage = line.as_ptr() as usize;
    let mut stack: [usize; 4] = [0; 4];
    stack[2] = storage;
    context.stack = stack.as_mut_ptr();
    let hp = HookParam::default();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    pal_new1_text_fun(&context, &hp, &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), &b"\x82\xa0\x82\xa2"[..]);
}

#[test]
fn new1_rebuild_appends_suffix_and_terminates() {
    let bytes = pal_new1_rebuild(b"translated\0", b"</c>", 100);
    assert_eq!(bytes, b"translated</c>\0");
}

#[test]
fn new1_rebuild_truncates_to_capacity() {
    let bytes = pal_new1_rebuild(b"abcdef\0", b"XYZ", 4);
    assert_eq!(bytes, b"abcd\0");
}
