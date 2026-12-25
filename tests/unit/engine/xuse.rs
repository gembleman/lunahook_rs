use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_cd_bv_glob() {
    let adapter = XuseAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["CD/BV01.pak"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["BV01.pak"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn xuse1_hooks_plus_seven_with_edi_and_split() {
    let adapter = XuseAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(XUSE1_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100 + 7);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, -36);
            assert_eq!(param.split, 12);
            assert!(param.flags.contains(HookType::CODEC_ANSI_BE));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert_eq!(candidates[0].config.name, "XUSE");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn xuse2_hooks_the_push_with_eax_and_zero_split() {
    let adapter = XuseAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(XUSE2_SIG)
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
            assert_eq!(param.offset, -8);
            assert_eq!(param.split, 0);
            assert_eq!(candidates[0].config.name, "XUSE2");
        }
        other => panic!("expected Found, got {other:?}"),
    }
    let mut buf = FilterBuffer::from_bytes(b" \0 \0 ");
    let buf2 = FilterBuffer::from_bytes(b" \0 \0 ");
    xuse2_filter(&mut buf, &HookParam::default());
    assert!(buf.is_empty());
    let mut keep = FilterBuffer::from_bytes(b"a");
    xuse2_filter(&mut keep, &HookParam::default());
    assert_eq!(keep.as_bytes(), b"a");
    assert!(!buf2.is_empty());
}

fn write_e8_call(bytes: &mut [u8], base: usize, calladdr: usize, target: usize) {
    let now = calladdr + 5;
    let rel = (target as i64 - now as i64) as i32;
    let idx = calladdr - base;
    bytes[idx] = 0xE8;
    bytes[idx + 1..idx + 5].copy_from_slice(&rel.to_le_bytes());
}

#[test]
fn xusex_with_export_hooks_enclosing_function_of_embed_pattern() {
    let adapter = XuseAdapter;
    let base = 0x00400000usize;
    let target = 0x7777_0000usize;
    let mut bytes = vec![0x41u8; 0x2000];

    let xusex_sig = crate::discovery::BytePattern::must_parse(XUSEX_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + xusex_sig.len()].copy_from_slice(&xusex_sig);

    let slot = base + 0x800;
    bytes[0x800..0x804].copy_from_slice(&(target as u32).to_le_bytes());

    let func_start = 0x1000usize;
    bytes[func_start - 4..func_start].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    bytes[func_start..func_start + 6].copy_from_slice(&XUSE1_EMBED_PREFIX);
    bytes[func_start + 6] = 0xFF;
    bytes[func_start + 7] = 0x15;
    bytes[func_start + 8..func_start + 12].copy_from_slice(&(slot as u32).to_le_bytes());
    bytes[func_start + 12..func_start + 14].copy_from_slice(&XUSE1_EMBED_SUFFIX);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover_with_export(&input, Some(target));
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + func_start);
    assert_eq!(candidates[0].config, HookConfig::xuse_embed());
}

#[test]
fn xusex_without_export_falls_back_to_reverse_call_chain() {
    let adapter = XuseAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x8000];

    let xusex_sig = crate::discovery::BytePattern::must_parse(XUSEX_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + xusex_sig.len()].copy_from_slice(&xusex_sig);
    let xaddr = base + 0x100;

    bytes[0x1FFC..0x2000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    write_e8_call(&mut bytes, base, base + 0x2010, xaddr);
    write_e8_call(&mut bytes, base, base + 0x2020, xaddr);
    let a1 = base + 0x2000;

    bytes[0x3FFC..0x4000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);
    write_e8_call(&mut bytes, base, base + 0x4010, a1);
    write_e8_call(&mut bytes, base, base + 0x5010, a1);
    write_e8_call(&mut bytes, base, base + 0x6010, a1);

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover_with_export(&input, None);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x4000);
    assert_eq!(candidates[0].config, HookConfig::xuse_embed());
}

#[test]
fn xusex_falls_back_to_stackoffset5_when_chain_and_pattern_are_missing() {
    let adapter = XuseAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41u8; 0x400];

    let xusex_sig = crate::discovery::BytePattern::must_parse(XUSEX_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + xusex_sig.len()].copy_from_slice(&xusex_sig);
    let xaddr = base + 0x100;

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let with_export = adapter.discover_with_export(&input, Some(0x7777_0000));
    let candidates = with_export.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, xaddr);
    assert_eq!(candidates[0].config, HookConfig::xusex_fallback());

    let without_export = adapter.discover_with_export(&input, None);
    let candidates = without_export.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, xaddr);
    assert_eq!(candidates[0].config, HookConfig::xusex_fallback());
}

#[test]
fn xuse_prefers_xuse1_over_xuse2() {
    let adapter = XuseAdapter;
    let mut bytes = vec![0x41; 0x4000];
    let s1 = crate::discovery::BytePattern::must_parse(XUSE1_SIG)
        .bytes()
        .to_vec();
    let s2 = crate::discovery::BytePattern::must_parse(XUSE2_SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + s1.len()].copy_from_slice(&s1);
    bytes[0x300..0x300 + s2.len()].copy_from_slice(&s2);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].config.name, "XUSE");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}
