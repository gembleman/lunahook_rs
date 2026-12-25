use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_any_arc0x_dat() {
    let adapter = TinkerBellAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["Arc03.dat"]);
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let other = DetectionEvidence::new(Architecture::X86, vec!["arc.dat"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
}

#[test]
fn detect_old_requires_all_arc_letters_and_head() {
    let adapter = TinkerBellOldAdapter;
    let files: Vec<String> = (b'a'..=b'z')
        .map(|c| format!("arc{}.dat", c as char))
        .collect();
    let mut with_head = files.clone();
    with_head.push("head.dat".to_string());
    let input = DetectionEvidence::new(Architecture::X86, with_head.iter());
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let input = DetectionEvidence::new(Architecture::X86, files.iter());
    assert_eq!(adapter.detect(&input), DetectionResult::NoMatch);
}

#[test]
fn discover_decodes_both_immediate_variants() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x41; 0x400];

    bytes[0x60] = 0x3d;
    bytes[0x61..0x65].copy_from_slice(&[0x41, 0x81, 0x00, 0x00]);

    bytes[0x80] = 0x81;
    bytes[0x81] = 0xf9;
    bytes[0x82..0x86].copy_from_slice(&[0x41, 0x81, 0x00, 0x00]);

    bytes[0xa0] = 0x2d;
    bytes[0xa1..0xa5].copy_from_slice(&[0x41, 0x81, 0x00, 0x00]);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 3);

            assert_eq!(candidates[0].address, 0x10000 + 0x60);
            let p0 = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(p0.offset, -8);
            assert_eq!(candidates[1].address, 0x10000 + 0x80);
            let p1 = candidates[1]
                .config
                .hook_param(candidates[1].address)
                .unwrap();
            assert_eq!(p1.offset, -12);
            assert_eq!(candidates[2].address, 0x10000 + 0xa0);
            let p2 = candidates[2]
                .config
                .hook_param(candidates[2].address)
                .unwrap();
            assert_eq!(p2.offset, -8);
            for c in candidates {
                let p = c.config.hook_param(c.address).unwrap();
                assert!(p.flags.contains(HookType::NO_CONTEXT));
                assert!(p.flags.contains(HookType::CODEC_ANSI_BE));
                assert_eq!(c.config.name, "TinkerBell");
            }
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn export_is_the_hook_address_for_old() {
    let adapter = TinkerBellOldAdapter;
    let scan = ScanEvidence::new(Architecture::X86, vec![]);
    let out = adapter.discover_with_export(&scan, Some(0x7f00_5566));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x7f00_5566);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 24);
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::USING_SPLIT));
            assert_eq!(param.split, 20);
        }
        other => panic!("expected Found, got {other:?}"),
    }
    assert_eq!(
        adapter.discover_with_export(&scan, None),
        DiscoveryResult::NoMatch
    );
}

const TKBL_SIG_BYTES: [u8; 24] = [
    0x55, 0x8b, 0xec, 0x83, 0xec, 0x0c, 0x53, 0x56, 0x8b, 0xf1, 0x8b, 0x5e, 0x10, 0x8b, 0x4e, 0x14,
    0x89, 0x5d, 0xf4, 0x89, 0x4d, 0xfc, 0x3b, 0xd9,
];

const TINKERBELL2_SIG_BYTES: [u8; 20] = [
    0x55, 0x8b, 0xec, 0x53, 0x8b, 0x5d, 0x08, 0x56, 0x8b, 0xf1, 0x57, 0x8b, 0x4e, 0x10, 0x8b, 0xc1,
    0xf7, 0xd0, 0x3b, 0xc3,
];

#[test]
fn discover_finds_tkbl_signature_when_primary_pattern_absent() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x40];
    bytes[0x10..0x10 + TKBL_SIG_BYTES.len()].copy_from_slice(&TKBL_SIG_BYTES);
    let range = ScanRange::new(0x20000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x20000 + 0x10);
            assert_eq!(candidates[0].config.name, "tkbl");
            assert_eq!(
                candidates[1].address,
                super::tkbl2_sink as *const () as usize
            );
            assert_eq!(candidates[1].config.name, "tkbl2");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_finds_all_tinkerbell2_signature_matches_when_earlier_strategies_absent() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x10];
    bytes.extend_from_slice(&TINKERBELL2_SIG_BYTES);
    bytes.extend_from_slice(&TINKERBELL2_SIG_BYTES);
    bytes.extend_from_slice(&[0x90u8; 0x10]);
    let range = ScanRange::new(0x30000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].address, 0x30000 + 0x10);
            assert_eq!(
                candidates[1].address,
                0x30000 + 0x10 + TINKERBELL2_SIG_BYTES.len()
            );
            for c in &candidates {
                assert_eq!(c.config.name, "TinkerBell2");
            }
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_prefers_insert_tinkerbell_hook_over_tkbl_when_both_present() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x10] = 0x3d;
    bytes[0x11..0x15].copy_from_slice(&[0x41, 0x81, 0x00, 0x00]);
    bytes[0x50..0x50 + TKBL_SIG_BYTES.len()].copy_from_slice(&TKBL_SIG_BYTES);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].config.name, "TinkerBell");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_prefers_tkbl_over_tinkerbell2_when_both_present() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x10..0x10 + TKBL_SIG_BYTES.len()].copy_from_slice(&TKBL_SIG_BYTES);
    bytes[0x60..0x60 + TINKERBELL2_SIG_BYTES.len()].copy_from_slice(&TINKERBELL2_SIG_BYTES);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].config.name, "tkbl");
            assert_eq!(candidates[1].config.name, "tkbl2");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_no_match_when_no_signature_present() {
    let adapter = TinkerBellAdapter;
    let range = ScanRange::new(0x40000, vec![0x90u8; 0x40], true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    assert_eq!(out, DiscoveryResult::NoMatch);
}

use crate::filters::FilterBuffer;
use crate::params::HookParam;
use std::sync::Mutex;

static TINKERBELL_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_tkbl_last() {
    if let Ok(mut last) = super::TKBL_LAST.lock() {
        last.clear();
    }
}

fn reset_tinkerbell2_state() {
    if let Ok(mut state) = super::TINKERBELL2_STATE.lock() {
        state.cnt = 0;
        state.cntx = 0;
        state.cnt_valid = 0;
    }
}

#[test]
fn wendybell_filter_strips_escape_segment_and_control_chars() {
    let units: Vec<u16> = vec![
        0xff,
        0xff,
        2,
        u16::from(b'A'),
        u16::from(b'B'),
        u16::from(b'C'),
        u16::from(b'D'),
    ];
    let mut buffer = FilterBuffer::from_utf16(&units);
    let hp = HookParam::new(0);
    super::wendybell_filter(&mut buffer, &hp);
    let out: Vec<u16> = buffer.as_utf16().to_vec();
    assert_eq!(out, vec![u16::from(b'C'), u16::from(b'D')]);
}

#[test]
fn wendybell_filter_drops_consecutive_control_chars() {
    let units: Vec<u16> = vec![1, 1, u16::from(b'A')];
    let mut buffer = FilterBuffer::from_utf16(&units);
    let hp = HookParam::new(0);
    super::wendybell_filter(&mut buffer, &hp);
    let out: Vec<u16> = buffer.as_utf16().to_vec();
    assert_eq!(out, vec![u16::from(b'A')]);
}

#[test]
fn wendybell_filter_strips_adjacent_escape_segments() {
    let units: Vec<u16> = vec![0xff, 0xff, 1, 0x41, 0xff, 0xff, 1, 0x42, 0x43];
    let mut buffer = FilterBuffer::from_utf16(&units);
    let hp = HookParam::new(0);
    super::wendybell_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_utf16().to_vec(), vec![0x43]);
}

#[test]
fn wendybell_filter_removes_all_0xfe_units() {
    let units: Vec<u16> = vec![u16::from(b'A'), 0xfe, u16::from(b'B'), 0xfe];
    let mut buffer = FilterBuffer::from_utf16(&units);
    let hp = HookParam::new(0);
    super::wendybell_filter(&mut buffer, &hp);
    let out: Vec<u16> = buffer.as_utf16().to_vec();
    assert_eq!(out, vec![u16::from(b'A'), u16::from(b'B')]);
}

#[test]
fn tkbl_filter_dedups_consecutive_identical_text() {
    let _guard = TINKERBELL_STATE_TEST_LOCK.lock().unwrap();
    reset_tkbl_last();
    let hp = HookParam::new(0);
    let text: Vec<u16> = "AB".encode_utf16().collect();

    let mut first = FilterBuffer::from_utf16(&text);
    super::tkbl_filter(&mut first, &hp);
    assert_eq!(first.as_utf16().to_vec(), text);

    let mut second = FilterBuffer::from_utf16(&text);
    super::tkbl_filter(&mut second, &hp);
    assert!(second.is_empty());
}

#[test]
fn tinkerbell2_filter_drops_control_markers() {
    let _guard = TINKERBELL_STATE_TEST_LOCK.lock().unwrap();
    reset_tinkerbell2_state();
    let hp = HookParam::new(0);

    let mut fe = FilterBuffer::from_utf16(&[0xfe]);
    super::tinkerbell2_filter(&mut fe, &hp);
    assert!(fe.is_empty());

    reset_tinkerbell2_state();
    let mut ff = FilterBuffer::from_utf16(&[0xff]);
    super::tinkerbell2_filter(&mut ff, &hp);
    assert!(ff.is_empty());
}

#[test]
fn tinkerbell2_filter_passes_plain_char_outside_escape_state() {
    let _guard = TINKERBELL_STATE_TEST_LOCK.lock().unwrap();
    reset_tinkerbell2_state();
    let hp = HookParam::new(0);

    let mut buffer = FilterBuffer::from_utf16(&[u16::from(b'A')]);
    super::tinkerbell2_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_utf16().to_vec(), vec![u16::from(b'A')]);
}

const WENDYBELL_MATCH_1: [u8; 42] = [
    0x83, 0xbe, 0xf8, 0x04, 0x00, 0x00, 0x00, 0x8b, 0x5d, 0x84, 0x0f, 0x85, 0x86, 0xf8, 0xff, 0xff,
    0x83, 0xbe, 0xf4, 0x04, 0x00, 0x00, 0x00, 0x0f, 0x85, 0x79, 0xf8, 0xff, 0xff, 0x83, 0xbe, 0x00,
    0x05, 0x00, 0x00, 0x00, 0x0f, 0x84, 0x6c, 0xf8, 0xff, 0xff,
];

const WENDYBELL_MATCH_2: [u8; 29] = [
    0x8b, 0x86, 0x58, 0x0a, 0x00, 0x00, 0x6a, 0x00, 0x8b, 0x80, 0xb8, 0x01, 0x00, 0x00, 0x50, 0x8b,
    0x08, 0xff, 0x91, 0xc4, 0x00, 0x00, 0x00, 0x8b, 0x45, 0xdc, 0x83, 0xf8, 0x08,
];

#[test]
fn discover_finds_wendybell_sig_match_with_ebx_only() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x80];
    bytes[0x10..0x10 + WENDYBELL_MATCH_1.len()].copy_from_slice(&WENDYBELL_MATCH_1);
    let range = ScanRange::new(0x50000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].config.name, "WendyBell");
            let address = 0x50000 + 0x10;
            assert_eq!(candidates[0].address, address);
            let got = candidates[0].config.hook_param(address).unwrap();
            let expect = HookConfig::wendybell(Register::Ebx)
                .hook_param(address)
                .unwrap();
            assert_eq!(got.offset, expect.offset);
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_finds_wendybell_sig2_match_with_ebx_and_edx() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x80];
    bytes[0x10..0x10 + WENDYBELL_MATCH_2.len()].copy_from_slice(&WENDYBELL_MATCH_2);
    let range = ScanRange::new(0x60000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            let address = 0x60000 + 0x10;
            assert_eq!(candidates[0].address, address);
            let expect_ebx = HookConfig::wendybell(Register::Ebx)
                .hook_param(address)
                .unwrap();
            let got_ebx = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(got_ebx.offset, expect_ebx.offset);

            let edx_address = address + 6;
            assert_eq!(candidates[1].address, edx_address);
            let expect_edx = HookConfig::wendybell(Register::Edx)
                .hook_param(edx_address)
                .unwrap();
            let got_edx = candidates[1]
                .config
                .hook_param(candidates[1].address)
                .unwrap();
            assert_eq!(got_edx.offset, expect_edx.offset);

            for c in &candidates {
                assert_eq!(c.config.name, "WendyBell");
                let p = c.config.hook_param(c.address).unwrap();
                assert!(p.flags.contains(
                    HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::NO_CONTEXT
                ));
            }
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_wendybell_orders_sig_family_before_sig2_family_regardless_of_address() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x10..0x10 + WENDYBELL_MATCH_2.len()].copy_from_slice(&WENDYBELL_MATCH_2);
    bytes[0x80..0x80 + WENDYBELL_MATCH_1.len()].copy_from_slice(&WENDYBELL_MATCH_1);
    let range = ScanRange::new(0x70000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 3);
            assert_eq!(candidates[0].address, 0x70000 + 0x80);
            assert_eq!(candidates[1].address, 0x70000 + 0x10);
            assert_eq!(candidates[2].address, 0x70000 + 0x10 + 6);
            for c in &candidates {
                assert_eq!(c.config.name, "WendyBell");
            }
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_prefers_tkbl_over_wendybell_when_both_present() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x10..0x10 + TKBL_SIG_BYTES.len()].copy_from_slice(&TKBL_SIG_BYTES);
    bytes[0x60..0x60 + WENDYBELL_MATCH_1.len()].copy_from_slice(&WENDYBELL_MATCH_1);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].config.name, "tkbl");
            assert_eq!(candidates[1].config.name, "tkbl2");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_never_emits_tkbl2_without_tkbl() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x10..0x10 + WENDYBELL_MATCH_1.len()].copy_from_slice(&WENDYBELL_MATCH_1);
    bytes[0x80..0x80 + TINKERBELL2_SIG_BYTES.len()].copy_from_slice(&TINKERBELL2_SIG_BYTES);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert!(candidates.iter().all(|c| c.config.name != "tkbl2"));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_merges_wendybell_and_tinkerbell2_when_earlier_strategies_absent() {
    let adapter = TinkerBellAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x10..0x10 + WENDYBELL_MATCH_1.len()].copy_from_slice(&WENDYBELL_MATCH_1);
    bytes[0x80..0x80 + TINKERBELL2_SIG_BYTES.len()].copy_from_slice(&TINKERBELL2_SIG_BYTES);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 2);
            assert_eq!(candidates[0].config.name, "WendyBell");
            assert_eq!(candidates[1].config.name, "TinkerBell2");
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn tkbl2_config_uses_stack_slots_1_and_2() {
    let config = super::HookConfig::tkbl2();
    assert_eq!(config.name, "tkbl2");
    let hp = config.hook_param(0x1000).unwrap();
    assert!(hp.flags.contains(crate::params::HookType::USING_CHAR));
    assert!(hp.flags.contains(crate::params::HookType::CODEC_UTF16));
    assert!(hp.flags.contains(crate::params::HookType::USING_SPLIT));
    assert!(!hp.flags.contains(crate::params::HookType::NO_CONTEXT));
    assert_eq!(hp.offset, 4);
    assert_eq!(hp.split, 8);
}

#[test]
fn tkbl2_filter_removes_thorn_and_keeps_other_chars() {
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_utf16(&[u16::from(b'A'), 0x00fe, u16::from(b'B')]);
    super::tkbl2_filter(&mut buffer, &hp);
    assert_eq!(
        buffer.as_utf16().to_vec(),
        vec![u16::from(b'A'), u16::from(b'B')]
    );
}

#[test]
#[cfg(target_arch = "x86")]
fn tkbl2_sink_args_are_read_from_esp_plus_4_and_8() {
    struct FakeStackReader {
        base: usize,
        bytes: Vec<u8>,
    }
    impl crate::engine::pipeline::MemoryReader for FakeStackReader {
        fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
            let start = addr.checked_sub(self.base)?;
            self.bytes.get(start..start + len).map(<[u8]>::to_vec)
        }
    }

    let stack: [usize; 3] = [0x1111_1111, 0xbeef, 0x2222_2222];
    let mut context: crate::context::X86HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_ptr() as *mut usize;

    let reader = FakeStackReader {
        base: stack.as_ptr() as usize,
        bytes: stack.iter().flat_map(|v| v.to_le_bytes()).collect(),
    };

    let config = super::HookConfig::tkbl2();
    let hp = config.hook_param(0x1000).unwrap();
    let out = crate::engine::pipeline::extract(&config, &hp, &context, &reader)
        .expect("tkbl2 extraction should succeed");
    assert_eq!(out.bytes, 0xbeefu16.to_le_bytes());
    assert_eq!(out.split, Some(0x2222_2222));
}
