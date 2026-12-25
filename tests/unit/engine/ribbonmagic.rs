use super::*;
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_eight_gate_files() {
    let adapter = RibbonMagicAdapter;
    let all = DetectionEvidence::new(Architecture::X86, GATE_FILES.to_vec());
    assert_eq!(adapter.detect(&all), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, ["setup", "voice", "se", "scenario"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
    let wrong = DetectionEvidence::new(Architecture::X64, GATE_FILES.to_vec());
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_hooks_the_signature_match_itself() {
    let adapter = RibbonMagicAdapter;
    let pat = crate::discovery::BytePattern::must_parse(SIG);
    assert_eq!(
        pat.bytes().len(),
        53,
        "the original bytes2 array is 53 bytes"
    );
    let mut bytes = vec![0x41; 0x400];
    let off = 0x180;
    for i in 0..pat.len() {
        if pat.mask()[i] == u8::MAX {
            bytes[off + i] = pat.bytes()[i];
        }
    }
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + off);
            assert_eq!(candidates[0].config.name, "clep");
            assert!(
                candidates[0]
                    .config
                    .hook_type
                    .contains(HookType::USING_STRING)
            );
            assert!(candidates[0].config.text_fun.is_some());
            assert!(candidates[0].config.filter.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn discover_is_no_match_without_the_signature() {
    let adapter = RibbonMagicAdapter;
    let range = ScanRange::new(0x10000, vec![0x41; 0x400], true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn filter_emits_only_the_grown_tail_and_remembers_full_lines() {
    let hp = HookParam::default();
    let mut buffer = FilterBuffer::from_bytes(b"AAAA\x82\xa0BB");
    ribbonmagic_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_bytes(), b"AAAA\x82\xa0BB");

    let mut buffer = FilterBuffer::from_bytes(b"AAAA\x82\xa0BBCCDD");
    ribbonmagic_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_bytes(), b"CCDD");

    let mut buffer = FilterBuffer::from_bytes(b"XY");
    ribbonmagic_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_bytes(), b"XY");

    let mut buffer = FilterBuffer::from_bytes(b"XYE");
    ribbonmagic_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_bytes(), b"E");
}

fn fabricate_walk_memory() -> Vec<u8> {
    let mut mem = vec![0u8; 0x400];
    let put32 = |mem: &mut Vec<u8>, off: usize, val: u32| {
        mem[off..off + 4].copy_from_slice(&val.to_le_bytes());
    };

    let node_a = 0x100;
    let node_b = 0x140;
    let main_a = 0x180;
    let main_b = 0x1a0;
    let sec_b = 0x1c0;

    put32(&mut mem, node_a, node_b as u32);
    put32(&mut mem, node_a + 8, main_a as u32);
    put32(&mut mem, node_a + 12, 0);
    mem[main_a..main_a + 3].copy_from_slice(b"AA\0");

    put32(&mut mem, node_b, 0);
    put32(&mut mem, node_b + 8, main_b as u32);
    put32(&mut mem, node_b + 12, sec_b as u32);
    mem[main_b..main_b + 2].copy_from_slice(b"!\0");
    mem[sec_b - 2] = 1;
    mem[sec_b..sec_b + 2].copy_from_slice(b"?\0");

    put32(&mut mem, 0x40, node_a as u32);
    mem
}

#[test]
fn text_fun_walks_buckets_and_node_chains() {
    let mem = fabricate_walk_memory();
    let read_u32 = |off: usize| -> Option<u32> {
        mem.get(off..off + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let read_byte = |off: usize| -> Option<u8> { mem.get(off).copied() };

    let ss = walk_buckets(read_u32, read_byte, 0x40 - 4);

    assert_eq!(ss, b"AA!?");
}

#[test]
fn walk_stops_at_null_buckets_and_null_chains() {
    let mem = vec![0u8; 0x400];
    let read_u32 = |off: usize| -> Option<u32> {
        mem.get(off..off + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let read_byte = |off: usize| -> Option<u8> { mem.get(off).copied() };
    assert!(walk_buckets(read_u32, read_byte, 0x40 - 4).is_empty());
}
