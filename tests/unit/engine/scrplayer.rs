use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_scrplayer_exe() {
    let adapter = ScrPlayerAdapter;
    let input_exe = DetectionEvidence::new(Architecture::X86, vec!["ScrPlayer.exe"]);
    assert_eq!(adapter.detect(&input_exe), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.exe"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);
}

#[test]
fn discover_matches_scrplayer2_signature() {
    let adapter = ScrPlayerAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x51, 0x56, 0x8B, 0x74, 0x24, 0x20, 0x8A, 0x06, 0x84, 0xC0, 0x89, 0x4C, 0x24, 0x04, 0x0F,
        0x84, 0x11, 0x22, 0x33, 0x44,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "ScrPlayer2");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}

#[test]
fn attach1_hooks_the_glyph_caller_only_when_the_probe_agrees() {
    let adapter = ScrPlayerAdapter;
    let base = 0x00400000usize;
    let glyph = 0x7701_1000usize;
    let slot_off = 0x900usize;
    let mut code = vec![0x41; 0x2000];

    let call_off = 0x1200;
    code[call_off] = 0xff;
    code[call_off + 1] = 0x15;
    code[call_off + 2..call_off + 6].copy_from_slice(&((base + slot_off) as u32).to_le_bytes());
    code[slot_off..slot_off + 4].copy_from_slice(&(glyph as u32).to_le_bytes());

    let entry = base + 0x1100;
    code[0x10f8..0x1100].copy_from_slice(&[0x90; 8]);

    let check: Vec<u8> = crate::discovery::BytePattern::must_parse(SCRPLAYER_CHECK)
        .bytes()
        .to_vec();
    assert_eq!(check.len(), 12);
    let probe_at = 0x1150;
    code[probe_at..probe_at + check.len()].copy_from_slice(&check);

    let range = ScanRange::new(base, code.clone(), true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let out = adapter.discover_with_export(&input, Some(glyph));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].config.name, "ScrPlayer");
            assert_eq!(candidates[0].address, entry);
            let hp = candidates[0].config.hook_param(entry).unwrap();
            assert_eq!(hp.offset, 20);
            assert!(hp.filter_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }

    let mut code = vec![0x41; 0x2000];
    code[call_off] = 0xff;
    code[call_off + 1] = 0x15;
    code[call_off + 2..call_off + 6].copy_from_slice(&((base + slot_off) as u32).to_le_bytes());
    code[slot_off..slot_off + 4].copy_from_slice(&(glyph as u32).to_le_bytes());
    code[0x10f8..0x1100].copy_from_slice(&[0x90; 8]);

    code[0x17fc..0x1800].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    let probe_at = 0x1810;
    code[probe_at..probe_at + check.len()].copy_from_slice(&check);
    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(
        adapter.discover_with_export(&input, Some(glyph)),
        DiscoveryResult::NoMatch
    );
}
