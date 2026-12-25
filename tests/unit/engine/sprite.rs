use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_textxtra_or_cct() {
    let adapter = SpriteAdapter;
    let input_xtra = DetectionEvidence::new(Architecture::X86, vec!["TextXtra.x32"]);
    assert_eq!(adapter.detect(&input_xtra), DetectionResult::Match);

    let input_cct = DetectionEvidence::new(Architecture::X86, vec!["game.cct"]);
    assert_eq!(adapter.detect(&input_cct), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.bin"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);
}

#[test]
fn discover_matches_textxtra2_signature() {
    let adapter = SpriteAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x55, 0x8B, 0xEC, 0x56, 0x8B, 0x75, 0x08, 0x8B, 0x46, 0x04, 0x66, 0x8B, 0x48, 0x32, 0x51,
        0x6A, 0x00, 0xFF, 0x75, 0x18, 0xFF, 0x75, 0x14, 0xFF, 0x75, 0x10, 0xFF, 0x75, 0x0C, 0xFF,
        0x70, 0x24, 0xE8, 0x11, 0x22, 0x33, 0x44, 0x66, 0x85, 0xC0, 0x74, 0x10,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "TextXtra2");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}

#[test]
fn sprite_arm_requires_agreeing_call_targets() {
    let adapter = SpriteAdapter;
    let base = 0x00400000usize;
    let off = 0x100usize;
    let build = |target1: usize, target2: usize| -> Vec<u8> {
        let mut sig = crate::discovery::BytePattern::must_parse(SPRITE_SIG)
            .bytes()
            .to_vec();
        assert_eq!(sig.len(), 39);
        let match_at = base + off;
        let rel1 = (target1 as i64 - (match_at as i64 + 22)) as i32;
        let rel2 = (target2 as i64 - (match_at as i64 + 35)) as i32;
        sig[SPRITE_CALL1_DISP..SPRITE_CALL1_DISP + 4].copy_from_slice(&rel1.to_le_bytes());
        sig[SPRITE_CALL2_DISP..SPRITE_CALL2_DISP + 4].copy_from_slice(&rel2.to_le_bytes());
        sig
    };
    let shared = base + 0x200;
    let mut code = vec![0x90; off];
    code.extend_from_slice(&build(shared, shared));
    code.extend_from_slice(&[0x90; 0x40]);
    let range = ScanRange::new(base, code, true).expect("range");
    let res = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = res.candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Sprite");
    assert_eq!(candidates[0].address, base + off + 39);
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -8);

    let mut code = vec![0x90; off];
    code.extend_from_slice(&build(shared, shared + 0x10));
    code.extend_from_slice(&[0x90; 0x40]);
    let range = ScanRange::new(base, code, true).expect("range");
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn flash_asset_hooks_at_match_plus_len_on_stack5() {
    let adapter = SpriteAdapter;
    let mut code = vec![0x90; 0x10];
    let sig = [
        0x56, 0x57, 0x6A, 0xFF, 0xFF, 0x75, 0x08, 0x53, 0x68, 0xE4, 0x04, 0x00, 0x00, 0xFF, 0x15,
        0x11, 0x22, 0x33, 0x44,
    ];
    assert_eq!(sig.len(), 19);
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let flash: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "Flash Asset")
        .collect();
    assert_eq!(flash.len(), 1);
    assert_eq!(flash[0].address, 0x00400000 + off + 19);
    let hp = flash[0].config.hook_param(flash[0].address).unwrap();
    assert_eq!(hp.offset, 20);
    assert!(hp.filter_fun.is_some());
}

#[test]
fn dirapi_hooks_at_match_plus_len_with_dedupe_filter() {
    let adapter = SpriteAdapter;
    let mut code = vec![0x90; 0x10];
    let mut sig = crate::discovery::BytePattern::must_parse(DIRAPI_SIG)
        .bytes()
        .to_vec();
    assert_eq!(sig.len(), 52);
    sig[48] = 0x50;
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let candidates = adapter
        .discover(&ScanEvidence::new(Architecture::X86, vec![range]))
        .candidates()
        .to_vec();
    let dirapi: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "dirapi")
        .collect();
    assert_eq!(dirapi.len(), 1);
    assert_eq!(dirapi[0].address, 0x00400000 + off + 52);
    let hp = dirapi[0].config.hook_param(dirapi[0].address).unwrap();
    assert_eq!(hp.offset, -8);
}

#[test]
fn flash_asset_filter_drops_every_other_line() {
    let hp = HookParam::default();
    let mut first = FilterBuffer::from_bytes(b"one");
    flash_asset_filter(&mut first, &hp);
    assert_eq!(first.as_bytes(), b"one");
    let mut second = FilterBuffer::from_bytes(b"two");
    flash_asset_filter(&mut second, &hp);
    assert!(second.as_bytes().is_empty());
}
