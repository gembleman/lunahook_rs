use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence};

#[test]
fn detect_matches_sys42vm_or_sact_dll() {
    let adapter = AliceAdapter;
    let input_vm = DetectionEvidence::new(Architecture::X86, vec!["Sys42VM.dll"]);
    assert_eq!(adapter.detect(&input_vm), DetectionResult::Match);

    let input_sact = DetectionEvidence::new(Architecture::X86, vec!["SACT2.dll"]);
    assert_eq!(adapter.detect(&input_sact), DetectionResult::Match);

    let input_none = DetectionEvidence::new(Architecture::X86, vec!["other.dll"]);
    assert_eq!(adapter.detect(&input_none), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["Sys42VM.dll"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_sys42vm_signature() {
    let adapter = AliceAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x51, 0x56, 0x8B, 0xF0, 0x8B, 0x46, 0x04, 0x85, 0xC0, 0x74, 0x07, 0x8B, 0x4E, 0x08, 0x2B,
        0xC8, 0x75, 0x05, 0xE8, 0x11, 0x22, 0x33, 0x44, 0x8B, 0x76, 0x04, 0x56, 0x8B, 0x74, 0x24,
        0x10, 0xE8, 0x55, 0x66, 0x77, 0x88, 0x5E, 0x59, 0xC2, 0x04, 0x00,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "System42");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}

#[test]
fn hook1_walks_to_the_first_relative_call_and_push_register_split() {
    let adapter = AliceAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x400];

    let entry_off = 0x100;
    code[entry_off..entry_off + 6].copy_from_slice(&[0x89, 0xcf, 0x0f, 0x1f, 0x40, 0x00]);
    code[entry_off + 6] = 0x53;

    code[0x120] = 0xE8;
    let rel = ((base + 0x200usize).wrapping_sub(base + 0x125)) as u32;
    code[0x121..0x125].copy_from_slice(&rel.to_le_bytes());

    let range = ScanRange::new(base, code, true).expect("range");
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            "SACT2.dll",
            SP_TEXTDRAW,
            base + entry_off,
        )],
    );
    let out = adapter.discover_with_exports(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(&exports),
    );
    let candidates = out.candidates();
    let h1: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "System40")
        .collect();
    assert_eq!(h1.len(), 1);
    assert_eq!(h1[0].address, base + 0x200);
    let hp = h1[0].config.hook_param(h1[0].address).unwrap();
    assert_eq!(hp.offset, -8);
    assert_eq!(hp.split, -20);
    assert!(hp.flags.contains(HookType::USING_SPLIT));
}

#[test]
fn hook2_falls_back_to_data_indirect_without_the_sequence() {
    let adapter = AliceAdapter;
    let base = 0x00400000usize;

    let mut code = vec![0x90; 0x400];
    code[0x100..0x103].copy_from_slice(&[0x8b, 0x4d, 0x0c]);

    let range = ScanRange::new(base, code, true).expect("range");
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            "*engine.dll",
            SP_SETTEXTSPRITE,
            base + 0x100,
        )],
    );
    let out = adapter.discover_with_exports(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(&exports),
    );
    let candidates = out.candidates();
    let h2: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "System40")
        .collect();
    assert_eq!(h2.len(), 1);
    assert_eq!(h2[0].address, base + 0x100);
    let hp = h2[0].config.hook_param(h2[0].address).unwrap();
    assert_eq!(hp.offset, -8);
    assert_eq!(hp.index, 8);
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
}

#[test]
fn hook2_picks_the_text_union_arm_when_both_probes_hit() {
    let adapter = AliceAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x90; 0x400];

    code[0x100..0x103].copy_from_slice(&[0x8b, 0x4d, 0x0c]);
    let seq = crate::discovery::BytePattern::must_parse(ALICE2_SEQUENCE)
        .bytes()
        .to_vec();
    code[0x104..0x104 + seq.len()].copy_from_slice(&seq);

    let range = ScanRange::new(base, code, true).expect("range");
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol::new(
            "*engine.dll",
            SP_SETTEXTSPRITE,
            base + 0x100,
        )],
    );
    let out = adapter.discover_with_exports(
        &ScanEvidence::new(Architecture::X86, vec![range]),
        Some(&exports),
    );
    let candidates = out.candidates();
    let h2: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "System40")
        .collect();
    assert_eq!(h2.len(), 1);
    assert!(h2[0].config.text_fun.is_some());

    assert!(!h2[0].config.hook_type.contains(HookType::DATA_INDIRECT));
}

#[test]
fn push_register_maps_the_opcode_nibble_like_the_cpp_table() {
    assert_eq!(push_register(0x50), Some(Register::Eax));
    assert_eq!(push_register(0x53), Some(Register::Ebx));
    assert_eq!(push_register(0x57), Some(Register::Edi));

    for (c, expected) in [
        (0x50u8, -8i32),
        (0x51, -12),
        (0x52, -16),
        (0x53, -20),
        (0x54, -24),
        (0x55, -28),
        (0x56, -32),
        (0x57, -36),
    ] {
        assert_eq!(-8 - (((c & 0xf) << 2) as i32), expected);
    }
}
