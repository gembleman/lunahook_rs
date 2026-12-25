use super::*;
use crate::engine::test_support::{assert_wrong_arch, detection, evidence, executable};
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_matches_either_glob_and_gates_x64() {
    let adapter = MblmedAdapter;
    assert_eq!(
        adapter.detect(&detection(&["voice.mbl"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["scene.med"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["readme.txt"])),
        DetectionResult::NoMatch
    );
    let x64 = DetectionEvidence::new(Architecture::X64, ["voice.mbl"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_full_runs_the_mbl_pair_and_gates_halfs_on_files() {
    let adapter = MblmedAdapter;
    let base = 0x100000usize;
    let fun = 0x7ff8_abc0usize;
    let mut bytes = vec![0x41; 0x4000];

    bytes[0x2000] = 0xff;
    bytes[0x2001] = 0x25;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&(fun as u32).to_le_bytes());

    bytes[0x2400] = 0xe8;
    bytes[0x2401..0x2405]
        .copy_from_slice(&(0x2000u32.wrapping_sub(0x2400).wrapping_sub(5)).to_le_bytes());
    bytes[0x22f0] = 0x55;
    bytes[0x22f1] = 0x8b;
    bytes[0x22f2] = 0xec;
    let scan = evidence(vec![executable(base, bytes)]);

    let found = adapter.discover_full(&scan, true, true, Some(fun), Some(fun + 0x10));
    let candidates = found.candidates().to_vec();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x22f0);
    assert_eq!(candidates[0].config.name, "MBL-Furigana");
}

#[test]
fn mbl_config_preserves_original_flags() {
    let furigana = HookConfig::mbl_furigana();
    assert_eq!(furigana.hook_type, HookType::USING_STRING);
    assert_eq!(furigana.name, "MBL-Furigana");
    let param = furigana.hook_param(0x1000).unwrap();
    assert_eq!(param.offset, 4);
    assert!(!param.flags.contains(HookType::USING_SPLIT));

    let mbl = HookConfig::mbl();
    assert_eq!(
        mbl.hook_type,
        HookType::CODEC_ANSI_BE | HookType::USING_SPLIT
    );
    let param = mbl.hook_param(0x1000).unwrap();
    assert_eq!(param.offset, 4);
    assert!(param.flags.contains(HookType::USING_SPLIT));

    assert_eq!(param.split, -24);

    let med_string = HookConfig::med_string();
    let param = med_string.hook_param(0x1000).unwrap();
    assert_eq!(param.offset, Register::Eax.reg_offset());
    assert!(param.flags.contains(HookType::USING_STRING));

    let med_char = HookConfig::med_char();
    let param = med_char.hook_param(0x1000).unwrap();
    assert_eq!(param.offset, Register::Eax.reg_offset());
    assert!(!param.flags.contains(HookType::USING_STRING));
}

#[test]
fn discover_full_med_half_runs_h1_then_insert_med_hook() {
    let adapter = MblmedAdapter;
    let base = 0x100000usize;

    let mut bytes = vec![0x41; 0x4000];
    bytes[0x2000..0x2014].copy_from_slice(&MED_SIG);
    bytes[0x2020] = 0xba;
    bytes[0x2021..0x2025].copy_from_slice(&(base as u32 + 0x2000).to_le_bytes());
    bytes[0x1ff0] = 0x55;
    bytes[0x1ff1] = 0x8b;
    bytes[0x1ff2] = 0xec;

    let scan = evidence(vec![executable(base, bytes)]);
    let found = adapter.discover_full(&scan, false, true, None, None);
    let candidates = found.candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1ff0);
    assert_eq!(candidates[0].config.name, "MED");
    assert_eq!(candidates[0].config.hook_type, HookType::USING_STRING);

    let mut bytes2 = vec![0x41; 0x4000];
    bytes2[0x2000..0x2004].copy_from_slice(&0x8175u32.to_le_bytes());
    bytes2[0x2010] = 0xe8;
    let target2 = base + 0x3000;
    bytes2[0x2011..0x2015]
        .copy_from_slice(&(target2 as u32 - base as u32 - 0x2010 - 5).to_le_bytes());
    let scan2 = evidence(vec![executable(base, bytes2)]);
    let found2 = adapter.discover_full(&scan2, false, true, None, None);
    let candidates2 = found2.candidates().to_vec();
    assert_eq!(candidates2.len(), 1);
    assert_eq!(candidates2[0].address, target2);
    assert_eq!(candidates2[0].config.hook_type, HookType::CODEC_ANSI_BE);

    let empty = evidence(vec![executable(base, vec![0x41; 0x4000])]);
    assert_eq!(
        adapter.discover_full(&empty, false, false, None, None),
        DiscoveryResult::NoMatch
    );

    let x64 = ScanEvidence::new(Architecture::X64, []);
    assert!(matches!(
        adapter.discover_full(&x64, true, true, None, None),
        DiscoveryResult::Unsupported { .. }
    ));
}
