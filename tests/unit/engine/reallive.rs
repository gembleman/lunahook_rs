use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn reallive_detect_uses_file_any_half() {
    let a = RealliveAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, vec!["Reallive.exe"]);
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let ini = DetectionEvidence::new(Architecture::X86, vec!["REALLIVEDATA/Start.ini"]);
    assert_eq!(a.detect(&ini), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, vec!["game.exe"]);
    assert_eq!(a.detect(&miss), DetectionResult::NoMatch);
    let resource = DetectionEvidence::new(Architecture::X86, Vec::<String>::new())
        .with_resource_strings(["RealLive Engine", "VisualArt's RealLiveSystem"]);
    assert_eq!(a.detect(&resource), DetectionResult::Match);
}

#[test]
fn reallive_old_detect_requires_all_seven_glob_files() {
    let a = RealliveOldAdapter;
    let ok = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "G00/a.g00",
            "bgm/b.nwa",
            "koe/c",
            "wav/d",
            "sys/e",
            "PDT/f",
            "Gameexe.ini",
        ],
    );
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["G00/a.g00", "Gameexe.ini"]);
    assert_eq!(a.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn reallive_x_detect_is_documented_no_match() {
    let a = RealliveXAdapter;
    let input = DetectionEvidence::new(Architecture::X86, vec!["anything.exe"]);
    assert_eq!(a.detect(&input), DetectionResult::NoMatch);
    let resource = input.with_resource_strings(["RealLive"]);
    assert_eq!(a.detect(&resource), DetectionResult::Match);
}

#[test]
fn avg3216d_detect_requires_the_avg_trio() {
    let a = Avg3216dAdapter;
    let ok = DetectionEvidence::new(
        Architecture::X86,
        vec!["koe/a.koe", "PDT/b.pdt", "Gameexe.ini"],
    );
    assert_eq!(a.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["koe/a.koe", "Gameexe.ini"]);
    assert_eq!(a.detect(&partial), DetectionResult::NoMatch);
}

#[test]
fn avg3216d_detect_accepts_string_file_info() {
    let a = Avg3216dAdapter;
    let hit = DetectionEvidence::new(Architecture::X86, Vec::<String>::new())
        .with_string_file_info(["AVG32/16M/TYPE_D"]);
    assert_eq!(a.detect(&hit), DetectionResult::Match);
    let miss = DetectionEvidence::new(Architecture::X86, Vec::<String>::new())
        .with_string_file_info(["AVG32/16M/TYPE_E"]);
    assert_eq!(a.detect(&miss), DetectionResult::NoMatch);
    let elsewhere = DetectionEvidence::new(Architecture::X86, Vec::<String>::new())
        .with_resource_strings(["AVG32/16M/TYPE_D"]);
    assert_eq!(a.detect(&elsewhere), DetectionResult::NoMatch);
}

const SIG3: [u8; 22] = [
    0x8a, 0x0b, 0x80, 0xf9, 0x81, 0x72, 0x05, 0x80, 0xf9, 0x9f, 0x76, 0x0a, 0x80, 0xf9, 0xe0, 0x72,
    0x11, 0x80, 0xf9, 0xfc, 0x77, 0x22,
];
const SIG2: [u8; 20] = [
    0x80, 0xf9, 0x81, 0x72, 0x05, 0x80, 0xf9, 0x9f, 0x76, 0x17, 0x80, 0xf9, 0xe0, 0x72, 0x05, 0x80,
    0xf9, 0xfc, 0x76, 0x0d,
];
const SIG1: [u8; 13] = [
    0x8b, 0x75, 0x08, 0x8a, 0x06, 0x3c, 0x81, 0x75, 0x04, 0x80, 0x7e, 0x01, 0x7a,
];
const GUARD1: [u8; 16] = [
    0x3c, 0x81, 0x11, 0x22, 0x3c, 0x9f, 0x33, 0x44, 0x3c, 0xe0, 0x55, 0x66, 0x3c, 0xfc, 0x77, 0x88,
];

fn avg_scan(parts: &[(usize, &[u8])]) -> ScanEvidence {
    let mut bytes = vec![0x90; 0x800];
    for (at, data) in parts {
        bytes[*at..*at + data.len()].copy_from_slice(data);
    }
    ScanEvidence::new(Architecture::X86, vec![executable(bytes, 0x0040_0000)])
}

#[test]
fn avg3216d3_aligned_funcstart_hooks_stack6_char() {
    let input = avg_scan(&[(0x60, &[0x55, 0x8b, 0xec]), (0x80, &SIG3)]);
    let res = insert_avg3216d3(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x0040_0060);
    assert_eq!(candidates[0].config.name, "avg3217d");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 24);
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
    assert_eq!(hp.index, 0);
}

#[test]
fn avg3216d3_without_funcstart_is_no_hook() {
    let input = avg_scan(&[(0x80, &SIG3)]);
    assert_eq!(insert_avg3216d3(&input), DiscoveryResult::NoMatch);
}

#[test]
fn avg3216d_discover_stops_after_first_success() {
    let input = avg_scan(&[
        (0x30, &[0xcc; 4]),
        (0x40, &SIG1),
        (0x140, &GUARD1),
        (0x260, &[0x55, 0x8b, 0xec]),
        (0x280, &SIG3),
        (0x360, &[0x55, 0x8b, 0xec]),
        (0x380, &SIG2),
    ]);
    let res = Avg3216dAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "avg3216d");
}

#[test]
fn avg3216d_discover_merges_function3_and_function2_when_first_fails() {
    let input = avg_scan(&[
        (0x260, &[0x55, 0x8b, 0xec]),
        (0x280, &SIG3),
        (0x360, &[0x55, 0x8b, 0xec]),
        (0x380, &SIG2),
    ]);
    let res = Avg3216dAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x0040_0260);
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::USING_CHAR)
    );
    assert_eq!(candidates[1].address, 0x0040_0360);
    assert!(
        candidates[1]
            .config
            .hook_type
            .contains(HookType::USING_STRING)
    );
}

#[test]
fn clannad_hooks_match_on_esi_single_char() {
    let base = 0x0040_0000usize;
    let sig = [
        0x81, 0xfe, 0x5c, 0x81, 0x00, 0x00, 0x74, 0x10, 0x81, 0xfe, 0x9f, 0x84, 0x00, 0x00, 0x74,
        0x08, 0x81, 0xfe, 0xaa, 0x84, 0x00, 0x00, 0x75, 0x0a,
    ];
    let mut bytes = vec![0x90; 0x120];
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_clannad_en_steam(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    assert_eq!(candidates[0].config.name, "RealLiveX");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Esi.reg_offset());
    assert!(hp.flags.contains(HookType::USING_CHAR));
    assert!(!hp.flags.contains(HookType::CODEC_ANSI_BE));
}

#[test]
fn avg3216d_enclosing_plus_dispatch_guard_on_stack1_char() {
    let base = 0x0040_0000usize;
    let sig = [
        0x8b, 0x75, 0x08, 0x8a, 0x06, 0x3c, 0x81, 0x75, 0x04, 0x80, 0x7e, 0x01, 0x7a,
    ];
    let guard = [
        0x3c, 0x81, 0x11, 0x22, 0x3c, 0x9f, 0x33, 0x44, 0x3c, 0xe0, 0x55, 0x66, 0x3c, 0xfc, 0x77,
        0x88,
    ];
    let mut bytes = vec![0x90; 0x400];

    bytes[0x30..0x34].copy_from_slice(&[0xcc; 4]);
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);

    bytes[0x140..0x140 + guard.len()].copy_from_slice(&guard);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_avg3216d(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x40);
    assert_eq!(candidates[0].config.name, "avg3216d");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::DATA_INDIRECT));
    assert_eq!(hp.index, 0);
}

#[test]
fn avg3216d_missing_guard_is_no_hook() {
    let base = 0x0040_0000usize;
    let sig = [
        0x8b, 0x75, 0x08, 0x8a, 0x06, 0x3c, 0x81, 0x75, 0x04, 0x80, 0x7e, 0x01, 0x7a,
    ];
    let mut bytes = vec![0x90; 0x400];
    bytes[0x30..0x34].copy_from_slice(&[0xcc; 4]);
    bytes[0x40..0x40 + sig.len()].copy_from_slice(&sig);

    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    assert_eq!(insert_avg3216d(&input), DiscoveryResult::NoMatch);
}

#[test]
fn avg3216d2_aligned_funcstart_hooks_using_string() {
    let base = 0x0040_0000usize;
    let sig = [
        0x80, 0xf9, 0x81, 0x72, 0x05, 0x80, 0xf9, 0x9f, 0x76, 0x17, 0x80, 0xf9, 0xe0, 0x72, 0x05,
        0x80, 0xf9, 0xfc, 0x76, 0x0d,
    ];
    let mut bytes = vec![0x90; 0x400];

    bytes[0x60] = 0x55;
    bytes[0x61] = 0x8b;
    bytes[0x62] = 0xec;
    bytes[0x80..0x80 + sig.len()].copy_from_slice(&sig);
    let range = executable(bytes, base);
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = insert_avg3216d2(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x60);
    assert_eq!(candidates[0].config.name, "avg3217d");
    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.flags.contains(HookType::USING_STRING));
    assert!(candidates[0].config.filter.is_some());
}

#[test]
fn avg3217d_filter_strips_speaker_prefix() {
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_bytes(&[0x81, 0x7a, b'a', b'b']);
    avg3217d_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"ab");

    let mut buf2 = FilterBuffer::from_bytes(b"xy");
    avg3217d_filter(&mut buf2, &hp);
    assert_eq!(buf2.as_bytes(), b"xy");
}

#[test]
fn dynamic_hook_trigger_request_targets_get_glyph_outline_a() {
    let request = reallive_dynamic_hook_trigger_request();
    assert_eq!(request.module, GLYPH_MODULE);
    assert_eq!(request.function, GLYPH_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineA");
}

#[cfg(target_arch = "x86")]
mod x86_dynamic_trigger {
    use super::*;
    use crate::context::HookContext;

    fn empty_context() -> HookContext {
        unsafe { std::mem::zeroed() }
    }

    fn ebp_pointing_to(entry: usize) -> [u8; 8] {
        let mut cell = [0u8; 8];
        cell[4..8].copy_from_slice(&(entry as u32).to_le_bytes());
        cell
    }

    #[test]
    fn installs_candidate_when_prologue_word_found_without_guard_match() {
        let mut memory = vec![0u8; 0x400];
        let base = memory.as_ptr() as usize;
        let i = base + 0x200;
        let word_offset = 0x153usize;
        memory[word_offset] = 0x83;
        memory[word_offset + 1] = 0xec;

        let mut ebp_cell = ebp_pointing_to(i);
        let ebp_addr = ebp_cell.as_mut_ptr() as usize;

        let mut hook = empty_context();
        hook.ebp = ebp_addr;
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = reallive_dynamic_hook_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].address, base + word_offset);
        assert_eq!(candidates[0].config.name, "RealLive");
    }

    #[test]
    fn misses_and_gives_up_when_guard_signature_matches() {
        let mut memory = vec![0u8; 0x400];
        let base = memory.as_ptr() as usize;
        let i = base + 0x200;
        let guard_bytes: [u8; 30] = [
            0x55, 0x8b, 0xec, 0x83, 0xec, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x00, 0x33, 0xc5, 0x89,
            0x45, 0xfc, 0x8b, 0x45, 0x08, 0x53, 0x56, 0x57, 0xff, 0x35, 0x00, 0x00, 0x00, 0x00,
            0x8b, 0xd9,
        ];
        let hook_offset = 0x150usize;
        memory[hook_offset..hook_offset + guard_bytes.len()].copy_from_slice(&guard_bytes);

        let mut ebp_cell = ebp_pointing_to(i);
        let ebp_addr = ebp_cell.as_mut_ptr() as usize;

        let mut hook = empty_context();
        hook.ebp = ebp_addr;
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = reallive_dynamic_hook_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }

    #[test]
    fn misses_when_ebp_is_zero() {
        let mut hook = empty_context();
        hook.ebp = 0;
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = reallive_dynamic_hook_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }

    #[test]
    fn misses_when_scan_window_has_no_sub_esp_word() {
        let memory = vec![0u8; 0x400];
        let base = memory.as_ptr() as usize;
        let i = base + 0x200;

        let mut ebp_cell = ebp_pointing_to(i);
        let ebp_addr = ebp_cell.as_mut_ptr() as usize;

        let mut hook = empty_context();
        hook.ebp = ebp_addr;
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = reallive_dynamic_hook_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }
}
