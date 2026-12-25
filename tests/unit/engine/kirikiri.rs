use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

fn krkrz64_range() -> ScanRange {
    let mut bytes = vec![0x41_u8; 4];
    bytes.extend(KRKRZ64_PROLOGUE);
    bytes.extend(vec![0x90; 64]);
    bytes.extend(KRKRZ64_SIGNATURE);
    ScanRange::new(0x1000_0000, bytes, true).unwrap()
}

#[test]
fn krkrz64_resolution_walks_back_to_prologue_and_adds_four() {
    let adapter = KirikiriAdapter::new();
    let range = krkrz64_range();

    let match_offset = range.bytes.len() - KRKRZ64_SIGNATURE.len();
    assert_eq!(match_offset, 4 + 4 + 64);
    let match_address = range.base + match_offset;
    let resolved = resolve_scan_match(adapter.krkrz64_resolution(), &range, match_address);

    assert_eq!(resolved, Some(range.base + 4 + 4));
}

#[test]
fn krkrz64_resolution_is_none_when_no_prologue_within_back_range() {
    let adapter = KirikiriAdapter::new();
    let mut bytes = vec![0x41_u8; 4 + 64];
    bytes.extend(KRKRZ64_SIGNATURE);
    let range = ScanRange::new(0x1000_0000, bytes, true).unwrap();
    let match_address = range.base + range.bytes.len() - KRKRZ64_SIGNATURE.len();
    assert_eq!(
        resolve_scan_match(adapter.krkrz64_resolution(), &range, match_address),
        None
    );
}

#[test]
fn discover_krkrz64_finds_first_resolvable_match() {
    let adapter = KirikiriAdapter::new();
    let mut range = krkrz64_range();
    std::sync::Arc::make_mut(&mut range.bytes).extend_from_slice(&[0x90; 8]);
    let evidence = ScanEvidence::new(Architecture::X64, [range]);
    let result = adapter.discover(&evidence);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1000_0000 + 4 + 4);
    assert_eq!(candidates[0].config, adapter.krkrz64_config());
}

#[test]
fn discover_kirikiri_z_hooks_match_plus_one() {
    let adapter = KirikiriAdapter::new();
    let mut bytes = vec![0x90_u8; 16];
    bytes.extend(KIRIKIRI_Z_SIGNATURE);
    bytes.extend(vec![0xcc; 8]);
    let range = ScanRange::new(0x2000_0000, bytes, true).unwrap();
    let evidence = ScanEvidence::new(Architecture::X64, [range.clone()]);
    let pattern = adapter.kirikiri_z_signature();
    let match_offset = pattern.find(&range.bytes).unwrap();
    let match_address = range.base + match_offset;
    assert_eq!(
        resolve_scan_match(adapter.kirikiri_z_resolution(), &range, match_address),
        Some(match_address + 1)
    );
    let result = adapter.discover(&evidence);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, match_address + 1);
    assert_eq!(candidates[0].config, adapter.kirikiri_z_config());
}

#[test]
fn kirikiri_z_scan_is_clamped_to_the_x64_max_rel_addr_window() {
    let adapter = KirikiriAdapter::new();

    let mut beyond = vec![0x90_u8; X64_MAX_REL_ADDR + 0x100];
    let at = X64_MAX_REL_ADDR;
    beyond[at..at + KIRIKIRI_Z_SIGNATURE.len()].copy_from_slice(&KIRIKIRI_Z_SIGNATURE);
    let evidence = ScanEvidence::new(
        Architecture::X64,
        [ScanRange::new(0x2000_0000, beyond, true).unwrap()],
    );
    assert_eq!(
        adapter.discover_kirikiri_z(&evidence),
        DiscoveryResult::NoMatch
    );

    let mut inside = vec![0x90_u8; X64_MAX_REL_ADDR + 0x100];
    let at = X64_MAX_REL_ADDR - KIRIKIRI_Z_SIGNATURE.len() - 1;
    inside[at..at + KIRIKIRI_Z_SIGNATURE.len()].copy_from_slice(&KIRIKIRI_Z_SIGNATURE);
    let range = ScanRange::new(0x2000_0000, inside, true).unwrap();
    let evidence = ScanEvidence::new(Architecture::X64, [range.clone()]);
    let candidates = adapter.discover_kirikiri_z(&evidence).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, range.base + at + 1);
    assert_eq!(candidates[0].config, adapter.kirikiri_z_config());
}

#[test]
fn krkrz64_takes_precedence_over_kirikiri_z_in_short_circuit_order() {
    let adapter = KirikiriAdapter::new();
    let mut bytes = vec![0x90_u8; 16];
    bytes.extend(KIRIKIRI_Z_SIGNATURE);
    bytes.extend(vec![0xcc; 4]);
    bytes.extend(vec![0x90; 64]);
    bytes.extend(KRKRZ64_SIGNATURE);
    bytes.extend(vec![0xcc; 8]);
    let range = ScanRange::new(0x3000_0000, bytes, true).unwrap();
    let evidence = ScanEvidence::new(Architecture::X64, [range.clone()]);
    let result = adapter.discover(&evidence);
    let candidates = result.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "krkrz64");
    assert_eq!(candidates[0].address, 0x3000_0000 + 16 + 36 + 4);
}

#[test]
fn discover_is_no_match_when_neither_signature_is_present() {
    let adapter = KirikiriAdapter::new();
    let range = ScanRange::new(0x4000_0000, vec![0x90; 128], true).unwrap();
    let evidence = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(adapter.discover(&evidence), DiscoveryResult::NoMatch);
}

#[test]
fn detect_requires_xp3_file_evidence_at_the_game_root() {
    let adapter = KirikiriAdapter::new();
    let evidence = DetectionEvidence::new(Architecture::X64, ["arc.xp3"]);
    assert!(adapter.detected(&evidence));
    let cased = DetectionEvidence::new(Architecture::X64, ["DATA0.XP3"]);
    assert!(adapter.detected(&cased));

    let no_evidence = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert!(!adapter.detected(&no_evidence));

    let nested = DetectionEvidence::new(Architecture::X64, ["arc/win.xp3"]);
    assert!(!adapter.detected(&nested));
    let wrong_ext = DetectionEvidence::new(Architecture::X64, ["game.dat"]);
    assert!(!adapter.detected(&wrong_ext));
}

#[test]
fn custom_check_gates_the_host_kirikiri32_fallback_on_real_evidence() {
    let catsystem = DetectionEvidence::new(Architecture::X86, ["scenario.int", "cs2conf.dll"]);
    assert!(!kirikiri_custom_check(&catsystem));

    let xp3 = DetectionEvidence::new(Architecture::X86, ["data.xp3"]);
    assert!(kirikiri_custom_check(&xp3));

    let tvp = DetectionEvidence::new(Architecture::X86, ["game.exe"])
        .with_resource_strings(["TVP(KIRIKIRI)"]);
    assert!(kirikiri_custom_check(&tvp));
}
