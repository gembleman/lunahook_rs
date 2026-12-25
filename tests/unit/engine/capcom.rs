use super::*;
use crate::engine::test_support::{assert_wrong_arch, executable};
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn data_range(base: usize, bytes: Vec<u8>) -> ScanRange {
    ScanRange::new(base, bytes, false).unwrap()
}

#[test]
fn detect_requires_arc_evidence_and_gates_x64() {
    let adapter = CapcomAdapter::new();
    let present = DetectionEvidence::new(
        Architecture::X64,
        ["nativeDX11x64\\archive\\dat.arc", "readme.txt"],
    )
    .with_string_file_info(["CAPCOM CO., LTD."]);
    assert_eq!(adapter.detect(&present), DetectionResult::Match);
    let resource_only =
        DetectionEvidence::new(Architecture::X64, ["nativeDX11x64\\archive\\dat.arc"])
            .with_resource_strings(["CAPCOM CO., LTD."]);
    assert_eq!(adapter.detect(&resource_only), DetectionResult::NoMatch);
    let other = DetectionEvidence::new(Architecture::X64, ["nativeDX11x64\\archive\\x.arc"]);
    assert_eq!(adapter.detect(&other), DetectionResult::NoMatch);
    let absent = DetectionEvidence::new(Architecture::X64, ["nativeDX11x64\\archive\\x.dat"]);
    assert_eq!(adapter.detect(&absent), DetectionResult::NoMatch);
    let x86 = DetectionEvidence::new(Architecture::X86, ["nativeDX11x64\\archive\\x.arc"])
        .with_string_file_info(["CAPCOM CO., LTD."]);
    assert_wrong_arch(adapter.detect(&x86), Architecture::X64, Architecture::X86);
}

#[test]
fn discover_string_in_data_range_and_all_pushes_mapped_to_functions() {
    let adapter = CapcomAdapter::new();
    let base = 0x100000usize;

    let mut data = vec![0x41; 0x2000];
    for (i, &b) in STRING_SIGNATURE.iter().enumerate() {
        data[0x100 + i] = b;
    }
    let string_addr = base + 0x100;
    let mut code = vec![0x41; 0x4000];
    for &(function, push) in &[(0x1000usize, 0x1008usize), (0x1100usize, 0x1108usize)] {
        code[function - 4..function].fill(0xcc);
        code[push] = 0x68;
        code[push + 1..push + 5].copy_from_slice(&(string_addr as u32).to_le_bytes());
    }
    let input = ScanEvidence::new(
        Architecture::X64,
        [data_range(base, data), executable(base, code)],
    );
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 2, "one per distinct enclosing function");
    let mut addresses: Vec<usize> = candidates.iter().map(|c| c.address).collect();
    addresses.sort_unstable();
    assert_eq!(addresses, vec![base + 0x1000, base + 0x1100]);
}

#[test]
fn discover_dedups_pushes_of_the_same_enclosing_function() {
    let adapter = CapcomAdapter::new();
    let base = 0x100000usize;
    let string_addr = base + 0x100;

    let mut data = vec![0x41; 0x2000];
    for (i, &b) in STRING_SIGNATURE.iter().enumerate() {
        data[0x100 + i] = b;
    }
    let mut code = vec![0x41; 0x4000];
    code[0x1000 - 4..0x1000].fill(0xcc);
    for push in [0x1008usize, 0x100c] {
        code[push] = 0x68;
        code[push + 1..push + 5].copy_from_slice(&(string_addr as u32).to_le_bytes());
    }
    let input = ScanEvidence::new(
        Architecture::X64,
        [data_range(base, data), executable(base, code)],
    );
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1000);
}

#[test]
fn discover_missing_string_or_string_only_returns_no_match() {
    let adapter = CapcomAdapter::new();
    let base = 0x100000usize;

    let input = ScanEvidence::new(Architecture::X64, [executable(base, vec![0x41; 0x4000])]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);

    let mut data = vec![0x41; 0x2000];
    for (i, &b) in STRING_SIGNATURE.iter().enumerate() {
        data[0x100 + i] = b;
    }
    let input = ScanEvidence::new(Architecture::X64, [data_range(base, data)]);
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);

    let x86 = ScanEvidence::new(Architecture::X86, []);
    assert!(matches!(
        adapter.discover(&x86),
        DiscoveryResult::Unsupported { .. }
    ));
}
