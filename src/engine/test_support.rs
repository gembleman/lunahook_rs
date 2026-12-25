use super::{
    Architecture, DetectionEvidence, DetectionResult, DiscoveryResult, ScanEvidence, ScanRange,
};

#[track_caller]
pub(crate) fn assert_wrong_arch(
    result: DetectionResult,
    required: Architecture,
    actual: Architecture,
) {
    assert_eq!(result, DetectionResult::Unsupported { required, actual });
}

#[track_caller]
pub(crate) fn assert_discover_wrong_arch<C: std::fmt::Debug + PartialEq>(
    result: DiscoveryResult<C>,
    required: Architecture,
    actual: Architecture,
) {
    assert_eq!(result, DiscoveryResult::Unsupported { required, actual });
}

pub(crate) fn executable(base: usize, bytes: Vec<u8>) -> ScanRange {
    ScanRange::new(base, bytes, true).unwrap()
}

pub(crate) fn readonly(base: usize, bytes: Vec<u8>) -> ScanRange {
    ScanRange::new(base, bytes, false).unwrap()
}

pub(crate) fn evidence(ranges: Vec<ScanRange>) -> ScanEvidence {
    ScanEvidence::new(Architecture::X86, ranges)
}

pub(crate) fn detection(files: &[&str]) -> DetectionEvidence {
    DetectionEvidence::new(Architecture::X86, files.iter().copied())
}

pub(crate) fn synthetic_iat_header(module_base: usize, fun: usize) -> (ScanRange, usize) {
    let (range, slots) = synthetic_iat_header_multi(module_base, &[fun]);
    (range, slots[0])
}

pub(crate) fn synthetic_iat_header_multi(
    module_base: usize,
    funs: &[usize],
) -> (ScanRange, Vec<usize>) {
    const E_LFANEW: usize = 0x80;
    const IAT_RVA: usize = 0x180;
    let iat_size = funs.len() * 4;
    let header_len = IAT_RVA + iat_size;

    let mut bytes = vec![0u8; header_len];
    bytes[0x00] = b'M';
    bytes[0x01] = b'Z';
    bytes[0x3c..0x40].copy_from_slice(&(E_LFANEW as u32).to_le_bytes());
    bytes[E_LFANEW..E_LFANEW + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes());
    let optional = E_LFANEW + 0x18;
    bytes[optional..optional + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    let iat_dir = optional + 0x60 + 12 * 8;
    bytes[iat_dir..iat_dir + 4].copy_from_slice(&(IAT_RVA as u32).to_le_bytes());
    bytes[iat_dir + 4..iat_dir + 8].copy_from_slice(&(iat_size as u32).to_le_bytes());
    let mut slots = Vec::with_capacity(funs.len());
    for (i, &fun) in funs.iter().enumerate() {
        let offset = IAT_RVA + i * 4;
        bytes[offset..offset + 4].copy_from_slice(&(fun as u32).to_le_bytes());
        slots.push(module_base + offset);
    }

    let range = readonly(module_base, bytes);
    (range, slots)
}
