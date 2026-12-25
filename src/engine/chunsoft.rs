use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::reverse_find_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use std::sync::Mutex;

const XX: u8 = 0x11;

const CHUNSOFT_SWITCH: [u8; 45] = [
    0xba, 0xb5, 0x82, 0x00, 0x00, 0x85, 0xc0, 0x75, XX, 0x0f, 0xb7, 0xcb, 0x81, 0xe9, 0xa2, 0x81,
    0x00, 0x00, 0x74, XX, 0x81, 0xe9, 0xbc, 0x01, 0x00, 0x00, 0x74, XX, 0x83, 0xe9, 0x1d, 0x74, XX,
    0x83, 0xf9, 0x18, 0x75, XX, 0xbb, 0x99, 0x93, 0x00, 0x00, 0xeb, XX,
];

const CHUNSOFT_READ: [u8; 26] = [
    0x0f, 0xb6, 0x18, 0x48, 0xff, 0xc0, 0x49, XX, XX, XX, XX, XX, XX, 0x66, 0xc1, 0xe3, 0x08, 0x0f,
    0xb6, 0x08, 0x48, 0xff, 0xc0, 0x66, 0x0b, 0xd9,
];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("Chunsoft signature is a non-empty pattern")
}

static LAST: Mutex<Option<Vec<u8>>> = Mutex::new(None);

pub fn chunsoft_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    let s = buffer.as_bytes().to_vec();
    let mut last = LAST.lock().expect("Chunsoft filter lock poisoned");
    if last.as_deref() == Some(s.as_slice()) {
        buffer.clear();
        return;
    }
    let keep: Vec<u8> = s.iter().take(2).copied().collect();
    buffer.assign_bytes(&keep);
    *last = Some(s);
}

impl HookConfig {
    const fn chunsoft() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "Chunsoft",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(chunsoft_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChunsoftAdapter;

impl ChunsoftAdapter {
    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "Chunsoft"
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(&["piyolx\\*", "piyo\\*"])
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);
        let switch = pattern(&CHUNSOFT_SWITCH);
        let read = pattern(&CHUNSOFT_READ);
        for range in executable_ranges(input) {
            for offset in switch.scan(&range.bytes) {
                let Some(match_address) = range.base.checked_add(offset) else {
                    continue;
                };
                if let Some(address) = reverse_find_in_range(&read, range, match_address, 0x100) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address,
                        config: HookConfig::chunsoft(),
                    }]);
                }

                return DiscoveryResult::NoMatch;
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(ChunsoftAdapter);

fn executable_ranges(input: &dyn ScanInput) -> impl Iterator<Item = &ScanRange> {
    input.ranges().iter().filter(|range| range.executable)
}
#[cfg(test)]
#[path = "../../tests/unit/engine/chunsoft.rs"]
mod tests;
