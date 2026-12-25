use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::scan::find_push_imm32_in_range;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_filter_bytes};
use crate::params::{HookParam, HookType};

const XX: u8 = 0x11;

const STRING_CHAR_AT: &[u8] = b"string_char_at\0";

const LEA_RDX_PREFIX: [u8; 3] = [0x48, 0x8d, 0x15];

const EPILOGUE: [u8; 6] = [0x48, 0x83, 0xc4, XX, XX, 0xc3];

fn pattern(bytes: &[u8]) -> BytePattern {
    let mask: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte == XX { 0 } else { u8::MAX })
        .collect();
    BytePattern::from_bytes_mask(bytes, &mask).expect("GameMaker signature is a non-empty pattern")
}

impl HookConfig {
    const fn game_maker() -> Self {
        Self {
            architecture: Architecture::X64,
            name: "GameMaker",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Rax),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(game_maker_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn game_maker_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_filter_bytes(buffer, b'$');
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GameMakerAdapter;

impl GameMakerAdapter {
    pub const GM_BENCH_MODULE: &'static str = "gm_bench.dll";

    pub const fn new() -> Self {
        Self
    }

    pub const fn name(self) -> &'static str {
        "GameMaker"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        let _ = check(&self.check_by(), input);
        DetectionResult::NoMatch
    }

    pub fn detect_with_scan(self, input: &dyn ScanInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X64, DetectionResult);
        if input.has_module(Self::GM_BENCH_MODULE) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(|_| false)
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X64, DiscoveryResult);

        let string_pattern = pattern(STRING_CHAR_AT);
        let main_ranges = merged_ranges(input, false);
        let Some(string_addr) = main_ranges.iter().find_map(|range| {
            let offset = string_pattern.find(&range.bytes)?;
            range.base.checked_add(offset)
        }) else {
            return DiscoveryResult::NoMatch;
        };
        for range in merged_ranges(input, true) {
            if let Some(candidate) = self.discover_in_range(&range, string_addr) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        DiscoveryResult::NoMatch
    }

    fn discover_in_range(self, range: &ScanRange, string_addr: usize) -> Option<HookCandidate> {
        let push_addr = find_push_imm32_in_range(
            range,
            string_addr,
            range.base,
            range.base + range.bytes.len(),
        )?;

        let lea_start = push_addr.checked_sub(7)?;
        let prefix_idx = lea_start.checked_sub(range.base)?;
        if range.bytes.get(prefix_idx..prefix_idx + 3)? != LEA_RDX_PREFIX {
            return None;
        }
        let disp = i32::from_le_bytes(
            range.bytes[prefix_idx + 3..prefix_idx + 7]
                .try_into()
                .expect("4-byte slice"),
        );
        let function_addr = push_addr.wrapping_add(disp as i64 as usize);

        let epilogue = pattern(&EPILOGUE);
        let start_idx = function_addr.checked_sub(range.base)?;
        let window =
            &range.bytes[start_idx..start_idx.saturating_add(0x100).min(range.bytes.len())];
        let offset = epilogue.find(window)?;
        let address = range.base.checked_add(start_idx + offset)?;

        Some(HookCandidate {
            address,
            config: HookConfig::game_maker(),
        })
    }
}

super::impl_engine_adapter!(GameMakerAdapter, scan);

fn merged_ranges(input: &dyn ScanInput, executable: bool) -> Vec<ScanRange> {
    let mut merged: Vec<ScanRange> = Vec::new();
    let mut source = if executable {
        input.ranges().to_vec()
    } else {
        input.readable_main_ranges().to_vec()
    };
    source.sort_by_key(|range| range.base);
    for range in source
        .iter()
        .filter(|range| range.module().is_none() && (!executable || range.executable))
    {
        if let Some(previous) = merged.last_mut()
            && (!executable || previous.executable == range.executable)
            && previous.module() == range.module()
            && previous.base.checked_add(previous.bytes.len()) == Some(range.base)
        {
            std::sync::Arc::make_mut(&mut previous.bytes).extend_from_slice(&range.bytes);
            continue;
        }
        merged.push(range.clone());
    }
    merged
}
#[cfg(test)]
#[path = "../../tests/unit/engine/gamemaker.rs"]
mod tests;
