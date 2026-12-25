use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const GLYPH_SYMBOL: &str = "GetGlyphOutlineA";

pub const GLYPH_MODULE: &str = "gdi32.dll";

const SPLIT_SLOT: i32 = 0xe4;

impl HookConfig {
    pub fn sakuradog() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Sakuradog",
            hook_type: HookType::CODEC_ANSI_BE
                .union(HookType::USING_SPLIT)
                .union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Esi),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(SplitSpec {
                source: ExtractionSource::BaseOffset(SPLIT_SLOT),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SakuradogAdapter;

impl SakuradogAdapter {
    pub const fn name(self) -> &'static str {
        "Sakuradog"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("SE.dat"),
                FileEvidence::parse("GRP.dat"),
                FileEvidence::parse("SNR.dat"),
                FileEvidence::parse("VOICE.dat"),
                FileEvidence::parse("BGM.dat"),
                FileEvidence::parse("DATA.dat"),
                FileEvidence::parse("ADV.inf"),
                FileEvidence::parse("ADV.exe"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        glyph_addr: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let Some(glyph) = glyph_addr else {
            return DiscoveryResult::NoMatch;
        };

        let mut pat_bytes = Vec::with_capacity(13);
        pat_bytes.extend_from_slice(&[0x57, 0x50, 0x6a, 0x06, 0x56, 0x53, 0xff, 0x15]);
        pat_bytes.extend_from_slice(&(glyph as u32).to_le_bytes());
        let pat = BytePattern::from_bytes_mask(&pat_bytes, &vec![u8::MAX; pat_bytes.len()])
            .expect("Sakuradog pattern is non-empty");

        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset + 6) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::sakuradog(),
                    });
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/sakuradog.rs"]
mod tests;
