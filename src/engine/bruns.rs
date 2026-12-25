use super::check::{CheckBy, FileEvidence};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ScanInput,
};
use crate::discovery::BytePattern;
use crate::params::HookType;
use crate::text::TextReadOptions;

pub const MSVCP_MODULE: &str = "msvcp100.dll";
pub const PUSH_BACK_SYMBOL: &str =
    "?push_back@?$basic_string@GU?$char_traits@G@std@@V?$allocator@G@2@@std@@QAEXG@Z";

pub const BRUNS_SIG: &str = "8b 44 24 04 8b 4c 24 08 50 51 e8 ?? ?? ?? ?? 83 c4 08";

impl HookConfig {
    pub fn bruns_export() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Bruns",
            hook_type: HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::length(1),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn bruns_sig() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Bruns",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BrunsAdapter;

impl BrunsAdapter {
    pub const fn name(self) -> &'static str {
        "Bruns"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            FileEvidence::parse("args.txt").matches_any(input)
                || FileEvidence::parse("bruns.exe").matches_any(input)
                || input
                    .files()
                    .iter()
                    .any(|f| f.to_ascii_lowercase().contains("bruns"))
        })
    }

    pub fn required_exports() -> &'static [(&'static str, &'static str)] {
        &[(MSVCP_MODULE, PUSH_BACK_SYMBOL)]
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        let match_bruns = FileEvidence::parse("args.txt").matches_any(input)
            || FileEvidence::parse("bruns.exe").matches_any(input)
            || input
                .files()
                .iter()
                .any(|f| f.to_ascii_lowercase().contains("bruns"));

        if match_bruns {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_full(input, None)
    }

    pub fn discover_full(
        self,
        input: &dyn ScanInput,
        exports: Option<&dyn ExportInput>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let mut candidates = Vec::new();

        if let Some(target) = exports.and_then(|exp| {
            exp.exports().iter().find(|e| {
                e.module.to_ascii_lowercase().starts_with("msvcp") && e.symbol == PUSH_BACK_SYMBOL
            })
        }) {
            candidates.push(HookCandidate {
                address: target.address,
                config: HookConfig::bruns_export(),
            });
        }

        let pat_bruns = BytePattern::must_parse(BRUNS_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pat_bruns.scan(&range.bytes) {
                if let Some(addr) = range.base.checked_add(offset) {
                    candidates.push(HookCandidate {
                        address: addr,
                        config: HookConfig::bruns_sig(),
                    });
                }
            }
        }

        DiscoveryResult::from_candidates(candidates)
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/bruns.rs"]
mod tests;
