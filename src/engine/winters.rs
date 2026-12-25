use super::check::{FileEvidence, check_file_all};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

const SIG: &str = "4A 8B DA C1 E3 02 8D 1C 9B 8B CB 83 C1 11 BA 19 00 00 00 E8 ?? ?? ?? ??";

const SIG2: &str =
    "4A 8B DA C1 E3 03 8D 1C 5B 8B CB 41 81 C1 70 01 00 00 BA 27 00 00 00 E8 ?? ?? ?? ??";

const E8_OFFSET: usize = 20;

const E8_OFFSET_SIG2: usize = 24;

pub fn winters_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static IDX: AtomicUsize = AtomicUsize::new(0);
    if IDX.fetch_add(1, Ordering::Relaxed) % 2 == 1 {
        buffer.clear();
    }
}

impl HookConfig {
    pub fn winters() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Winters",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(winters_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WintersAdapter;

impl WintersAdapter {
    pub const fn name(self) -> &'static str {
        "Winters"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_all(
            input,
            &[
                FileEvidence::parse("MSG.dat"),
                FileEvidence::parse("SCR.ifx"),
                FileEvidence::parse("VFN.dat"),
                FileEvidence::parse("GRP.ifx"),
            ],
        ) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn scan_call_arm(
        spec: &'static str,
        rel_offset: usize,
    ) -> impl Fn(&dyn ScanInput) -> DiscoveryResult {
        move |input: &dyn ScanInput| {
            let mut candidates = Vec::new();
            let pat = BytePattern::must_parse(spec);
            for range in input.ranges().iter().filter(|r| r.executable) {
                for offset in pat.scan(&range.bytes) {
                    let Some(addr) = range.base.checked_add(offset) else {
                        continue;
                    };
                    let rel_off = offset + rel_offset;
                    let Some(rel_bytes) = range.bytes.get(rel_off..rel_off + 4) else {
                        continue;
                    };
                    let rel = i32::from_le_bytes(rel_bytes.try_into().expect("4-byte rel32"));
                    let sig_end = addr + pat.len();
                    let Some(target) = sig_end.checked_add_signed(rel as isize) else {
                        continue;
                    };
                    if target < range.base || target >= range.base + range.bytes.len() {
                        continue;
                    }
                    candidates.push(HookCandidate {
                        address: target,
                        config: HookConfig::winters(),
                    });
                }
            }
            DiscoveryResult::from_candidates(candidates)
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        type ScanArm = Box<dyn Fn(&dyn ScanInput) -> DiscoveryResult>;
        let arms: Vec<ScanArm> = vec![
            Box::new(Self::scan_call_arm(SIG, E8_OFFSET)),
            Box::new(Self::scan_call_arm(SIG2, E8_OFFSET_SIG2)),
        ];
        super::config::first_success(arms.into_iter().map(|f| move || f(input)))
    }
}

super::impl_engine_adapter!(WintersAdapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/winters.rs"]
mod tests;
