use super::check::FileEvidence;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_push_imm32_in_range};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::discovery::{BytePattern, X64_MAX_REL_ADDR};
use crate::filters::{FilterBuffer, string_replacer_bytes};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_sub_ansi;
use crate::text::TextReadOptions;

const HOOK3_SIG: &str = "B9 3F 21 00 00 0F B7 02 66 3B C1 0F 84 ?? ?? ?? ?? B9 21 3F 00 00 66 3B C1 0F 84 ?? ?? ?? ?? B9 21 21 00 00 66 3B C1 0F 84 ?? ?? ?? ??";

const CODECALL_SIG: &str =
    "83 C4 08 8D 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 85 F6 74 4F FF 15 ?? ?? ?? ?? 8B 85 ?? ?? ?? ??";

const HDL_LITERAL: &str = "90 90 68 64 7B 4C 00";

const WPRINTF_SIG: &str = "8B 44 24 04 81 EC ?? ?? ?? ?? 25 FF FF 00 00 8D 54 24 00 56 8B F1 50 8D 4E ?? 51 68 ?? ?? ?? ?? 52 FF 15 ?? ?? ?? ??";

pub fn codex_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    string_replacer_bytes(buffer, b"^n", b"\n");

    if buffer.as_bytes().first() == Some(&b'\n') {
        buffer.retain_range(1..buffer.len());
    }

    let out = re_sub_ansi(buffer.as_bytes(), hp, r"\|(.+?)\[(.+?)\]", Some(1));
    buffer.assign_bytes(&out);
}

impl HookConfig {
    pub fn codex2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CodeX2",
            hook_type: HookType::USING_STRING
                .union(HookType::NO_CONTEXT)
                .union(HookType::USING_SPLIT)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_OVERWRITE),
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(split_stack2()),
            filter: Some(codex_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn codex() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CodeX",
            hook_type: HookType::USING_STRING
                .union(HookType::NO_CONTEXT)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_OVERWRITE),
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(codex_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn codex_ansi_be() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CodeX",
            hook_type: HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    pub fn codex_edx() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CodeX",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(codex_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

fn split_stack2() -> super::config::SplitSpec {
    super::config::SplitSpec {
        source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
        indirect: None,
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CodeXAdapter;

impl CodeXAdapter {
    pub const fn name(self) -> &'static str {
        "CodeX"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.xfl").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    fn hook3(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(HOOK3_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                let Some(function) =
                    find_enclosing_aligned_function(range, addr, MAX_FUNCTION_SIZE)
                else {
                    continue;
                };
                out.push(HookCandidate {
                    address: function,
                    config: HookConfig::codex2(),
                });
            }
        }
        out
    }

    fn insert_codex(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(CODECALL_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            let window = range.bytes.len().min(X64_MAX_REL_ADDR);
            for offset in pat.scan(&range.bytes[..window]) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::codex(),
                });
            }
        }
        out
    }

    fn hook_strategy(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let literal = BytePattern::must_parse(HDL_LITERAL);

        let mut value = None;
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = literal.find(&range.bytes) {
                value = range.base.checked_add(offset + 2);
                break;
            }
        }
        let Some(value) = value else {
            return out;
        };

        for range in input.ranges().iter().filter(|r| r.executable) {
            let end = range.base + range.bytes.len();
            let mut from = range.base;
            while let Some(push) = find_push_imm32_in_range(range, value, from, end) {
                if let Some(function) =
                    find_enclosing_aligned_function(range, push, MAX_FUNCTION_SIZE)
                    && !out.iter().any(|c: &HookCandidate| c.address == function)
                {
                    out.push(HookCandidate {
                        address: function,
                        config: HookConfig::codex_ansi_be(),
                    });
                }
                let Some(next) = push.checked_add(1) else {
                    break;
                };
                from = next;
            }
        }
        out
    }

    fn hook2(input: &dyn ScanInput) -> Vec<HookCandidate> {
        let mut out = Vec::new();
        let pat = BytePattern::must_parse(WPRINTF_SIG);
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(offset) = pat.find(&range.bytes) {
                let Some(addr) = range.base.checked_add(offset) else {
                    continue;
                };
                out.push(HookCandidate {
                    address: addr,
                    config: HookConfig::codex_edx(),
                });
            }
        }
        out
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let h3 = Self::hook3(input);
        let ic = Self::insert_codex(input);
        if !h3.is_empty() || !ic.is_empty() {
            let mut candidates = h3;
            candidates.extend(ic);
            return DiscoveryResult::Found(candidates);
        }
        let hk = Self::hook_strategy(input);
        if !hk.is_empty() {
            return DiscoveryResult::Found(hk);
        }
        let h2 = Self::hook2(input);
        DiscoveryResult::from_candidates(h2)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/codex.rs"]
mod tests;
