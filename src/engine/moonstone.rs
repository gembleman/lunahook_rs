use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{Architecture, DetectionInput, DetectionResult};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};

pub const ARCHIVE_FILES: &[&str] = &["bgm.pak", "data.pak", "voice.pak"];

pub const RESOURCE_MARKER: &str = "mts";

pub const MOONSTONE_SIG: &str =
    "8a 02 47 42 3c 81 72 04 3c 9f 76 10 3c e0 72 04 3c fc 76 08 3c 5c 76 06 3c 70 73 02 42";

fn read_c_string(ptr: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

pub fn moonstone_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    #[cfg(target_arch = "x86")]
    let (edi, edx) = (context.edi, context.edx);
    #[cfg(target_arch = "x86_64")]
    let (edi, edx) = (context.rdi, context.rdx);
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let (edi, edx) = (0usize, 0usize);

    if edi != 0 || edx == 0 {
        return;
    }
    let s = read_c_string(edx);
    buffer.assign_bytes(&s);
}

pub fn moonstone_filter_fun(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_bytes(buffer, b"\x81\x89");
    string_filter_bytes(buffer, b"\x81\x6f");
    string_filter_bytes(buffer, b"\x81\x70");

    let s = buffer.as_bytes();
    if s.len() % 2 == 1 {
        let last = s[s.len() - 1];
        let mut sub = s[..s.len() - 1].to_vec();
        match last {
            b'^' => sub.extend_from_slice(b"\x81\x42"),
            b'_' => sub.extend_from_slice(b"\x81\x76"),
            b']' => {}
            b'b' => sub.extend_from_slice(b"\x81\x48"),
            b'a' => sub.extend_from_slice(b"\x81\x6a"),
            _ => {}
        }
        buffer.assign_bytes(&sub);
    }
}

impl HookConfig {
    pub fn moonstone() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Moonstone",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(moonstone_filter_fun),
            text_fun: Some(moonstone_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MoonstoneAdapter;

impl MoonstoneAdapter {
    pub const fn name(self) -> &'static str {
        "Moonstone"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::FileAll(ARCHIVE_FILES), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn super::ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let pat = BytePattern::must_parse(MOONSTONE_SIG);
        for range in input.ranges() {
            if let Some(off) = pat.find(&range.bytes)
                && let Some(addr) = range.base.checked_add(off)
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::moonstone(),
                }]);
            }
        }

        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(MoonstoneAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/moonstone.rs"]
mod tests;
