use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol,
};
use crate::context::HookContext;
use crate::filters::{FilterBuffer, all_ascii_bytes};
use crate::params::{HookParam, HookType};

const MODULES: &[&str] = &["lua5.1.dll", "lua51.dll"];

const SYMBOL: &str = "lua_pushstring";

const FILE_EVIDENCE: &[&str] = &["lua5.1.dll", "lua51.dll"];

impl HookConfig {
    pub fn lua51(architecture: Architecture) -> Self {
        Self {
            architecture,
            name: "lua51",
            hook_type: HookType::CODEC_UTF8.union(HookType::USING_STRING),
            extraction: ExtractionSpec::new(
                ExtractionSource::BaseOffset(0),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(lua51_text_fun),
            line_separator: &[],
        }
    }
}

pub fn lua51_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let bytes = read_arg2_string(context);
    *split = if all_ascii_bytes(&bytes) {
        Some(1)
    } else {
        None
    };
    buffer.assign_bytes(&bytes);
}

fn read_arg2_string(context: &HookContext) -> Vec<u8> {
    #[cfg(target_arch = "x86_64")]
    let ptr = context.rdx;
    #[cfg(target_arch = "x86")]
    let ptr = crate::engine::safe_read::u32(
        (context.stack as usize).wrapping_add(2 * std::mem::size_of::<usize>()),
    )
    .unwrap_or(0) as usize;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ptr = 0usize;
    crate::engine::safe_read::c_string(ptr, crate::protocol::TEXT_BUFFER_SIZE)
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn find_export(input: &dyn ExportInput) -> Option<&ExportSymbol> {
    input.exports().iter().find(|export| {
        export.symbol == SYMBOL
            && MODULES
                .iter()
                .any(|m| export.module.eq_ignore_ascii_case(m))
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Lua51Adapter;

impl Lua51Adapter {
    pub const fn name(self) -> &'static str {
        "lua51"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(FILE_EVIDENCE)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        match find_export(input) {
            Some(export) => DiscoveryResult::Found(vec![HookCandidate {
                address: export.address,
                config: HookConfig::lua51(input.architecture()),
            }]),
            None => DiscoveryResult::NoMatch,
        }
    }
}
#[cfg(test)]
#[path = "../../tests/unit/engine/lua51.rs"]
mod tests;
