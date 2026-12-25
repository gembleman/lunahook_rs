use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, char_filter_bytes, is_utf8};
use crate::params::{HookParam, HookType};
use crate::stringutils::re_search_bytes;

const SIGNATURE: &str = "85 f6 74 ?? 85 c0 74 ?? 50 56";

const HOOK_OFFSET: usize = 9;

const SCRIPT_COMMAND: &str = r"\[(XS|C|STOPLIP|SHOW|E|P|SHAKE|V|RES|ECHO|ANNA|HIDEALL|DON2|DON1|CRASH|SHOWF|CHANNEL|CHANGE|SOUND|FRAME|CHAT|SILENCE|CREDITSFADE|BOOM|RUM|BANG|STELLA):[^\[\]\r\n]*\]";

pub fn game_maker_x86_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if re_search_bytes(buffer.as_bytes(), SCRIPT_COMMAND) {
        buffer.clear();
        return;
    }
    char_filter_bytes(buffer, b'#');
    #[cfg(windows)]
    if !is_utf8(buffer)
        && let Some(text) = crate::install::decode_ansi(0, buffer.as_bytes())
    {
        buffer.assign_bytes(text.as_bytes());
    }
}

impl HookConfig {
    pub const fn game_maker_x86() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GameMaker",
            hook_type: HookType::USING_STRING.union(HookType::NO_CONTEXT),
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Utf8,
                Indirection::Direct,
            ),
            split: None,
            filter: Some(game_maker_x86_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GameMakerX86Adapter;

impl GameMakerX86Adapter {
    pub const fn name(self) -> &'static str {
        "GameMaker"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file("GMResource.dll")
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&self.check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let pattern = BytePattern::must_parse(SIGNATURE);
        let address = input.ranges().iter().find_map(|range| {
            let offset = *pattern.scan(&range.bytes).first()?;
            range.base.checked_add(offset)?.checked_add(HOOK_OFFSET)
        });
        match address {
            Some(address) => DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::game_maker_x86(),
            }]),
            None => DiscoveryResult::NoMatch,
        }
    }
}

super::impl_engine_adapter!(GameMakerX86Adapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/gamemaker_x86.rs"]
mod tests;
