use super::check::{FileEvidence, check_file_any};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    SourceEncoding, StackSlot, X86StackSlot, first_success, run_all_strategies,
};
use super::embed_restore::RestoreSlot;
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function, iter_near_call_address};
use super::text_union::{text_union_object_size, text_union_read_w, text_union_set_text_ops};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

const SIG_GXP2: &str = "0f 5b c9 f3 0f 11 44 24 44 f3 0f 11 4c 24 48 e8";

const GXP2_ADDR_OFFSET: usize = 15;

const SIG_EMBED_GXP1_XREF: &str = "eb 02 8b c5 8b 54 24 18 8d 0c 51 8d 1c 3f";

const SIG_EMBED_GXP2_XREF: &str = "8d 04 3f 50 8d 04 4b 50 52";

impl HookConfig {
    pub fn gxp2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "GXP2",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::NO_CONTEXT
                | HookType::DATA_INDIRECT
                | HookType::FIXING_SPLIT,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Utf16,
                Indirection::Indirect { index: 0 },
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    fn embed_gxp_extraction() -> ExtractionSpec {
        ExtractionSpec::new(
            ExtractionSource::BaseOffset(0),
            SourceEncoding::Utf16,
            Indirection::Direct,
        )
    }

    pub fn embed_gxp1_before() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedGXP",
            hook_type: HookType::EMBED_ABLE
                | HookType::CODEC_UTF16
                | HookType::USING_STRING
                | HookType::NO_CONTEXT,
            extraction: Self::embed_gxp_extraction(),
            split: None,
            filter: None,
            text_fun: Some(gxp1_hook_before),
            line_separator: &[b'%' as u16, b'r' as u16],
        }
    }

    pub fn embed_gxp1_after() -> Self {
        Self {
            name: "EmbedGXP",
            text_fun: Some(gxp1_hook_after),
            ..Self::embed_gxp1_before()
        }
    }

    pub fn embed_gxp2_before() -> Self {
        Self {
            name: "EmbedGXP2",
            text_fun: Some(gxp2_hook_before),
            ..Self::embed_gxp1_before()
        }
    }

    pub fn embed_gxp2_after() -> Self {
        Self {
            name: "EmbedGXP2",
            text_fun: Some(gxp2_hook_after),
            ..Self::embed_gxp1_before()
        }
    }
}

const NEAR_CALL_LEN: usize = 5;

fn is_bad_text(units: &[u16]) -> bool {
    const ASCII_MAX: u16 = 127;
    const FULLWIDTH_LOW_LINE: u16 = 0xff3f;
    match (units.first(), units.last()) {
        (Some(&first), Some(&last)) => {
            first <= ASCII_MAX || last <= ASCII_MAX || units.contains(&FULLWIDTH_LOW_LINE)
        }
        _ => true,
    }
}

fn gxp1_object_address(context: &HookContext) -> Option<usize> {
    let arg1 = unsafe { context.read_stack_slot(0) }?;
    const TEXT_UNION_OFFSET_IN_ARG1: usize = 4;
    arg1.checked_add(TEXT_UNION_OFFSET_IN_ARG1)
}

fn gxp2_object_address(context: &HookContext) -> Option<usize> {
    unsafe { context.read_stack_slot(0) }
}

fn gxp_hook_before(object_address: Option<usize>, buffer: &mut FilterBuffer) {
    let Some(address) = object_address else {
        return;
    };
    let Some(units) = text_union_read_w(address) else {
        return;
    };
    if is_bad_text(&units) {
        return;
    }
    buffer.assign_utf16(&units);
}

pub fn gxp1_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    gxp_hook_before(gxp1_object_address(context), buffer);
}

pub fn gxp2_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    gxp_hook_before(gxp2_object_address(context), buffer);
}

pub fn gxp1_hook_after(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    GXP1_RESTORE.restore();
}

pub fn gxp2_hook_after(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    GXP2_RESTORE.restore();
}

fn gxp_embed(
    restore: &RestoreSlot,
    object_address: usize,
    translated: &[u8],
) -> Option<EmbedWrite> {
    if !restore.save(object_address, text_union_object_size()) {
        return None;
    }
    let units: Vec<u16> = translated
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect();
    let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let ops = text_union_set_text_ops(object_address, &bytes, 2)?;
    Some(EmbedWrite { ops })
}

static GXP1_RESTORE: RestoreSlot = RestoreSlot::new();
static GXP2_RESTORE: RestoreSlot = RestoreSlot::new();

pub(crate) fn gxp1_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let address = gxp1_object_address(context)?;
    gxp_embed(&GXP1_RESTORE, address, translated)
}

pub(crate) fn gxp2_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let address = gxp2_object_address(context)?;
    gxp_embed(&GXP2_RESTORE, address, translated)
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GxpAdapter;

impl GxpAdapter {
    pub const fn name(self) -> &'static str {
        "GXP2"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check_file_any(input, &[FileEvidence::parse("*.gxp")]) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        run_all_strategies(vec![
            Box::new(move || strategy_gxp2_plain(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || {
                first_success(vec![
                    Box::new(move || strategy_embed_gxp2(input))
                        as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(move || strategy_embed_gxp1(input))
                        as Box<dyn FnOnce() -> DiscoveryResult>,
                ])
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn strategy_gxp2_plain(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_GXP2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let Some(hook_addr) = match_addr.checked_add(GXP2_ADDR_OFFSET) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: hook_addr,
            config: HookConfig::gxp2(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn gxp1_retaddr_ok(range: &ScanRange, addr: usize) -> bool {
    const MOV_CL_FROM_ESP_0C: &[u8] = &[0x8a, 0x4c, 0x24, 0x0c];
    let Some(retaddr) = addr.checked_add(NEAR_CALL_LEN) else {
        return false;
    };
    let Some(idx) = retaddr.checked_sub(range.base) else {
        return false;
    };
    let Some(end) = idx.checked_add(4) else {
        return false;
    };
    range.bytes.get(idx..end) == Some(MOV_CL_FROM_ESP_0C)
}

fn gxp2_retaddr_ok(range: &ScanRange, addr: usize) -> bool {
    const MOV_AL_FROM_EBP_DISP8: &[u8] = &[0x8a, 0x45];
    let Some(retaddr) = addr.checked_add(NEAR_CALL_LEN) else {
        return false;
    };
    let Some(idx) = retaddr.checked_sub(range.base) else {
        return false;
    };
    let Some(end) = idx.checked_add(2) else {
        return false;
    };
    range.bytes.get(idx..end) == Some(MOV_AL_FROM_EBP_DISP8)
}

fn embed_gxp_candidates(
    range: &ScanRange,
    func_addr: usize,
    retaddr_ok: impl Fn(&ScanRange, usize) -> bool,
    before: fn() -> HookConfig,
    after: fn() -> HookConfig,
) -> Vec<HookCandidate> {
    let mut candidates = Vec::new();
    iter_near_call_address(range, Architecture::X86, func_addr, 0, 0, |addr| {
        if retaddr_ok(range, addr)
            && let Some(after_addr) = addr.checked_add(NEAR_CALL_LEN)
        {
            candidates.push(HookCandidate {
                address: addr,
                config: before(),
            });
            candidates.push(HookCandidate {
                address: after_addr,
                config: after(),
            });
        }
        true
    });
    candidates
}

fn strategy_embed_gxp1(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_EMBED_GXP1_XREF);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        let candidates = embed_gxp_candidates(
            range,
            func_addr,
            gxp1_retaddr_ok,
            HookConfig::embed_gxp1_before,
            HookConfig::embed_gxp1_after,
        );
        return DiscoveryResult::from_candidates(candidates);
    }
    DiscoveryResult::NoMatch
}

fn strategy_embed_gxp2(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_EMBED_GXP2_XREF);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(match_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        let candidates = embed_gxp_candidates(
            range,
            func_addr,
            gxp2_retaddr_ok,
            HookConfig::embed_gxp2_before,
            HookConfig::embed_gxp2_after,
        );
        return DiscoveryResult::from_candidates(candidates);
    }
    DiscoveryResult::NoMatch
}

super::impl_engine_adapter!(GxpAdapter);
#[cfg(test)]
#[path = "../../tests/unit/engine/gxp.rs"]
mod tests;
