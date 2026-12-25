use super::check::{CheckBy, check};
use super::config::{
    EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::embed_restore::RestoreSlot;
use super::scan::{
    CALLER_SEARCH_SIZE, MEMORY_PADDING_OFFSET, find_caller_address_after_int3,
    find_enclosing_aligned_function, iter_near_call_address,
};
use super::text_union::{text_union_object_size, text_union_set_text_ops};
use super::{Architecture, DetectionInput, DetectionResult, ExportInput, ScanInput, ScanRange};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};

pub const SILKYS_FILES: &[&str] = &["data.arc", "effect.arc", "Script.arc"];

pub const SILKYS_OLD_FILES: &[&str] = &[
    "bgm.AWF",
    "effect.AWF",
    "gcc.ARC",
    "mes.ARC",
    "sequence.ARC",
];

pub const SILKYS_SIG1: &str = "66 89 45 f9 39 47 14";

pub const SILKYS_SIG2: &str = "c7 45 ?? 00 01 00 00 c7 45 ?? 14 20 00 00";

pub const SILKYS_SIG2_REV: &str = "8b 4d f4 8b 3c 8f 03 38";

pub const SILKYS_ADABANA_SIG: &str = "ba 00 01 00 00 c7 45 08 14 20 00 00 8d 49 00";

pub const SILKYS5_SIG: &str = "ff d0 8b 0f 8b f0 68 80 00 00 00 68 80 00 00 00 6a 00 8b 11 6a 00";

const TEXT_UNION_OFFSET: usize = 4;
const ROLE_SCENARIO: usize = 1;
const ROLE_NAME: usize = 2;

fn role_split(name_argument: usize) -> usize {
    if name_argument == 0 {
        ROLE_SCENARIO
    } else {
        ROLE_NAME
    }
}

fn read_bytes(ptr: usize, len: usize) -> Vec<u8> {
    crate::engine::safe_read::bytes(ptr, len).unwrap_or_default()
}

pub fn silkys_text_fun(
    context: &HookContext,
    _hp: &crate::params::HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let arg1 = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if arg1 == 0 {
        return;
    }
    let arg2 = unsafe { context.read_stack_slot(2) }.unwrap_or(0);

    let Some(size) = crate::engine::safe_read::u32(arg1.wrapping_add(0x14)).map(|v| v as i32)
    else {
        return;
    };
    if size <= 0 {
        return;
    }
    let size = size as usize;

    const SHORT_TEXT_CAPACITY: usize = 0x10;
    let long_text = if size >= SHORT_TEXT_CAPACITY {
        let text_addr = crate::engine::safe_read::u32(arg1.wrapping_add(TEXT_UNION_OFFSET))
            .unwrap_or(0) as usize;
        if text_addr == 0 {
            None
        } else {
            crate::engine::safe_read::bytes(text_addr, size.min(4096))
        }
    } else {
        None
    };
    let bytes = long_text.unwrap_or_else(|| {
        read_bytes(
            arg1.wrapping_add(TEXT_UNION_OFFSET),
            size.min(SHORT_TEXT_CAPACITY),
        )
    });
    if !bytes.is_empty() {
        buffer.assign_bytes(&bytes);
        *split = Some(role_split(arg2));
    }
}

fn read_text_union_a(object_address: usize) -> Option<Vec<u8>> {
    if object_address == 0 {
        return None;
    }
    const SIZE_OFFSET: usize = 0x10;
    let ptr_size = std::mem::size_of::<usize>();
    let size = crate::engine::safe_read::u32(object_address.checked_add(SIZE_OFFSET)?)?;
    let capacity = crate::engine::safe_read::u32(
        object_address
            .checked_add(SIZE_OFFSET)?
            .checked_add(ptr_size)?,
    )?;
    if size == 0 || size > capacity {
        return None;
    }
    const SHORT_TEXT_CAPACITY: u32 = 0x10;
    let text_addr = if capacity < SHORT_TEXT_CAPACITY {
        object_address
    } else {
        crate::engine::safe_read::usize(object_address)?
    };
    crate::engine::safe_read::bytes(text_addr, size as usize)
}

fn silkys_embed_object_address(context: &HookContext) -> Option<usize> {
    let arg1 = unsafe { context.read_stack_slot(0) }?;
    arg1.checked_add(TEXT_UNION_OFFSET)
}

pub fn silkys_embed_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let Some(address) = silkys_embed_object_address(context) else {
        return;
    };
    let Some(bytes) = read_text_union_a(address) else {
        return;
    };

    let arg2 = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    *split = Some(role_split(arg2));
    buffer.assign_bytes(&bytes);
}

static SILKYS_EMBED_RESTORE: RestoreSlot = RestoreSlot::new();

pub(crate) fn silkys_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let address = silkys_embed_object_address(context)?;
    if !SILKYS_EMBED_RESTORE.save(address, text_union_object_size()) {
        return None;
    }
    let text = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let ops = text_union_set_text_ops(address, text, 1)?;
    Some(EmbedWrite { ops })
}

pub fn silkys_embed_hook_after(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    SILKYS_EMBED_RESTORE.restore();
}

impl HookConfig {
    pub fn silkys_hook1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SilkysPlus",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(silkys_text_fun),
            line_separator: &[],
        }
    }

    fn embed_silkys_extraction() -> ExtractionSpec {
        ExtractionSpec::new(
            ExtractionSource::BaseOffset(0),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        )
    }

    pub fn embed_silkys_before() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSilkys",
            hook_type: HookType::USING_STRING
                | HookType::NO_CONTEXT
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS,
            extraction: Self::embed_silkys_extraction(),
            split: None,
            filter: None,
            text_fun: Some(silkys_embed_hook_before),
            line_separator: &[],
        }
    }

    pub fn embed_silkys_after() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSilkys",
            hook_type: HookType::empty(),
            extraction: Self::embed_silkys_extraction(),
            split: None,
            filter: None,
            text_fun: Some(silkys_embed_hook_after),
            line_separator: &[],
        }
    }

    pub fn silkys_hook2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Silkys2",
            hook_type: HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edi),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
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

    pub fn silkys_adabana() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSilkysX",
            hook_type: HookType::USING_STRING
                | HookType::CODEC_UTF16
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn silkys5() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "silkys5",
            hook_type: HookType::USING_CHAR | HookType::DATA_INDIRECT | HookType::CODEC_UTF16,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn silkys_old() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "SilkysOld",
            hook_type: HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(3))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: crate::text::TextReadOptions::null_terminated(4096),
                indirect: Indirection::Indirect { index: 0 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

fn embed_silkys_candidates(range: &ScanRange, func_addr: usize) -> Vec<HookCandidate> {
    let mut candidates = Vec::new();
    iter_near_call_address(range, Architecture::X86, func_addr, 0, 0, |addr| {
        if let Some(after_addr) = addr.checked_add(5) {
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::embed_silkys_before(),
            });
            candidates.push(HookCandidate {
                address: after_addr,
                config: HookConfig::embed_silkys_after(),
            });
        }
        true
    });
    candidates
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SilkysAdapter;

impl SilkysAdapter {
    pub const fn name(self) -> &'static str {
        "Silkys"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::FileAll(SILKYS_FILES), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let pat1 = BytePattern::must_parse(SILKYS_SIG1);
        for range in input.ranges() {
            if let Some(off) = pat1.find(&range.bytes) {
                let match_addr = range.base + off;
                if let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, 0x1000)
                {
                    let mut candidates = vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::silkys_hook1(),
                    }];
                    candidates.extend(embed_silkys_candidates(range, func_addr));
                    return DiscoveryResult::Found(candidates);
                }
            }
        }

        let pat2 = BytePattern::must_parse(SILKYS_SIG2);
        let pat2_rev = BytePattern::must_parse(SILKYS_SIG2_REV);
        for range in input.ranges() {
            if let Some(off) = pat2.find(&range.bytes) {
                let rev_start = off.saturating_sub(0x100);
                let rev_slice = &range.bytes[rev_start..off];
                if let Some(rev_off) = pat2_rev.find(rev_slice) {
                    let target_addr = range.base + rev_start + rev_off + 7;
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: target_addr,
                        config: HookConfig::silkys_hook2(),
                    }]);
                }
            }
        }

        let pat_adabana = BytePattern::must_parse(SILKYS_ADABANA_SIG);
        for range in input.ranges() {
            if let Some(off) = pat_adabana.find(&range.bytes) {
                let match_addr = range.base + off;
                if let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, 0x1000)
                {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: func_addr,
                        config: HookConfig::silkys_adabana(),
                    }]);
                }
            }
        }

        let pat5 = BytePattern::must_parse(SILKYS5_SIG);
        for range in input.ranges() {
            if let Some(off) = pat5.find(&range.bytes) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: range.base + off + 2,
                    config: HookConfig::silkys5(),
                }]);
            }
        }

        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(SilkysAdapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SilkysOldAdapter;

impl SilkysOldAdapter {
    pub const fn name(self) -> &'static str {
        "SilkysOld"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&CheckBy::FileAll(SILKYS_OLD_FILES), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        export: &dyn ExportInput,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);

        let textout_target = export
            .exports()
            .iter()
            .find(|e| e.symbol == "TextOutA" && e.module.eq_ignore_ascii_case("gdi32.dll"))
            .map(|e| e.address);

        if let Some(target) = textout_target {
            for range in input.ranges() {
                if let Some(caller_addr) = find_caller_address_after_int3(
                    (range, input.readable_main_ranges()),
                    Architecture::X86,
                    target,
                    CALLER_SEARCH_SIZE,
                    MEMORY_PADDING_OFFSET,
                ) {
                    return DiscoveryResult::Found(vec![HookCandidate {
                        address: caller_addr,
                        config: HookConfig::silkys_old(),
                    }]);
                }
            }
        }

        DiscoveryResult::NoMatch
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/silkys.rs"]
mod tests;
