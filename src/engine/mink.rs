use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, LengthOffset,
    Register, SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::ithsys::{is_shiftjis_lead_byte, lead_byte_table};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

pub const MINK_EVIDENCE: &[&str] = &["*.at2", "*.atm"];

pub const MINK2_EVIDENCE: &str = "Scr\\*.sc";

pub const MINK3_EVIDENCE: &[&str] = &[
    "voice*.dat",
    "tpd.dat",
    "tms.dat",
    "thm.dat",
    "se.dat",
    "scr.dat",
    "rec.dat",
    "bgm.dat",
    "cgm.dat",
    "gpd.dat",
    "gpdtp.dat",
    "mov.dat",
    "msk.dat",
    "msktp.dat",
    "read.dat",
];

const MDE_PINK_SIG: &str = "80 fb 81 72 05 80 fb 9f 76 08 8a c3 04 20 3c 1c 77 13 0f b6 ?? c1 e3 08 03 ?? ?? 89 ?? 24 14 89 ?? 24 ?? eb 08";

const MINK2_SIG: &str = "80 fb 81 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 72 ?? 80 fb 9f 76 ?? 8a cb 80 c1 20 80 f9 1c 77 ?? 0f b6 ?? c1 e3 08 03 ?? 83 c0 01 89 ?? 24 ?? 89 ?? 24 ?? eb 08";

const INSERT_MINK_HOOK_SIG: &str = "38 18 75 14 38 5d f4 74 07 8b 45 f0 83 60 70 fd 8b 45 08";

const INSERT_MINK_HOOK_OFFSET: usize = 2;

const MINK3_SIG: &str = "ff 15 ?? ?? ?? ?? 33 db 89 44 24 ?? 85 c0 7e ?? 8a 07 8d 4c 24 10 50 e8 ?? ?? ?? ?? 83 f8 02 75 08 03 d8 03 f8 03 f0 eb ?? 57 8b cd e8 ?? ?? ?? ?? 25 ff 00 00 00 83 e8 00";

const MINK2_ATTACH_SIG: &str = "f7 c7 03 00 00 00 75 ?? c1 e9 02 83 e2 03 83 f9 08 72 ??";

const M3_SIG: &str = "8a 01 41 3c 81 89 ?? ?? ?? 89 ?? ?? ?? 72 ?? 3c 9f 76 ?? 3c e0 72 ?? 3c fc 77 ?? 33 d2 8a 11 c1 e0 08 03 c2 41";

const ALIGN_WINDOW: usize = 0x100;

fn read_x86_reg_u32(context: &crate::context::HookContext, register: Register) -> u32 {
    (context.stack as usize)
        .checked_add_signed(register.reg_offset() as isize)
        .and_then(crate::engine::safe_read::u32)
        .unwrap_or(0)
}

fn read_x86_stack_u32(context: &crate::context::HookContext, slot: usize) -> u32 {
    crate::engine::safe_read::u32((context.stack as usize).wrapping_add(slot * 4)).unwrap_or(0)
}

impl HookConfig {
    pub fn mink_de_pink() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "MdePink",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(mde_pink_text_fun),
            line_separator: &[],
        }
    }

    pub fn mink_2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Mink2",
            hook_type: HookType::USING_STRING | HookType::FULL_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(4))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: Some(super::config::SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(8))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn mink() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Mink",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Eax),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(special_hook_mink),
            line_separator: &[],
        }
    }

    pub fn mink_m3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Mink",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Register(Register::Ecx),
                SourceEncoding::Ansi { codepage: 932 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn mink_3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Mink",
            hook_type: HookType::USING_STRING
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_OVERWRITE)
                .union(HookType::EMBED_DYNA_SJIS),
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[b'\\' as u16, b'n' as u16],
        }
    }

    pub fn mink2_attach() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Mink",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(16 * 1024),
                indirect: Indirection::Direct,
                length_offset: Some(LengthOffset::new(3).expect("3 is non-zero")),
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub fn mde_pink_text_fun(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let value = read_x86_stack_u32(context, 5);
    *split = Some(value as usize);
    let unit = if value == 0xff00_0000
        || value == 0x00ff_ffff
        || value == 0x7f0f_3f0f
        || value == 0x1f00_0000
    {
        Some(2)
    } else if value == 0xff0f_0f0f || value == 0xff7f_0f0f {
        Some(1)
    } else {
        None
    };
    let Some(magnitude) = unit else {
        return;
    };
    *split = Some(magnitude as usize);

    let pointer = read_x86_reg_u32(context, Register::Edx) as usize;
    let out = crate::engine::safe_read::c_string(pointer, crate::protocol::TEXT_BUFFER_SIZE);
    buffer.assign_bytes(&out);
}

pub fn special_hook_mink(
    context: &crate::context::HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let addr = read_x86_reg_u32(context, Register::Eax) as usize;
    let Some(ch) = crate::engine::safe_read::u32(addr) else {
        return;
    };
    let first = (ch & 0xff) as u8;
    let size = lead_byte_table(first) as usize;

    if size == 1 && first.is_ascii_punctuation() {
        return;
    }

    if !is_shiftjis_lead_byte(first) {
        return;
    }
    *split = Some(read_x86_stack_u32(context, 25) as usize);

    buffer.assign_bytes(&ch.to_le_bytes()[..size]);
}

pub type DiscoveryResult = crate::engine::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MinkAdapter;

impl MinkAdapter {
    pub const fn name(self) -> &'static str {
        "Mink"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAny(MINK_EVIDENCE)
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
        let ranges = input.ranges();
        for range in ranges {
            if let Some(candidate) = mde_pink_in_range(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        for range in ranges {
            if let Some(candidate) = mink2_in_range(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        for range in ranges {
            if let Some(candidate) = insert_mink_hook_in_range(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        for range in ranges {
            if let Some(candidate) = m3_in_range(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(MinkAdapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Mink2Adapter;

impl Mink2Adapter {
    pub const fn name(self) -> &'static str {
        "Mink2"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file(MINK2_EVIDENCE)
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
        let pattern = BytePattern::must_parse(MINK2_ATTACH_SIG);
        let mut candidates = Vec::new();
        for range in input.ranges().iter().filter(|r| r.executable) {
            for offset in pattern.scan(&range.bytes) {
                let Some(match_addr) = range.base.checked_add(offset) else {
                    return DiscoveryResult::NoMatch;
                };

                let Some(addr) = find_enclosing_aligned_function(range, match_addr, ALIGN_WINDOW)
                else {
                    return DiscoveryResult::NoMatch;
                };
                candidates.push(HookCandidate {
                    address: addr,
                    config: HookConfig::mink2_attach(),
                });
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

super::impl_engine_adapter!(Mink2Adapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Mink3Adapter;

impl Mink3Adapter {
    pub const fn name(self) -> &'static str {
        "Mink3"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(MINK3_EVIDENCE)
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
        for range in input.ranges() {
            if let Some(candidate) = mink3_in_range(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

fn mde_pink_in_range(range: &crate::engine::ScanRange) -> Option<HookCandidate> {
    let match_addr = range
        .base
        .checked_add(BytePattern::must_parse(MDE_PINK_SIG).find(&range.bytes)?)?;
    let addr = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)?;
    Some(HookCandidate {
        address: addr,
        config: HookConfig::mink_de_pink(),
    })
}

fn mink2_in_range(range: &crate::engine::ScanRange) -> Option<HookCandidate> {
    let match_addr = range
        .base
        .checked_add(BytePattern::must_parse(MINK2_SIG).find(&range.bytes)?)?;
    let addr = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)?;
    Some(HookCandidate {
        address: addr,
        config: HookConfig::mink_2(),
    })
}

fn insert_mink_hook_in_range(range: &crate::engine::ScanRange) -> Option<HookCandidate> {
    let offset = BytePattern::must_parse(INSERT_MINK_HOOK_SIG).find(&range.bytes)?;
    let address = range.base.checked_add(offset + INSERT_MINK_HOOK_OFFSET)?;
    Some(HookCandidate {
        address,
        config: HookConfig::mink(),
    })
}

fn m3_in_range(range: &crate::engine::ScanRange) -> Option<HookCandidate> {
    let offset = *BytePattern::must_parse(M3_SIG).scan(&range.bytes).first()?;
    Some(HookCandidate {
        address: range.base.checked_add(offset)?,
        config: HookConfig::mink_m3(),
    })
}

fn mink3_in_range(range: &crate::engine::ScanRange) -> Option<HookCandidate> {
    let match_addr = range
        .base
        .checked_add(BytePattern::must_parse(MINK3_SIG).find(&range.bytes)?)?;
    let addr = find_enclosing_aligned_function(range, match_addr, ALIGN_WINDOW)?;
    Some(HookCandidate {
        address: addr,
        config: HookConfig::mink_3(),
    })
}
#[cfg(test)]
#[path = "../../tests/unit/engine/mink.rs"]
mod tests;
