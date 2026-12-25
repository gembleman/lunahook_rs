use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{MAX_FUNCTION_SIZE, find_enclosing_aligned_function};
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::ithsys::lead_byte_table;
use crate::params::{HookParam, HookType};

pub const MILKY_EVIDENCE: &str = "SdActiRc.dll";

const CMP_EAX_7FF: u32 = 0x0007_ff3d;

const CMP_REG_7FF: u32 = 0x07ff_f880;
const CMP_REG_7FF_MASK: u32 = 0xffff_f8fc;

const ADD_EBP_DISP32_MODRM_BASE: u8 = 0x85;

const ADD_EBP_DISP8_MODRM_BASE: u8 = 0x45;

const MOV_EAX_10XX: u32 = 0x0010_00b8;
const MOV_EAX_10XX_MASK: u32 = 0xffff_00ff;

const PUSH_WINDOW: usize = 0x100;

const ADD_ESP_4: u32 = 0x04c483;

pub const MILKY_SIG: [u8; 15] = [
    0x33, 0xD2, 0xB9, 0x8A, 0x02, 0x00, 0x00, 0xF7, 0xF1, 0x6B, 0xC0, 0x44, 0x6B, 0xC0, 0x03,
];

impl HookConfig {
    pub fn caramel_box(offset_source: ExtractionSource) -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CaramelBox",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                offset_source,
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: None,
            text_fun: Some(caramel_box_text_fun),
            line_separator: &[],
        }
    }

    pub fn caramel_box_milky() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "CaramelBox",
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

pub fn caramel_box_text_fun(
    context: &crate::context::HookContext,
    hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let base = context.stack as usize;
    let Some(value) = base
        .checked_add_signed(hp.offset as isize)
        .and_then(crate::engine::safe_read::u32)
        .map(|value| value as usize)
    else {
        return;
    };
    let mut out: Vec<u8> = Vec::new();
    let mut idx = 0usize;
    let read_char = |i: usize| crate::engine::safe_read::u8(value.wrapping_add(i));
    while let Some(byte) = read_char(idx) {
        if byte == 0 {
            break;
        }
        if byte == 0x28 {
            idx += 1;
            loop {
                let Some(c) = read_char(idx) else { return };
                if c == 0x2c {
                    break;
                }
                out.push(c);
                idx += 1;
            }

            idx += 1;
            loop {
                let Some(c) = read_char(idx) else { return };
                if c == 0x29 {
                    break;
                }
                idx += 1;
            }
            idx += 1;
        } else if byte == 0x5c {
            idx += 2;
        } else {
            out.push(byte);

            if lead_byte_table(byte) == 2 {
                idx += 1;
                let Some(next) = read_char(idx) else { return };
                out.push(next);
            }
            idx += 1;
        }
    }
    buffer.assign_bytes(&out);
    *split = Some(0);
}

pub type DiscoveryResult = crate::engine::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaramelBoxAdapter;

impl CaramelBoxAdapter {
    pub const fn name(self) -> &'static str {
        "CaramelBox"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::custom(|_| false)
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);

        DetectionResult::NoMatch
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        for range in input.ranges() {
            if let Some(candidate) = insert_caramel_box_hook(range) {
                return DiscoveryResult::Found(vec![candidate]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

fn insert_caramel_box_hook(range: &ScanRange) -> Option<HookCandidate> {
    let bytes = &range.bytes;
    let len = bytes.len();
    let span_end = range.base.checked_add(len)?;

    let mut i = 0x1000usize;
    while i + 4 < len {
        let pd = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);

        let reg: Option<u8> = if pd == CMP_EAX_7FF {
            Some(0)
        } else if pd & CMP_REG_7FF_MASK == CMP_REG_7FF {
            Some(bytes[i + 1] & 0x7)
        } else {
            None
        };
        if let Some(reg) = reg {
            let flag = (i >= 6
                && bytes[i - 6] == 3
                && bytes[i - 5] == (ADD_EBP_DISP32_MODRM_BASE | (reg << 3)))
                || (i >= 3
                    && bytes[i - 3] == 3
                    && bytes[i - 2] == (ADD_EBP_DISP8_MODRM_BASE | (reg << 3)))
                || (i >= 2 && bytes[i - 2] == 3 && ((bytes[i - 1] >> 3) & 7) == reg);

            if flag {
                let start = range.base + i;
                let stop = start.wrapping_sub(PUSH_WINDOW);
                let mut j = start;
                while j > stop {
                    let Some(idx) = j.checked_sub(range.base) else {
                        j = j.wrapping_sub(1);
                        continue;
                    };
                    if idx + 4 > len {
                        j = j.wrapping_sub(1);
                        continue;
                    }
                    let d = u32::from_le_bytes([
                        bytes[idx],
                        bytes[idx + 1],
                        bytes[idx + 2],
                        bytes[idx + 3],
                    ]);
                    if d & MOV_EAX_10XX_MASK == MOV_EAX_10XX {
                        let address = j & !0xf;

                        let mut k = j & !0xffff;
                        let mut offset_source: Option<ExtractionSource> = None;
                        while k + 4 < span_end {
                            let Some(k_idx) = k.checked_sub(range.base) else {
                                k += 1;
                                continue;
                            };
                            if bytes[k_idx] == 0xe8 {
                                let rel_bytes = bytes.get(k_idx + 1..k_idx + 5);
                                let Some(rel_bytes) = rel_bytes else {
                                    k += 1;
                                    continue;
                                };
                                let rel = u32::from_le_bytes([
                                    rel_bytes[0],
                                    rel_bytes[1],
                                    rel_bytes[2],
                                    rel_bytes[3],
                                ]);
                                if rel.wrapping_add(k as u32).wrapping_add(4) == address as u32 {
                                    let tail = bytes.get(k_idx + 5..k_idx + 9);
                                    let tail_dword =
                                        tail.map(|t| u32::from_le_bytes([t[0], t[1], t[2], t[3]]));
                                    offset_source = Some(
                                        if tail_dword.map(|d| d & 0xff_ffff) == Some(ADD_ESP_4) {
                                            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
                                        } else {
                                            ExtractionSource::Register(Register::Ecx)
                                        },
                                    );
                                    break;
                                }
                            }
                            k += 1;
                        }

                        let source = offset_source?;
                        return Some(HookCandidate {
                            address,
                            config: HookConfig::caramel_box(source),
                        });
                    }
                    j = j.wrapping_sub(1);
                }
            }
        }
        i += 1;
    }
    None
}

super::impl_engine_adapter!(CaramelBoxAdapter, certain);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaramelBoxMilkAjiAdapter;

impl CaramelBoxMilkAjiAdapter {
    pub const fn name(self) -> &'static str {
        "CaramelBoxMilkAji"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::file(MILKY_EVIDENCE)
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
        let pattern = BytePattern::from_bytes_mask(&MILKY_SIG, &[u8::MAX; MILKY_SIG.len()])
            .expect("MILKY_SIG is 15 bytes");
        for range in input.ranges() {
            let Some(match_off) = pattern.scan(&range.bytes).into_iter().next() else {
                continue;
            };
            let Some(match_addr) = range.base.checked_add(match_off) else {
                continue;
            };
            let Some(address) =
                find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
            else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::caramel_box_milky(),
            }]);
        }
        DiscoveryResult::NoMatch
    }
}

super::impl_engine_adapter!(CaramelBoxMilkAjiAdapter, certain);
#[cfg(test)]
#[path = "../../tests/unit/engine/caramelbox.rs"]
mod tests;
