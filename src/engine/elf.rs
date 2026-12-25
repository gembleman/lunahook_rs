use super::check::{CheckBy, FileEvidence, check, check_file_all, check_file_any};
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::elf_fun_club::elf_fun_club_text_fun;
use super::embed_restore::RestoreSlot;
use super::process_basename;
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_funcstart, iter_near_call_address,
    main_module_base, reverse_find_in_range,
};
use super::text_union::text_union_set_text_ops;
use super::{Architecture, DetectionInput, DetectionResult, ScanInput, ScanRange};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{FilterBuffer, all_ascii_filter_bytes};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SIG_ELF: &str = "75 0f 8b 45 08 8b 48 04 8b 91 90 00 00 00";

const SIG_ELF_AIWIN6: &str = "0f b7 ?? ?? ?? ?? ??";

const SIG_ELF_AI6WIN: &str = "83 ec 14 8b 44 24 18 8a 00 3c 81 53 55 56 57 ?? ?? ?? ?? ?? ?? 72 04 3c 9f 76 06 04 20 3c 0f 77 07 b8 01 00 00 00 eb 02";

const SIG_ELF4: &str = "72 02 8b 36 8a 0e 84 c9 0f 84 ?? ?? ?? ?? 8d 57 ?? 8d 5f ?? 8b ff 80 f9 81 72 05 80 f9 9f 76 07 8d 41 20 3c 0f 77 ??";

const SIG_NVXIJIAZU: &str = "55 8b ec 51 53 56 8b f1 66 c7 45 fd 00 00 66 8b 4d 10 66 8b d1 66 c1 ea 08 80 fa 81 72 05 80 fa 9f 76 ??";

const SIG_AIJIEMEI4DL: &str = "55 8b ec 83 ec 14 53 56 8b f1 8b 4d 08 57 8a 11 88 55 ff 80 fa 81 72 05 80 fa 9f 76 08 8a c2 04 20 3c 0f 77 07 b8 01 00 00 00";

const SIG_MALUNOHUANZHE: &str = "8b 4e 20 83 f9 10 72 05 8b 46 0c eb 03 8d 46 0c 80 3c 18 00 0f 84 ?? ?? ?? ?? 83 f9 10 72 05 8b 46 0c eb 03 8d 46 0c 8a 04 18 3c 81 72 04 3c 9f 76 06 04 20 3c 0f 77 ??";

const SIG_AVKING: &str = "83 3d ?? ?? ?? ?? 01 0f 85 ?? ?? ?? ?? a1 ?? ?? ?? ?? 8b 0d ?? ?? ?? ?? 8b 04 88 85 c0 74 ?? 50 e8 ?? ?? ?? ??";

const SIG_KOIHIME: &str = "55 8b ec 83 ec 08 89 4d f8 66 8b 45 08 d0 e4 2c 1f 78 04 3c 61 14 de 66 05 a1 1f 66 25 7f 7f 66 89 45 fc 66 8b 45 fc 8b e5 5d c2 04 00";

const SIG_HYAKKI_SYMBOL: &str = "81 76 81 78 81 7a 81 45 81 48 81 49 00";

const XX: u8 = 0x11;

const SIG_ELF3: &str = "83 ?? 14 10 72 ??";

const SIG_ELF2_ATTACH: &str = "53 8a 1c 02 8b 54 24 08 03 c2";

const SIG_ELF2: &str = "66 8b 8e ?? ?? ?? ?? 66 8b 96 ?? ?? ?? ?? 66 01 8e ?? ?? ?? ?? 66 89 96 ?? ?? ?? ?? 8b 06 6a 00 8b ce ff 50 08 84 c0";

const SIG_ELF2_SECONDARY: &str =
    "66 33 db 6a 01 8a d8 8b 06 8b ce ff 50 08 33 c9 33 d2 8a e8 0b d9";

const SIG_ELF_H1: &str = "33 ff 8b 06 8b ce 6a 01 8b 40 08 ff d0 0f b6 c0 8b ce 66 c1 e0 08 0f b7 c0 89 45 fc 8b 06 6a 01 8b 40 08 ff d0 0f b6 c0 8b ce 66 09 45 fc ff 75 fc e8";

const SIG_ELF_H2: &str = "33 c5 89 45 fc 8a 81 ?? ?? ?? ?? 84 c0 75 0e 8b 81 ?? ?? ?? ?? 03 81 ?? ?? ?? ?? eb ?? 3c 01 75 0e 8b 81 ?? ?? ?? ?? 03 81 ?? ?? ?? ?? eb ?? 3c 02 75 0e 8b 81 ?? ?? ?? ?? 03 81 ?? ?? ?? ?? eb ??";

const SIG_ELF_EL: &str = "66 c1 e8 08 ?? 3c 81 72 04 3c 9f 76 08 3c e0 72 10 3c ef 77 0c";

const SIG_ELF_DEJA: &str = "66 c1 e8 08 3c 81 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 72 04 3c 9f 76 16 3c e0 72 04 3c ef 76 0e 3c fa 72 04 3c fc 76 06";

const PUSH_EBP: u8 = 0x55;

const ARG_OFFS: usize = 4 * 5;
const ARG_NAME_OFFS: usize = 4 * 10;
const ARG_TEXT_OFFS: usize = 4 * 3;

const TEXT_UNION_OFFSET_IN_ARG: usize = 12;
const TEXT_UNION_SIZE_OFFSET: usize = 0x10;
const TEXT_UNION_CAPACITY_OFFSET: usize = 0x14;
const TEXT_UNION_INLINE_CAPACITY: usize = 16;

fn read_cstr(addr: usize, cap: usize) -> Vec<u8> {
    crate::engine::safe_read::c_string(addr, cap)
}

fn read_u32(addr: usize) -> u32 {
    crate::engine::safe_read::u32(addr).unwrap_or(0)
}

fn read_text_union_a(ptr: usize) -> Vec<u8> {
    if ptr == 0 {
        return Vec::new();
    }
    let Some(capacity) =
        crate::engine::safe_read::u32(ptr.wrapping_add(TEXT_UNION_CAPACITY_OFFSET))
    else {
        return Vec::new();
    };
    let Some(size) = crate::engine::safe_read::u32(ptr.wrapping_add(TEXT_UNION_SIZE_OFFSET)) else {
        return Vec::new();
    };
    let capacity = capacity as usize;
    let size = size as usize;
    let text_ptr = if capacity < TEXT_UNION_INLINE_CAPACITY {
        ptr
    } else {
        crate::engine::safe_read::u32(ptr).unwrap_or(0) as usize
    };
    if text_ptr == 0 {
        return Vec::new();
    }
    crate::engine::safe_read::bytes(text_ptr, size).unwrap_or_default()
}

fn malunohuanzhe_object_address(context: &HookContext) -> Option<usize> {
    let a2 = unsafe { context.read_stack_slot(1) }?;
    a2.checked_add(TEXT_UNION_OFFSET_IN_ARG)
}

fn malunohuanzhe_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(text_addr) = malunohuanzhe_object_address(context) else {
        return;
    };
    let bytes = read_text_union_a(text_addr);
    buffer.assign_bytes(&bytes);
}

pub(crate) fn elf5_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let object_address = malunohuanzhe_object_address(context)?;
    let text = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let ops = text_union_set_text_ops(object_address, text, 1)?;
    Some(EmbedWrite { ops })
}

const ROLE_SCENARIO: usize = 1;
const ROLE_NAME: usize = 2;

fn embed_elf_arg(context: &HookContext) -> Option<usize> {
    let arg = unsafe { context.read_stack_slot(0) }?;
    (arg != 0).then_some(arg)
}

fn is_scenario_arg(arg: usize) -> bool {
    read_u32(arg + ARG_OFFS) == 0
}

fn is_name_arg(arg: usize) -> bool {
    read_u32(arg + ARG_NAME_OFFS) == 0
}

fn embed_elf_scenario_text_field(arg: usize) -> Option<usize> {
    arg.checked_add(ARG_OFFS)?.checked_add(ARG_TEXT_OFFS)
}

fn embed_elf_name_text_addr(arg: usize) -> Option<usize> {
    arg.checked_add(ARG_NAME_OFFS)?.checked_add(ARG_TEXT_OFFS)
}

fn is_pointer_readable(address: usize) -> bool {
    address != 0 && crate::engine::safe_read::bytes(address, PTR_SIZE).is_some()
}

pub fn embed_elf_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let Some(arg) = embed_elf_arg(context) else {
        return;
    };

    if is_scenario_arg(arg) {
        *split = Some(ROLE_SCENARIO);
        let Some(text_field) = embed_elf_scenario_text_field(arg) else {
            return;
        };
        let text = read_u32(text_field) as usize;
        if !is_pointer_readable(text) {
            return;
        }
        buffer.assign_bytes(&read_cstr(text, 16 * 1024));
        return;
    }

    if is_name_arg(arg) {
        *split = Some(ROLE_NAME);
        let Some(name_text_addr) = embed_elf_name_text_addr(arg) else {
            return;
        };
        buffer.assign_bytes(&read_cstr(name_text_addr, 16 * 1024));
    }
}

static ELF_SCENARIO_RESTORE: RestoreSlot = RestoreSlot::new();

const PTR_SIZE: usize = 4;

pub(crate) fn embed_elf_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg = embed_elf_arg(context)?;

    if is_scenario_arg(arg) {
        let text_field = embed_elf_scenario_text_field(arg)?;
        let text = read_u32(text_field) as usize;
        if !is_pointer_readable(text) {
            return None;
        }
        if !ELF_SCENARIO_RESTORE.save(text_field, PTR_SIZE) {
            return None;
        }
        let new_data = translated
            .iter()
            .position(|&byte| byte == 0)
            .map_or(translated, |end| &translated[..end]);
        let mut buffer = new_data.to_vec();
        buffer.push(0);
        return Some(EmbedWrite {
            ops: vec![EmbedOp::PointerToMemory {
                slot_address: text_field,
                buffer,
            }],
        });
    }

    if is_name_arg(arg) {
        let name_text_addr = embed_elf_name_text_addr(arg)?;
        let old_data = crate::engine::safe_read::c_string(name_text_addr, 16 * 1024);
        let new_data = translated
            .iter()
            .position(|&byte| byte == 0)
            .map_or(translated, |end| &translated[..end]);
        let copy_len = old_data.len().min(new_data.len());
        let mut bytes = vec![0u8; old_data.len()];
        bytes[..copy_len].copy_from_slice(&new_data[..copy_len]);
        return Some(EmbedWrite {
            ops: vec![EmbedOp::InPlace {
                address: name_text_addr,
                bytes,
            }],
        });
    }

    None
}

pub fn embed_elf_hook_after(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    ELF_SCENARIO_RESTORE.restore();
}

fn embed_elf_candidates(range: &ScanRange, func_addr: usize) -> Vec<HookCandidate> {
    let mut candidates = Vec::new();
    iter_near_call_address(range, Architecture::X86, func_addr, 0, 0, |addr| {
        if let Some(after_addr) = addr.checked_add(5) {
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::embed_elf_before(),
            });
            candidates.push(HookCandidate {
                address: after_addr,
                config: HookConfig::embed_elf_after(),
            });
        }
        true
    });
    candidates
}

fn scenario_hook_elf(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_ELF);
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
        let candidates = embed_elf_candidates(range, func_addr);
        return DiscoveryResult::from_candidates(candidates);
    }
    DiscoveryResult::NoMatch
}

pub fn special_hook_elf(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let arg1 = unsafe { context.read_stack_slot(1) }.unwrap_or(0);
    if arg1 == 0 {
        return;
    }
    let arg2_scene = arg1 + ARG_OFFS;
    let arg2_chara = arg1 + ARG_NAME_OFFS;

    if read_u32(arg2_scene) == 0 {
        let text = read_u32(arg2_scene + ARG_TEXT_OFFS) as usize;
        if text == 0 {
            return;
        }
        *split = Some(1);
        buffer.assign_bytes(&read_cstr(text, 16 * 1024));
    } else if read_u32(arg2_chara) == 0 {
        let text = arg2_chara + ARG_TEXT_OFFS;
        *split = Some(2);
        buffer.assign_bytes(&read_cstr(text, 16 * 1024));
    }
}

fn is_shiftjis_word(w: u16) -> bool {
    let lead = (w & 0xff) as u8;
    let trail = (w >> 8) as u8;
    let lead_ok = (0x81..=0x9f).contains(&lead) || (0xe0..=0xef).contains(&lead);
    let trail_ok = (0x40..=0x7e).contains(&trail) || (0x80..=0xfc).contains(&trail);
    lead_ok && trail_ok
}

#[cfg(target_arch = "x86")]
fn special_hook_elf2_eax(context: &HookContext) -> usize {
    context.eax
}
#[cfg(target_arch = "x86_64")]
fn special_hook_elf2_eax(context: &HookContext) -> usize {
    context.rax
}
#[cfg(target_arch = "x86")]
fn special_hook_elf2_edx(context: &HookContext) -> usize {
    context.edx
}
#[cfg(target_arch = "x86_64")]
fn special_hook_elf2_edx(context: &HookContext) -> usize {
    context.rdx
}

pub(crate) fn special_hook_elf2(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let eax = special_hook_elf2_eax(context);
    let edx = special_hook_elf2_edx(context);
    let Some(address) = eax.checked_add(edx) else {
        return;
    };
    let Some(c) = crate::engine::safe_read::u16(address) else {
        return;
    };
    if !is_shiftjis_word(c) {
        return;
    }
    *split = unsafe { context.read_stack_slot(1) };
    buffer.assign_bytes(&c.to_le_bytes());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Elf3Register {
    Edx,
    Ebx,
    Ecx,
    Eax,
    Esi,
    Edi,
    Ebp,
}

impl Elf3Register {
    fn from_modrm(modrm: u8) -> Option<Self> {
        match modrm {
            0x7a => Some(Self::Edx),
            0x7b => Some(Self::Ebx),
            0x79 => Some(Self::Ecx),
            0x78 => Some(Self::Eax),
            0x7e => Some(Self::Esi),
            0x7f => Some(Self::Edi),
            0x7d => Some(Self::Ebp),
            _ => None,
        }
    }

    fn hook_config(self) -> HookConfig {
        match self {
            Self::Edx => HookConfig::elf3_edx(),
            Self::Ebx => HookConfig::elf3_ebx(),
            Self::Ecx => HookConfig::elf3_ecx(),
            Self::Eax => HookConfig::elf3_eax(),
            Self::Esi => HookConfig::elf3_esi(),
            Self::Edi => HookConfig::elf3_edi(),
            Self::Ebp => HookConfig::elf3_ebp(),
        }
    }
}

fn elf3_fill_buffer(ptr: usize, buffer: &mut FilterBuffer) {
    let bytes = read_text_union_a(ptr);
    buffer.assign_bytes(&bytes);
}

#[cfg(target_arch = "x86")]
fn elf3_reg_edx(context: &HookContext) -> usize {
    context.edx
}
#[cfg(target_arch = "x86_64")]
fn elf3_reg_edx(context: &HookContext) -> usize {
    context.rdx
}

#[cfg(target_arch = "x86")]
fn elf3_reg_ebx(context: &HookContext) -> usize {
    context.ebx
}
#[cfg(target_arch = "x86_64")]
fn elf3_reg_ebx(context: &HookContext) -> usize {
    context.rbx
}

#[cfg(target_arch = "x86")]
fn elf3_reg_ecx(context: &HookContext) -> usize {
    context.ecx
}
#[cfg(target_arch = "x86_64")]
fn elf3_reg_ecx(context: &HookContext) -> usize {
    context.rcx
}

#[cfg(target_arch = "x86")]
fn elf3_reg_eax(context: &HookContext) -> usize {
    context.eax
}
#[cfg(target_arch = "x86_64")]
fn elf3_reg_eax(context: &HookContext) -> usize {
    context.rax
}

#[cfg(target_arch = "x86")]
fn elf3_reg_esi(context: &HookContext) -> usize {
    context.esi
}
#[cfg(target_arch = "x86_64")]
fn elf3_reg_esi(context: &HookContext) -> usize {
    context.rsi
}

#[cfg(target_arch = "x86")]
fn elf3_reg_edi(context: &HookContext) -> usize {
    context.edi
}
#[cfg(target_arch = "x86_64")]
fn elf3_reg_edi(context: &HookContext) -> usize {
    context.rdi
}

#[cfg(target_arch = "x86")]
fn elf3_reg_ebp(context: &HookContext) -> usize {
    context.ebp
}
#[cfg(target_arch = "x86_64")]
fn elf3_reg_ebp(context: &HookContext) -> usize {
    context.rbp
}

fn elf3_text_fun_edx(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    elf3_fill_buffer(elf3_reg_edx(context), buffer);
}

fn elf3_text_fun_ebx(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    elf3_fill_buffer(elf3_reg_ebx(context), buffer);
}

fn elf3_text_fun_ecx(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    elf3_fill_buffer(elf3_reg_ecx(context), buffer);
}

fn elf3_text_fun_eax(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    elf3_fill_buffer(elf3_reg_eax(context), buffer);
}

fn elf3_text_fun_esi(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    elf3_fill_buffer(elf3_reg_esi(context), buffer);
}

fn elf3_text_fun_edi(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    elf3_fill_buffer(elf3_reg_edi(context), buffer);
}

fn elf3_text_fun_ebp(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    elf3_fill_buffer(elf3_reg_ebp(context), buffer);
}

fn elf3_text_fun_default(
    _context: &HookContext,
    hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    crate::install::mark_hook_empty(hp.address);
}

fn elf3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    all_ascii_filter_bytes(buffer);
}

const ANSI_READ: TextReadOptions = TextReadOptions::null_terminated(16 * 1024);

const ANSI: SourceEncoding = SourceEncoding::Ansi { codepage: 0 };

fn ansi_spec(source: ExtractionSource) -> ExtractionSpec {
    ExtractionSpec {
        source,
        encoding: ANSI,
        read: ANSI_READ,
        indirect: Indirection::Direct,
        length_offset: None,
        padding: 0,
    }
}

impl HookConfig {
    pub fn elf_special() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT,
            extraction: ansi_spec(ExtractionSource::BaseOffset(0)),
            split: None,
            filter: None,
            text_fun: Some(special_hook_elf),
            line_separator: &[],
        }
    }

    pub fn elf_aiwin6() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "aiwin6",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_ai6win() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "elf7",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf4() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf4",
            hook_type: HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Register(Register::Esi)),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_nvxijiazu() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf4",
            hook_type: HookType::USING_CHAR | HookType::CODEC_ANSI_BE | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Esp),
                encoding: ANSI,
                read: ANSI_READ,
                indirect: Indirection::Indirect { index: 0x10 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_aijiemei4dl() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf5",
            hook_type: HookType::USING_STRING | HookType::USING_SPLIT,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(6))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_malunohuanzhe() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "elf5",
            hook_type: HookType::USING_STRING | HookType::EMBED_ABLE | HookType::EMBED_DYNA_SJIS,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: Some(malunohuanzhe_text_fun),
            line_separator: &[],
        }
    }

    fn embed_elf_extraction() -> ExtractionSpec {
        ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))))
    }

    pub fn embed_elf_before() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedElf",
            hook_type: HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT,
            extraction: Self::embed_elf_extraction(),
            split: None,
            filter: None,
            text_fun: Some(embed_elf_hook_before),
            line_separator: &[],
        }
    }

    pub fn embed_elf_after() -> Self {
        Self {
            name: "EmbedElf",
            text_fun: Some(embed_elf_hook_after),
            ..Self::embed_elf_before()
        }
    }

    pub fn elf_avking() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "elf6",
            hook_type: HookType::NO_CONTEXT | HookType::USING_STRING,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_koihime() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "koihime",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_hyakki() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf8",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf3_default() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "elf3",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT | HookType::BREAK_POINT,
            extraction: ansi_spec(ExtractionSource::BaseOffset(0)),
            split: None,
            filter: Some(elf3_filter),
            text_fun: Some(elf3_text_fun_default),
            line_separator: &[],
        }
    }

    pub fn elf3_edx() -> Self {
        Self {
            extraction: ansi_spec(ExtractionSource::Register(Register::Edx)),
            text_fun: Some(elf3_text_fun_edx),
            ..Self::elf3_default()
        }
    }

    pub fn elf3_ebx() -> Self {
        Self {
            extraction: ansi_spec(ExtractionSource::Register(Register::Ebx)),
            text_fun: Some(elf3_text_fun_ebx),
            ..Self::elf3_default()
        }
    }

    pub fn elf3_ecx() -> Self {
        Self {
            extraction: ansi_spec(ExtractionSource::Register(Register::Ecx)),
            text_fun: Some(elf3_text_fun_ecx),
            ..Self::elf3_default()
        }
    }

    pub fn elf3_eax() -> Self {
        Self {
            extraction: ansi_spec(ExtractionSource::Register(Register::Eax)),
            text_fun: Some(elf3_text_fun_eax),
            ..Self::elf3_default()
        }
    }

    pub fn elf3_esi() -> Self {
        Self {
            extraction: ansi_spec(ExtractionSource::Register(Register::Esi)),
            text_fun: Some(elf3_text_fun_esi),
            ..Self::elf3_default()
        }
    }

    pub fn elf3_edi() -> Self {
        Self {
            extraction: ansi_spec(ExtractionSource::Register(Register::Edi)),
            text_fun: Some(elf3_text_fun_edi),
            ..Self::elf3_default()
        }
    }

    pub fn elf3_ebp() -> Self {
        Self {
            extraction: ansi_spec(ExtractionSource::Register(Register::Ebp)),
            text_fun: Some(elf3_text_fun_ebp),
            ..Self::elf3_default()
        }
    }

    pub fn elf_special2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf",
            hook_type: HookType::NO_CONTEXT | HookType::USING_CHAR,
            extraction: ansi_spec(ExtractionSource::BaseOffset(0)),
            split: None,
            filter: None,
            text_fun: Some(special_hook_elf2),
            line_separator: &[],
        }
    }

    pub fn elf2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf",
            hook_type: HookType::NO_CONTEXT | HookType::USING_CHAR,
            extraction: ansi_spec(ExtractionSource::Register(Register::Ebx)),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_h1() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf",
            hook_type: HookType::NO_CONTEXT
                | HookType::USING_CHAR
                | HookType::DATA_INDIRECT
                | HookType::CODEC_ANSI_BE,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ebp),
                encoding: ANSI,
                read: ANSI_READ,
                indirect: Indirection::Indirect { index: -4 },
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_h2() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf",
            hook_type: HookType::NO_CONTEXT | HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ansi_spec(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_el() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Elf",
            hook_type: HookType::NO_CONTEXT | HookType::USING_CHAR | HookType::CODEC_ANSI_BE,
            extraction: ansi_spec(ExtractionSource::Register(Register::Eax)),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn elf_deja() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "deja",
            hook_type: HookType::CODEC_ANSI_BE | HookType::USING_CHAR,
            extraction: ansi_spec(ExtractionSource::BaseOffset(0)),
            split: None,
            filter: None,
            text_fun: Some(elf_fun_club_text_fun),
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = super::DiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ElfAdapter;

impl ElfAdapter {
    pub const fn name(self) -> &'static str {
        "Elf"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if check(&elf_check_by(), input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        super::config::run_all_strategies(vec![
            Box::new(move || {
                super::config::first_success(vec![
                    Box::new(|| insert_elf_hook(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| aiwin6(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| elf4(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| nvxijiazu(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| malunohuanzhe(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| aijiemei4dl(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| hyakki(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| elf3(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                    Box::new(|| ai6win(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                ])
            }) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(move || scenario_hook_elf(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

pub(crate) fn is_ai5win(input: &dyn DetectionInput) -> bool {
    FileEvidence::parse("Ai5win.exe").matches_any(input)
        && check_file_any(
            input,
            &[
                FileEvidence::parse("data.arc"),
                FileEvidence::parse("MISC\\data.arc"),
            ],
        )
        && check_file_any(
            input,
            &[
                FileEvidence::parse("mes.arc"),
                FileEvidence::parse("MISC\\mes.arc"),
            ],
        )
}

pub(crate) fn elf_type(input: &dyn DetectionInput) -> u8 {
    let type1 = check_file_all(
        input,
        &[
            FileEvidence::parse("data.arc"),
            FileEvidence::parse("mes.arc"),
        ],
    ) && check_file_any(
        input,
        &[
            FileEvidence::parse("effect.arc"),
            FileEvidence::parse("effect.awf"),
        ],
    );
    if type1 {
        return 1;
    }
    let type2 = check_file_all(
        input,
        &[
            FileEvidence::parse("*.scx"),
            FileEvidence::parse("data/cg/cg.bin"),
            FileEvidence::parse("data/cg/cg.pak"),
            FileEvidence::parse("data/cg/hiz/*.hiz"),
        ],
    );
    if type2 { 2 } else { 0 }
}

fn elf_check_by() -> CheckBy {
    fn check(input: &dyn DetectionInput) -> bool {
        elf_type(input) != 0 || is_ai5win(input)
    }
    CheckBy::custom(check)
}

fn insert_elf_hook(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_ELF);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        for back in 0..0x20 {
            let Some(candidate) = match_addr.checked_sub(back) else {
                break;
            };
            if read_u8(range, candidate) == Some(PUSH_EBP) {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: candidate,
                    config: HookConfig::elf_special(),
                }]);
            }
        }
    }
    DiscoveryResult::NoMatch
}

fn main_module_bounds(ranges: &[ScanRange]) -> Option<(usize, usize)> {
    let start = main_module_base(ranges)?;
    let end = ranges
        .iter()
        .filter_map(|range| range.base.checked_add(range.bytes.len()))
        .max()?;
    Some((start, end))
}

fn read_i32_from_ranges(ranges: &[ScanRange], addr: usize) -> Option<i32> {
    let addr_end = addr.checked_add(4)?;
    let range = ranges.iter().find(|range| {
        range
            .base
            .checked_add(range.bytes.len())
            .is_some_and(|upper| addr >= range.base && addr_end <= upper)
    })?;
    let offset = addr.checked_sub(range.base)?;
    let bytes: [u8; 4] = range.bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

fn is_disp32_only_modrm(modrm: u8) -> bool {
    matches!(modrm, 0x05 | 0x0d | 0x1d | 0x15)
}

fn aiwin6(input: &dyn ScanInput) -> DiscoveryResult {
    const MODRM_OFFSET: usize = 2;
    const DISP32_OFFSET: usize = 3;
    const EXPECTED_TARGET_VALUE: i32 = 0x7581;
    const FUNCSTART_SEARCH_LIMIT: usize = 0x200;

    let pat = BytePattern::must_parse(SIG_ELF_AIWIN6);
    let main_ranges = input.readable_main_ranges();
    let Some((module_start, module_end)) = main_module_bounds(main_ranges) else {
        return DiscoveryResult::NoMatch;
    };

    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let modrm = range.bytes[offset + MODRM_OFFSET];
            if !is_disp32_only_modrm(modrm) {
                continue;
            }
            let Some(disp32_bytes) = range
                .bytes
                .get(offset + DISP32_OFFSET..offset + DISP32_OFFSET + 4)
            else {
                continue;
            };
            let disp32 =
                u32::from_le_bytes(<[u8; 4]>::try_from(disp32_bytes).expect("checked len"));
            let target = disp32 as usize;
            if target < module_start || target > module_end {
                continue;
            }
            let Some(value) = read_i32_from_ranges(main_ranges, target) else {
                continue;
            };
            if value != EXPECTED_TARGET_VALUE {
                continue;
            }
            let Some(func_start) = find_funcstart(range, addr, FUNCSTART_SEARCH_LIMIT) else {
                continue;
            };
            return DiscoveryResult::Found(vec![HookCandidate {
                address: func_start,
                config: HookConfig::elf_aiwin6(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn elf4(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_ELF4);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes)
            && let Some(match_addr) = range.base.checked_add(offset)
            && let Some(address) = match_addr.checked_add(4)
        {
            return DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::elf4(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn nvxijiazu(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_NVXIJIAZU);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::elf_nvxijiazu(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn aijiemei4dl(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_AIJIEMEI4DL);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::elf_aijiemei4dl(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn malunohuanzhe(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_MALUNOHUANZHE);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let Some(aligned_start) =
            find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        let Some(prologue_start) = find_funcstart(range, match_addr, 0x100) else {
            continue;
        };
        if aligned_start != prologue_start {
            continue;
        }
        return DiscoveryResult::Found(vec![HookCandidate {
            address: prologue_start,
            config: HookConfig::elf_malunohuanzhe(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn hyakki(input: &dyn ScanInput) -> DiscoveryResult {
    const SYMBOL_ADDRESS_BYTES: std::ops::Range<usize> = 8..12;
    const FUNCTION_SEARCH_LIMIT: usize = 0x80;

    let symbol_pat = BytePattern::must_parse(SIG_HYAKKI_SYMBOL);
    let mut symbol_addr: Option<u32> = None;
    for range in input.readable_main_ranges() {
        if let Some(offset) = symbol_pat.find(&range.bytes)
            && let Some(addr) = range.base.checked_add(offset)
            && let Ok(addr) = u32::try_from(addr)
        {
            symbol_addr = Some(addr);
            break;
        }
    }
    let Some(symbol_addr) = symbol_addr else {
        return DiscoveryResult::NoMatch;
    };

    let addr_bytes = symbol_addr.to_le_bytes();
    let code_bytes = [
        0x66,
        0xc1,
        0xc0,
        0x08,
        0xf3,
        0x0f,
        0x7e,
        0x05,
        addr_bytes[0],
        addr_bytes[1],
        addr_bytes[2],
        addr_bytes[3],
        0x57,
    ];
    let mask: Vec<u8> = code_bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if SYMBOL_ADDRESS_BYTES.contains(&i) && b == XX {
                0
            } else {
                0xFF
            }
        })
        .collect();
    let pat = BytePattern::from_bytes_mask(&code_bytes, &mask)
        .expect("bytes/mask length always matches (both derived from `bytes`)");

    let mut code_match: Option<(&ScanRange, usize)> = None;
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            code_match = Some((range, range.base + offset));
            break;
        }
    }
    let Some((range, match_addr)) = code_match else {
        return DiscoveryResult::NoMatch;
    };
    let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, FUNCTION_SEARCH_LIMIT)
    else {
        return DiscoveryResult::NoMatch;
    };
    DiscoveryResult::Found(vec![HookCandidate {
        address: func_addr,
        config: HookConfig::elf_hyakki(),
    }])
}

fn elf3(input: &dyn ScanInput) -> DiscoveryResult {
    const MODRM_OFFSET: usize = 1;
    const JUMP_DISTANCE_OFFSET: usize = 5;

    let pat = BytePattern::must_parse(SIG_ELF3);
    let mut candidates = Vec::new();
    for range in input.ranges().iter().filter(|r| r.executable) {
        for offset in pat.scan(&range.bytes) {
            let Some(addr) = range.base.checked_add(offset) else {
                continue;
            };
            let jump_distance = range.bytes[offset + JUMP_DISTANCE_OFFSET];
            if jump_distance != 0x02 && jump_distance != 0x04 {
                continue;
            }
            let modrm = range.bytes[offset + MODRM_OFFSET];
            let config = match Elf3Register::from_modrm(modrm) {
                Some(register) => register.hook_config(),
                None => HookConfig::elf3_default(),
            };
            candidates.push(HookCandidate {
                address: addr,
                config,
            });
        }
    }
    DiscoveryResult::from_candidates(candidates)
}

fn ai6win(input: &dyn ScanInput) -> DiscoveryResult {
    let matches_process = input
        .process_name()
        .is_some_and(|name| process_basename(name).eq_ignore_ascii_case("ai6win.exe"));
    if !matches_process {
        return DiscoveryResult::NoMatch;
    }
    let pat = BytePattern::must_parse(SIG_ELF_AI6WIN);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::elf_ai6win(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

pub(crate) fn avking(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_AVKING);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::elf_avking(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn koihime(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_KOIHIME);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::elf_koihime(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn elf2_attach_function(input: &dyn ScanInput) -> DiscoveryResult {
    const PUSH_EBX_LEN: usize = 1;

    let pat = BytePattern::must_parse(SIG_ELF2_ATTACH);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            let match_addr = range.base + offset;
            return DiscoveryResult::Found(vec![HookCandidate {
                address: match_addr + PUSH_EBX_LEN,
                config: HookConfig::elf_special2(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn elf2(input: &dyn ScanInput) -> DiscoveryResult {
    const SECONDARY_SEARCH_WINDOW: usize = 0x100;

    let pat = BytePattern::must_parse(SIG_ELF2);
    let secondary_pat = BytePattern::must_parse(SIG_ELF2_SECONDARY);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let secondary =
            reverse_find_in_range(&secondary_pat, range, match_addr, SECONDARY_SEARCH_WINDOW);
        let address = match secondary {
            Some(secondary_addr) => secondary_addr + secondary_pat.len(),
            None => match_addr + pat.len(),
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address,
            config: HookConfig::elf2(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn elf_h1(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_ELF_H1);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            let match_addr = range.base + offset;
            let call_opcode_addr = match_addr + pat.len() - 1;
            return DiscoveryResult::Found(vec![HookCandidate {
                address: call_opcode_addr,
                config: HookConfig::elf_h1(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn elf_h2(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_ELF_H2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let Some(func_addr) = find_enclosing_aligned_function(range, match_addr, MAX_FUNCTION_SIZE)
        else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: func_addr,
            config: HookConfig::elf_h2(),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn elf_all(input: &dyn ScanInput) -> DiscoveryResult {
    super::config::run_all_strategies(vec![
        Box::new(move || elf_h1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || elf_h2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
    ])
}

fn elf_el(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_ELF_EL);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(offset) = pat.find(&range.bytes) {
            return DiscoveryResult::Found(vec![HookCandidate {
                address: range.base + offset,
                config: HookConfig::elf_el(),
            }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn elf_deja(input: &dyn ScanInput) -> DiscoveryResult {
    const FUNCTION_SEARCH_LIMIT: usize = 0x18;

    let pat = BytePattern::must_parse(SIG_ELF_DEJA);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(first_offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(last_offset) = pat.rfind(&range.bytes) else {
            continue;
        };
        if first_offset == last_offset {
            continue;
        }
        let last_addr = range.base + last_offset;
        let Some(func_addr) =
            find_enclosing_aligned_function(range, last_addr, FUNCTION_SEARCH_LIMIT)
        else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: func_addr,
            config: HookConfig::elf_deja(),
        }]);
    }
    DiscoveryResult::NoMatch
}

pub(crate) fn elf2_attach_functions(input: &dyn ScanInput) -> DiscoveryResult {
    super::config::first_success(vec![
        Box::new(move || elf2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || elf2_attach_function(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || elf_all(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || elf_el(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || elf_deja(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
        Box::new(move || koihime(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
    ])
}

fn read_u8(range: &ScanRange, addr: usize) -> Option<u8> {
    let idx = addr.checked_sub(range.base)?;
    range.bytes.get(idx).copied()
}

#[cfg(test)]
#[path = "../../tests/unit/engine/elf.rs"]
mod tests;
