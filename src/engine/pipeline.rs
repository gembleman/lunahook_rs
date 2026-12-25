use super::config::{ExtractionSource, HookConfig, Indirection, Register, SourceEncoding};
use crate::context::HookContext;
use crate::filters::{FilterBuffer, string_filter_bytes};
use crate::params::{HookParam, HookType};

pub const FIXED_SPLIT_VALUE: usize = 0x1_0001;

pub use crate::protocol::TEXT_BUFFER_SIZE;

pub trait MemoryReader {
    fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>>;

    fn read_into(&self, addr: usize, dst: &mut [u8]) -> Option<()> {
        let bytes = self.read(addr, dst.len())?;
        if bytes.len() != dst.len() {
            return None;
        }
        dst.copy_from_slice(&bytes);
        Some(())
    }

    fn read_available(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        self.read(addr, len)
    }

    fn read_ptr(&self, addr: usize) -> Option<usize> {
        let bytes = self.read(addr, std::mem::size_of::<usize>())?;
        let mut value = 0usize;
        for (index, byte) in bytes.iter().enumerate() {
            value |= (*byte as usize) << (index * 8);
        }
        Some(value)
    }

    fn read_u32(&self, addr: usize) -> Option<u32> {
        let bytes = self.read(addr, 4)?;
        Some(u32::from_le_bytes(bytes.try_into().expect("4-byte slice")))
    }

    fn strlen(&self, addr: usize, max: usize) -> Option<usize> {
        if addr == 0 {
            return Some(0);
        }
        const CHUNK: usize = 512;
        let mut total = 0usize;
        while total < max {
            let take = (max - total).min(CHUNK);
            let chunk = self.read_available(addr + total, take)?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&byte| byte == 0) {
                return Some(total + pos);
            }
            total += chunk.len();
        }
        Some(total)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractOutput {
    pub bytes: Vec<u8>,

    pub split: Option<usize>,

    pub retn: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtractFailure {
    NoText,
    ReadFault,
}

pub fn extract(
    config: &HookConfig,
    hp: &HookParam,
    context: &HookContext,
    reader: &dyn MemoryReader,
) -> Result<ExtractOutput, ExtractFailure> {
    let (mut buffer, split) = if let Some(text_fun) = hp.text_fun {
        let mut buffer = FilterBuffer::new();
        buffer.set_shiftjis(crate::stringutils::is_shiftjis_hook(hp));
        let mut split: Option<usize> = None;
        text_fun(context, hp, &mut buffer, &mut split);
        (buffer, split)
    } else {
        extract_without_text_fun(config, hp, context, reader)?
    };

    buffer.set_shiftjis(crate::stringutils::is_shiftjis_hook(hp));
    common_filter(&mut buffer, hp);

    if let Some(filter) = hp.filter_fun {
        filter(&mut buffer, hp);
    }

    if buffer.is_empty() {
        return Err(ExtractFailure::NoText);
    }

    if buffer.as_bytes().iter().all(|&byte| byte == 0) {
        return Err(ExtractFailure::NoText);
    }

    crate::embed::parse_newline_separator(&mut buffer, hp.line_separator_units, hp.flags);

    let retn = if hp
        .flags
        .intersects(HookType::NO_CONTEXT | HookType::FIXING_SPLIT)
    {
        0
    } else {
        context_stack_retaddr(context, reader)
    };

    Ok(ExtractOutput {
        bytes: buffer.into_bytes(),
        split,
        retn,
    })
}

pub(crate) fn extract_without_text_fun(
    config: &HookConfig,
    hp: &HookParam,
    context: &HookContext,
    reader: &dyn MemoryReader,
) -> Result<(FilterBuffer, Option<usize>), ExtractFailure> {
    let mut buffer = FilterBuffer::new();
    let mut split: Option<usize> = None;

    let data_addr = read_source(config, context, reader).ok_or(ExtractFailure::ReadFault)?;

    if hp.flags.contains(HookType::CSHARP_STRING) {
        if data_addr == 0 {
            return Err(ExtractFailure::NoText);
        }
        let ptr_width = std::mem::size_of::<usize>();
        let units = unsafe {
            crate::engine::unity_runtime::common_solve_mono_string_with_runtime(
                data_addr, ptr_width,
            )
        }
        .ok_or(ExtractFailure::NoText)?;
        let mut bytes = Vec::with_capacity(units.len() * 2);
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        buffer = FilterBuffer::from_vec(bytes);
    } else {
        let mut data_addr = data_addr;

        if hp.flags.contains(HookType::FIXING_SPLIT) {
            split = Some(FIXED_SPLIT_VALUE);
        } else if hp.flags.contains(HookType::USING_SPLIT) {
            let mut value = if let Some(spec) = config.split {
                read_extraction_source(spec.source, context, reader)
                    .ok_or(ExtractFailure::ReadFault)?
            } else {
                read_base_slot(context, hp.split, reader).ok_or(ExtractFailure::ReadFault)?
            };
            if hp.flags.contains(HookType::SPLIT_INDIRECT) {
                value = reader
                    .read_ptr(value.wrapping_add(hp.split_index as usize))
                    .ok_or(ExtractFailure::ReadFault)?;
            }
            split = Some(value);
        }

        if let Indirection::Indirect { index } = config.extraction.indirect {
            data_addr = reader
                .read_ptr(data_addr.wrapping_add(index as usize))
                .ok_or(ExtractFailure::ReadFault)?;
        }

        data_addr = data_addr.wrapping_add(config.extraction.padding as usize);

        let length =
            get_length(config, hp, context, data_addr, reader).ok_or(ExtractFailure::ReadFault)?;
        if length <= 0 {
            return Err(ExtractFailure::NoText);
        }
        let mut length = length as usize;

        if length > TEXT_BUFFER_SIZE {
            length = TEXT_BUFFER_SIZE;
        }

        if hp.flags.contains(HookType::USING_CHAR) || !hp.flags.contains(HookType::USING_STRING) {
            pack_single_char(config, hp, data_addr, length, &mut buffer);
        } else {
            if data_addr == 0 {
                return Err(ExtractFailure::NoText);
            }

            let mut raw = vec![0u8; length];
            reader
                .read_into(data_addr, &mut raw)
                .ok_or(ExtractFailure::ReadFault)?;
            buffer = FilterBuffer::from_vec(raw);
        }
    }

    Ok((buffer, split))
}

fn read_source(
    config: &HookConfig,
    context: &HookContext,
    reader: &dyn MemoryReader,
) -> Option<usize> {
    read_extraction_source(config.extraction.source, context, reader)
}

fn read_extraction_source(
    source: ExtractionSource,
    context: &HookContext,
    reader: &dyn MemoryReader,
) -> Option<usize> {
    match source {
        ExtractionSource::Register(register) => Some(read_register(context, register)),
        ExtractionSource::Stack(slot) => read_stack_slot(context, slot.byte_offset()?, reader),

        ExtractionSource::BaseOffset(offset) => read_base_slot(context, offset, reader),

        ExtractionSource::DirectRead => None,
    }
}

#[cfg(target_arch = "x86_64")]
fn read_register(context: &HookContext, register: Register) -> usize {
    match register {
        Register::R15 => context.r15,
        Register::R14 => context.r14,
        Register::R13 => context.r13,
        Register::R12 => context.r12,
        Register::R11 => context.r11,
        Register::R10 => context.r10,
        Register::R9 => context.r9,
        Register::R8 => context.r8,
        Register::Rdi => context.rdi,
        Register::Rsi => context.rsi,
        Register::Rbp => context.rbp,
        Register::Rsp => context.rsp,
        Register::Rdx => context.rdx,
        Register::Rcx => context.rcx,
        Register::Rbx => context.rbx,
        Register::Rax => context.rax,

        Register::Eax
        | Register::Ecx
        | Register::Edx
        | Register::Ebx
        | Register::Esp
        | Register::Ebp
        | Register::Esi
        | Register::Edi => 0,
    }
}

#[cfg(target_arch = "x86")]
fn read_register(context: &HookContext, register: Register) -> usize {
    match register {
        Register::Eax => context.eax,
        Register::Ecx => context.ecx,
        Register::Edx => context.edx,
        Register::Ebx => context.ebx,
        Register::Esp => context.esp,
        Register::Ebp => context.ebp,
        Register::Esi => context.esi,
        Register::Edi => context.edi,

        Register::R15
        | Register::R14
        | Register::R13
        | Register::R12
        | Register::R11
        | Register::R10
        | Register::R9
        | Register::R8
        | Register::Rdi
        | Register::Rsi
        | Register::Rbp
        | Register::Rsp
        | Register::Rdx
        | Register::Rcx
        | Register::Rbx
        | Register::Rax => 0,
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn read_register(_context: &HookContext, _register: Register) -> usize {
    0
}

fn read_stack_slot(
    context: &HookContext,
    byte_offset: usize,
    reader: &dyn MemoryReader,
) -> Option<usize> {
    let address = (context.stack as usize).checked_add(byte_offset)?;
    reader.read_ptr(address)
}

fn read_base_slot(
    context: &HookContext,
    byte_offset: i32,
    reader: &dyn MemoryReader,
) -> Option<usize> {
    read_stack_slot(context, usize::try_from(byte_offset).ok()?, reader)
}

fn read_length_slot(context: &HookContext, index: i32, reader: &dyn MemoryReader) -> Option<usize> {
    if index < 0 {
        return Register::from_reg_word_offset(index)
            .map(|register| read_register(context, register));
    }
    let index = usize::try_from(index).ok()?;
    let byte_offset = index.checked_mul(std::mem::size_of::<usize>())?;
    read_stack_slot(context, byte_offset, reader)
}

fn context_stack_retaddr(context: &HookContext, reader: &dyn MemoryReader) -> usize {
    read_stack_slot(context, 0, reader).unwrap_or(0)
}

fn get_length(
    config: &HookConfig,
    hp: &HookParam,
    context: &HookContext,
    data_addr: usize,
    reader: &dyn MemoryReader,
) -> Option<i32> {
    if hp.flags.contains(HookType::USING_STRING) {
        if let Some(length_offset) = config.extraction.length_offset {
            let slot_value = read_length_slot(context, length_offset.get() as i32, reader)? as i32;
            if slot_value >= 0 {
                let scaled = if hp.flags.contains(HookType::CODEC_UTF16) {
                    slot_value.wrapping_shl(1)
                } else if hp.flags.contains(HookType::CODEC_UTF32) {
                    slot_value.wrapping_shl(2)
                } else {
                    slot_value
                };
                Some(scaled.max(0))
            } else if slot_value == -1 {
                hook_strlen(hp, data_addr, reader).map(|len| len as i32)
            } else {
                Some(slot_value)
            }
        } else {
            hook_strlen(hp, data_addr, reader).map(|len| len as i32)
        }
    } else if hp.flags.contains(HookType::CODEC_UTF16) {
        Some(2)
    } else if hp.flags.contains(HookType::CODEC_UTF32) {
        Some(4)
    } else if hp.flags.contains(HookType::CODEC_UTF8) {
        Some(utf8_char_len(data_addr as u8).map_or(0, |len| len as i32))
    } else {
        let value = if hp.flags.contains(HookType::CODEC_ANSI_BE) {
            data_addr >> 8
        } else {
            data_addr
        };

        let lead = is_dbcs_lead_byte(config.ansi_codepage(hp), value as u8);
        Some(i32::from(lead) + 1)
    }
}

impl HookConfig {
    fn ansi_codepage(&self, hp: &HookParam) -> u32 {
        match self.extraction.encoding {
            SourceEncoding::Ansi { codepage } => codepage,
            _ => hp.codepage,
        }
    }
}

fn hook_strlen(hp: &HookParam, data_addr: usize, reader: &dyn MemoryReader) -> Option<usize> {
    if data_addr == 0 {
        return Some(0);
    }
    let unit: usize = if hp.flags.contains(HookType::CODEC_UTF16) {
        2
    } else if hp.flags.contains(HookType::CODEC_UTF32) {
        4
    } else {
        return reader.strlen(data_addr, TEXT_BUFFER_SIZE);
    };

    const CHUNK_BYTES: usize = 512;
    let mut scanned_units = 0usize;
    while scanned_units < TEXT_BUFFER_SIZE {
        let remaining_units = TEXT_BUFFER_SIZE - scanned_units;
        let take_bytes = (remaining_units * unit).min(CHUNK_BYTES);
        let chunk = reader.read_available(data_addr + scanned_units * unit, take_bytes)?;
        if chunk.is_empty() {
            break;
        }
        let units_in_chunk = chunk.len() / unit;
        if units_in_chunk == 0 {
            break;
        }
        for i in 0..units_in_chunk {
            let base = i * unit;
            let is_zero_unit = match unit {
                2 => chunk[base] == 0 && chunk[base + 1] == 0,
                _ => chunk[base..base + 4].iter().all(|&byte| byte == 0),
            };
            if is_zero_unit {
                return Some((scanned_units + i) * unit);
            }
        }
        scanned_units += units_in_chunk;
    }
    Some(scanned_units.min(TEXT_BUFFER_SIZE) * unit)
}

fn utf8_char_len(first: u8) -> Option<usize> {
    if first & 0x80 == 0 {
        Some(1)
    } else if first & 0xe0 == 0xc0 {
        Some(2)
    } else if first & 0xf0 == 0xe0 {
        Some(3)
    } else if first & 0xf8 == 0xf0 {
        Some(4)
    } else {
        None
    }
}

fn is_dbcs_lead_byte(codepage: u32, byte: u8) -> bool {
    const CP_ACP: u32 = 0;
    const CP_OEMCP: u32 = 1;

    let codepage = match codepage {
        CP_ACP => unsafe { windows_sys::Win32::Globalization::GetACP() },
        CP_OEMCP => unsafe { windows_sys::Win32::Globalization::GetOEMCP() },
        other => other,
    };
    match codepage {
        932 => (0x81..=0x9f).contains(&byte) || (0xe0..=0xfc).contains(&byte),
        936 | 949 | 950 => (0x81..=0xfe).contains(&byte),
        _ => false,
    }
}

pub(crate) fn common_filter(buffer: &mut FilterBuffer, hp: &HookParam) {
    if hp
        .flags
        .intersects(HookType::CODEC_UTF16 | HookType::CODEC_UTF32 | HookType::CODEC_UTF8)
    {
        return;
    }
    if buffer.as_bytes().len() == 2 {
        string_filter_bytes(buffer, &[0x81, 0xa4]);
        string_filter_bytes(buffer, &[0x81, 0xa5]);
    }
}

fn pack_single_char(
    _config: &HookConfig,
    hp: &HookParam,
    data_addr: usize,
    length: usize,
    buffer: &mut FilterBuffer,
) {
    let mut value = data_addr;
    if hp.flags.contains(HookType::CODEC_UTF32) || hp.flags.contains(HookType::CODEC_UTF8) {
        buffer.assign_bytes(&(value as u32).to_le_bytes());
        return;
    }
    value &= 0xffff;
    if hp.flags.contains(HookType::CODEC_ANSI_BE) && (value >> 8) != 0 {
        value = usize::from((value as u16).swap_bytes());
    }
    if length == 1 {
        value &= 0xff;
    }
    let units = (value as u16).to_le_bytes();
    buffer.assign_bytes(&units[..length.min(units.len())]);
}

#[cfg(test)]
#[path = "../../tests/unit/engine/pipeline.rs"]
mod tests;
