use super::*;
#[cfg(target_arch = "x86_64")]
use crate::engine::Architecture;
#[cfg(target_arch = "x86_64")]
use crate::engine::config::{ExtractionSpec, SplitSpec, StackSlot, X64StackSlot};
#[cfg(target_arch = "x86_64")]
use crate::text::TextReadOptions;

#[cfg(target_arch = "x86_64")]
struct MapReader {
    base: usize,
    bytes: Vec<u8>,
    stack_base: Option<usize>,
    stack_bytes: Vec<u8>,
}

#[cfg(target_arch = "x86_64")]
impl MapReader {
    fn new(base: usize, bytes: Vec<u8>) -> Self {
        Self {
            base,
            bytes,
            stack_base: None,
            stack_bytes: Vec::new(),
        }
    }

    fn set_stack(&mut self, base: usize, stack: &[usize]) {
        self.stack_base = Some(base);
        self.stack_bytes = stack.iter().flat_map(|value| value.to_le_bytes()).collect();
    }
}

#[cfg(target_arch = "x86_64")]
impl MemoryReader for MapReader {
    fn read(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        if addr >= self.base {
            let start = addr - self.base;
            if let Some(bytes) = self.bytes.get(start..start + len) {
                return Some(bytes.to_vec());
            }
        }
        let stack_base = self.stack_base?;
        if addr < stack_base {
            return None;
        }
        let start = addr - stack_base;
        Some(self.stack_bytes.get(start..start + len)?.to_vec())
    }

    fn read_available(&self, addr: usize, len: usize) -> Option<Vec<u8>> {
        if addr >= self.base {
            let start = addr - self.base;
            if let Some(bytes) = self.bytes.get(start..) {
                return Some(bytes.iter().take(len).copied().collect());
            }
        }
        let stack_base = self.stack_base?;
        if addr < stack_base {
            return None;
        }
        let start = addr - stack_base;
        let bytes = self.stack_bytes.get(start..)?;
        Some(bytes.iter().take(len).copied().collect())
    }
}

#[cfg(target_arch = "x86_64")]
fn hook_config(
    source: ExtractionSource,
    encoding: SourceEncoding,
    indirect: Indirection,
    length_offset: Option<std::num::NonZeroI16>,
    split: Option<SplitSpec>,
    hook_type: HookType,
    filter: Option<crate::params::FilterFun>,
) -> HookConfig {
    HookConfig {
        architecture: Architecture::X64,
        name: "test",
        hook_type,
        extraction: ExtractionSpec {
            source,
            encoding,
            read: TextReadOptions::null_terminated(16 * 1024),
            indirect,
            length_offset,
            padding: 0,
        },
        split,
        filter,
        text_fun: None,
        line_separator: &[],
    }
}

#[cfg(target_arch = "x86_64")]
fn make_context() -> (crate::context::X64HookContext, Vec<usize>) {
    let mut stack = vec![0usize; 64];
    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    (context, stack)
}

#[test]
#[cfg(target_arch = "x86_64")]
fn register_source_with_terminator_scan() {
    let map = MapReader::new(0x2000, b"hello world\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, _stack) = make_context();
        context.rax = 0x2000;
        let hp = config.hook_param(0x1000).unwrap();
        let output = extract(&config, &hp, &context, &map).unwrap();
        assert_eq!(output.bytes, b"hello world");
        assert_eq!(output.split, None);
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn length_offset_scales_utf16() {
    let mut map = MapReader::new(0x2000, vec![0x41; 0x20]);
    let config = hook_config(
        ExtractionSource::Register(Register::Rcx),
        SourceEncoding::Utf16,
        Indirection::Direct,
        Some(std::num::NonZeroI16::new(1).unwrap()),
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF16),
        None,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, mut stack) = make_context();
        stack[1] = 5;
        map.set_stack(context.stack as usize, &stack);
        context.rcx = 0x2000;
        let hp = config.hook_param(0x1000).unwrap();
        let output = extract(&config, &hp, &context, &map).unwrap();
        assert_eq!(output.bytes.len(), 10);
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn negative_length_offset_reads_the_length_from_the_argument_register() {
    let map = MapReader::new(0x2000, vec![0x41; 0x40]);
    for (argument, register_value) in [(1, 3), (2, 5), (3, 7), (4, 9)] {
        let word_offset = crate::pchooks::getarg(argument) / 8;
        let config = hook_config(
            ExtractionSource::Register(Register::Rax),
            SourceEncoding::Utf16,
            Indirection::Direct,
            std::num::NonZeroI16::new(word_offset as i16),
            None,
            HookType::USING_STRING.union(HookType::CODEC_UTF16),
            None,
        );
        let (mut context, _stack) = make_context();
        context.rax = 0x2000;
        context.rcx = 3;
        context.rdx = 5;
        context.r8 = 7;
        context.r9 = 9;
        let hp = config.hook_param(0x1000).unwrap();
        let output = extract(&config, &hp, &context, &map).unwrap();
        assert_eq!(output.bytes.len(), register_value * 2);
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn data_indirect_dereferences_through_index() {
    let mut map_bytes = vec![0x41u8; 0x2000];
    map_bytes[0x3000 - 0x2000..0x3000 - 0x2000 + 8].copy_from_slice(&0x3800usize.to_le_bytes());
    map_bytes[0x3800 - 0x2000..0x3800 - 0x2000 + 6].copy_from_slice(b"indir\0");
    let map = MapReader::new(0x2000, map_bytes);
    let config = hook_config(
        ExtractionSource::Register(Register::Rdx),
        SourceEncoding::Utf8,
        Indirection::Indirect { index: 0 },
        None,
        None,
        HookType::USING_STRING
            .union(HookType::CODEC_UTF8)
            .union(HookType::DATA_INDIRECT),
        None,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, _stack) = make_context();
        context.rdx = 0x3000;
        let hp = config.hook_param(0x1000).unwrap();
        let output = extract(&config, &hp, &context, &map).unwrap();
        assert_eq!(output.bytes, b"indir");
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn split_spec_reads_slot_and_honors_no_context() {
    let mut map = MapReader::new(0x2000, b"split\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::R8),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        Some(SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X64(X64StackSlot(2))),
            indirect: None,
        }),
        HookType::USING_STRING
            .union(HookType::CODEC_UTF8)
            .union(HookType::USING_SPLIT)
            .union(HookType::NO_CONTEXT),
        None,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, mut stack) = make_context();
        stack[2] = 0xdead;
        map.set_stack(context.stack as usize, &stack);
        context.r8 = 0x2000;
        let hp = config.hook_param(0x1000).unwrap();
        let output = extract(&config, &hp, &context, &map).unwrap();
        assert_eq!(output.bytes, b"split");
        assert_eq!(output.split, Some(0xdead));

        assert_eq!(output.retn, 0);
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn split_spec_reads_register_and_indirection() {
    let mut map = MapReader::new(0x2000, b"split\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::R8),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        Some(SplitSpec {
            source: ExtractionSource::Register(Register::Rax),
            indirect: Some(0),
        }),
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    let (mut context, _stack) = make_context();
    context.r8 = 0x2000;
    context.rax = 0x3000;
    map.base = 0x2000;
    map.bytes.resize(0x1008, 0);
    map.bytes[0x1000..0x1008].copy_from_slice(&0xdead_beefusize.to_le_bytes());

    let hp = config.hook_param(0x1000).unwrap();
    let output = extract(&config, &hp, &context, &map).unwrap();
    assert_eq!(output.bytes, b"split");
    assert_eq!(output.split, Some(0xdead_beef));
}

#[test]
#[cfg(target_arch = "x86_64")]
fn fixing_split_uses_fixed_value() {
    let map = MapReader::new(0x2000, b"fixed\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING
            .union(HookType::CODEC_UTF8)
            .union(HookType::FIXING_SPLIT),
        None,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, _stack) = make_context();
        context.rax = 0x2000;
        let hp = config.hook_param(0x1000).unwrap();
        let output = extract(&config, &hp, &context, &map).unwrap();
        assert_eq!(output.split, Some(FIXED_SPLIT_VALUE));
        assert_eq!(output.retn, 0);
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn filter_fun_runs_and_can_empty_the_buffer() {
    let map = MapReader::new(0x2000, b"$a$b\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        Some(crate::engine::gamemaker::game_maker_filter),
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, _stack) = make_context();
        context.rax = 0x2000;
        let hp = config.hook_param(0x1000).unwrap();
        let output = extract(&config, &hp, &context, &map).unwrap();
        assert_eq!(output.bytes, b"ab");
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn line_separator_token_is_restored_as_newline() {
    let map = MapReader::new(0x2000, b"a\\nb\0".to_vec());
    let mut config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    config.line_separator = &[b'\\' as u16, b'n' as u16];
    let (mut context, _stack) = make_context();
    context.rax = 0x2000;
    let hp = config.hook_param(0x1000).unwrap();
    assert_eq!(hp.line_separator_units, config.line_separator);
    let output = extract(&config, &hp, &context, &map).unwrap();
    assert_eq!(output.bytes, b"a\nb");
}

#[test]
#[cfg(target_arch = "x86_64")]
fn all_zero_buffer_is_skipped() {
    let map = MapReader::new(0x2000, vec![0u8; 8]);
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, _stack) = make_context();
        context.rax = 0x2000;
        let hp = config.hook_param(0x1000).unwrap();
        assert_eq!(
            extract(&config, &hp, &context, &map),
            Err(ExtractFailure::NoText)
        );
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn unreadable_memory_produces_read_fault() {
    let map = MapReader::new(0x2000, vec![0x41u8; 0x10]);
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    #[cfg(target_arch = "x86_64")]
    {
        let (mut context, _stack) = make_context();
        context.rax = 0x9000;
        let hp = config.hook_param(0x1000).unwrap();
        assert_eq!(
            extract(&config, &hp, &context, &map),
            Err(ExtractFailure::ReadFault)
        );
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn unreadable_stack_offset_produces_read_fault_without_raw_dereference() {
    let map = MapReader::new(0x2000, b"text\0".to_vec());
    let config = hook_config(
        ExtractionSource::BaseOffset(i32::MAX),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    let (mut context, _stack) = make_context();
    context.stack = 0x2000usize as *mut usize;
    let hp = config.hook_param(0x1000).unwrap();
    assert_eq!(
        extract(&config, &hp, &context, &map),
        Err(ExtractFailure::ReadFault)
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn null_data_addr_with_positive_length_is_no_text() {
    let mut map = MapReader::new(0x2000, b"unused\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        Some(std::num::NonZeroI16::new(1).unwrap()),
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    let (mut context, mut stack) = make_context();
    stack[1] = 5;
    map.set_stack(context.stack as usize, &stack);
    context.rax = 0;
    let hp = config.hook_param(0x1000).unwrap();
    assert_eq!(
        extract(&config, &hp, &context, &map),
        Err(ExtractFailure::NoText)
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn filter_fun_emptying_the_buffer_is_no_text() {
    let map = MapReader::new(0x2000, b"$$\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        Some(crate::engine::gamemaker::game_maker_filter),
    );
    let (mut context, _stack) = make_context();
    context.rax = 0x2000;
    let hp = config.hook_param(0x1000).unwrap();
    assert_eq!(
        extract(&config, &hp, &context, &map),
        Err(ExtractFailure::NoText)
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn text_fun_sees_shift_jis_characters_as_units() {
    const SO_THEN_N: &[u8] = b"\x83\\n";
    fn replacing_text_fun(
        _context: &HookContext,
        _hp: &HookParam,
        buffer: &mut FilterBuffer,
        _split: &mut Option<usize>,
    ) {
        buffer.assign_bytes(SO_THEN_N);
        crate::filters::string_replacer_bytes(buffer, b"\\n", b"\n");
    }

    let map = MapReader::new(0x2000, b"unused\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Ansi { codepage: 932 },
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING,
        None,
    );
    let (context, _stack) = make_context();
    let mut hp = config.hook_param(0x1000).unwrap();
    hp.text_fun = Some(replacing_text_fun);
    assert_eq!(
        extract(&config, &hp, &context, &map).unwrap().bytes,
        SO_THEN_N
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn text_fun_leaving_the_buffer_empty_is_no_text() {
    fn empty_text_fun(
        _context: &HookContext,
        _hp: &HookParam,
        _buffer: &mut FilterBuffer,
        _split: &mut Option<usize>,
    ) {
    }

    let map = MapReader::new(0x2000, b"unused\0".to_vec());
    let config = hook_config(
        ExtractionSource::Register(Register::Rax),
        SourceEncoding::Utf8,
        Indirection::Direct,
        None,
        None,
        HookType::USING_STRING.union(HookType::CODEC_UTF8),
        None,
    );
    let (mut context, _stack) = make_context();
    context.rax = 0x2000;
    let mut hp = config.hook_param(0x1000).unwrap();
    hp.text_fun = Some(empty_text_fun);
    assert_eq!(
        extract(&config, &hp, &context, &map),
        Err(ExtractFailure::NoText)
    );
}

#[test]
fn utf8_char_len_widths() {
    assert_eq!(utf8_char_len(0x41), Some(1));
    assert_eq!(utf8_char_len(0xc3), Some(2));
    assert_eq!(utf8_char_len(0xe3), Some(3));
    assert_eq!(utf8_char_len(0xf0), Some(4));
    assert_eq!(utf8_char_len(0x80), None);
}

#[test]
fn dbcs_lead_byte_tables() {
    assert!(is_dbcs_lead_byte(932, 0x81));
    assert!(is_dbcs_lead_byte(932, 0x9f));
    assert!(is_dbcs_lead_byte(932, 0xe0));
    assert!(!is_dbcs_lead_byte(932, 0x80));
    assert!(!is_dbcs_lead_byte(932, 0xa0));
    assert!(is_dbcs_lead_byte(936, 0x81));
    assert!(!is_dbcs_lead_byte(65001, 0x81));
}

#[test]
fn zero_codepage_falls_back_to_the_process_ansi_codepage() {
    let acp = unsafe { windows_sys::Win32::Globalization::GetACP() };
    for byte in 0..=u8::MAX {
        assert_eq!(
            is_dbcs_lead_byte(0, byte),
            is_dbcs_lead_byte(acp, byte),
            "byte {byte:#04x}"
        );
    }
}

fn single_char_config() -> HookConfig {
    HookConfig {
        architecture: crate::engine::Architecture::X86,
        name: "test",
        hook_type: HookType::empty(),
        extraction: crate::engine::config::ExtractionSpec::new(
            ExtractionSource::Register(crate::engine::config::Register::Eax),
            SourceEncoding::Ansi { codepage: 932 },
            Indirection::Direct,
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

fn packed(flags: HookType, value: usize, length: usize) -> Vec<u8> {
    let hp = crate::params::HookParam {
        flags,
        ..crate::params::HookParam::default()
    };
    let mut buffer = FilterBuffer::new();
    pack_single_char(&single_char_config(), &hp, value, length, &mut buffer);
    buffer.as_bytes().to_vec()
}

#[test]
fn single_byte_char_does_not_carry_a_trailing_nul() {
    assert_eq!(packed(HookType::empty(), 0x0000_003f, 1), vec![0x3f]);
    assert_eq!(packed(HookType::empty(), 0x0000_bc94, 2), vec![0x94, 0xbc]);
}

#[test]
fn big_endian_char_swaps_only_the_two_bytes() {
    assert_eq!(
        packed(HookType::CODEC_ANSI_BE, 0x0000_bc94, 2),
        vec![0xbc, 0x94]
    );
    assert_eq!(packed(HookType::CODEC_ANSI_BE, 0x0000_003f, 1), vec![0x3f]);
}
