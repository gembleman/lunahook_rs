use crate::host::nul_terminated_u16;
use crate::params::{HookType, JitType, RawHookParam};

pub trait AddressToModule: Send + Sync {
    fn module_of(&self, address: usize) -> Option<(String, usize)>;
}

pub fn generate(hp: &RawHookParam, relative: &dyn AddressToModule) -> String {
    if hp.hook_type & HookType::DIRECT_READ.bits() != 0 {
        generate_rcode(hp)
    } else {
        generate_hcode(hp, relative)
    }
}

pub fn parse(code: &[u16]) -> Option<RawHookParam> {
    let mut code = code.to_vec();
    if code.first() == Some(&(b'/' as u16)) {
        code.remove(0);
    }
    if let Some(pos) = code.iter().position(|&unit| unit == b'/' as u16) {
        code.truncate(pos);
    }
    trim_code(&mut code);
    match code.first().copied()? {
        c if c == b'R' as u16 => parse_rcode(&code[1..]),
        c if c == b'E' as u16 => parse_ecode(&code[1..]),
        _ => parse_hcode(&code, None),
    }
}

fn is_c_locale_space(unit: u16) -> bool {
    matches!(unit, 0x09 | 0x0A | 0x0B | 0x0C | 0x0D | 0x20)
}

fn trim_code(code: &mut Vec<u16>) {
    while code.first().is_some_and(|&unit| is_c_locale_space(unit)) {
        code.remove(0);
    }
    while code.last().is_some_and(|&unit| is_c_locale_space(unit)) {
        code.pop();
    }
}

fn code_eq(code: &[u16], ascii: &str) -> bool {
    code.iter().copied().eq(ascii.encode_utf16())
}

fn code_ends_with(code: &[u16], ascii: &str) -> bool {
    let suffix: Vec<u16> = ascii.encode_utf16().collect();
    code.len() >= suffix.len() && code[code.len() - suffix.len()..] == suffix[..]
}

fn hex_digit_count(code: &[u16]) -> usize {
    code.iter()
        .take_while(|&&unit| unit < 0x80 && (unit as u8).is_ascii_hexdigit())
        .count()
}

fn hex_digit_value(unit: u16) -> u64 {
    match unit as u8 {
        b'0'..=b'9' => u64::from(unit - b'0' as u16),
        b'a'..=b'f' => u64::from(unit - b'a' as u16 + 10),
        b'A'..=b'F' => u64::from(unit - b'A' as u16 + 10),
        _ => 0,
    }
}

fn consume_hex(code: &[u16]) -> Option<(i32, usize)> {
    let mut start = code
        .iter()
        .position(|&unit| !is_c_locale_space(unit))
        .unwrap_or(code.len());
    let negative = match code.get(start).copied() {
        Some(c) if c == b'-' as u16 => {
            start += 1;
            true
        }
        Some(c) if c == b'+' as u16 => {
            start += 1;
            false
        }
        _ => false,
    };

    if code.get(start) == Some(&(b'0' as u16))
        && matches!(code.get(start + 1), Some(&u) if u == b'x' as u16 || u == b'X' as u16)
        && code
            .get(start + 2)
            .is_some_and(|&u| u < 0x80 && (u as u8).is_ascii_hexdigit())
    {
        start += 2;
    }
    let digits = hex_digit_count(&code[start..]);
    if digits == 0 {
        return Some((0, 0));
    }
    let end = start + digits;
    let mut magnitude: u64 = 0;
    for &unit in &code[start..end] {
        magnitude = magnitude
            .checked_mul(16)?
            .checked_add(hex_digit_value(unit))?;
        if magnitude > 1 << 31 {
            return None;
        }
    }
    let value = if negative {
        -(magnitude as i64)
    } else {
        magnitude as i64
    };
    if value < i64::from(i32::MIN) || value > i64::from(i32::MAX) {
        return None;
    }
    Some((value as i32, end))
}

type Segment<T> = Result<Option<(T, usize)>, ()>;

fn consume_codepage(code: &[u16]) -> Segment<u32> {
    let digits = code
        .iter()
        .position(|&unit| !(unit < 0x80 && (unit as u8).is_ascii_digit()))
        .unwrap_or(code.len());
    if digits == 0 || code.get(digits) != Some(&(b'#' as u16)) {
        return Ok(None);
    }
    let mut value: u64 = 0;
    for &unit in &code[..digits] {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(unit - b'0' as u16)))
            .ok_or(())?;
        if value > i32::MAX as u64 {
            return Err(());
        }
    }
    Ok(Some((value as u32, digits + 1)))
}

fn consume_padding(code: &[u16]) -> Segment<i64> {
    let digits = hex_digit_count(code);
    if digits == 0 || code.get(digits) != Some(&(b'+' as u16)) {
        return Ok(None);
    }
    let mut value: u64 = 0;
    for &unit in &code[..digits] {
        value = value
            .checked_mul(16)
            .and_then(|v| v.checked_add(hex_digit_value(unit)))
            .ok_or(())?;
    }
    if value > i64::MAX as u64 {
        return Err(());
    }
    Ok(Some((value as i64, digits + 1)))
}

fn take_at_hex(code: &[u16]) -> Option<(u64, &[u16])> {
    let rest = if code.first() == Some(&(b'@' as u16)) {
        &code[1..]
    } else {
        return None;
    };
    let digits = hex_digit_count(rest);
    if digits == 0 {
        return None;
    }
    let mut value: u64 = 0;
    for &unit in &rest[..digits] {
        value = value.checked_mul(16)?.checked_add(hex_digit_value(unit))?;
    }
    Some((value, &rest[digits..]))
}

struct AtTail {
    address: u64,
    module: Option<Vec<u16>>,
    function: Option<Vec<u8>>,
}

fn parse_at_tail(code: &[u16]) -> Option<AtTail> {
    let (address, tail) = take_at_hex(code)?;
    if tail.is_empty() {
        return Some(AtTail {
            address,
            module: None,
            function: None,
        });
    }
    if tail.first() != Some(&(b':' as u16)) {
        return None;
    }
    let split = (2..=tail.len()).find(|&len| {
        let rest = &tail[len..];
        rest.is_empty() || rest.len() >= 2 && rest[0] == b':' as u16
    })?;

    let function = tail.get(split).map(|_| wide_to_ansi(&tail[split + 1..]));
    Some(AtTail {
        address,
        module: Some(tail[1..split].to_vec()),
        function,
    })
}

fn wide_to_ansi(units: &[u16]) -> Vec<u8> {
    units.iter().map(|&unit| unit as u8).collect()
}

fn set_module(hp: &mut RawHookParam, units: &[u16]) {
    hp.module.fill(0);
    let take = units.len().min(crate::protocol::MAX_MODULE_SIZE - 1);
    hp.module[..take].copy_from_slice(&units[..take]);
}

fn set_function(hp: &mut RawHookParam, bytes: &[u8]) {
    hp.function.fill(0);
    let take = bytes.len().min(crate::protocol::MAX_MODULE_SIZE - 1);
    hp.function[..take].copy_from_slice(&bytes[..take]);
}

fn parse_rcode(code: &[u16]) -> Option<RawHookParam> {
    let mut code = code.to_vec();
    let mut hp = RawHookParam::new(0);
    hp.hook_type = HookType::DIRECT_READ.bits();
    match code.first().copied()? {
        c if c == b'S' as u16 => {}
        c if c == b'Q' as u16 => hp.hook_type |= HookType::CODEC_UTF16.bits(),
        c if c == b'U' as u16 => hp.hook_type |= HookType::CODEC_UTF32.bits(),
        c if c == b'V' as u16 => hp.hook_type |= HookType::CODEC_UTF8.bits(),
        _ => return None,
    }
    code.remove(0);
    match consume_codepage(&code) {
        Ok(Some((codepage, len))) => {
            hp.codepage = codepage;
            code.drain(..len);
        }
        Ok(None) => {}
        Err(()) => return None,
    }
    let (address, tail) = take_at_hex(&code)?;
    if code_eq(tail, ":JIT:PCSX2") {
        hp.emu_addr = address as u32;
        hp.jittype = JitType::PCSX2;
    } else if code_eq(tail, ":JIT:RPCS3") {
        hp.emu_addr = address as u32;
        hp.jittype = JitType::RPCS3;
    } else if tail.is_empty() {
        hp.address = address;
    } else {
        return None;
    }
    Some(hp)
}

fn parse_ecode(code: &[u16]) -> Option<RawHookParam> {
    let mut code = code.to_vec();
    let mut hp = RawHookParam::new(0);
    hp.hook_type = HookType::EMBED_ABLE.bits();
    if code.first() == Some(&(b'D' as u16)) {
        hp.hook_type |= HookType::EMBED_DYNA_SJIS.bits();
        code.remove(0);
    }
    if code.first() == Some(&(b'S' as u16)) {
        code.remove(0);
    }
    if code.first() == Some(&(b'N' as u16)) {
        hp.hook_type |= HookType::EMBED_AFTER_NEW.bits();
        code.remove(0);
    } else if code.first() == Some(&(b'O' as u16)) {
        hp.hook_type |= HookType::EMBED_AFTER_OVERWRITE.bits();
        code.remove(0);
    }
    parse_hcode(&code, Some(hp))
}

const JIT_SUFFIXES: &[(JitType, &str)] = &[
    (JitType::YUZU, ":JIT:YUZU"),
    (JitType::PPSSPP, ":JIT:PPSSPP"),
    (JitType::VITA3K, ":JIT:VITA3K"),
    (JitType::PCSX2, ":JIT:PCSX2"),
    (JitType::RPCS3, ":JIT:RPCS3"),
    (JitType::UNITY, ":JIT:UNITY"),
];

const US: u64 = HookType::USING_STRING.bits();
const U16: u64 = HookType::CODEC_UTF16.bits();
const U8: u64 = HookType::CODEC_UTF8.bits();
const U32: u64 = HookType::CODEC_UTF32.bits();
const CS: u64 = HookType::CSHARP_STRING.bits();
const ANSI: u64 = HookType::CODEC_ANSI_BE.bits();

const CODEC_TABLE: &[(char, u64, u64)] = &[
    ('M', US | CS, US | U16 | CS),
    ('Q', US | U16, US | U16),
    ('V', US | U8, US | U8),
    ('U', US | U32, US | U32),
    ('S', US, US),
    ('W', U16, U16 | U8),
    ('C', U8, U8),
    ('I', U32, U32),
    ('A', ANSI, ANSI),
    ('B', 0, 0),
];

fn parse_hcode(code: &[u16], seed: Option<RawHookParam>) -> Option<RawHookParam> {
    let mut code = code.to_vec();
    let mut hp = seed.unwrap_or_else(|| RawHookParam::new(0));
    if code.first() == Some(&(b'L' as u16)) {
        hp.hook_type |= HookType::HOOK_RETURN.bits();
        code.remove(0);
    }
    match code.first().copied()? {
        c if c == b'B' as u16 => hp.hook_type |= HookType::BREAK_POINT.bits(),
        c if c == b'H' as u16 => {}
        _ => return None,
    }
    code.remove(0);

    if let Some(&(jt, _)) = JIT_SUFFIXES
        .iter()
        .find(|&&(_, suffix)| code_ends_with(&code, suffix))
    {
        hp.jittype = jt;
    }

    let c = code.first().copied()?;
    let set_bits = CODEC_TABLE
        .iter()
        .find(|&&(ch, ..)| ch as u16 == c)
        .map(|&(_, _, set)| set)?;
    hp.hook_type |= set_bits;
    code.remove(0);

    if hp.hook_type & HookType::USING_STRING.bits() != 0 && code.first() == Some(&(b'F' as u16)) {
        hp.hook_type |= HookType::FULL_STRING.bits();
        code.remove(0);
    }

    if code.first() == Some(&(b'N' as u16)) {
        hp.hook_type |= HookType::NO_CONTEXT.bits();
        code.remove(0);
    }
    match consume_codepage(&code) {
        Ok(Some((codepage, len))) => {
            hp.codepage = codepage;
            code.drain(..len);
        }
        Ok(None) => {}
        Err(()) => return None,
    }
    match consume_padding(&code) {
        Ok(Some((padding, len))) => {
            hp.padding = padding as u64;
            code.drain(..len);
        }
        Ok(None) => {}
        Err(()) => return None,
    }
    let (offset, len) = consume_hex(&code)?;
    hp.offset = offset;
    code.drain(..len);
    if code.first() == Some(&(b'*' as u16)) {
        hp.hook_type |= HookType::DATA_INDIRECT.bits();
        code.remove(0);
        let (index, len) = consume_hex(&code)?;
        hp.index = index;
        code.drain(..len);
    }
    if code.first() == Some(&(b':' as u16)) {
        hp.hook_type |= HookType::USING_SPLIT.bits();
        code.remove(0);
        let (split, len) = consume_hex(&code)?;
        hp.split = split;
        code.drain(..len);
        if code.first() == Some(&(b'*' as u16)) {
            hp.hook_type |= HookType::SPLIT_INDIRECT.bits();
            code.remove(0);
            let (split_index, len) = consume_hex(&code)?;
            hp.split_index = split_index;
            code.drain(..len);
        }
    }
    if hp.jittype == JitType::UNITY {
        if code.first() != Some(&(b'@' as u16)) {
            return None;
        }
        code.remove(0);
        code.truncate(code.len().saturating_sub(":JIT:UNITY".len()));
        hp.address = 0;
        hp.hook_type &= !(HookType::MODULE_OFFSET.bits() | HookType::FUNCTION_OFFSET.bits());
        set_function(&mut hp, &wide_to_ansi(&code));
    } else {
        let tail = parse_at_tail(&code)?;
        hp.address = tail.address;
        if let Some(module) = tail.module {
            hp.hook_type |= HookType::MODULE_OFFSET.bits();
            set_module(&mut hp, &module);
        }
        if let Some(function) = tail.function {
            hp.hook_type |= HookType::FUNCTION_OFFSET.bits();
            set_function(&mut hp, &function);
        }

        if hp.offset < 0 {
            hp.offset = hp.offset.wrapping_sub(4);
        }
        if hp.split < 0 {
            hp.split = hp.split.wrapping_sub(4);
        }
        if hp.jittype != JitType::PC {
            hp.emu_addr = hp.address as u32;
            hp.address = 0;
            hp.hook_type &= !(HookType::MODULE_OFFSET.bits() | HookType::FUNCTION_OFFSET.bits());
            set_module(&mut hp, &[]);
            set_function(&mut hp, &[]);
        }
    }
    Some(hp)
}

fn hex_string(num: i64) -> String {
    if num < 0 {
        format!("-{:X}", num.wrapping_neg() as u64)
    } else {
        format!("{:X}", num as u64)
    }
}

fn push_decimal(output: &mut String, value: u32) {
    let mut buffer = core::fmt::NumBuffer::new();
    output.push_str(value.format_into(&mut buffer));
}

fn function_str(hp: &RawHookParam) -> String {
    let take = hp
        .function
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(hp.function.len());
    String::from_utf8_lossy(&hp.function[..take]).into_owned()
}

fn module_str(hp: &RawHookParam) -> String {
    String::from_utf16_lossy(nul_terminated_u16(&hp.module))
}

fn generate_hcode(hp: &RawHookParam, relative: &dyn AddressToModule) -> String {
    let flags = hp.hook_type;
    let mut code = String::new();

    if flags & HookType::EMBED_ABLE.bits() != 0 {
        code.push('E');
        if hp.embed_fun != 0 {
            code.push('X');
        } else {
            if flags & HookType::EMBED_DYNA_SJIS.bits() != 0 {
                code.push('D');
            }
            if flags & HookType::EMBED_AFTER_NEW.bits() != 0 {
                code.push('N');
            } else if flags & HookType::EMBED_AFTER_OVERWRITE.bits() != 0 {
                code.push('O');
            }
        }
    }

    if flags & HookType::BREAK_POINT.bits() != 0 {
        code.push('B');
    } else {
        code.push('H');
    }

    code.push(
        CODEC_TABLE
            .iter()
            .find(|&&(_, test, _)| flags & test == test)
            .map_or('B', |&(ch, ..)| ch),
    );

    if hp.text_fun != 0 || hp.filter_fun != 0 {
        code.push('X');
    }
    if flags & HookType::FULL_STRING.bits() != 0 {
        code.push('F');
    }
    if flags & HookType::NO_CONTEXT.bits() != 0 {
        code.push('N');
    }

    if hp.codepage != 0
        && flags & (HookType::CODEC_UTF8 | HookType::CODEC_UTF16 | HookType::CODEC_UTF32).bits()
            == 0
    {
        push_decimal(&mut code, hp.codepage);
        code.push('#');
    }
    if hp.padding != 0 {
        code.push_str(&hex_string(hp.padding as i64));
        code.push('+');
    }

    let mut offset = hp.offset;
    if offset < 0 {
        offset += 4;
    }
    let mut split = hp.split;
    if split < 0 {
        split += 4;
    }
    code.push_str(&hex_string(offset as i64));
    if flags & HookType::DATA_INDIRECT.bits() != 0 {
        code.push('*');
        code.push_str(&hex_string(hp.index as i64));
    }
    if flags & HookType::USING_SPLIT.bits() != 0 {
        code.push(':');
        code.push_str(&hex_string(split as i64));
    }
    if flags & HookType::SPLIT_INDIRECT.bits() != 0 {
        code.push('*');
        code.push_str(&hex_string(hp.split_index as i64));
    }

    let mut hp = *hp;
    match hp.jittype {
        JitType::PC => {
            if flags & HookType::MODULE_OFFSET.bits() == 0
                && let Some((module, base)) = relative.module_of(hp.address as usize)
            {
                hp.hook_type |= HookType::MODULE_OFFSET.bits();
                hp.address = hp.address.wrapping_sub(base as u64);
                hp.module = encode_module(&module);
            }
            code.push('@');
            code.push_str(&format!("{:X}", hp.address));
            if hp.hook_type & HookType::MODULE_OFFSET.bits() != 0 {
                code.push(':');
                code.push_str(&module_str(&hp));
            }
            if hp.hook_type & HookType::FUNCTION_OFFSET.bits() != 0 {
                code.push(':');
                code.push_str(&function_str(&hp));
            }
        }
        JitType::UNITY => {
            code.push('@');
            code.push_str(&function_str(&hp));
            code.push_str(":JIT:UNITY");
        }
        jit => {
            code.push('@');
            code.push_str(&format!("{:X}", hp.emu_addr));
            if let Some(&(_, suffix)) = JIT_SUFFIXES.iter().find(|&&(t, _)| t == jit) {
                code.push_str(suffix);
            }
        }
    }
    code
}

fn generate_rcode(hp: &RawHookParam) -> String {
    let flags = hp.hook_type;
    let mut code = String::from("R");
    if flags & HookType::CODEC_UTF16.bits() != 0 {
        code.push('Q');
    } else if flags & HookType::CODEC_UTF32.bits() != 0 {
        code.push('U');
    } else if flags & HookType::CODEC_UTF8.bits() != 0 {
        code.push('V');
    } else {
        code.push('S');
        if hp.codepage != 0 {
            push_decimal(&mut code, hp.codepage);
            code.push('#');
        }
    }
    match hp.jittype {
        JitType::YUZU => {
            code.push('@');
            code.push_str(&format!("{:X}", hp.emu_addr));
            code.push_str(":EMUMEM:YUZU");
        }
        JitType::PCSX2 => {
            code.push('@');
            code.push_str(&format!("{:X}", hp.emu_addr));
            code.push_str(":EMUMEM:PCSX2");
        }
        JitType::VITA3K => {
            code.push('@');
            code.push_str(&format!("{:X}", hp.emu_addr));
            code.push_str(":EMUMEM:VITA3K");
        }

        _ => {
            code.push('@');
            code.push_str(&format!("{:X}", hp.address));
        }
    }
    code
}

fn encode_module(module: &str) -> [u16; 120] {
    let mut out = [0u16; 120];
    for (index, unit) in module.encode_utf16().enumerate() {
        if index >= out.len() - 1 {
            break;
        }
        out[index] = unit;
    }
    out
}

#[cfg(test)]
#[path = "../tests/unit/hookcode.rs"]
mod tests;
