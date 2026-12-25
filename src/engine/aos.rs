use super::check::FileEvidence;
use super::config::first_success;
use super::config::run_all_strategies;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
use super::scan::{
    MAX_FUNCTION_SIZE, find_enclosing_aligned_function, find_iat_call_or_mov_all,
    find_import_entry, main_module_base, reverse_find_in_range,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::discovery::BytePattern;
use crate::params::HookType;

pub const TEXTOUT_SYMBOL: &str = "TextOutA";

pub const TEXTOUT_MODULE: &str = "gdi32.dll";

const SIG_AOS1: &str =
    "0f bf 55 1c 0f bf 45 0a 0f bf 75 1a 03 d7 03 c2 0f bf 55 08 03 f7 03 d6 85 c9";

const AOS1_BACK: i64 = -0x4c;

const SIG_AOS2: &str = "51 33 c0 53 55 8b 2d";

const SIG_SHARED_1: &str = "3c ?? 74 ?? 3c ?? 74 ?? 3c ?? 74 ?? 3c ?? 74 ?? 3c ?? 74 ??";

const SIG_SHARED_2: &str = "80 fb ?? 74 ?? 80 fb ?? 74 ?? 80 fb ?? 74 ?? 80 fb ?? 74 ??";

const SIG_EDX: &str = "89 55 fc";

const PUSH_ECX: u8 = 0x51;

const INT3: u8 = 0xcc;

fn aos_data_indirect_config(name: &'static str, source: ExtractionSource) -> HookConfig {
    HookConfig {
        architecture: Architecture::X86,
        name,
        hook_type: HookType::DATA_INDIRECT,
        extraction: ExtractionSpec::new(
            source,
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Indirect { index: 0 },
        ),
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    }
}

impl HookConfig {
    pub fn aos12(name: &'static str) -> Self {
        aos_data_indirect_config(
            name,
            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
        )
    }

    pub fn aos_ex(source: ExtractionSource) -> Self {
        HookConfig {
            architecture: Architecture::X86,
            name: "AOS_EX",
            hook_type: HookType::NO_CONTEXT | HookType::DATA_INDIRECT,
            extraction: ExtractionSpec::new(
                source,
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Indirect { index: 0 },
            ),
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AosAdapter;

impl AosAdapter {
    pub const fn name(self) -> &'static str {
        "AOS"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("*.aos").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        self.discover_with_export(input, None)
    }

    pub fn discover_with_export(
        self,
        input: &dyn ScanInput,
        textout: Option<usize>,
    ) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let basic = || {
            first_success(vec![
                Box::new(|| aos1(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
                Box::new(|| aos2(input)) as Box<dyn FnOnce() -> DiscoveryResult>,
            ])
        };
        let runtime = || aos_ex(input, textout);
        run_all_strategies(vec![
            Box::new(basic) as Box<dyn FnOnce() -> DiscoveryResult>,
            Box::new(runtime) as Box<dyn FnOnce() -> DiscoveryResult>,
        ])
    }
}

fn aos1(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_AOS1);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let match_addr = range.base + offset;
        let Some(hook_addr) = checked_add_i64(range, match_addr, AOS1_BACK) else {
            continue;
        };
        if read_u8(range, hook_addr) != Some(PUSH_ECX) {
            continue;
        }
        return DiscoveryResult::Found(vec![HookCandidate {
            address: hook_addr,
            config: HookConfig::aos12("AOS1"),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn aos2(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_AOS2);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let hook_addr = range.base + offset;
        if read_u8(range, hook_addr) != Some(PUSH_ECX) {
            continue;
        }
        return DiscoveryResult::Found(vec![HookCandidate {
            address: hook_addr,
            config: HookConfig::aos12("AOS2"),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn aos_ex(input: &dyn ScanInput, textout: Option<usize>) -> DiscoveryResult {
    let textout_slot = textout.and_then(|textout| {
        let main_ranges = input.readable_main_ranges();
        let module_base = main_module_base(main_ranges)?;
        find_import_entry(main_ranges, module_base, textout)
    });
    let ranges = input.ranges();

    let mut targets: Vec<usize> = Vec::new();
    let shared1 = BytePattern::must_parse(SIG_SHARED_1);
    let shared2 = BytePattern::must_parse(SIG_SHARED_2);
    for range in ranges.iter().filter(|r| r.executable) {
        if let Some(found) = shared1.find(&range.bytes)
            && let Some(match_addr) = range.base.checked_add(found)
            && let Some(target) = calltarget(range, match_addr)
        {
            targets.push(target);
        }
        if let Some(found) = shared2.find(&range.bytes)
            && let Some(match_addr) = range.base.checked_add(found)
            && let Some(target) = calltarget(range, match_addr)
        {
            targets.push(target);
        }
        if let Some(target) = textout_slot.and_then(|t| lastcall(range, t)) {
            targets.push(target);
        }
    }

    for target in targets {
        let Some(source) = resolve_aos_ex_source(ranges, target) else {
            continue;
        };
        return DiscoveryResult::Found(vec![HookCandidate {
            address: target,
            config: HookConfig::aos_ex(source),
        }]);
    }
    DiscoveryResult::NoMatch
}

fn calltarget(range: &ScanRange, found: usize) -> Option<usize> {
    let e8 = BytePattern::from_bytes_mask(&[0xe8], &[0xff]).ok()?;
    let call_site = reverse_find_in_range(&e8, range, found, 0x20)?;

    let rel = read_i32(range, call_site.checked_add(1)?)?;

    let base = i64::try_from(call_site).ok()?;
    let target = usize::try_from(base.checked_add(5)?.checked_add(rel as i64)?).ok()?;

    if read_u8(range, target.checked_sub(1)?) != Some(INT3) {
        return None;
    }
    Some(target)
}

fn lastcall(range: &ScanRange, textout: usize) -> Option<usize> {
    let caller = find_iat_call_or_mov_all(range, textout)
        .into_iter()
        .next()?;
    find_enclosing_aligned_function(range, caller, MAX_FUNCTION_SIZE)
}

fn resolve_aos_ex_source(ranges: &[ScanRange], target: usize) -> Option<ExtractionSource> {
    let range = ranges
        .iter()
        .find(|r| target >= r.base && target < r.base + r.bytes.len())?;

    if let Some(byte5) = read_u8(range, target.checked_add(5)?)
        && (0x48..=0x4f).contains(&byte5)
    {
        let reg = match byte5 & 0x07 {
            0 => Register::Eax,
            1 => Register::Ecx,
            2 => Register::Edx,
            3 => Register::Ebx,
            4 => Register::Esp,
            5 => Register::Ebp,
            6 => Register::Esi,
            7 => Register::Edi,
            _ => unreachable!(),
        };
        return Some(ExtractionSource::Register(reg));
    }

    if read_u16(range, target) == Some(0xec83) {
        return Some(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))));
    }

    let pat = BytePattern::must_parse(SIG_EDX);
    if find_forward_bounded(range, &pat, target, 0x20).is_some() {
        return Some(ExtractionSource::Register(Register::Edx));
    }

    Some(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))))
}

fn find_forward_bounded(
    range: &ScanRange,
    pattern: &BytePattern,
    addr: usize,
    window: usize,
) -> Option<usize> {
    let start = addr.checked_sub(range.base)?;
    let bytes = range.bytes.get(start..start + window)?;
    let offset = pattern.find(bytes)?;
    range.base.checked_add(start + offset)
}

fn checked_add_i64(range: &ScanRange, addr: usize, delta: i64) -> Option<usize> {
    let base = i64::try_from(addr).ok()?;
    let abs = base.checked_add(delta)?;
    let _ = range;
    usize::try_from(abs).ok().filter(|r| r >= &range.base)
}

fn read_u8(range: &ScanRange, addr: usize) -> Option<u8> {
    let idx = addr.checked_sub(range.base)?;
    range.bytes.get(idx).copied()
}

fn read_u16(range: &ScanRange, addr: usize) -> Option<u16> {
    let idx = addr.checked_sub(range.base)?;
    Some(u16::from_le_bytes([
        *range.bytes.get(idx)?,
        *range.bytes.get(idx + 1)?,
    ]))
}

fn read_i32(range: &ScanRange, addr: usize) -> Option<i32> {
    let idx = addr.checked_sub(range.base)?;
    Some(i32::from_le_bytes([
        *range.bytes.get(idx)?,
        *range.bytes.get(idx + 1)?,
        *range.bytes.get(idx + 2)?,
        *range.bytes.get(idx + 3)?,
    ]))
}

#[cfg(test)]
#[path = "../../tests/unit/engine/aos.rs"]
mod tests;
