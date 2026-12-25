use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use super::check::FileEvidence;
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::embed_restore::RestoreSlot;
use super::scan::iter_near_call_address;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput, ScanRange,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::{
    FilterBuffer, all_ascii_bytes, char_replacer_bytes, string_filter_between_bytes,
};
use crate::params::{HookParam, HookType};
use crate::text::TextReadOptions;

const SYS42_SIG: &str = "8B 46 04 57 52 50 E8 ?? ?? ?? ??";

const SYS43A_SIG: &str = "C7 46 10 ?? ?? ?? ?? 72 02 8B 36 8B 4C 24 14 57 C6 06 00";

const SYS43A_OFFSET: i64 = 16;

const SYS43B_SIG: &str = "8B CE E8 ?? ?? ?? ?? 8B 43 04 8D 4C 24 10 3B C8 73 64";

const SYS43OLD_SIG: &str = "E8 ?? ?? ?? ?? 83 C4 0C ?? ?? ?? ?? ?? 5B C2 04 00 CC CC";

const EVENICLE_SIG: &str = "B8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 EC 18 8B 01 56 8B F2 FF 10 50 8D 4D DC E8 ?? ?? ?? ?? 83 65 FC 00 8D 45 DC 8B 0D ?? ?? ?? ?? 56 50 8D 49 04 E8 ?? ?? ?? ?? 8D 4D DC E8 ?? ?? ?? ?? 8B 4D F4 5E 64 89 0D 00 00 00 00 C9 C3";
const EVENICLE_OFFSET: i64 = 20;

const SIG_EMBED_SYSTEM44: &str = "53 56 8B 74 24 0C 57 8B F9 83 7E 0C 00 74 1C 8B 56 08 85 D2 74 15 8D 4A 01 8D A4 24 00 00 00 00 8A 02 42 84 C0";

const SYSTEM44_ARG_SIZE: usize = 24;
const SYSTEM44_TEXT_OFFSET: usize = 8;
const SYSTEM44_SIZE_OFFSET: usize = 12;
const SYSTEM44_CAPACITY_OFFSET: usize = 16;

const SYSTEM44_ECX_SPLIT_OFFSET: usize = 0x34;
const NEAR_CALL_LEN: usize = 5;
const TEST_AL_AL: [u8; 2] = [0x84, 0xc0];

const ROLE_SCENARIO: usize = 1;
const ROLE_NAME: usize = 2;
const ROLE_OTHER: usize = 3;

const OTHER_TEXT_IIE: &[u8] = &[0x82, 0xa2, 0x82, 0xa2, 0x82, 0xa6];
const OTHER_TEXT_HAI: &[u8] = &[0x82, 0xcd, 0x82, 0xa2];

static SYSTEM44_SEEN_HASHES: LazyLock<Mutex<HashSet<u64>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

fn system44_seen_contains(hash: u64) -> bool {
    SYSTEM44_SEEN_HASHES
        .lock()
        .map(|set| set.contains(&hash))
        .unwrap_or(false)
}

fn system44_seen_insert(hash: u64) {
    if let Ok(mut set) = SYSTEM44_SEEN_HASHES.lock() {
        set.insert(hash);
    }
}

static SYSTEM44_RESTORE: RestoreSlot = RestoreSlot::new();

#[cfg(target_arch = "x86")]
fn reg_ecx(context: &HookContext) -> usize {
    context.ecx
}

#[cfg(not(target_arch = "x86"))]
fn reg_ecx(_context: &HookContext) -> usize {
    0
}

fn is_other_text(text: &[u8]) -> bool {
    text == OTHER_TEXT_IIE || text == OTHER_TEXT_HAI
}

fn is_ignored_split(split: usize) -> bool {
    split > 0xff || (split != 0 && split < 0xf)
}

fn system44_arg_address(context: &HookContext) -> Option<usize> {
    let address = unsafe { context.read_stack_slot(0) }?;
    if address == 0 { None } else { Some(address) }
}

struct System44Arg {
    text: Vec<u8>,
    size: i32,
    capacity: i32,
}

impl System44Arg {
    fn is_valid(&self) -> bool {
        self.size <= self.capacity
            && self.size >= 4
            && self.text.len() as i32 + 1 == self.size
            && self.text.first().is_some_and(|&b| b > 127)
            && self
                .text
                .get((self.size - 3) as usize)
                .is_some_and(|&b| b > 127)
            && !self.text.windows(2).any(|w| w == [0x81, 0x5e])
    }
}

fn read_system44_arg(arg_address: usize) -> Option<System44Arg> {
    let size =
        crate::engine::safe_read::u32(arg_address.checked_add(SYSTEM44_SIZE_OFFSET)?)? as i32;
    let capacity =
        crate::engine::safe_read::u32(arg_address.checked_add(SYSTEM44_CAPACITY_OFFSET)?)? as i32;
    let text_address =
        crate::engine::safe_read::u32(arg_address.checked_add(SYSTEM44_TEXT_OFFSET)?)? as usize;
    if text_address == 0 {
        return None;
    }
    let text = crate::engine::safe_read::c_string(text_address, 4096);
    Some(System44Arg {
        text,
        size,
        capacity,
    })
}

pub fn embed_system44_hook_before(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    split: &mut Option<usize>,
) {
    let Some(arg_address) = system44_arg_address(context) else {
        return;
    };
    let ecx = reg_ecx(context);
    let Some(split_raw) = ecx
        .checked_add(SYSTEM44_ECX_SPLIT_OFFSET)
        .and_then(crate::engine::safe_read::u32)
    else {
        return;
    };
    let split_value = split_raw as usize;
    if is_ignored_split(split_value) {
        return;
    }
    let Some(arg) = read_system44_arg(arg_address) else {
        return;
    };
    if !arg.is_valid() {
        return;
    }
    let hash = crate::embed::djb2_n2(&arg.text, crate::embed::DJB2_HASH0);
    if system44_seen_contains(hash) {
        return;
    }
    if arg.size < 0xf && split_value > 0 && !is_other_text(&arg.text) {
        return;
    }
    let mut role = ROLE_OTHER;
    if !is_other_text(&arg.text) {
        if split_value == 0 && arg.size <= 0x10 {
            role = ROLE_NAME;
        } else if ((2..=0x14).contains(&split_value) && split_value != 3 && split_value != 0xb)
            || split_value == 0x22
        {
            role = ROLE_SCENARIO;
        }
    }
    *split = Some(role);
    buffer.assign_bytes(&arg.text);
}

pub fn embed_system44_hook_after(
    _context: &HookContext,
    _hp: &HookParam,
    _buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    SYSTEM44_RESTORE.restore();
}

pub(crate) fn embed_system44_embed_callback(
    _config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let arg_address = system44_arg_address(context)?;
    if !SYSTEM44_RESTORE.save(arg_address, SYSTEM44_ARG_SIZE) {
        return None;
    }
    let text = translated
        .iter()
        .position(|&byte| byte == 0)
        .map_or(translated, |end| &translated[..end]);
    let mut buffer = text.to_vec();
    buffer.push(0);
    let size = buffer.len() as i32;

    system44_seen_insert(crate::embed::djb2_n2(text, crate::embed::DJB2_HASH0));

    Some(EmbedWrite {
        ops: vec![
            EmbedOp::PointerToMemory {
                slot_address: arg_address.checked_add(SYSTEM44_TEXT_OFFSET)?,
                buffer,
            },
            EmbedOp::InPlace {
                address: arg_address.checked_add(SYSTEM44_SIZE_OFFSET)?,
                bytes: size.to_le_bytes().to_vec(),
            },
            EmbedOp::InPlace {
                address: arg_address.checked_add(SYSTEM44_CAPACITY_OFFSET)?,
                bytes: size.to_le_bytes().to_vec(),
            },
        ],
    })
}

pub fn system42_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if buffer.len() == 1 {
        buffer.clear();
        return;
    }
    if all_ascii_bytes(buffer.as_bytes()) {
        char_replacer_bytes(buffer, b'`', b' ');
        char_replacer_bytes(buffer, 0x7d, b'-');
    }
}

pub fn system43a_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    char_replacer_bytes(buffer, b'\n', b' ');
    if buffer.as_bytes().windows(2).any(|w| w == b"${") {
        string_filter_between_bytes(buffer, b"${", b"}");
    }
}

impl HookConfig {
    pub fn system42() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System42",
            hook_type: HookType::NO_CONTEXT | HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: Some(system42_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn system43new() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System43new",
            hook_type: HookType::NO_CONTEXT | HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: Some(system43a_filter),
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn system43b() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System43b",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Edx),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(12))),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn system43() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "System43",
            hook_type: HookType::NO_CONTEXT
                | HookType::USING_STRING
                | HookType::EMBED_ABLE
                | HookType::EMBED_AFTER_NEW
                | HookType::EMBED_DYNA_SJIS,
            extraction: ExtractionSpec {
                source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: Some(SplitSpec {
                source: ExtractionSource::Register(Register::Esp),
                indirect: None,
            }),
            filter: None,
            text_fun: None,
            line_separator: &[],
        }
    }

    pub fn evenicle() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "Evenicle",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Eax),
                encoding: SourceEncoding::Ansi { codepage: 0 },
                read: TextReadOptions::null_terminated(4096),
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

    fn embed_system44_extraction() -> ExtractionSpec {
        ExtractionSpec::new(
            ExtractionSource::BaseOffset(0),
            SourceEncoding::Ansi { codepage: 0 },
            Indirection::Direct,
        )
    }

    pub fn embed_system44_before() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "EmbedSysmtem44",
            hook_type: HookType::EMBED_ABLE
                | HookType::EMBED_DYNA_SJIS
                | HookType::NO_CONTEXT
                | HookType::USING_STRING,
            extraction: Self::embed_system44_extraction(),
            split: None,
            filter: None,
            text_fun: Some(embed_system44_hook_before),
            line_separator: &[],
        }
    }

    pub fn embed_system44_after() -> Self {
        Self {
            name: "EmbedSysmtem44",
            text_fun: Some(embed_system44_hook_after),
            ..Self::embed_system44_before()
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct System4xAdapter;

impl System4xAdapter {
    pub const fn name(self) -> &'static str {
        "System4x"
    }

    pub fn detect(self, input: &dyn DetectionInput) -> DetectionResult {
        super::require_arch!(input, Architecture::X86, DetectionResult);
        if FileEvidence::parse("AliceStart.ini").matches_any(input) {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }

    pub fn discover(self, input: &dyn ScanInput) -> DiscoveryResult {
        super::require_arch!(input, Architecture::X86, DiscoveryResult);
        let a = self.discover_42(input);
        if let DiscoveryResult::Found(_) = a {
            return a;
        }
        let s44 = self.discover_system44(input);
        let s43 = self.discover_43(input);
        let mut candidates = Vec::new();
        if let DiscoveryResult::Found(c) = s44 {
            candidates.extend(c);
        }
        if let DiscoveryResult::Found(c) = s43 {
            candidates.extend(c);
        }
        if !candidates.is_empty() {
            return DiscoveryResult::Found(candidates);
        }
        self.discover_evenicle(input)
    }

    pub fn discover_42(self, input: &dyn ScanInput) -> DiscoveryResult {
        first_match(input, SYS42_SIG, 0, HookConfig::system42())
    }

    pub fn discover_system44(self, input: &dyn ScanInput) -> DiscoveryResult {
        strategy_embed_system44(input)
    }

    pub fn discover_43(self, input: &dyn ScanInput) -> DiscoveryResult {
        let a = first_match(input, SYS43A_SIG, SYS43A_OFFSET, HookConfig::system43new());
        if let DiscoveryResult::Found(_) = a {
            return a;
        }
        let b = first_match(input, SYS43B_SIG, 0, HookConfig::system43b());
        if let DiscoveryResult::Found(_) = b {
            return b;
        }
        first_match(input, SYS43OLD_SIG, 0, HookConfig::system43())
    }

    pub fn discover_evenicle(self, input: &dyn ScanInput) -> DiscoveryResult {
        first_match(input, EVENICLE_SIG, EVENICLE_OFFSET, HookConfig::evenicle())
    }
}

super::impl_engine_adapter!(System4xAdapter);

fn first_match(
    input: &dyn ScanInput,
    sig: &str,
    offset: i64,
    config: HookConfig,
) -> DiscoveryResult {
    let pat = BytePattern::must_parse(sig);
    for range in input.ranges().iter().filter(|r| r.executable) {
        if let Some(match_offset) = pat.find(&range.bytes) {
            let Some(mut address) = range.base.checked_add(match_offset) else {
                continue;
            };
            if offset < 0 {
                let Some(dec) = address.checked_sub(offset.unsigned_abs() as usize) else {
                    continue;
                };
                address = dec;
            } else {
                address = address.saturating_add(offset as usize);
            }
            return DiscoveryResult::Found(vec![HookCandidate { address, config }]);
        }
    }
    DiscoveryResult::NoMatch
}

fn system44_call_result_is_tested(range: &ScanRange, addr: usize) -> bool {
    let Some(retaddr) = addr.checked_add(NEAR_CALL_LEN) else {
        return false;
    };
    let Some(idx) = retaddr.checked_sub(range.base) else {
        return false;
    };
    let Some(end) = idx.checked_add(2) else {
        return false;
    };
    range.bytes.get(idx..end) == Some(&TEST_AL_AL[..])
}

fn embed_system44_candidates(range: &ScanRange, func_addr: usize) -> (Vec<HookCandidate>, usize) {
    let mut candidates = Vec::new();
    let mut tested_call_count = 0usize;
    iter_near_call_address(range, Architecture::X86, func_addr, 0, 0, |addr| {
        if system44_call_result_is_tested(range, addr) {
            tested_call_count += 1;
        }
        if let Some(after_addr) = addr.checked_add(NEAR_CALL_LEN) {
            candidates.push(HookCandidate {
                address: addr,
                config: HookConfig::embed_system44_before(),
            });
            candidates.push(HookCandidate {
                address: after_addr,
                config: HookConfig::embed_system44_after(),
            });
        }
        true
    });
    (candidates, tested_call_count)
}

fn strategy_embed_system44(input: &dyn ScanInput) -> DiscoveryResult {
    let pat = BytePattern::must_parse(SIG_EMBED_SYSTEM44);
    for range in input.ranges().iter().filter(|r| r.executable) {
        let Some(offset) = pat.find(&range.bytes) else {
            continue;
        };
        let Some(func_addr) = range.base.checked_add(offset) else {
            continue;
        };
        let (candidates, tested_call_count) = embed_system44_candidates(range, func_addr);
        if tested_call_count == 0 {
            return DiscoveryResult::NoMatch;
        }
        return DiscoveryResult::from_candidates(candidates);
    }
    DiscoveryResult::NoMatch
}

#[cfg(test)]
#[path = "../../tests/unit/engine/system4x.rs"]
mod tests;
