use std::sync::Mutex;

use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use crate::protocol::TEXT_BUFFER_SIZE;
use crate::stringutils::{start_with_bytes, str_replace_bytes};
use crate::text::TextReadOptions;

const FILE: &str = "arc.dat";

const STRING_FILE_INFO: &str = "ADVSYS3";

const SIG: &str = concat!(
    "64 A1 00 00 00 00 55 8B EC 6A FF 68 ?? ?? ?? ?? 50 64 89 25 00 00 00 00 ",
    "81 EC C8 04 00 00 83 79 20 00"
);

const FIXED_ADDRESS: usize = 0x419370;

const GRID_DATA: usize = 0x84;
const GRID_BYTES: usize = 0x88;
const GRID_NDIMS: usize = 0x8c;
const GRID_DIMS: usize = 0x90;
const CELL: usize = 12;
const VISIBLE_CELL_STATE: u32 = 1;

const STABLE_MS: u32 = 400;

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn reg_ecx(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86")]
    let ecx = context.ecx;
    #[cfg(target_arch = "x86_64")]
    let ecx = (context.rcx as u32) as usize;
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    let ecx = 0usize;
    ecx
}

pub fn grid_text(cells: &[u8], rows: usize, cols: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut row = 0;
    while row < rows && out.len() < TEXT_BUFFER_SIZE {
        let mut line: Vec<u8> = Vec::new();
        for col in 0..cols {
            let at = (col * rows + row) * CELL;
            let Some(cell) = cells.get(at..at + CELL) else {
                continue;
            };
            if u32::from_le_bytes([cell[0], cell[1], cell[2], cell[3]]) != VISIBLE_CELL_STATE {
                continue;
            }
            line.extend(cell[4..7].iter().copied().take_while(|&b| b != 0));
        }
        if !line.is_empty() {
            if !out.is_empty() {
                out.push(b'\n');
            }
            out.extend_from_slice(&line);
        }
        row += 1;
    }
    out
}

fn read_grid(layer: usize) -> Option<Vec<u8>> {
    use super::safe_read;
    if layer < 0x10000 {
        return None;
    }
    let cells = safe_read::u32(layer.checked_add(GRID_DATA)?)? as usize;
    let bytes = safe_read::u32(layer.checked_add(GRID_BYTES)?)?;
    let ndims = safe_read::u32(layer.checked_add(GRID_NDIMS)?)?;
    let dims = safe_read::u32(layer.checked_add(GRID_DIMS)?)? as usize;
    if cells < 0x10000 || dims < 0x10000 || ndims != 2 {
        return None;
    }
    let rows = safe_read::u32(dims)?;
    let cols = safe_read::u32(dims.checked_add(4)?)?;
    if rows == 0 || rows > 0x200 || cols == 0 || cols > 0x800 {
        return None;
    }
    if bytes != rows.wrapping_mul(cols).wrapping_mul(CELL as u32) {
        return None;
    }
    let data = safe_read::bytes(cells, bytes as usize)?;
    let out = grid_text(&data, rows as usize, cols as usize);
    (!out.is_empty()).then_some(out)
}

#[derive(Debug, Default)]
pub struct StableState {
    current: Vec<u8>,
    sent: Vec<u8>,
    changed: u32,
}

impl StableState {
    pub const fn new() -> Self {
        Self {
            current: Vec::new(),
            sent: Vec::new(),
            changed: 0,
        }
    }

    pub fn step(&mut self, text: Vec<u8>, now: u32) -> Option<Vec<u8>> {
        if text != self.current {
            self.current = text;
            self.changed = now;
            return None;
        }
        if now.wrapping_sub(self.changed) < STABLE_MS {
            return None;
        }
        if self.current.is_empty() || self.current == self.sent {
            return None;
        }
        self.sent = self.current.clone();
        Some(self.current.clone())
    }
}

static STABLE: Mutex<StableState> = Mutex::new(StableState::new());

pub fn advsys3_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(text) = read_grid(reg_ecx(context)) else {
        return;
    };
    let now = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount() };
    let emitted = STABLE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .step(text, now);
    if let Some(sentence) = emitted {
        buffer.assign_vec(sentence);
    }
}

static FILTER_LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());

pub fn advsys3_filter_with(last: &mut Vec<u8>, buffer: &mut FilterBuffer) {
    let s = buffer.as_bytes().to_vec();
    if start_with_bytes(&s, last) {
        buffer.assign_vec(str_replace_bytes(&s[last.len()..], b"\n", b""));
    }
    *last = s;
}

pub fn advsys3_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    advsys3_filter_with(
        &mut FILTER_LAST.lock().unwrap_or_else(|e| e.into_inner()),
        buffer,
    );
}

impl HookConfig {
    pub fn advsys3() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "AdvSys3Text",
            hook_type: HookType::USING_STRING | HookType::NO_CONTEXT | HookType::FULL_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Ecx),
                encoding: SourceEncoding::Ansi { codepage: 932 },
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: Some(advsys3_filter),
            text_fun: Some(advsys3_text_fun),
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdvSys3Adapter;

impl AdvSys3Adapter {
    pub const fn name(self) -> &'static str {
        "AdvSys3"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::Custom(|input| {
            check(&CheckBy::File(FILE), input)
                && check(&CheckBy::StringFileInfo(STRING_FILE_INFO), input)
        })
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
        let pat = BytePattern::must_parse(SIG);
        let found = input
            .ranges()
            .iter()
            .find_map(|range| range.base.checked_add(pat.find(&range.bytes)?));
        let address = found.or_else(|| {
            input
                .readable_main_ranges()
                .iter()
                .any(|r| r.base <= FIXED_ADDRESS && FIXED_ADDRESS - r.base < r.bytes.len())
                .then_some(FIXED_ADDRESS)
        });
        match address {
            Some(address) => DiscoveryResult::Found(vec![HookCandidate {
                address,
                config: HookConfig::advsys3(),
            }]),
            None => DiscoveryResult::NoMatch,
        }
    }
}

super::impl_engine_adapter!(AdvSys3Adapter, certain);

#[cfg(test)]
#[path = "../../tests/unit/engine/advsys3.rs"]
mod tests;
