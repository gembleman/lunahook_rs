use super::check::{CheckBy, check};
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, SourceEncoding,
    StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ScanInput,
};
use crate::context::HookContext;
use crate::discovery::BytePattern;
use crate::filters::FilterBuffer;
use crate::params::{HookParam, HookType};
use std::sync::Mutex;

const GATE_FILES: &[&str] = &[
    "setup", "voice", "se", "scenario", "cg", "cg.dat", "bgm", "system",
];

const SIG: &str = concat!(
    "83 EC ?? A1 ?? ?? ?? ?? 53 89 ?? ?? ?? 55 33 C0 56 57 8B E9 ",
    "89 ?? ?? ?? 8B ?? ?? ?? 8B ?? ?? ?? F7 D8 1B C0 89 ?? ?? ?? 24 FC ",
    "C7 ?? ?? ?? 20 00 00 00 83 C0 08"
);

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn read_u8(ptr: usize) -> Option<u8> {
    crate::engine::safe_read::u8(ptr)
}

fn read_u32(ptr: usize) -> Option<u32> {
    crate::engine::safe_read::u32(ptr)
}

fn read_c_string_via(read_byte: &mut dyn FnMut(usize) -> Option<u8>, ptr: usize) -> Vec<u8> {
    let mut out = Vec::new();
    if ptr == 0 {
        return out;
    }
    for i in 0..16 * 1024 {
        match read_byte(ptr + i) {
            Some(0) | None => break,
            Some(byte) => out.push(byte),
        }
    }
    out
}

fn walk_buckets(
    mut read_u32: impl FnMut(usize) -> Option<u32>,
    mut read_u8: impl FnMut(usize) -> Option<u8>,
    a4: usize,
) -> Vec<u8> {
    let mut ss: Vec<u8> = Vec::new();

    let mut bucket = a4.wrapping_add(4);
    for _ in 0..32 {
        if let Some(node0) = read_u32(bucket).filter(|node| *node != 0) {
            let mut node = node0 as usize;
            loop {
                let next = read_u32(node).unwrap_or(0);

                if let Some(main) = read_u32(node.wrapping_add(8)).filter(|p| *p != 0) {
                    ss.extend_from_slice(&read_c_string_via(&mut read_u8, main as usize));
                }

                if let Some(sec) = read_u32(node.wrapping_add(12)).filter(|p| *p != 0) {
                    match read_u8((sec as usize).wrapping_sub(2)) {
                        Some(byte) if byte != 0 => {
                            ss.extend_from_slice(&read_c_string_via(&mut read_u8, sec as usize));
                        }
                        _ => {}
                    }
                }

                if next == 0 {
                    break;
                }
                node = next as usize;
            }
        }

        bucket = bucket.wrapping_add(7 * 4);
    }
    ss
}

pub fn ribbonmagic_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let Some(a4) = (unsafe { context.read_stack_slot(3) }) else {
        return;
    };
    let a4 = a4 as u32 as usize;
    let ss = walk_buckets(read_u32, read_u8, a4);
    buffer.assign_bytes(&ss);
}

pub fn ribbonmagic_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    static LAST: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    let mut last = LAST.lock().expect("ribbonmagic last lock poisoned");
    let s = buffer.as_bytes().to_vec();
    if s.starts_with(last.as_slice()) {
        buffer.assign_bytes(&s[last.len()..]);
    }
    *last = s;
}

impl HookConfig {
    pub fn ribbonmagic() -> Self {
        Self {
            architecture: Architecture::X86,
            name: "clep",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec::new(
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(0))),
                SourceEncoding::Ansi { codepage: 0 },
                Indirection::Direct,
            ),
            split: None,
            filter: Some(ribbonmagic_filter),
            text_fun: Some(ribbonmagic_text_fun),
            line_separator: &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RibbonMagicAdapter;

impl RibbonMagicAdapter {
    pub const fn name(self) -> &'static str {
        "RibbonMagic"
    }

    pub const fn is_engine_certain(self) -> bool {
        false
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::FileAll(GATE_FILES)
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
        for range in input.ranges().iter().filter(|r| r.executable) {
            if let Some(addr) = pat
                .find(&range.bytes)
                .and_then(|offset| range.base.checked_add(offset))
            {
                return DiscoveryResult::Found(vec![HookCandidate {
                    address: addr,
                    config: HookConfig::ribbonmagic(),
                }]);
            }
        }
        DiscoveryResult::NoMatch
    }
}

impl super::EngineAdapter for RibbonMagicAdapter {
    type Candidate = HookCandidate;

    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult {
        (*self).discover(input)
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/ribbonmagic.rs"]
mod tests;
