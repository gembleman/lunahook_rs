use crate::host::nul_terminated_u16;
use crate::params::{JitType, RawHookParam};
use crate::protocol::SearchParam;
use std::cell::UnsafeCell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_STRING_SIZE: usize = 500;

const MIN_CAPTURE: usize = 12;

const CACHE_SIZE_HINT: usize = 749_993;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DefaultScan {
    pub min_address: usize,
    pub max_address: usize,

    pub pattern: [u8; crate::protocol::PATTERN_SIZE],
    pub length: i32,
    pub offset: i32,

    pub search_time_ms: u32,

    pub max_records: usize,

    pub padding: i64,
}

impl DefaultScan {
    pub fn x64() -> Self {
        let mut pattern = [0u8; crate::protocol::PATTERN_SIZE];
        pattern[..4].copy_from_slice(&[0xcc, 0xcc, 0x48, 0x89]);
        Self {
            min_address: 0,
            max_address: usize::MAX,
            pattern,
            length: 4,
            offset: 2,
            search_time_ms: 30_000,
            max_records: 100_000,
            padding: 0,
        }
    }

    pub fn x86() -> Self {
        let mut pattern = [0u8; crate::protocol::PATTERN_SIZE];
        pattern[..4].copy_from_slice(&[0x55, 0x8b, 0xec, 0x89]);
        Self {
            min_address: 0,
            max_address: usize::MAX,
            pattern,
            length: 3,
            offset: 0,
            search_time_ms: 30_000,
            max_records: 100_000,
            padding: 0,
        }
    }

    pub fn for_current_arch() -> Self {
        if cfg!(target_arch = "x86_64") {
            Self::x64()
        } else {
            Self::x86()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchRuntime {
    pub plan: SearchPlan,
    pub search_time_ms: u32,
    pub max_records: usize,
    pub padding: i64,
    pub codepage: u32,
}

pub fn resolve_runtime(
    sp: &SearchParam,
    defaults: &DefaultScan,
    module_span: Option<(usize, usize)>,
) -> SearchRuntime {
    let use_default = sp.length == 0;
    SearchRuntime {
        plan: plan_search(sp, defaults, module_span),
        search_time_ms: if use_default {
            defaults.search_time_ms
        } else {
            sp.search_time_ms.max(0) as u32
        },
        max_records: if use_default {
            defaults.max_records
        } else {
            sp.max_records.max(0) as usize
        },
        padding: if use_default {
            defaults.padding
        } else {
            sp.padding as i64
        },
        codepage: sp.codepage as u32,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchPlan {
    pub min_address: usize,
    pub max_address: usize,
    pub pattern: [u8; crate::protocol::PATTERN_SIZE],
    pub length: usize,

    pub offset: usize,
    pub boundary_span: Option<(usize, usize)>,
}

impl SearchPlan {
    pub fn signed_offset(&self) -> isize {
        self.offset as isize
    }
}

pub fn plan_search(
    sp: &SearchParam,
    defaults: &DefaultScan,
    module_span: Option<(usize, usize)>,
) -> SearchPlan {
    let (mut min_addr, mut max_addr, pattern, length, offset) = if sp.length == 0 {
        (
            defaults.min_address,
            defaults.max_address,
            defaults.pattern,
            defaults.length as usize,
            defaults.offset as usize,
        )
    } else {
        (
            sp.min_address as usize,
            sp.max_address as usize,
            sp.pattern,
            sp.length as usize,
            sp.offset as usize,
        )
    };
    let mut boundary_span = None;
    if let Some((module_min, module_max)) = module_span {
        boundary_span = Some((module_min, module_max));
        match sp.address_method {
            0 => {
                min_addr = module_min.max(min_addr.min(module_max));
                max_addr = module_max.min(max_addr.max(module_min));
            }

            1 => {
                let span = module_max - module_min;
                min_addr = module_min + (sp.min_address as usize).min(span);
                max_addr = module_min + (sp.max_address as usize).min(span);
            }
            _ => {}
        }
    }
    SearchPlan {
        min_address: min_addr,
        max_address: max_addr,
        pattern,
        length,
        offset,
        boundary_span,
    }
}

pub fn scan_with_pattern(slice: &[u8], base: usize, pattern: &[u8], offset: isize) -> Vec<usize> {
    const XX: u8 = 0x11;
    let mut out = Vec::new();
    if pattern.is_empty() {
        return out;
    }
    let anchor = pattern.iter().position(|&byte| byte != XX);
    let mut start = 0usize;
    loop {
        let index = match anchor {
            Some(a) => {
                if start + a >= slice.len() {
                    break;
                }
                match memchr::memchr(pattern[a], &slice[start + a..]) {
                    Some(skip) => start + skip,
                    None => break,
                }
            }
            None => start,
        };
        if index + pattern.len() > slice.len() {
            break;
        }

        if slice[index..index + pattern.len()]
            .iter()
            .zip(pattern)
            .all(|(byte, want)| *byte == *want || *want == XX)
        {
            out.push(base.wrapping_add(index).wrapping_add_signed(offset));
        }
        start = index + 1;
    }
    out
}

pub fn user_pattern_mask(pattern: &[u8]) -> Vec<u8> {
    pattern
        .iter()
        .map(|&byte| if byte == 0x11 { 0 } else { 0xff })
        .collect()
}

pub fn is_prologue_boundary(word: u32) -> bool {
    if matches!(word, 0xcccc_cccc | 0x9090_9090 | 0xcccc_ccc3 | 0x9090_90c3) {
        return true;
    }
    let tail = word & 0xff00_00ff;
    if tail == 0xcc00_00c2 || tail == 0x9000_00c2 {
        return true;
    }
    let wide = word >> 8;
    wide == 0x00cc_ccc3 || wide == 0x0090_90c3
}

pub fn pe_exports(image: &[u8], base: usize) -> Vec<usize> {
    let Ok(view) = pelite::PeView::from_bytes(image) else {
        return Vec::new();
    };
    let Ok(exports) = view.exports() else {
        return Vec::new();
    };
    let (Ok(functions), Ok(name_indices)) = (exports.functions(), exports.name_indices()) else {
        return Vec::new();
    };
    name_indices
        .iter()
        .filter_map(|&index| functions.get(index as usize))
        .map(|&rva| base.wrapping_add(rva as usize))
        .collect()
}

#[derive(Debug)]
pub struct CaptureState {
    signatures: Box<[AtomicU64]>,
    sums: Box<[AtomicU32]>,
    pages: Box<[AtomicUsize]>,
}

impl CaptureState {
    pub fn new() -> Self {
        Self {
            signatures: (0..CACHE_SIZE_HINT).map(|_| AtomicU64::new(0)).collect(),
            sums: (0..CACHE_SIZE_HINT).map(|_| AtomicU32::new(0)).collect(),
            pages: (0..CACHE_SIZE_HINT).map(|_| AtomicUsize::new(0)).collect(),
        }
    }

    pub fn page_is_readable(&self, address: usize, check: impl FnOnce() -> bool) -> bool {
        let page = address >> 12;
        let entry = &self.pages[page % CACHE_SIZE_HINT];
        let cached = entry.load(Ordering::Relaxed);
        if cached == page {
            return false;
        }
        if cached == usize::MAX {
            return true;
        }
        let readable = check();
        entry.store(if readable { usize::MAX } else { page }, Ordering::Relaxed);
        readable
    }

    pub fn reset_capture_caches(&self) {
        for entry in self.signatures.iter() {
            entry.store(0, Ordering::Relaxed);
        }
        for entry in self.sums.iter() {
            entry.store(0, Ordering::Relaxed);
        }
    }
}

impl Default for CaptureState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureKind {
    NotPlausible,

    Duplicate,

    Repetitive,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capture {
    pub index: i32,
    pub address: usize,
    text: [u8; MAX_STRING_SIZE],
    text_len: usize,
}

impl Capture {
    pub fn new(index: i32, address: usize, text: &[u8]) -> Self {
        assert!(text.len() <= MAX_STRING_SIZE - 2);
        let mut fixed = [0u8; MAX_STRING_SIZE];
        fixed[..text.len()].copy_from_slice(text);
        Self {
            index,
            address,
            text: fixed,
            text_len: text.len(),
        }
    }

    pub fn text(&self) -> &[u8] {
        &self.text[..self.text_len]
    }
}

pub fn analyze_slot(
    slot: &[u8],
    index: i32,
    address: usize,
    state: &CaptureState,
) -> Result<Capture, CaptureKind> {
    let units = slot.as_chunks::<2>().0;
    let mut readable = 0usize;
    let mut sum = 0u64;
    for pair in units {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        readable += 2;
        sum = sum.wrapping_add(u64::from(unit));
    }

    if readable <= MIN_CAPTURE || readable >= MAX_STRING_SIZE - 1 {
        return Err(CaptureKind::NotPlausible);
    }

    let caption_high = (i64::from(slot[2] as i8) + i64::from(slot[3] as i8)) as u64;
    let signature = ((index as i64 as u64) << 56) | (caption_high << 48) | (address as u64);
    let signature_bucket = &state.signatures[signature as usize % CACHE_SIZE_HINT];
    if signature_bucket.load(Ordering::Relaxed) == signature {
        return Err(CaptureKind::Duplicate);
    }
    signature_bucket.store(signature, Ordering::Relaxed);

    let count = state.sums[sum as usize % CACHE_SIZE_HINT].fetch_add(1, Ordering::SeqCst) + 1;
    if count > 25 {
        return Err(CaptureKind::Repetitive);
    }
    Ok(Capture::new(index, address, &slot[..readable]))
}

pub fn pc_capture_param(capture: &Capture) -> RawHookParam {
    let mut hp = RawHookParam::new(capture.address as u64);
    hp.hook_type =
        (crate::params::HookType::CODEC_UTF16 | crate::params::HookType::USING_STRING).bits();
    hp.offset = capture.index * std::mem::size_of::<usize>() as i64 as i32;
    hp
}

#[cfg(target_arch = "x86_64")]
pub const REGISTERS: i32 = 16;
#[cfg(target_arch = "x86")]
pub const REGISTERS: i32 = 8;
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
pub const REGISTERS: i32 = 16;

pub const SEND_SLOT_MAX: i32 = 10;

pub const CSHARP_SLOTS: i32 = 10;

pub const JIT_SLOTS: i32 = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookRecord {
    pub address: usize,
    pub em_addr: u32,
    pub jittype: JitType,
    pub padding: i64,
    pub offset: i32,
    pub csstring: bool,
    text: [u8; MAX_STRING_SIZE],
    text_len: usize,
}

impl Default for HookRecord {
    fn default() -> Self {
        Self {
            address: 0,
            em_addr: 0,
            jittype: JitType::PC,
            padding: 0,
            offset: 0,
            csstring: false,
            text: [0; MAX_STRING_SIZE],
            text_len: 0,
        }
    }
}

impl HookRecord {
    pub fn text(&self) -> &[u8] {
        &self.text[..self.text_len]
    }
}

pub struct RecordStore {
    records: Box<[UnsafeCell<HookRecord>]>,
    available: AtomicI64,
}

unsafe impl Sync for RecordStore {}

impl RecordStore {
    pub fn try_new(max_records: usize) -> Result<Self, std::collections::TryReserveError> {
        let mut records = Vec::new();
        records.try_reserve_exact(max_records)?;
        records.resize_with(max_records, || UnsafeCell::new(HookRecord::default()));
        Ok(Self {
            records: records.into_boxed_slice(),
            available: AtomicI64::new(max_records as i64),
        })
    }

    pub fn new(max_records: usize) -> Self {
        Self::try_new(max_records).expect("record store allocation failed")
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn available(&self) -> i64 {
        self.available.load(Ordering::Relaxed)
    }

    pub fn claim(&self) -> usize {
        let after = self.available.fetch_sub(1, Ordering::SeqCst) - 1;
        self.records.len().wrapping_sub(after as usize)
    }

    pub fn write(&self, index: usize, record: HookRecord) {
        assert!(
            index < self.records.len(),
            "record slot {index} out of range"
        );

        unsafe { self.records[index].get().write(record) };
    }

    pub fn get(&self, index: usize) -> &HookRecord {
        unsafe { &*self.records[index].get() }
    }

    pub fn as_slice(&self) -> &[HookRecord] {
        unsafe {
            std::slice::from_raw_parts(
                self.records.as_ptr().cast::<HookRecord>(),
                self.records.len(),
            )
        }
    }

    pub fn contains(&self, ptr: usize) -> bool {
        let start = self.records.as_ptr() as usize;
        let end = start.wrapping_add(
            self.records
                .len()
                .wrapping_mul(std::mem::size_of::<HookRecord>()),
        );
        ptr > start && ptr < end
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordFill {
    Stored(usize),

    OutOfRecords,

    Late,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordTarget {
    CsString { jittype: JitType },

    Pc,

    Jit { jittype: JitType, em_addr: u32 },
}

pub fn fill_record(
    store: &RecordStore,
    capture: Capture,
    padding: i64,
    target: RecordTarget,
) -> RecordFill {
    let index = store.claim();
    if index < store.len() {
        let record = match target {
            RecordTarget::CsString { jittype } => HookRecord {
                address: capture.address,
                em_addr: 0,
                jittype,
                padding,
                offset: capture.index,
                csstring: true,
                text: capture.text,
                text_len: capture.text_len,
            },
            RecordTarget::Pc => HookRecord {
                address: capture.address,
                em_addr: 0,
                jittype: JitType::PC,
                padding,
                offset: capture
                    .index
                    .wrapping_mul(std::mem::size_of::<usize>() as i32),
                csstring: false,
                text: capture.text,
                text_len: capture.text_len,
            },
            RecordTarget::Jit { jittype, em_addr } => HookRecord {
                address: 0,
                em_addr,
                jittype,
                padding,
                offset: capture.index,
                csstring: false,
                text: capture.text,
                text_len: capture.text_len,
            },
        };
        store.write(index, record);
        RecordFill::Stored(index)
    } else if index == store.len() {
        RecordFill::OutOfRecords
    } else {
        RecordFill::Late
    }
}

pub type UnityRemap = HashMap<usize, Vec<u8>>;

pub fn report_records(
    store: &RecordStore,
    codepage: u32,
    remap_unity: &UnityRemap,
) -> Vec<(RawHookParam, Vec<u8>)> {
    let mut out = Vec::new();
    for record in store.as_slice() {
        let mut hp = RawHookParam {
            codepage,
            jittype: record.jittype,
            padding: record.padding as u64,
            offset: record.offset,
            ..RawHookParam::default()
        };
        if record.csstring {
            if record.address == 0 {
                continue;
            }
            hp.hook_type = (crate::params::HookType::CODEC_UTF16
                | crate::params::HookType::USING_STRING
                | crate::params::HookType::CSHARP_STRING)
                .bits();
            hp.address = record.address as u64;
            if record.jittype == JitType::UNITY {
                let name = remap_unity
                    .get(&record.address)
                    .map_or(&[][..], |v| v.as_slice());
                hp.function.fill(0);
                let take = name.len().min(crate::protocol::MAX_MODULE_SIZE - 1);
                hp.function[..take].copy_from_slice(&name[..take]);
            }
        } else if record.jittype == JitType::PC {
            if record.address == 0 {
                continue;
            }
            hp.hook_type = (crate::params::HookType::CODEC_UTF16
                | crate::params::HookType::USING_STRING)
                .bits();
            hp.address = record.address as u64;
        } else {
            if record.em_addr == 0 {
                continue;
            }
            hp.emu_addr = record.em_addr;
            hp.hook_type = (crate::params::HookType::CODEC_UTF16
                | crate::params::HookType::USING_STRING
                | crate::params::HookType::BREAK_POINT
                | crate::params::HookType::NO_CONTEXT)
                .bits();
        }
        let mut text = Vec::with_capacity(record.text_len + 2);
        text.extend_from_slice(record.text());
        text.extend_from_slice(&[0, 0]);
        out.push((hp, text));
    }
    out
}

pub fn report_pc_records(store: &RecordStore, codepage: u32) -> Vec<(RawHookParam, Vec<u8>)> {
    report_records(store, codepage, &HashMap::new())
}

pub fn send_csharp_string(
    solve: impl Fn(i32) -> Option<Vec<u8>>,
    mut at_slot: impl FnMut(i32, &[u8]),
) {
    for i in 0..CSHARP_SLOTS {
        let Some(bytes) = solve(i) else {
            continue;
        };
        at_slot(i, &bytes);
    }
}

pub fn safe_send_jit_veh(
    jittype: JitType,
    args: impl Fn(i32) -> Option<Vec<u8>>,
    padding: i64,
    mut at_slot: impl FnMut(i32, &[u8], i64),
) -> bool {
    if !matches!(
        jittype,
        JitType::YUZU | JitType::VITA3K | JitType::PCSX2 | JitType::RPCS3 | JitType::PPSSPP
    ) {
        return false;
    }
    for i in 0..JIT_SLOTS {
        let Some(bytes) = args(i) else {
            continue;
        };
        at_slot(i, &bytes, 0);
        if padding != 0 {
            at_slot(i, &bytes, padding);
        }
    }
    true
}

#[derive(Debug, Default)]
pub struct JitProbeLimiter {
    last: HashMap<usize, u64>,
    safe_leave: bool,
}

impl JitProbeLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_safe_leave(&mut self, value: bool) {
        self.safe_leave = value;
    }

    pub fn safe_leave(&self) -> bool {
        self.safe_leave
    }

    pub fn probe_allowed(&mut self, address: usize, now_ms: u64) -> bool {
        if self.safe_leave {
            return false;
        }
        let last = self.last.entry(address).or_insert(0);
        if now_ms.wrapping_sub(*last) < 100 {
            return false;
        }
        *last = now_ms;
        true
    }

    pub fn tracked(&self) -> usize {
        self.last.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JitAddressEntry {
    pub jit_addr: usize,
    pub em_addr: u32,
    pub jittype: JitType,
}

#[derive(Debug, Default)]
pub struct JitAddressMap {
    jit_to_emu: HashMap<usize, (JitType, u32)>,
    emu_to_jit: HashMap<u32, (JitType, usize)>,
}

impl JitAddressMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, em_addr: u32, jit_addr: usize, jittype: JitType) {
        self.emu_to_jit.insert(em_addr, (jittype, jit_addr));
        self.jit_to_emu.insert(jit_addr, (jittype, em_addr));
    }

    pub fn clear(&mut self) {
        self.emu_to_jit.clear();
        self.jit_to_emu.clear();
    }

    pub fn lookup(&self, jit_addr: usize) -> Option<&(JitType, u32)> {
        self.jit_to_emu.get(&jit_addr)
    }

    pub fn len(&self) -> usize {
        self.jit_to_emu.len()
    }

    pub fn is_empty(&self) -> bool {
        self.jit_to_emu.is_empty()
    }

    pub fn snapshot(&self) -> Vec<JitAddressEntry> {
        let mut entries: Vec<JitAddressEntry> = self
            .jit_to_emu
            .iter()
            .map(|(&jit_addr, &(jittype, em_addr))| JitAddressEntry {
                jit_addr,
                em_addr,
                jittype,
            })
            .collect();
        entries.sort_by_key(|e| e.jit_addr);
        entries
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JitMethodSet {
    Il2Cpp(Vec<(u32, usize)>),
    Mono(Vec<(usize, String)>),
}

pub trait JitSearchBridge: Send + Sync {
    fn jit_type(&self) -> JitType;

    fn loop_all_methods(&self, show: Option<&mut dyn FnMut(&str)>) -> JitMethodSet;

    fn emu_arg(
        &self,
        context: &crate::context::CpuContext,
        em_addr: u32,
        jittype: JitType,
        slot: i32,
    ) -> Option<usize>;

    fn solve_mono_string(
        &self,
        context: &crate::context::HookContext,
        slot: i32,
    ) -> Option<Vec<u8>>;

    fn rpcs3_addr_map_lines(&self) -> Vec<String>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnitySearchPlan {
    Dump(Vec<String>),

    Il2CppInline(Vec<usize>),

    MonoInline(Vec<(usize, String)>),
}

pub fn plan_unity_search(
    search_time: u32,
    max_address: u64,
    methods: &JitMethodSet,
) -> UnitySearchPlan {
    if search_time == 0 || max_address == 0 {
        let lines = match methods {
            JitMethodSet::Il2Cpp(pairs) => pairs
                .iter()
                .map(|(arg, addr)| format!("{addr:x} {arg}"))
                .collect(),
            JitMethodSet::Mono(pairs) => pairs
                .iter()
                .map(|(addr, name)| format!("{addr:x} {name}"))
                .collect(),
        };
        return UnitySearchPlan::Dump(lines);
    }
    match methods {
        JitMethodSet::Il2Cpp(pairs) => {
            UnitySearchPlan::Il2CppInline(pairs.iter().map(|(_, addr)| *addr).collect())
        }

        JitMethodSet::Mono(pairs) => UnitySearchPlan::MonoInline(pairs.clone()),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EmulatorSearchPlan {
    Dump(Vec<String>),

    Empty(usize),

    Veh(Vec<JitAddressEntry>),
}

pub fn plan_emulator_search(
    bridge_type: JitType,
    search_time: u32,
    min_address: u64,
    max_address: u64,
    map: &[JitAddressEntry],
    rpcs3_lines: Vec<String>,
) -> EmulatorSearchPlan {
    if search_time == 0 || max_address == 0 {
        if bridge_type == JitType::RPCS3 {
            return EmulatorSearchPlan::Dump(rpcs3_lines);
        }
        return EmulatorSearchPlan::Dump(
            map.iter()
                .map(|e| format!("{:x} => {:p}", e.em_addr, e.jit_addr as *const ()))
                .collect(),
        );
    }

    let entries: Vec<JitAddressEntry> = map
        .iter()
        .filter(|e| !(u64::from(e.em_addr) > max_address || u64::from(e.em_addr) < min_address))
        .cloned()
        .collect();
    if entries.is_empty() {
        return EmulatorSearchPlan::Empty(map.len());
    }
    EmulatorSearchPlan::Veh(entries)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedMemAddress {
    pub address: u64,
    pub module: Option<Vec<u16>>,
    pub function: Option<Vec<u8>>,
}

pub fn parse_shared_memory_list(raw: &[u16]) -> Vec<SharedMemAddress> {
    use regex::Regex;

    static LINE_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^([[:xdigit:]]+)(:.+?)?(:.+)?$").expect("shared-memory line regex")
    });

    let mut out = Vec::new();

    for line in raw.split(|&unit| unit == '\n' as u16) {
        if line.is_empty() {
            continue;
        }

        if line.len() >= 2 && line[0] == '/' as u16 && line[1] == '/' as u16 {
            continue;
        }

        let line = if line.iter().filter(|&&unit| unit == '\t' as u16).count() >= 3 {
            let mut parts = line.split(|&unit| unit == '\t' as u16);
            let _ = parts.next();
            let _ = parts.next();
            parts.next().unwrap_or(line)
        } else {
            line
        };
        let text = String::from_utf16_lossy(line);
        let Some(caps) = LINE_RE.captures(&text) else {
            continue;
        };
        let hex = caps.get(1).expect("mandatory hex group");
        let address = match u64::from_str_radix(hex.as_str(), 16) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let module = caps.get(2).map(|m| {
            let mut units: Vec<u16> = m.as_str().encode_utf16().collect();
            units.remove(0);
            units
        });
        let function = caps.get(3).map(|m| {
            let mut units: Vec<u16> = m.as_str().encode_utf16().collect();
            units.remove(0);
            units.iter().map(|&unit| unit as u8).collect()
        });
        out.push(SharedMemAddress {
            address,
            module,
            function,
        });
    }
    out
}

pub fn shared_mem_address_to_param(hp: &mut RawHookParam, entry: &SharedMemAddress) {
    hp.address = entry.address;
    if let Some(module) = &entry.module {
        hp.hook_type |= crate::params::HookType::MODULE_OFFSET.bits();
        hp.module.fill(0);
        let take = module.len().min(crate::protocol::MAX_MODULE_SIZE - 1);
        hp.module[..take].copy_from_slice(&module[..take]);
    }
    if let Some(function) = &entry.function {
        hp.hook_type |= crate::params::HookType::FUNCTION_OFFSET.bits();
        hp.function.fill(0);
        let take = function.len().min(crate::protocol::MAX_MODULE_SIZE - 1);
        hp.function[..take].copy_from_slice(&function[..take]);
    }
}

pub fn prologue_scan_candidates(
    min_address: usize,
    max_address: usize,
    mut window_readable: impl FnMut(usize) -> bool,
    mut read_dword: impl FnMut(usize) -> Option<u32>,
) -> Vec<usize> {
    let mut out = Vec::new();
    let mut addr = min_address & !0xf;
    while addr < max_address {
        if !window_readable(addr.wrapping_sub(0x10)) {
            addr = addr.wrapping_add(0x100);
            continue;
        }
        let dword = read_dword(addr.wrapping_sub(4)).unwrap_or(0);
        if is_prologue_boundary(dword) {
            out.push(addr);
        }
        addr = addr.wrapping_add(0x10);
    }
    out
}

pub fn e8_scan_candidates(
    code: &[u8],
    base: usize,
    min_address: usize,
    max_address: usize,
) -> Vec<usize> {
    let mut targets: Vec<usize> = code
        .windows(5)
        .enumerate()
        .filter(|(_, call)| call[0] == 0xe8)
        .filter_map(|(index, call)| {
            let rel = i32::from_le_bytes([call[1], call[2], call[3], call[4]]);
            let target = (index + 5).checked_add_signed(rel as isize)?;
            (target < code.len() && follows_function_end(&code[..target])).then_some(base + target)
        })
        .filter(|target| (min_address..max_address).contains(target))
        .collect();
    targets.sort_unstable();
    targets.dedup();
    targets
}

fn follows_function_end(before: &[u8]) -> bool {
    matches!(before, [.., 0xc3 | 0xcc] | [.., 0xc2, _, 0x00])
        || before
            .last_chunk::<4>()
            .is_some_and(|tail| is_prologue_boundary(u32::from_le_bytes(*tail)))
}

pub fn merge_into(target: &mut Vec<usize>, extra: &[usize]) {
    let mut seen: HashSet<usize> = target.iter().copied().collect();
    target.extend(
        extra
            .iter()
            .copied()
            .filter(|&address| seen.insert(address)),
    );
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextSearchPlan {
    pub utf8: Vec<u8>,

    pub codepage_bytes: Option<Vec<u8>>,

    pub wide: Vec<u8>,

    pub enough: bool,
}

pub fn plan_text_search(text: &[u16], codepage_bytes: Option<&[u8]>) -> TextSearchPlan {
    let text = nul_terminated_u16(text);
    let utf8 = String::from_utf16_lossy(text).into_bytes();
    let wide: Vec<u8> = text.iter().flat_map(|&unit| unit.to_le_bytes()).collect();
    let codepage_bytes = codepage_bytes.map(|bytes| bytes.to_vec());
    let enough = utf8.len() >= 4
        && text.len() >= 3
        && codepage_bytes.as_ref().is_none_or(|bytes| bytes.len() >= 4);
    TextSearchPlan {
        utf8,
        codepage_bytes,
        wide,
        enough,
    }
}

pub fn far_from_stack(address: usize, stack_probe: usize) -> bool {
    address.abs_diff(stack_probe) >= 20000
}

pub fn filter_addresses(
    addresses: Vec<usize>,
    own_span: Option<(usize, usize)>,
    plan: &SearchPlan,
) -> Vec<usize> {
    addresses
        .into_iter()
        .filter(|&address| {
            if let Some((own_min, own_max)) = own_span
                && address > own_min
                && address < own_max
            {
                return false;
            }
            address >= plan.min_address && address <= plan.max_address
        })
        .collect()
}

#[cfg(test)]
#[path = "../tests/unit/hookfind.rs"]
mod tests;
