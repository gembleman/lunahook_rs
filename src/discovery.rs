#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BytePattern {
    bytes: Vec<u8>,
    mask: Vec<u8>,
}

pub type Pattern = BytePattern;

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PatternError {
    #[error("pattern is empty")]
    Empty,
    #[error("invalid pattern token {0:?}")]
    InvalidToken(String),
    #[error("pattern byte/mask lengths differ ({bytes} != {mask})")]
    LengthMismatch { bytes: usize, mask: usize },
}

impl BytePattern {
    pub fn parse(spec: &str) -> Result<Self, PatternError> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();
        for token in spec.split_whitespace() {
            if token == "?" || token == "??" || token == "*" {
                bytes.push(0);
                mask.push(0);
            } else if token.len() == 2 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
                let value = u8::from_str_radix(token, 16)
                    .map_err(|_| PatternError::InvalidToken(token.to_owned()))?;
                bytes.push(value);
                mask.push(u8::MAX);
            } else {
                return Err(PatternError::InvalidToken(token.to_owned()));
            }
        }
        if bytes.is_empty() {
            return Err(PatternError::Empty);
        }
        Ok(Self { bytes, mask })
    }

    #[track_caller]
    pub fn must_parse(spec: &str) -> Self {
        Self::parse(spec)
            .unwrap_or_else(|err| panic!("invalid byte pattern signature {spec:?}: {err}"))
    }

    pub fn from_bytes_mask(bytes: &[u8], mask: &[u8]) -> Result<Self, PatternError> {
        if bytes.is_empty() {
            return Err(PatternError::Empty);
        }
        if bytes.len() != mask.len() {
            return Err(PatternError::LengthMismatch {
                bytes: bytes.len(),
                mask: mask.len(),
            });
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            mask: mask.to_vec(),
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn mask(&self) -> &[u8] {
        &self.mask
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn matches(&self, data: &[u8]) -> bool {
        data.len() == self.len()
            && data
                .iter()
                .zip(self.bytes.iter().zip(&self.mask))
                .all(|(actual, (wanted, mask))| (actual & mask) == (wanted & mask))
    }

    pub fn scan(&self, data: &[u8]) -> Vec<usize> {
        if self.is_empty() || self.len() > data.len() {
            return Vec::new();
        }
        let stop = data.len() - self.len() + 1;

        if self.mask[0] != u8::MAX {
            return (0..stop)
                .filter(|&offset| self.matches(&data[offset..offset + self.len()]))
                .collect();
        }
        let mut out = Vec::new();
        for offset in memchr::memchr_iter(self.bytes[0], data) {
            if offset >= stop {
                break;
            }
            if self.matches(&data[offset..offset + self.len()]) {
                out.push(offset);
            }
        }
        out
    }

    pub fn find(&self, data: &[u8]) -> Option<usize> {
        if self.is_empty() || self.len() > data.len() {
            return None;
        }
        let stop = data.len() - self.len() + 1;
        (0..stop).find(|&offset| self.matches(&data[offset..offset + self.len()]))
    }

    pub fn rfind(&self, data: &[u8]) -> Option<usize> {
        if self.is_empty() || self.len() > data.len() {
            return None;
        }
        let last = data.len() - self.len();
        (0..=last)
            .rev()
            .find(|&offset| self.matches(&data[offset..offset + self.len()]))
    }
}

const READ_CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryRange {
    base: usize,
    len: usize,
    executable: bool,
}

impl MemoryRange {
    pub fn new(base: usize, len: usize, executable: bool) -> Result<Self, RangeError> {
        if base == 0 || len == 0 {
            return Err(RangeError::Empty);
        }
        base.checked_add(len).ok_or(RangeError::AddressOverflow)?;
        Ok(Self {
            base,
            len,
            executable,
        })
    }

    pub fn base(self) -> usize {
        self.base
    }

    pub fn len(self) -> usize {
        self.len
    }

    pub fn is_empty(self) -> bool {
        self.len == 0
    }

    pub fn end(self) -> usize {
        self.base + self.len
    }

    pub fn is_executable(self) -> bool {
        self.executable
    }

    pub fn read(self) -> Result<Vec<u8>, RangeError> {
        validate_readable_range(self.base, self.len)?;
        let mut pieces = self.read_pieces().into_iter();
        match (pieces.next(), pieces.next()) {
            (Some((base, bytes)), None) if base == self.base && bytes.len() == self.len => {
                Ok(bytes)
            }
            _ => Err(RangeError::NotReadable),
        }
    }

    pub fn read_pieces(self) -> Vec<(usize, Vec<u8>)> {
        let mut pieces: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut cursor = self.base;
        let end = self.end();
        let mut extends_last_piece = false;
        while cursor < end {
            let take = (end - cursor).min(READ_CHUNK - cursor % READ_CHUNK);
            match crate::engine::safe_read::bytes(cursor, take) {
                Some(chunk) => {
                    match pieces.last_mut() {
                        Some((_, bytes)) if extends_last_piece => bytes.extend_from_slice(&chunk),
                        _ => pieces.push((cursor, chunk)),
                    }
                    extends_last_piece = true;
                }
                None => extends_last_piece = false,
            }
            cursor += take;
        }
        pieces
    }
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RangeError {
    #[error("memory range is empty or null")]
    Empty,
    #[error("memory range address overflow")]
    AddressOverflow,
    #[error("memory range is unmapped")]
    Unmapped,
    #[error("memory range is not committed")]
    NotCommitted,
    #[error("memory range is not readable")]
    NotReadable,
    #[error("memory range is a guard page")]
    GuardPage,
    #[error("memory range crosses a VirtualQuery region")]
    RegionCrossing,
    #[error("{0} failed with {1:#x}")]
    ApiFailed(&'static str, u32),
}

pub fn scan(data: &[u8], pattern: &BytePattern) -> Vec<usize> {
    pattern.scan(data)
}

pub fn parse_pattern(spec: &str) -> Result<BytePattern, PatternError> {
    BytePattern::parse(spec)
}

pub const X64_MAX_REL_ADDR: usize = 0x0030_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum PageProtection {
    NoAccess = 0x01,
    ReadOnly = 0x02,
    ReadWrite = 0x04,
    WriteCopy = 0x08,
    Execute = 0x10,
    ExecuteRead = 0x20,
    ExecuteReadWrite = 0x40,
    ExecuteWriteCopy = 0x80,
}

impl PageProtection {
    pub fn from_base(base: u32) -> Option<Self> {
        Some(match base {
            0x01 => Self::NoAccess,
            0x02 => Self::ReadOnly,
            0x04 => Self::ReadWrite,
            0x08 => Self::WriteCopy,
            0x10 => Self::Execute,
            0x20 => Self::ExecuteRead,
            0x40 => Self::ExecuteReadWrite,
            0x80 => Self::ExecuteWriteCopy,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedRange {
    pub base: usize,
    pub bytes: Vec<u8>,
    pub protection: PageProtection,
}

impl ProtectedRange {
    pub fn new(base: usize, bytes: impl Into<Vec<u8>>, protection: PageProtection) -> Option<Self> {
        let bytes = bytes.into();
        base.checked_add(bytes.len())?;
        if base == 0 || bytes.is_empty() {
            return None;
        }
        Some(Self {
            base,
            bytes,
            protection,
        })
    }
}

pub fn search_protected_ranges(
    ranges: &[ProtectedRange],
    pattern: &BytePattern,
    min_protection: PageProtection,
) -> Vec<usize> {
    let mut matches = Vec::new();
    for range in ranges {
        if range.protection < min_protection {
            continue;
        }
        for offset in pattern.scan(&range.bytes) {
            if let Some(address) = range.base.checked_add(offset) {
                matches.push(address);
            }
        }
    }
    matches
}

#[cfg(windows)]
pub fn scan_memory(
    base: usize,
    len: usize,
    pattern: &BytePattern,
    executable_only: bool,
) -> Result<Vec<usize>, RangeError> {
    let ranges = readable_ranges(base, len)?;
    let mut matches = Vec::new();
    let mut group_base = 0usize;
    let mut group_end = 0usize;
    let mut group = Vec::new();
    let flush = |group_base: &mut usize,
                 group_end: &mut usize,
                 group: &mut Vec<u8>,
                 matches: &mut Vec<usize>| {
        if group.is_empty() {
            return;
        }
        for offset in pattern.scan(group) {
            if let Some(address) = group_base.checked_add(offset) {
                matches.push(address);
            }
        }
        *group_base = 0;
        *group_end = 0;
        group.clear();
    };
    for range in ranges {
        if executable_only && !range.executable {
            flush(&mut group_base, &mut group_end, &mut group, &mut matches);
            continue;
        }
        if !group.is_empty() && range.base != group_end {
            flush(&mut group_base, &mut group_end, &mut group, &mut matches);
        }
        if group.is_empty() {
            group_base = range.base;
        }
        group.extend(range.read()?);
        group_end = range.end();
    }
    flush(&mut group_base, &mut group_end, &mut group, &mut matches);
    Ok(matches)
}

#[cfg(windows)]
fn classify_protection(protect: u32) -> Result<PageProtection, RangeError> {
    if protect & PAGE_GUARD != 0 {
        return Err(RangeError::GuardPage);
    }
    PageProtection::from_base(protect & 0xff).ok_or(RangeError::NotReadable)
}

#[cfg(windows)]
pub fn search_memory(
    pattern: &BytePattern,
    min_protection: PageProtection,
    start: usize,
    stop: usize,
) -> Result<Vec<usize>, RangeError> {
    if start == 0 || stop <= start {
        return Err(RangeError::Empty);
    }
    let mut ranges: Vec<ProtectedRange> = Vec::new();
    let mut cursor = start;
    while cursor < stop {
        let info = match query(cursor) {
            Ok(info) => info,
            Err(_) => break,
        };
        let region_base = info.BaseAddress as usize;
        let region_end = match region_base.checked_add(info.RegionSize) {
            Some(end) => end,
            None => break,
        };
        if region_end <= cursor {
            break;
        }
        let range_start = region_base.max(cursor);

        if let Some(protected) =
            qualifying_protected_range(&info, range_start, region_end, min_protection)
        {
            ranges.push(protected);
        }
        cursor = region_end;
    }

    Ok(
        search_protected_ranges(&ranges, pattern, PageProtection::NoAccess)
            .into_iter()
            .filter(|address| *address < stop)
            .collect(),
    )
}

#[cfg(windows)]
fn qualifying_protected_range(
    info: &MEMORY_BASIC_INFORMATION,
    range_start: usize,
    range_stop: usize,
    min_protection: PageProtection,
) -> Option<ProtectedRange> {
    if info.State != MEM_COMMIT || range_start >= range_stop {
        return None;
    }

    if info.Protect < min_protection as u32 {
        return None;
    }
    let protection = classify_protection(info.Protect).ok()?.max(min_protection);
    let executable = protection_executable(info.Protect);
    let bytes = MemoryRange::new(range_start, range_stop - range_start, executable)
        .ok()?
        .read()
        .ok()?;
    ProtectedRange::new(range_start, bytes, protection)
}

#[cfg(windows)]
pub fn find_bytes(
    pattern: &BytePattern,
    start: usize,
    stop: usize,
) -> Result<Option<usize>, RangeError> {
    if stop <= start {
        return Err(RangeError::Empty);
    }
    let matches = scan_memory(start, stop - start, pattern, false)?;
    Ok(matches.into_iter().next())
}

#[cfg(windows)]
pub fn reverse_find_bytes(
    pattern: &BytePattern,
    start: usize,
    stop: usize,
) -> Result<Option<usize>, RangeError> {
    if stop <= start {
        return Err(RangeError::Empty);
    }
    let matches = scan_memory(start, stop - start, pattern, false)?;

    if pattern.len() <= stop - start
        && pattern.matches(
            readable_range(stop - pattern.len(), pattern.len())?
                .read()?
                .as_slice(),
        )
    {
        return Ok(Some(stop - pattern.len()));
    }
    Ok(matches.into_iter().last())
}

#[cfg(windows)]
pub fn query_module_limits(
    module_base: usize,
    addition: usize,
    min_protection: PageProtection,
) -> Result<(usize, usize), RangeError> {
    let start = module_base
        .checked_add(addition)
        .ok_or(RangeError::AddressOverflow)?;
    if start == 0 {
        return Err(RangeError::Empty);
    }
    let threshold = min_protection as u32;
    let mut probe = start;
    let mut region_end;
    let mut region_size;
    loop {
        let info = query(probe)?;
        let region_base = info.BaseAddress as usize;
        region_size = info.RegionSize;
        region_end = region_base
            .checked_add(region_size)
            .ok_or(RangeError::AddressOverflow)?;
        let accepted = info.Protect >= threshold;
        probe = region_end;
        if !accepted {
            break;
        }
    }
    let stop = region_end
        .checked_sub(region_size)
        .ok_or(RangeError::AddressOverflow)?;
    Ok((start, stop))
}

#[cfg(windows)]
use windows_sys::Win32::System::{
    LibraryLoader::GetModuleHandleW,
    Memory::{
        MEM_COMMIT, MEM_FREE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
        PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
    },
};

#[cfg(windows)]
const IMAGE_DOS_SIGNATURE: u16 = 0x5a4d;
#[cfg(windows)]
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;

#[cfg(windows)]
fn protection_readable(protect: u32) -> bool {
    let base = protect & 0xff;
    matches!(
        base,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(windows)]
fn protection_writable(protect: u32) -> bool {
    matches!(
        protect & 0xff,
        PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(windows)]
pub fn is_address_writable(address: usize) -> bool {
    if address == 0 {
        return false;
    }
    let Ok(info) = query(address) else {
        return false;
    };
    if info.State != MEM_COMMIT || info.Protect & (PAGE_GUARD | PAGE_NOACCESS) != 0 {
        return false;
    }
    let Some(region_end) = (info.BaseAddress as usize).checked_add(info.RegionSize) else {
        return false;
    };
    let Some(end) = address.checked_add(std::mem::size_of::<usize>()) else {
        return false;
    };
    end <= region_end && protection_writable(info.Protect)
}

#[cfg(not(windows))]
pub fn is_address_writable(_address: usize) -> bool {
    false
}

#[cfg(windows)]
fn protection_executable(protect: u32) -> bool {
    matches!(
        protect & 0xff,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(windows)]
fn query(address: usize) -> Result<MEMORY_BASIC_INFORMATION, RangeError> {
    let mut info = unsafe { std::mem::zeroed() };
    let size = unsafe {
        VirtualQuery(
            address as *const _,
            &raw mut info,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if size == 0 {
        return Err(RangeError::ApiFailed("VirtualQuery", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        }));
    }
    Ok(info)
}

#[cfg(windows)]
fn classify(info: &MEMORY_BASIC_INFORMATION) -> Result<bool, RangeError> {
    if info.State != MEM_COMMIT {
        return Err(if info.State == MEM_FREE {
            RangeError::Unmapped
        } else {
            RangeError::NotCommitted
        });
    }
    if info.Protect & PAGE_GUARD != 0 {
        return Err(RangeError::GuardPage);
    }
    if info.Protect & PAGE_NOACCESS != 0 || !protection_readable(info.Protect) {
        return Err(RangeError::NotReadable);
    }
    Ok(protection_executable(info.Protect))
}

#[cfg(windows)]
pub fn readable_ranges(base: usize, len: usize) -> Result<Vec<MemoryRange>, RangeError> {
    enumerate_readable_ranges(base, len, true)
}

#[cfg(windows)]
pub fn executable_ranges(start: usize, stop: usize) -> Vec<MemoryRange> {
    enumerate_readable_ranges(start, stop.saturating_sub(start), false)
        .unwrap_or_default()
        .into_iter()
        .filter(|range| range.is_executable())
        .collect()
}

#[cfg(windows)]
fn enumerate_readable_ranges(
    base: usize,
    len: usize,
    strict: bool,
) -> Result<Vec<MemoryRange>, RangeError> {
    if base == 0 || len == 0 {
        return Err(RangeError::Empty);
    }
    let end = base.checked_add(len).ok_or(RangeError::AddressOverflow)?;
    let mut cursor = base;
    let mut output = Vec::new();
    while cursor < end {
        let info = query(cursor)?;
        let region_base = info.BaseAddress as usize;
        let region_end = region_base
            .checked_add(info.RegionSize)
            .ok_or(RangeError::AddressOverflow)?;
        if region_end <= cursor || region_base > cursor {
            return Err(RangeError::Unmapped);
        }
        let stop = region_end.min(end);
        match classify(&info) {
            Ok(executable) => output.push(MemoryRange::new(cursor, stop - cursor, executable)?),
            Err(_error) if !strict => {}
            Err(error) => return Err(error),
        }
        cursor = stop;
    }
    Ok(output)
}

#[cfg(windows)]
fn validate_readable_range(base: usize, len: usize) -> Result<MemoryRange, RangeError> {
    if base == 0 || len == 0 {
        return Err(RangeError::Empty);
    }
    let end = base.checked_add(len).ok_or(RangeError::AddressOverflow)?;
    let info = query(base)?;
    let region_base = info.BaseAddress as usize;
    let region_end = region_base
        .checked_add(info.RegionSize)
        .ok_or(RangeError::AddressOverflow)?;
    if base < region_base || end > region_end {
        return Err(RangeError::RegionCrossing);
    }
    let executable = classify(&info)?;
    MemoryRange::new(base, len, executable)
}

#[cfg(windows)]
pub fn readable_range(base: usize, len: usize) -> Result<MemoryRange, RangeError> {
    validate_readable_range(base, len)
}

pub fn readable_span_from(addr: usize) -> Option<MemoryRange> {
    let info = query(addr).ok()?;
    let region_end = (info.BaseAddress as usize).checked_add(info.RegionSize)?;
    if addr >= region_end {
        None
    } else {
        classify(&info).ok()?;
        MemoryRange::new(addr, region_end - addr, protection_executable(info.Protect)).ok()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleInfo {
    base: usize,
    size: usize,
    executable_sections: Vec<MemoryRange>,
}

impl ModuleInfo {
    pub fn base(&self) -> usize {
        self.base
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn end(&self) -> usize {
        self.base.saturating_add(self.size)
    }

    pub fn contains(&self, address: usize) -> bool {
        address >= self.base && address < self.end()
    }

    #[cfg(windows)]
    pub fn ranges(&self, executable_only: bool) -> Result<Vec<MemoryRange>, RangeError> {
        if executable_only {
            let mut result = Vec::new();
            for section in &self.executable_sections {
                result.extend(enumerate_readable_ranges(section.base, section.len, false)?);
            }
            Ok(result)
        } else {
            enumerate_readable_ranges(self.base, self.size, false)
        }
    }
}

#[cfg(windows)]
fn read_u16(address: usize) -> Result<u16, RangeError> {
    let range = validate_readable_range(address, 2)?;
    let bytes = range.read()?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

#[cfg(windows)]
fn read_u32(address: usize) -> Result<u32, RangeError> {
    let range = validate_readable_range(address, 4)?;
    let bytes = range.read()?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(windows)]
fn pe_add(address: usize, offset: usize) -> Result<usize, ModuleError> {
    address.checked_add(offset).ok_or(ModuleError::InvalidImage)
}

#[cfg(windows)]
fn loaded_module_impl(name: Option<&str>) -> Result<ModuleInfo, ModuleError> {
    let wide: Vec<u16> = name
        .map(|value| value.encode_utf16().chain(std::iter::once(0)).collect())
        .unwrap_or_default();
    let handle = unsafe {
        GetModuleHandleW(if wide.is_empty() {
            std::ptr::null()
        } else {
            wide.as_ptr()
        })
    };
    if handle.is_null() {
        return Err(ModuleError::NotLoaded);
    }
    module_info_from_base(handle as usize)
}

#[cfg(windows)]
pub(crate) fn module_info_from_base(base: usize) -> Result<ModuleInfo, ModuleError> {
    let signature = read_u16(base).map_err(ModuleError::Range)?;
    if signature != IMAGE_DOS_SIGNATURE {
        return Err(ModuleError::InvalidImage);
    }
    let pe_offset = read_u32(pe_add(base, 0x3c)?).map_err(ModuleError::Range)? as usize;
    let nt = pe_add(base, pe_offset)?;
    if read_u32(nt).map_err(ModuleError::Range)? != IMAGE_NT_SIGNATURE {
        return Err(ModuleError::InvalidImage);
    }
    let sections = read_u16(pe_add(nt, 6)?).map_err(ModuleError::Range)? as usize;
    let optional_size = read_u16(pe_add(nt, 20)?).map_err(ModuleError::Range)? as usize;
    let optional = pe_add(nt, 24)?;
    if optional_size < 60 {
        return Err(ModuleError::InvalidImage);
    }
    let magic = read_u16(optional).map_err(ModuleError::Range)?;
    if magic != 0x10b && magic != 0x20b {
        return Err(ModuleError::InvalidImage);
    }
    let size = read_u32(pe_add(optional, 56)?).map_err(ModuleError::Range)? as usize;
    let image_end = base.checked_add(size).ok_or(ModuleError::InvalidImage)?;
    let optional_end = pe_add(optional, optional_size)?;
    if size == 0 || optional_end > image_end {
        return Err(ModuleError::InvalidImage);
    }
    let section_table = optional_end;
    let table_len = sections.checked_mul(40).ok_or(ModuleError::InvalidImage)?;
    let table_end = pe_add(section_table, table_len)?;
    if table_end > image_end {
        return Err(ModuleError::InvalidImage);
    }
    let mut executable_sections = Vec::new();
    for index in 0..sections {
        let section_offset = index.checked_mul(40).ok_or(ModuleError::InvalidImage)?;
        let section = pe_add(section_table, section_offset)?;
        let virtual_size = read_u32(pe_add(section, 8)?).map_err(ModuleError::Range)? as usize;
        let virtual_address = read_u32(pe_add(section, 12)?).map_err(ModuleError::Range)? as usize;
        let characteristics = read_u32(pe_add(section, 36)?).map_err(ModuleError::Range)?;
        let raw_size = read_u32(pe_add(section, 16)?).map_err(ModuleError::Range)? as usize;
        let section_len = virtual_size.max(raw_size);
        if characteristics & 0x2000_0000 != 0 && section_len != 0 {
            let section_base = pe_add(base, virtual_address)?;
            let section_end = pe_add(section_base, section_len)?;
            if section_base < base || section_end > image_end {
                return Err(ModuleError::InvalidImage);
            }
            executable_sections.push(
                MemoryRange::new(section_base, section_len, true).map_err(ModuleError::Range)?,
            );
        }
    }
    Ok(ModuleInfo {
        base,
        size,
        executable_sections,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ModuleError {
    #[error("module is not loaded in this process")]
    NotLoaded,
    #[error("loaded module has an invalid PE image")]
    InvalidImage,
    #[error("{0}")]
    Range(RangeError),
}

#[cfg(windows)]
pub fn current_module() -> Result<ModuleInfo, ModuleError> {
    loaded_module_impl(None)
}

#[cfg(windows)]
pub fn loaded_module(name: &str) -> Result<ModuleInfo, ModuleError> {
    if name.is_empty() {
        return Err(ModuleError::NotLoaded);
    }
    loaded_module_impl(Some(name))
}

pub(crate) fn module_name_matches_glob(name: &str, prefix: &str, suffix: &str) -> bool {
    name.len() >= prefix.len() + suffix.len()
        && name
            .get(..prefix.len())
            .is_some_and(|value| value.eq_ignore_ascii_case(prefix))
        && name
            .get(name.len() - suffix.len()..)
            .is_some_and(|value| value.eq_ignore_ascii_case(suffix))
}

#[cfg(windows)]
pub fn loaded_module_glob(prefix: &str, suffix: &str) -> Result<(String, ModuleInfo), ModuleError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(ModuleError::NotLoaded);
    }
    let mut entry = MODULEENTRY32W {
        dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = None;
    let mut has_entry = unsafe { Module32FirstW(snapshot, &raw mut entry) } != 0;
    while has_entry {
        let end = entry
            .szModule
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(entry.szModule.len());
        let name = String::from_utf16_lossy(&entry.szModule[..end]);
        if module_name_matches_glob(&name, prefix, suffix) {
            found = Some(name);
            break;
        }
        has_entry = unsafe { Module32NextW(snapshot, &raw mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    let name = found.ok_or(ModuleError::NotLoaded)?;
    let info = loaded_module_impl(Some(&name))?;
    Ok((name, info))
}

const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;

const DATA_DIRECTORY_OFFSET32: usize = 0x60;
const DATA_DIRECTORY_OFFSET64: usize = 0x70;

pub(crate) fn read_window<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset + N)?.try_into().ok()
}

pub fn parse_iat_directory(header_bytes: &[u8]) -> Option<(usize, usize)> {
    if u16::from_le_bytes(read_window::<2>(header_bytes, 0)?) != IMAGE_DOS_SIGNATURE {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(read_window::<4>(header_bytes, 0x3c)?) as usize;

    if u32::from_le_bytes(read_window::<4>(header_bytes, e_lfanew)?) != IMAGE_NT_SIGNATURE {
        return None;
    }
    let optional = e_lfanew.checked_add(0x18)?;
    let magic = u16::from_le_bytes(read_window::<2>(header_bytes, optional)?);
    let data_dir = match magic {
        0x10b => DATA_DIRECTORY_OFFSET32,
        0x20b => DATA_DIRECTORY_OFFSET64,
        _ => return None,
    };

    let iat = optional
        .checked_add(data_dir)?
        .checked_add(IMAGE_DIRECTORY_ENTRY_IAT * 8)?;
    let rva = u32::from_le_bytes(read_window::<4>(header_bytes, iat)?) as usize;
    let size = u32::from_le_bytes(read_window::<4>(header_bytes, iat + 4)?) as usize;
    Some((rva, size))
}

pub fn find_import_entry(bytes: &[u8], base: usize, fun: usize) -> Option<usize> {
    let (rva, size) = parse_iat_directory(bytes)?;
    let first = base.checked_add(rva)?;
    let mut slot = 0usize;
    while slot + 4 <= size {
        let value = u32::from_le_bytes(read_window::<4>(bytes, rva + slot)?);
        if value as usize == fun {
            return first.checked_add(slot);
        }
        slot += 4;
    }
    None
}

#[cfg(test)]
#[path = "../tests/unit/discovery.rs"]
mod tests;
