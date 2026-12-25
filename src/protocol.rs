use crate::params::RawHookParam;
use std::mem::{offset_of, size_of};

macro_rules! wire_read_fields {
    (
        $Struct:ident, $buf:expr, $base:expr,
        { $($field:ident : $reader:path),* $(,)? }
        $(, extra: { $($xfield:ident : $xval:expr),* $(,)? })?
    ) => {
        $Struct {
            $($field: $reader($buf, $base + offset_of!($Struct, $field)),)*
            $($($xfield: $xval,)*)?
        }
    };
}

macro_rules! wire_write_fields {
    (
        $Struct:ident, $out:expr, $base:expr, $val:expr,
        { $($field:ident : $writer:path),* $(,)? }
    ) => {
        $($writer($out, $base + offset_of!($Struct, $field), $val.$field);)*
    };
}

pub const MESSAGE_SIZE: usize = 500;

pub const PIPE_BUFFER_SIZE: usize = 50_000;

pub const SHIFT_JIS_CODEPAGE: i32 = 932;

pub const CP_UTF8: u32 = 65001;

pub const MAX_MODULE_SIZE: usize = 120;

pub const PATTERN_SIZE: usize = 30;

pub const HOOK_NAME_SIZE: usize = 60;

pub const HOOKCODE_LEN: usize = 500;

pub const FIXED_SPLIT_VALUE: u32 = 0x10001;

pub const MAX_HOOK: usize = 2500;

pub const TEXT_BUFFER_PREFIX: usize = 16;

pub const TEXT_BUFFER_SIZE: usize =
    PIPE_BUFFER_SIZE - size_of::<TextOutputHeader>() - TEXT_BUFFER_PREFIX;

pub const HOOK_PIPE: &str = r"\\.\pipe\LUNA_HOOK";

pub const HOST_PIPE: &str = r"\\.\pipe\LUNA_HOST";

pub const EMBED_SHARED_MEM: &str = "EMBED_SHARED_MEM";

pub const HOOK_SEARCH_SHARED_MEM: &str = "HOOK_SEARCH_SHARED_MEM";

pub const ITH_HOOKMAN_MUTEX_PREFIX: &str = "LUNA_VNR_HOOKMAN_";

pub const CONNECTING_MUTEX: &str = "LUNA_CONNECTING_PIPES";

pub const LUNA_EMBED_NOTIFY_EVENT_FMT: &str = "LUNA_NOTIFY.%lu.%llu";

pub const PIPE_AVAILABLE_EVENT: &str = "LUNA_PIPE_AVAILABLE";

pub const VERSION_FIELD_COUNT: usize = 4;

pub const VERSION_WIRE_SIZE: usize = VERSION_FIELD_COUNT * size_of::<u16>();

pub const COMPATIBLE_SIG_SIZE: usize = 16;

pub const COMPATIBLE_SIG_BYTES: [u8; COMPATIBLE_SIG_SIZE] = [
    0xde, 0xd4, 0x13, 0xfa, 0x49, 0x7f, 0xcc, 0x4a, 0xc0, 0xaa, 0x45, 0x58, 0xa5, 0xb7, 0x99, 0xc0,
];

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum HostCommandType {
    NewHook = 0,
    RemoveHook = 1,
    FindHook = 2,
    Detach = 3,
    InsertPcHooks = 4,
    I18nQuery = 5,
    I18nResponse = 6,
    SetDetectedCodepage = 7,
    RestoreRemovedHooks = 18,
    InstallProbe = 19,
}

impl TryFrom<u32> for HostCommandType {
    type Error = ProtocolError;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => Self::NewHook,
            1 => Self::RemoveHook,
            2 => Self::FindHook,
            3 => Self::Detach,
            4 => Self::InsertPcHooks,
            5 => Self::I18nQuery,
            6 => Self::I18nResponse,
            7 => Self::SetDetectedCodepage,
            18 => Self::RestoreRemovedHooks,
            19 => Self::InstallProbe,
            other => return Err(ProtocolError::UnknownCommand(other)),
        })
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum HostInfo {
    #[default]
    Console = 0,
    Warning = 1,
    EmuWarning = 2,
    EmuConnected = 3,
}

impl TryFrom<u32> for HostInfo {
    type Error = ProtocolError;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => Self::Console,
            1 => Self::Warning,
            2 => Self::EmuWarning,
            3 => Self::EmuConnected,
            other => return Err(ProtocolError::UnknownHostInfo(other)),
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcHeader {
    pub id: u32,
    pub payload_size: u32,
}

pub const RPC_BLOB_PREFIX: usize = size_of::<RpcHeader>() + 4;

pub mod rpc_id {

    pub const NEW_HOOK: u32 = 0;
    pub const REMOVE_HOOK: u32 = 1;
    pub const FIND_HOOK: u32 = 2;
    pub const DETACH: u32 = 3;
    pub const INSERT_PC_HOOKS: u32 = 4;
    pub const QUERY_I18N: u32 = 5;
    pub const RESPOND_I18N: u32 = 6;
    pub const SET_DETECTED_CODEPAGE: u32 = 7;

    pub const NOTIFY_TEXT: u32 = 8;
    pub const NOTIFY_TEXT_W: u32 = 9;
    pub const NOTIFY_HOOK_FOUND: u32 = 10;
    pub const NOTIFY_HOOK_REMOVED: u32 = 11;
    pub const NOTIFY_HOOK_INSERTING: u32 = 12;
    pub const NOTIFY_EMU_GAME_INFO: u32 = 13;
    pub const REQUEST_I18N: u32 = 14;
    pub const NOTIFY_PREPARED_OK: u32 = 15;
    pub const OUTPUT_TEXT: u32 = 16;
    pub const NOTIFY_ENGINE_DETECTED: u32 = 17;
    pub const RESTORE_REMOVED_HOOKS: u32 = 18;
    pub const INSTALL_PROBE: u32 = 19;

    pub const COUNT: u32 = 20;
}

pub fn rpc_frame(id: u32, args: &[&[u8]]) -> Option<Vec<u8>> {
    let payload: usize = args.iter().map(|arg| 4 + arg.len()).sum();
    if size_of::<RpcHeader>() + payload > PIPE_BUFFER_SIZE {
        return None;
    }
    let mut out = Vec::with_capacity(size_of::<RpcHeader>() + payload);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&(payload as u32).to_le_bytes());
    for arg in args {
        out.extend_from_slice(&(arg.len() as u32).to_le_bytes());
        out.extend_from_slice(arg);
    }
    Some(out)
}

fn jit_type_from_u32(value: u32) -> Result<crate::params::JitType, ProtocolError> {
    use crate::params::JitType;
    Ok(match value {
        0 => JitType::PC,
        1 => JitType::YUZU,
        2 => JitType::PPSSPP,
        3 => JitType::VITA3K,
        4 => JitType::RPCS3,
        5 => JitType::UNITY,
        6 => JitType::PCSX2,
        other => return Err(ProtocolError::UnknownJitType(other)),
    })
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct ThreadParam {
    pub process_id: u32,

    pub addr: u64,

    pub ctx: u64,

    pub ctx2: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchParam {
    pub pattern: [u8; PATTERN_SIZE],

    pub address_method: i32,

    pub search_method: i32,

    pub length: i32,

    pub offset: i32,

    pub search_time_ms: i32,

    pub max_records: i32,

    pub codepage: i32,

    pub padding: u64,

    pub min_address: u64,

    pub max_address: u64,

    pub boundary_module: [u16; MAX_MODULE_SIZE],

    pub export_module: [u16; MAX_MODULE_SIZE],

    pub text: [u16; PATTERN_SIZE],

    pub is_jit_hook: u8,

    pub share_mem_name: [u16; 64],

    pub share_mem_size: u64,
}

impl Default for SearchParam {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CommonSharedMem {
    pub font_size_relative: f32,

    pub wait_time: u32,

    pub display_mode: u32,

    pub hash: u64,

    pub text: [u16; 1000],

    pub font_char_set_enabled: u8,

    pub font_char_set: u8,

    pub font_family: [u16; 100],

    pub codepage: u32,

    pub fast_skip_ignore: u8,

    pub clear_text: u8,

    pub try_veh_hook: u8,

    pub embed_tps: [EmbedThreadParam; 32],
}

impl Default for CommonSharedMem {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub struct EmbedThreadParam {
    pub used: u8,
    pub tp: ThreadParam,
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum HostCommand {
    NewHook(Box<RawHookParam>),

    RemoveHook(u64),

    FindHook(Box<SearchParam>),

    Detach,

    InsertPcHooks(i32),

    QueryI18n,

    RespondI18n { lang_key: i32, result: Vec<u8> },

    SetDetectedCodepage { codepage: u32, hp_address: u64 },

    RestoreRemovedHooks,

    InstallProbe { address: u64, slots: u32 },
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TextOutputHeader {
    pub tp: ThreadParam,
    pub hp: RawHookParam,

    pub kind: u64,
}

#[derive(Debug)]
pub struct TextOutputMessage<'a> {
    header: TextOutputHeader,
    payload: &'a [u8],
}

impl<'a> TextOutputMessage<'a> {
    pub fn new(
        tp: ThreadParam,
        hp: RawHookParam,
        kind: u64,
        payload: &'a [u8],
    ) -> Result<Self, ProtocolError> {
        if payload.len() > TEXT_BUFFER_SIZE {
            return Err(ProtocolError::PayloadTooLarge {
                len: payload.len(),
                max: TEXT_BUFFER_SIZE,
            });
        }
        Ok(Self {
            header: TextOutputHeader { tp, hp, kind },
            payload,
        })
    }

    pub fn header(&self) -> &TextOutputHeader {
        &self.header
    }

    pub fn payload(&self) -> &[u8] {
        self.payload
    }

    pub fn wire_len(&self) -> usize {
        size_of::<TextOutputHeader>() + self.payload.len()
    }

    pub fn write_into(&self, out: &mut [u8]) -> Result<usize, ProtocolError> {
        let total = self.wire_len();
        if out.len() < total {
            return Err(ProtocolError::BufferTooSmall {
                need: total,
                got: out.len(),
            });
        }
        write_thread_param(out, offset_of!(TextOutputHeader, tp), &self.header.tp);
        write_raw_hook_param(out, offset_of!(TextOutputHeader, hp), &self.header.hp);
        write_u64(out, offset_of!(TextOutputHeader, kind), self.header.kind);
        let header_len = size_of::<TextOutputHeader>();
        out[header_len..header_len + self.payload.len()].copy_from_slice(self.payload);
        Ok(total)
    }
}

pub fn serialize_text_output(
    out: &mut Vec<u8>,
    tp: &ThreadParam,
    hp: &RawHookParam,
    kind: u64,
    payload: &[u8],
    detected_codepage: u32,
) -> Result<usize, ProtocolError> {
    if payload.len() > TEXT_BUFFER_SIZE {
        return Err(ProtocolError::PayloadTooLarge {
            len: payload.len(),
            max: TEXT_BUFFER_SIZE,
        });
    }

    let image = size_of::<TextOutputHeader>() + payload.len();
    let total = RPC_BLOB_PREFIX + image;

    out.resize(total, 0);
    let base = RPC_BLOB_PREFIX;
    write_thread_param(out, base + offset_of!(TextOutputHeader, tp), tp);
    write_raw_hook_param(out, base + offset_of!(TextOutputHeader, hp), hp);
    write_u64(out, base + offset_of!(TextOutputHeader, kind), kind);
    out[base + size_of::<TextOutputHeader>()..total].copy_from_slice(payload);

    write_u32(
        out,
        base + offset_of!(TextOutputHeader, hp) + offset_of!(RawHookParam, detected_codepage),
        detected_codepage,
    );

    let payload_size = (4 + image) as u32;
    write_u32(out, offset_of!(RpcHeader, id), rpc_id::OUTPUT_TEXT);
    write_u32(out, offset_of!(RpcHeader, payload_size), payload_size);
    write_u32(out, size_of::<RpcHeader>(), image as u32);
    Ok(total)
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProtocolError {
    #[error("buffer too small: need {need} bytes, got {got}")]
    BufferTooSmall { need: usize, got: usize },

    #[error("unknown HostCommandType discriminant {0}")]
    UnknownCommand(u32),

    #[error("unknown HOSTINFO discriminant {0}")]
    UnknownHostInfo(u32),

    #[error("unknown JITTYPE discriminant {0}")]
    UnknownJitType(u32),

    #[error("payload too large: {len} bytes, max {max}")]
    PayloadTooLarge { len: usize, max: usize },
}

pub fn dispatch_host_rpc(msg: &[u8]) -> Result<(u32, Option<HostCommand>), ProtocolError> {
    require_len(msg, size_of::<RpcHeader>())?;
    let id = read_u32(msg, 0);
    let payload_size = read_u32(msg, 4) as usize;
    let Some(payload) = msg[size_of::<RpcHeader>()..].get(..payload_size) else {
        return Ok((id, None));
    };
    if id >= rpc_id::COUNT {
        return Ok((id, None));
    }
    let mut args = RpcArgs { payload, pos: 0 };
    let command = match id {
        rpc_id::NEW_HOOK => args
            .next_struct(size_of::<RawHookParam>())
            .and_then(|buf| parse_raw_hook_param(&buf, 0).ok())
            .map(Box::new)
            .map(HostCommand::NewHook),
        rpc_id::REMOVE_HOOK => args
            .next_struct(8)
            .map(|buf| HostCommand::RemoveHook(read_u64(&buf, 0))),
        rpc_id::FIND_HOOK => args
            .next_struct(size_of::<SearchParam>())
            .and_then(|buf| parse_search_param(&buf, 0).ok())
            .map(Box::new)
            .map(HostCommand::FindHook),
        rpc_id::DETACH => Some(HostCommand::Detach),
        rpc_id::INSERT_PC_HOOKS => args
            .next_struct(4)
            .map(|buf| HostCommand::InsertPcHooks(read_i32(&buf, 0))),
        rpc_id::QUERY_I18N => Some(HostCommand::QueryI18n),
        rpc_id::RESPOND_I18N => match (args.next_struct(4), args.next()) {
            (Some(key), Some(result)) => Some(HostCommand::RespondI18n {
                lang_key: read_i32(&key, 0),
                result: result.to_vec(),
            }),
            _ => None,
        },
        rpc_id::SET_DETECTED_CODEPAGE => match (args.next_struct(4), args.next_struct(8)) {
            (Some(codepage), Some(address)) => Some(HostCommand::SetDetectedCodepage {
                codepage: read_u32(&codepage, 0),
                hp_address: read_u64(&address, 0),
            }),
            _ => None,
        },
        rpc_id::RESTORE_REMOVED_HOOKS => Some(HostCommand::RestoreRemovedHooks),
        rpc_id::INSTALL_PROBE => match (args.next_struct(8), args.next_struct(4)) {
            (Some(address), Some(slots)) => Some(HostCommand::InstallProbe {
                address: read_u64(&address, 0),
                slots: read_u32(&slots, 0),
            }),
            _ => None,
        },

        _ => None,
    };
    Ok((id, command))
}

fn require_len(buf: &[u8], need: usize) -> Result<(), ProtocolError> {
    if buf.len() < need {
        Err(ProtocolError::BufferTooSmall {
            need,
            got: buf.len(),
        })
    } else {
        Ok(())
    }
}

struct RpcArgs<'a> {
    payload: &'a [u8],
    pos: usize,
}

impl<'a> RpcArgs<'a> {
    fn next(&mut self) -> Option<&'a [u8]> {
        let len_pos = self.pos.checked_add(4)?;
        if len_pos > self.payload.len() {
            return None;
        }
        let len = u32::from_le_bytes(self.payload[self.pos..len_pos].try_into().expect("4 bytes"))
            as usize;
        let start = len_pos;
        let end = start.checked_add(len)?;
        if end > self.payload.len() {
            return None;
        }
        self.pos = end;
        Some(&self.payload[start..end])
    }

    fn next_struct(&mut self, size: usize) -> Option<Vec<u8>> {
        let arg = self.next()?;
        let mut buf = vec![0u8; size];
        let take = arg.len().min(size);
        buf[..take].copy_from_slice(&arg[..take]);
        Some(buf)
    }
}

fn parse_search_param(buf: &[u8], base: usize) -> Result<SearchParam, ProtocolError> {
    require_len(buf, base + size_of::<SearchParam>())?;
    Ok(wire_read_fields!(SearchParam, buf, base, {
        pattern: read_u8_array,
        address_method: read_i32,
        search_method: read_i32,
        length: read_i32,
        offset: read_i32,
        search_time_ms: read_i32,
        max_records: read_i32,
        codepage: read_i32,
        padding: read_u64,
        min_address: read_u64,
        max_address: read_u64,
        boundary_module: read_u16_array,
        export_module: read_u16_array,
        text: read_u16_array,
        is_jit_hook: read_u8,
        share_mem_name: read_u16_array,
        share_mem_size: read_u64,
    }))
}

fn parse_raw_hook_param(buf: &[u8], base: usize) -> Result<RawHookParam, ProtocolError> {
    require_len(buf, base + size_of::<RawHookParam>())?;
    Ok(wire_read_fields!(RawHookParam, buf, base, {
        address: read_u64,
        offset: read_i32,
        index: read_i32,
        split: read_i32,
        split_index: read_i32,
        module: read_u16_array,
        function: read_u8_array,
        hook_type: read_u64,
        codepage: read_u32,
        length_offset: read_i16,
        padding: read_u64,
        user_value: read_u64,
        text_fun: read_u64,
        filter_fun: read_u64,
        embed_fun: read_u64,
        embed_hook_font: read_u64,
        line_separator: read_u64,
        name: read_u8_array,
        hookcode: read_u16_array,
        detected_codepage: read_u32,
        emu_addr: read_u32,
    }, extra: {
        jittype: jit_type_from_u32(read_u32(buf, base + offset_of!(RawHookParam, jittype)))?,
    }))
}

fn read_u8(buf: &[u8], offset: usize) -> u8 {
    buf[offset]
}

fn read_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_i16(buf: &[u8], offset: usize) -> i16 {
    read_u16(buf, offset) as i16
}

fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn read_i32(buf: &[u8], offset: usize) -> i32 {
    read_u32(buf, offset) as i32
}

fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

fn read_u8_array<const N: usize>(buf: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&buf[offset..offset + N]);
    out
}

fn read_u16_array<const N: usize>(buf: &[u8], offset: usize) -> [u16; N] {
    let mut out = [0u16; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = read_u16(buf, offset + i * 2);
    }
    out
}

fn write_u32(out: &mut [u8], offset: usize, v: u32) {
    out[offset..offset + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_i32(out: &mut [u8], offset: usize, v: i32) {
    write_u32(out, offset, v as u32);
}

fn write_u16(out: &mut [u8], offset: usize, v: u16) {
    out[offset..offset + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_i16(out: &mut [u8], offset: usize, v: i16) {
    write_u16(out, offset, v as u16);
}

fn write_u64(out: &mut [u8], offset: usize, v: u64) {
    out[offset..offset + 8].copy_from_slice(&v.to_le_bytes());
}

fn write_u8_array<const N: usize>(out: &mut [u8], offset: usize, v: [u8; N]) {
    out[offset..offset + N].copy_from_slice(&v);
}

fn write_u16_array<const N: usize>(out: &mut [u8], offset: usize, v: [u16; N]) {
    #[cfg(target_endian = "little")]
    {
        let byte_len = N * 2;

        let bytes = unsafe { std::slice::from_raw_parts(v.as_ptr().cast::<u8>(), byte_len) };
        out[offset..offset + byte_len].copy_from_slice(bytes);
    }
    #[cfg(target_endian = "big")]
    {
        for (i, &x) in v.iter().enumerate() {
            write_u16(out, offset + i * 2, x);
        }
    }
}

fn write_jittype(out: &mut [u8], offset: usize, v: crate::params::JitType) {
    write_u32(out, offset, v as u32);
}

pub fn notify_text(kind: HostInfo, codepage: u32, message: &[u8]) -> Option<Vec<u8>> {
    let end = message
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(message.len());
    rpc_frame(
        rpc_id::NOTIFY_TEXT,
        &[
            &(kind as u32).to_le_bytes(),
            &codepage.to_le_bytes(),
            &message[..end],
        ],
    )
}

pub(crate) fn u16_units_to_le_bytes(units: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

pub fn notify_text_w(kind: HostInfo, message_units: &[u16]) -> Option<Vec<u8>> {
    let end = message_units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(message_units.len());
    let bytes = u16_units_to_le_bytes(&message_units[..end]);
    rpc_frame(
        rpc_id::NOTIFY_TEXT_W,
        &[&(kind as u32).to_le_bytes(), &bytes],
    )
}

pub fn notify_prepared_ok() -> Option<Vec<u8>> {
    rpc_frame(rpc_id::NOTIFY_PREPARED_OK, &[])
}

pub fn notify_engine_detected(engine_name: &str) -> Option<Vec<u8>> {
    rpc_frame(rpc_id::NOTIFY_ENGINE_DETECTED, &[engine_name.as_bytes()])
}

pub fn notify_hook_inserting(addr: u64, hookcode_units: &[u16]) -> Option<Vec<u8>> {
    let end = hookcode_units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(hookcode_units.len());
    let bytes = u16_units_to_le_bytes(&hookcode_units[..end]);
    rpc_frame(
        rpc_id::NOTIFY_HOOK_INSERTING,
        &[&addr.to_le_bytes(), &bytes],
    )
}

#[allow(dead_code)]
pub fn notify_hook_found(hp: &RawHookParam, text_blob: &[u8]) -> Option<Vec<u8>> {
    let hp_bytes = unsafe {
        std::slice::from_raw_parts(
            (hp as *const RawHookParam).cast::<u8>(),
            size_of::<RawHookParam>(),
        )
    };
    rpc_frame(rpc_id::NOTIFY_HOOK_FOUND, &[hp_bytes, text_blob])
}

pub fn notify_hook_removed(addr: u64) -> Option<Vec<u8>> {
    rpc_frame(rpc_id::NOTIFY_HOOK_REMOVED, &[&addr.to_le_bytes()])
}

fn write_thread_param(out: &mut [u8], base: usize, tp: &ThreadParam) {
    write_u32(
        out,
        base + offset_of!(ThreadParam, process_id),
        tp.process_id,
    );
    write_u64(out, base + offset_of!(ThreadParam, addr), tp.addr);
    write_u64(out, base + offset_of!(ThreadParam, ctx), tp.ctx);
    write_u64(out, base + offset_of!(ThreadParam, ctx2), tp.ctx2);
}

fn write_raw_hook_param(out: &mut [u8], base: usize, hp: &RawHookParam) {
    wire_write_fields!(RawHookParam, out, base, hp, {
        address: write_u64,
        offset: write_i32,
        index: write_i32,
        split: write_i32,
        split_index: write_i32,
        module: write_u16_array,
        function: write_u8_array,
        hook_type: write_u64,
        codepage: write_u32,
        length_offset: write_i16,
        padding: write_u64,
        user_value: write_u64,
        text_fun: write_u64,
        filter_fun: write_u64,
        embed_fun: write_u64,
        embed_hook_font: write_u64,
        line_separator: write_u64,
        name: write_u8_array,
        hookcode: write_u16_array,
        detected_codepage: write_u32,
        emu_addr: write_u32,
        jittype: write_jittype,
    });
}

#[cfg(test)]
#[path = "../tests/unit/protocol.rs"]
mod layout_tests;
