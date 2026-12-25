#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(windows))]
compile_error!("lunahook_rs는 Windows에서만 빌드할 수 있습니다.");

pub mod backend;
pub mod context;
pub mod discovery;
pub mod dyncodec;
pub mod embed;
pub mod engine;
pub mod filters;
pub mod hijackfuns;
pub mod hookcode;
pub mod hookfind;
pub mod host;
pub mod install;
pub mod ithsys;
pub mod params;
pub mod pchooks;
pub mod protocol;
pub mod registry;
mod residency;
pub mod stringutils;
pub mod sync;
pub mod text;

#[cfg(windows)]
pub mod dllmain;

pub use backend::{HookError, HookResult};
pub use context::CALLBACK_TARGET_OFFSET;
pub use context::{CpuContext, HookContext, XmmRegister};
pub use discovery::{
    BytePattern, MemoryRange, ModuleError, ModuleInfo, PageProtection, Pattern, PatternError,
    ProtectedRange, RangeError, X64_MAX_REL_ADDR, current_module, find_bytes, loaded_module,
    parse_pattern, query_module_limits, readable_range, readable_ranges, reverse_find_bytes, scan,
    scan_memory, search_memory, search_protected_ranges,
};
pub use engine::ages7::{Ages7Adapter, DiscoveryResult as Ages7DiscoveryResult};
pub use engine::artemis::{
    ArtemisAdapter, DiscoveryResult as ArtemisDiscoveryResult, artemis_filtercommon,
    artemis_utf8_type_checker,
};
pub use engine::bgi::{BgiAdapter, DiscoveryResult as BgiDiscoveryResult, bgi7_filter};
pub use engine::capcom::{
    CapcomAdapter, DiscoveryResult as CapcomDiscoveryResult, EVIDENCE as CAPCOM_EVIDENCE,
};
pub use engine::check::{
    CheckBy, CustomCheck, FileEvidence, check, check_file_all, check_file_any,
};
pub use engine::chunsoft::{ChunsoftAdapter, DiscoveryResult as ChunsoftDiscoveryResult};
pub use engine::cmvs::{
    CmvsAdapter, DiscoveryResult as CmvsDiscoveryResult, GLYPH_MODULE, GLYPH_SYMBOL,
};
pub use engine::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Register, SourceEncoding,
    StackSlot, X64StackSlot, X86StackSlot,
};
pub use engine::evidence::FileGlob;
pub use engine::fivepb::{DiscoveryResult as FivePbDiscoveryResult, FivePbAdapter};
pub use engine::gamemaker::{
    DiscoveryResult as GameMakerDiscoveryResult, GameMakerAdapter, game_maker_filter,
};
pub use engine::godot::{DiscoveryResult as GodotDiscoveryResult, GodotAdapter};
pub use engine::kincaid::{DiscoveryResult as KincaidDiscoveryResult, KincaidAdapter};
pub use engine::kirikiri::{DiscoveryResult as KirikiriDiscoveryResult, KirikiriAdapter};
pub use engine::livecaptions::{
    DiscoveryResult as LivecaptionsDiscoveryResult, LivecaptionsAdapter,
};
pub use engine::lucasystem::{DiscoveryResult as LucasystemDiscoveryResult, LucasystemAdapter};
pub use engine::mkxpz::{DiscoveryResult as MkxpzDiscoveryResult, MkxpzAdapter};
pub use engine::pipeline::{ExtractOutput, FIXED_SPLIT_VALUE, MemoryReader, extract};
pub use engine::sakanagl::{
    DiscoveryResult as SakanaglDiscoveryResult, SakanaglAdapter, sakanagl_emit_text_fun,
    sakanagl_save_text_fun,
};
pub use engine::scan::{
    CALLER_SEARCH_SIZE, CallerScan, MAX_FUNCTION_SIZE, MEMORY_PADDING_OFFSET, find_caller_address,
    find_enclosing_aligned_function, reverse_find_in_range, sig_mask,
};
pub use engine::suika2::{DiscoveryResult as Suika2DiscoveryResult, Suika2Adapter};
pub use engine::thlabyrinth3::{
    DiscoveryResult as ThLabyrinth3DiscoveryResult, THLABYRINTH3_OFFSET, ThLabyrinth3Adapter,
};
pub use engine::typemoon::{DiscoveryResult as TypemoonDiscoveryResult, TypemoonAdapter};
pub use engine::unrealengine::{
    DiscoveryResult as UnrealEngineDiscoveryResult, UnrealEngineAdapter, entergram_filter,
    ue_filter_0, ue_filter_1, ue5_filter, unrealengine_ascii_filter, unrealengine4_text_fun,
};
pub use engine::willplus::{
    DiscoveryResult as WillPlusDiscoveryResult, WillPlusAdapter, willplus_filter, willplus_text_fun,
};
pub use engine::yox::{
    DiscoveryResult as YoxDiscoveryResult, ExtractionError as YoxExtractionError, YoxAdapter,
};
pub use engine::{
    Architecture, DetectionEvidence, DetectionInput, DetectionResult, DiscoveryResult,
    EngineAdapter, ExportEvidence, ExportInput, ExportSymbol, ScanEvidence, ScanInput, ScanRange,
};
pub use filters::{
    FilterBuffer, KATAKANA_MAP, all_ascii_bytes, all_ascii_filter_bytes, all_ascii_filter_utf16,
    all_ascii_utf16, char_filter_bytes, char_filter_utf16, char_replacer_bytes,
    char_replacer_utf16, chars_filter_bytes, chars_filter_utf16, is_utf8, is_valid_utf8,
    new_line_char_filter_a, new_line_char_filter_w, new_line_char_to_space_a,
    new_line_char_to_space_w, remap_katakana, string_char_replacer_bytes,
    string_char_replacer_utf16, string_filter_between_bytes, string_filter_between_utf16,
    string_filter_bytes, string_filter_utf16, string_replacer_bytes, string_replacer_utf16,
};
pub use install::{
    DynamicHookContext, DynamicInstallReport, ProcessMemoryReader, TriggerFun, TriggerOutcome,
    TriggerRearmPolicy, arm_trigger, disarm_trigger, install_candidate, uninstall_candidate,
};
pub use params::{FilterFun, HookParam, HookType, TextFun};
pub use protocol::{
    CommonSharedMem, EmbedThreadParam, HOOK_NAME_SIZE, HOOK_PIPE, HOOKCODE_LEN, HOST_PIPE,
    HostCommand, HostCommandType, HostInfo, MAX_HOOK, MAX_MODULE_SIZE, MESSAGE_SIZE, PATTERN_SIZE,
    PIPE_BUFFER_SIZE, ProtocolError, RPC_BLOB_PREFIX, RpcHeader, SearchParam, TEXT_BUFFER_PREFIX,
    TEXT_BUFFER_SIZE, TextOutputHeader, TextOutputMessage, ThreadParam, dispatch_host_rpc,
    notify_engine_detected, notify_hook_found, notify_hook_inserting, notify_hook_removed,
    notify_prepared_ok, notify_text, notify_text_w, rpc_frame, rpc_id,
};
pub use registry::{HookId, HookKind, HookRegistry};
pub use text::{
    ChannelTextSink, HookIdentity, InvalidEncodingPolicy, SharedTextSink, Terminator, TextBuffer,
    TextContext, TextDecodeError, TextEmitter, TextEncoding, TextEvent, TextHook, TextHookError,
    TextReadMode, TextReadOptions, TextSink, TextSinkError,
};

#[cfg(test)]
#[path = "../tests/unit/lib.rs"]
mod tests;
