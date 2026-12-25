use super::check::CheckBy;
use super::config::{
    EmbedOp, EmbedWrite, ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection,
    Register, SourceEncoding, StackSlot, X64StackSlot, X86StackSlot,
};
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput, ExportSymbol,
};
use crate::context::HookContext;
use crate::filters::{
    FilterBuffer, all_ascii_filter_utf16, string_filter_between_utf16, string_filter_utf16,
};
use crate::params::{HookParam, HookType};
use crate::protocol::TEXT_BUFFER_SIZE;

struct MonoFunction {
    name: &'static str,
    text_index: usize,
    hook_type: HookType,
    special: bool,
}

const MONO_FUNCTIONS_X86: &[MonoFunction] = &[
    MonoFunction {
        name: "mono_string_to_utf8",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16.union(HookType::NO_CONTEXT),
        special: true,
    },
    MonoFunction {
        name: "mono_string_to_utf8_checked",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16.union(HookType::NO_CONTEXT),
        special: true,
    },
    MonoFunction {
        name: "mono_string_to_utf16",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16.union(HookType::NO_CONTEXT),
        special: true,
    },
    MonoFunction {
        name: "mono_string_intern",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16.union(HookType::NO_CONTEXT),
        special: true,
    },
    MonoFunction {
        name: "mono_string_is_interned",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16.union(HookType::NO_CONTEXT),
        special: true,
    },
    MonoFunction {
        name: "mono_marshal_string_to_utf16",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16.union(HookType::NO_CONTEXT),
        special: true,
    },
    MonoFunction {
        name: "mono_string_hash",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16,
        special: true,
    },
    MonoFunction {
        name: "mono_string_chars",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16,
        special: true,
    },
    MonoFunction {
        name: "mono_string_length",
        text_index: 0,
        hook_type: HookType::CODEC_UTF16,
        special: true,
    },
    MonoFunction {
        name: "mono_utf8_from_external",
        text_index: 1,
        hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
        special: false,
    },
    MonoFunction {
        name: "mono_string_from_utf16",
        text_index: 1,
        hook_type: HookType::CODEC_UTF16,
        special: false,
    },
    MonoFunction {
        name: "mono_unicode_from_external",
        text_index: 1,
        hook_type: HookType::CODEC_UTF16,
        special: false,
    },
    MonoFunction {
        name: "mono_unicode_to_external",
        text_index: 1,
        hook_type: HookType::CODEC_UTF16,
        special: false,
    },
    MonoFunction {
        name: "mono_string_new",
        text_index: 2,
        hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
        special: false,
    },
    MonoFunction {
        name: "mono_string_new_wrapper",
        text_index: 1,
        hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
        special: false,
    },
];

const MONO_FUNCTIONS_X64: &[MonoFunction] = &[
    MonoFunction {
        name: "mono_string_to_utf8",
        text_index: 0,
        hook_type: HookType::USING_STRING
            .union(HookType::CODEC_UTF16)
            .union(HookType::NO_CONTEXT),
        special: true,
    },
    MonoFunction {
        name: "mono_string_to_utf16",
        text_index: 0,
        hook_type: HookType::USING_STRING
            .union(HookType::CODEC_UTF16)
            .union(HookType::NO_CONTEXT),
        special: true,
    },
];

fn mono_functions(architecture: Architecture) -> &'static [MonoFunction] {
    match architecture {
        Architecture::X86 => MONO_FUNCTIONS_X86,
        Architecture::X64 => MONO_FUNCTIONS_X64,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(unpredictable_function_pointer_comparisons)]
pub struct FunctionInfo {
    pub dll: &'static str,

    pub namespace: &'static str,

    pub class: &'static str,

    pub method: &'static str,

    pub args_count: i32,

    pub offset: i32,

    pub text_fun: Option<crate::params::TextFun>,

    pub embed: bool,

    pub is_string: bool,

    pub line_separator: Option<&'static [u16]>,

    pub filter: Option<crate::params::FilterFun>,

    pub x64_only: bool,
}

impl FunctionInfo {
    pub fn hook_name(&self) -> String {
        format!("{}:{}", self.class, self.method)
    }

    pub fn info(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.dll, self.namespace, self.class, self.method, self.args_count
        )
    }
}

pub const COMMON_HOOK_INFO: &[FunctionInfo] = &[
    FunctionInfo {
        dll: "mscorlib",
        namespace: "System",
        class: "String",
        method: "ToCharArray",
        args_count: 0,
        offset: 1,
        text_fun: None,
        embed: false,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "mscorlib",
        namespace: "System",
        class: "String",
        method: "Replace",
        args_count: 2,
        offset: 1,
        text_fun: None,
        embed: false,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "mscorlib",
        namespace: "System",
        class: "String",
        method: "IndexOf",
        args_count: 1,
        offset: 1,
        text_fun: None,
        embed: false,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "mscorlib",
        namespace: "System",
        class: "String",
        method: "Substring",
        args_count: 2,
        offset: 1,
        text_fun: Some(csharp_substring_text_fun),
        embed: false,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "mscorlib",
        namespace: "System",
        class: "String",
        method: "op_Inequality",
        args_count: 2,
        offset: 1,
        text_fun: None,
        embed: false,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "mscorlib",
        namespace: "System",
        class: "String",
        method: "InternalSubString",
        args_count: 2,
        offset: 1,

        text_fun: Some(csharp_substring_text_fun),
        embed: false,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "Unity.TextMeshPro",
        namespace: "TMPro",
        class: "TMP_Text",
        method: "set_text",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: Some(tmp_csharp_filter),
        x64_only: false,
    },
    FunctionInfo {
        dll: "Unity.TextMeshPro",
        namespace: "TMPro",
        class: "TextMeshPro",
        method: "set_text",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: Some(tmp_csharp_filter),
        x64_only: false,
    },
    FunctionInfo {
        dll: "Unity.TextMeshPro",
        namespace: "TMPro",
        class: "TextMeshProUGUI",
        method: "SetText",
        args_count: 2,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: Some(tmp_csharp_filter),
        x64_only: false,
    },
    FunctionInfo {
        dll: "UnityEngine.UI",
        namespace: "UnityEngine.UI",
        class: "Text",
        method: "set_text",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "UnityEngine.UIElementsModule",
        namespace: "UnityEngine.UIElements",
        class: "TextElement",
        method: "set_text",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "UnityEngine.UIElementsModule",
        namespace: "UnityEngine.UIElements",
        class: "TextField",
        method: "set_value",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "UnityEngine.TextRenderingModule",
        namespace: "UnityEngine",
        class: "GUIText",
        method: "set_text",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "UnityEngine.TextRenderingModule",
        namespace: "UnityEngine",
        class: "TextMesh",
        method: "set_text",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "UGUI",
        namespace: "",
        class: "UILabel",
        method: "set_text",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
];

pub const EXTRA_HOOK_INFO: &[FunctionInfo] = &[
    FunctionInfo {
        dll: "Assembly-CSharp",
        namespace: "Assets.Scripts.Core.TextWindow",
        class: "TextController",
        method: "SetText",
        args_count: 4,
        offset: 3,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "Assembly-CSharp",
        namespace: "Assets.Scripts.Core.TextWindow",
        class: "TextController",
        method: "SetText",
        args_count: 5,
        offset: 3,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "Assembly-CSharp",
        namespace: "",
        class: "MessageText",
        method: "Append",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: false,
        is_string: false,
        line_separator: None,
        filter: None,
        x64_only: false,
    },
    FunctionInfo {
        dll: "Assembly-CSharp",
        namespace: "",
        class: "TextManager",
        method: "SetText",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: Some(&[b'\\' as u16, b'n' as u16]),
        filter: None,
        x64_only: true,
    },
    FunctionInfo {
        dll: "Elringus.Naninovel.Runtime",
        namespace: "Naninovel.UI",
        class: "RevealableText",
        method: "SetTextValue",
        args_count: 1,
        offset: 2,
        text_fun: None,
        embed: true,
        is_string: true,
        line_separator: None,
        filter: Some(naninovel_revealable_text_filter),
        x64_only: true,
    },
];

pub fn csharp_hooks(architecture: Architecture) -> impl Iterator<Item = &'static FunctionInfo> {
    COMMON_HOOK_INFO.iter().chain(
        EXTRA_HOOK_INFO
            .iter()
            .filter(move |info| !info.x64_only || architecture == Architecture::X64),
    )
}

#[derive(Clone, Debug)]
pub struct CsharpHookGroup {
    pub strict: bool,
    pub hooks: Vec<&'static FunctionInfo>,
}

pub fn csharp_hook_groups(architecture: Architecture) -> [CsharpHookGroup; 2] {
    [
        CsharpHookGroup {
            strict: false,
            hooks: COMMON_HOOK_INFO.iter().collect(),
        },
        CsharpHookGroup {
            strict: true,
            hooks: EXTRA_HOOK_INFO
                .iter()
                .filter(|info| !info.x64_only || architecture == Architecture::X64)
                .collect(),
        },
    ]
}

impl HookConfig {
    fn mono_string_api(architecture: Architecture, func: &MonoFunction) -> Self {
        Self {
            architecture,
            name: func.name,
            hook_type: HookType::USING_STRING.union(func.hook_type),
            extraction: ExtractionSpec::new(
                if func.special {
                    ExtractionSource::BaseOffset(0)
                } else {
                    match architecture {
                        Architecture::X64 => {
                            ExtractionSource::Stack(StackSlot::X64(X64StackSlot(func.text_index)))
                        }
                        Architecture::X86 => {
                            ExtractionSource::Stack(StackSlot::X86(X86StackSlot(func.text_index)))
                        }
                    }
                },
                if func.hook_type.contains(HookType::CODEC_UTF8) {
                    SourceEncoding::Utf8
                } else {
                    SourceEncoding::Utf16
                },
                Indirection::Direct,
            ),
            split: None,

            filter: Some(mono_all_ascii_filter),
            text_fun: func
                .special
                .then_some(special_hook_mono_string as crate::params::TextFun),
            line_separator: &[],
        }
    }

    fn csharp_arg_source(architecture: Architecture, idx: i32) -> ExtractionSource {
        let index = usize::try_from(idx).unwrap_or(0);
        match architecture {
            Architecture::X64 => match idx {
                1 => ExtractionSource::Register(Register::Rcx),
                2 => ExtractionSource::Register(Register::Rdx),
                3 => ExtractionSource::Register(Register::R8),
                4 => ExtractionSource::Register(Register::R9),
                _ => ExtractionSource::Stack(StackSlot::X64(X64StackSlot(index))),
            },
            Architecture::X86 => ExtractionSource::Stack(StackSlot::X86(X86StackSlot(index))),
        }
    }

    pub fn csharp_hook(architecture: Architecture, info: &FunctionInfo) -> Self {
        let mut hook_type = if info.is_string {
            HookType::USING_STRING | HookType::CODEC_UTF16 | HookType::FULL_STRING
        } else {
            HookType::USING_CHAR | HookType::CODEC_UTF16
        };
        if info.is_string && info.text_fun.is_none() {
            hook_type |= HookType::CSHARP_STRING;
        }
        if info.embed {
            hook_type |= HookType::EMBED_ABLE;
        }
        Self {
            architecture,
            name: "mono_csharp",
            hook_type,

            extraction: ExtractionSpec::new(
                Self::csharp_arg_source(architecture, info.offset),
                SourceEncoding::Utf16,
                Indirection::Direct,
            ),
            split: None,
            filter: info.filter,
            text_fun: info.text_fun,

            line_separator: info.line_separator.unwrap_or(&[]),
        }
    }
}

pub fn mono_all_ascii_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    all_ascii_filter_utf16(buffer);
}

pub unsafe fn parse_mono_string(ptr: *const u8, ptr_width: usize) -> Option<Vec<u16>> {
    if ptr.is_null() {
        return None;
    }
    let length_offset = ptr_width.checked_mul(2)?;
    let chars_offset = length_offset.checked_add(4)?;
    let address = ptr as usize;
    let length = crate::engine::safe_read::u32(address.wrapping_add(length_offset))? as i32;
    if length <= 0 {
        return None;
    }
    let chars_len = (length as usize).checked_mul(2)?;
    let total_len = chars_len.checked_add(2)?;
    let bytes = crate::engine::safe_read::bytes(address.wrapping_add(chars_offset), total_len)?;
    let chars = &bytes[..chars_len];

    if chars
        .as_chunks::<2>()
        .0
        .iter()
        .any(|pair| pair[0] == 0 && pair[1] == 0)
        || bytes[chars_len] != 0
        || bytes[chars_len + 1] != 0
    {
        return None;
    }
    Some(
        chars
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_ne_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

pub unsafe fn common_solve_mono_string(ptr: usize, ptr_width: usize) -> Option<Vec<u16>> {
    let units = unsafe { parse_mono_string(ptr as *const u8, ptr_width) }?;
    if units.len() > TEXT_BUFFER_SIZE {
        return None;
    }
    Some(units)
}

pub fn special_hook_mono_string(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let ptr = unsafe { arg1(context) };
    let units = unsafe { common_solve_mono_string(ptr, std::mem::size_of::<usize>()) };
    if let Some(units) = units {
        buffer.assign_utf16(&units);
    }
}

unsafe fn arg1(context: &HookContext) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx
    }
    #[cfg(target_arch = "x86")]
    {
        unsafe { *context.stack.add(1) }
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        0
    }
}

pub fn csharp_substring_text_fun(
    context: &HookContext,
    _hp: &HookParam,
    buffer: &mut FilterBuffer,
    _split: &mut Option<usize>,
) {
    let (string_ptr, start_index, length) = substring_args(context);
    if string_ptr == 0 {
        return;
    }
    let ptr_width = std::mem::size_of::<usize>();

    let Some(header) = crate::engine::safe_read::bytes(string_ptr, ptr_width * 2 + 4) else {
        return;
    };
    let Some(obj_len) = header
        .get(ptr_width * 2..ptr_width * 2 + 4)
        .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .filter(|&len| len > 0)
    else {
        return;
    };
    let obj_len = obj_len as usize;
    if start_index > obj_len {
        return;
    }
    let remaining = obj_len - start_index;
    if length > remaining {
        return;
    }
    let Some(chars_base) = (ptr_width * 2).checked_add(4) else {
        return;
    };
    let Some(byte_off) = start_index
        .checked_mul(2)
        .and_then(|units| chars_base.checked_add(units))
    else {
        return;
    };
    let Some(byte_len) = length.checked_mul(2) else {
        return;
    };
    let Some(chars) = crate::engine::safe_read::bytes(string_ptr.wrapping_add(byte_off), byte_len)
    else {
        return;
    };

    let mut units = Vec::with_capacity(length);
    for pair in chars.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return;
        }
        units.push(unit);
    }
    buffer.assign_utf16(&units);
}

fn substring_args(context: &HookContext) -> (usize, usize, usize) {
    #[cfg(target_arch = "x86_64")]
    {
        (context.rcx, context.rdx, context.r8)
    }
    #[cfg(target_arch = "x86")]
    {
        (
            unsafe { *context.stack.add(1) },
            unsafe { *context.stack.add(2) },
            unsafe { *context.stack.add(3) },
        )
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        (0, 0, 0)
    }
}

pub fn tmp_csharp_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_between_utf16(buffer, &u16_bytes(b"<line-height="), &[b'>' as u16]);
    string_filter_between_utf16(buffer, &u16_bytes(b"<sprite anim="), &[b'>' as u16]);
    string_filter_utf16(buffer, &u16_bytes(b"<noparse>"));
    string_filter_utf16(buffer, &u16_bytes(b"</noparse>"));
}

pub fn naninovel_revealable_text_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    string_filter_utf16(buffer, &u16_bytes(br"<br>"));
    ruby_unwrap(buffer);
}

fn ruby_unwrap(buffer: &mut FilterBuffer) {
    let units = buffer.as_utf16();
    let ruby = u16_bytes(b"<ruby");
    let close = u16_bytes(b"</ruby>");
    let mut out = Vec::with_capacity(units.len());
    let mut cursor = 0usize;
    while cursor < units.len() {
        match find_sub_u16(&units[cursor..], &ruby) {
            None => {
                out.extend_from_slice(&units[cursor..]);
                break;
            }
            Some(rel_start) => {
                let start = cursor + rel_start;
                out.extend_from_slice(&units[cursor..start]);
                let Some(after_open) = units[start + ruby.len()..]
                    .iter()
                    .position(|&c| c == b'>' as u16)
                    .map(|o| start + ruby.len() + o + 1)
                else {
                    out.extend_from_slice(&units[start..]);
                    break;
                };
                match find_sub_u16(&units[after_open..], &close) {
                    None => {
                        out.extend_from_slice(&units[start..]);
                        break;
                    }
                    Some(rel_end) => {
                        let interior_end = after_open + rel_end;
                        out.extend_from_slice(&units[after_open..interior_end]);
                        cursor = interior_end + close.len();
                    }
                }
            }
        }
    }
    buffer.assign_utf16(&out);
}

fn find_sub_u16(hay: &[u16], needle: &[u16]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn u16_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes.iter().map(|&b| b as u16).collect()
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

fn is_export(export: &ExportSymbol, name: &str) -> bool {
    export.symbol == name
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MonoDllHookAdapter;

impl MonoDllHookAdapter {
    pub const fn name(self) -> &'static str {
        "mono"
    }

    pub const fn is_engine_certain(self) -> bool {
        true
    }

    pub const fn check_by(self) -> CheckBy {
        CheckBy::AllTrue
    }

    pub fn detect(self, _input: &dyn DetectionInput) -> DetectionResult {
        DetectionResult::NoMatch
    }

    pub fn detected(self, input: &dyn DetectionInput) -> bool {
        self.detect(input) == DetectionResult::Match
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        let mut candidates = Vec::new();
        for func in mono_functions(input.architecture()) {
            for export in input.exports() {
                if is_export(export, func.name) {
                    candidates.push(HookCandidate {
                        address: export.address,
                        config: HookConfig::mono_string_api(input.architecture(), func),
                    });
                    break;
                }
            }
        }
        DiscoveryResult::from_candidates(candidates)
    }
}

pub const MONO_TABLE_TYPEDEF: i32 = 2;

pub const MONO_TOKEN_TYPE_DEF: u32 = 0x0200_0000;

macro_rules! extern_fn {
    ($addr:expr, $ty:ty) => {
        $addr.map(|addr| {
            #[allow(unused_unsafe)]
            let f = unsafe { std::mem::transmute::<usize, $ty>(addr) };
            f
        })
    };
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MonoLoopApis {
    pub mono_get_root_domain: Option<usize>,
    pub mono_thread_attach: Option<usize>,
    pub mono_thread_detach: Option<usize>,
    pub mono_assembly_foreach: Option<usize>,
    pub mono_assembly_get_image: Option<usize>,
    pub mono_image_get_table_info: Option<usize>,
    pub mono_table_info_get_rows: Option<usize>,
    pub mono_class_get: Option<usize>,
    pub mono_class_get_image: Option<usize>,
    pub mono_image_get_name: Option<usize>,
    pub mono_class_get_namespace: Option<usize>,
    pub mono_class_get_name: Option<usize>,
    pub mono_class_get_methods: Option<usize>,
    pub mono_method_full_name: Option<usize>,
    pub mono_method_signature: Option<usize>,
    pub mono_signature_get_param_count: Option<usize>,
    pub mono_signature_get_params: Option<usize>,
    pub mono_type_get_name: Option<usize>,
    pub mono_compile_method: Option<usize>,
}

impl MonoLoopApis {
    pub fn resolve(mut resolve: impl FnMut(&str) -> Option<usize>) -> Self {
        Self {
            mono_get_root_domain: resolve("mono_get_root_domain"),
            mono_thread_attach: resolve("mono_thread_attach"),
            mono_thread_detach: resolve("mono_thread_detach"),
            mono_assembly_foreach: resolve("mono_assembly_foreach"),
            mono_assembly_get_image: resolve("mono_assembly_get_image"),
            mono_image_get_table_info: resolve("mono_image_get_table_info"),
            mono_table_info_get_rows: resolve("mono_table_info_get_rows"),
            mono_class_get: resolve("mono_class_get"),
            mono_class_get_image: resolve("mono_class_get_image"),
            mono_image_get_name: resolve("mono_image_get_name"),
            mono_class_get_namespace: resolve("mono_class_get_namespace"),
            mono_class_get_name: resolve("mono_class_get_name"),
            mono_class_get_methods: resolve("mono_class_get_methods"),
            mono_method_full_name: resolve("mono_method_full_name"),
            mono_method_signature: resolve("mono_method_signature"),
            mono_signature_get_param_count: resolve("mono_signature_get_param_count"),
            mono_signature_get_params: resolve("mono_signature_get_params"),
            mono_type_get_name: resolve("mono_type_get_name"),
            mono_compile_method: resolve("mono_compile_method"),
        }
    }
}

pub(super) type MonoStringPtr = *const u8;

pub(super) unsafe fn copy_c_string(ptr: MonoStringPtr) -> Option<String> {
    if ptr.is_null() {
        return None;
    }

    unsafe {
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let bytes = std::slice::from_raw_parts(ptr, len);
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

unsafe fn mono_loop_images(apis: &MonoLoopApis) -> Vec<usize> {
    let Some(foreach) = extern_fn!(
        apis.mono_assembly_foreach,
        extern "C" fn(extern "C" fn(usize, *mut std::ffi::c_void), *mut std::ffi::c_void)
    ) else {
        return Vec::new();
    };
    let Some(get_image) = extern_fn!(apis.mono_assembly_get_image, extern "C" fn(usize) -> usize)
    else {
        return Vec::new();
    };
    struct Collector {
        images: Vec<usize>,
        get_image: extern "C" fn(usize) -> usize,
    }
    extern "C" fn callback(assembly: usize, user_data: *mut std::ffi::c_void) {
        let collector = unsafe { &mut *(user_data as *mut Collector) };
        let image = (collector.get_image)(assembly);
        if image != 0 {
            collector.images.push(image);
        }
    }
    let mut collector = Collector {
        images: Vec::new(),
        get_image,
    };
    foreach(callback, &raw mut collector as *mut std::ffi::c_void);
    collector.images
}

pub type MonoMethodEntry = (usize, String);

pub unsafe fn mono_loop_all_methods(
    apis: &MonoLoopApis,
    mut show: Option<&mut dyn FnMut(&str)>,
) -> Vec<MonoMethodEntry> {
    unsafe {
        let root_domain = extern_fn!(apis.mono_get_root_domain, extern "C" fn() -> usize)
            .map(|f| f())
            .filter(|domain| *domain != 0);
        let attach = extern_fn!(apis.mono_thread_attach, extern "C" fn(usize) -> usize);
        let detach = extern_fn!(apis.mono_thread_detach, extern "C" fn(usize));
        let (Some(root_domain), Some(attach)) = (root_domain, attach) else {
            return Vec::new();
        };
        let thread = attach(root_domain);
        if thread == 0 {
            return Vec::new();
        }
        struct Detach(Option<extern "C" fn(usize)>, usize);
        impl Drop for Detach {
            fn drop(&mut self) {
                if let Some(detach) = self.0 {
                    detach(self.1);
                }
            }
        }
        let _auto_thread = Detach(detach, thread);

        let images = mono_loop_images(apis);

        let get_table_info = extern_fn!(
            apis.mono_image_get_table_info,
            extern "C" fn(usize, i32) -> usize
        );
        let get_rows = extern_fn!(apis.mono_table_info_get_rows, extern "C" fn(usize) -> i32);
        let class_get = extern_fn!(apis.mono_class_get, extern "C" fn(usize, u32) -> usize);
        let mut klasses = Vec::new();
        for image in &images {
            let Some(table) = get_table_info
                .map(|f| f(*image, MONO_TABLE_TYPEDEF))
                .filter(|table| *table != 0)
            else {
                continue;
            };
            let rows = get_rows.map_or(0, |f| f(table));
            if rows == 0 {
                continue;
            }
            for i in 0..rows {
                let klass =
                    class_get.map_or(0, |f| f(*image, MONO_TOKEN_TYPE_DEF | (i as u32 + 1)));
                if klass != 0 {
                    klasses.push(klass);
                }
            }
        }

        let class_get_image = extern_fn!(apis.mono_class_get_image, extern "C" fn(usize) -> usize);
        let image_get_name = extern_fn!(
            apis.mono_image_get_name,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let class_get_namespace = extern_fn!(
            apis.mono_class_get_namespace,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let class_get_name = extern_fn!(
            apis.mono_class_get_name,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let class_get_methods = extern_fn!(
            apis.mono_class_get_methods,
            extern "C" fn(usize, *mut *mut std::ffi::c_void) -> usize
        );
        let method_full_name = extern_fn!(
            apis.mono_method_full_name,
            extern "C" fn(usize, i32) -> MonoStringPtr
        );
        let method_signature =
            extern_fn!(apis.mono_method_signature, extern "C" fn(usize) -> usize);
        let param_count = extern_fn!(
            apis.mono_signature_get_param_count,
            extern "C" fn(usize) -> u32
        );
        let signature_get_params = extern_fn!(
            apis.mono_signature_get_params,
            extern "C" fn(usize, *mut *mut std::ffi::c_void) -> usize
        );
        let type_get_name = extern_fn!(
            apis.mono_type_get_name,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let compile_method = extern_fn!(apis.mono_compile_method, extern "C" fn(usize) -> usize);

        let mut hps: Vec<MonoMethodEntry> = Vec::new();
        for klass in klasses {
            let image = class_get_image.map_or(0, |f| f(klass));
            if image == 0 {
                continue;
            }
            let (Some(imagen), Some(names), Some(classname)) = (
                image_get_name.and_then(|f| copy_c_string(f(image))),
                class_get_namespace.and_then(|f| copy_c_string(f(klass))),
                class_get_name.and_then(|f| copy_c_string(f(klass))),
            ) else {
                continue;
            };
            let class_info = format!("{imagen}:{names}:{classname}");
            if let Some(show) = show.as_deref_mut() {
                show(&class_info);
            }

            let Some(class_get_methods) = class_get_methods else {
                continue;
            };
            let mut iter: *mut std::ffi::c_void = std::ptr::null_mut();
            loop {
                let method = class_get_methods(klass, &raw mut iter);
                if method == 0 {
                    break;
                }
                if let Some(show) = show.as_deref_mut() {
                    let info = method_full_name
                        .and_then(|f| copy_c_string(f(method, 1)))
                        .unwrap_or_default();
                    show(&info);
                    continue;
                }

                let Some(method_full_name) = method_full_name else {
                    continue;
                };
                let Some(method_name) = copy_c_string(method_full_name(method, 1)) else {
                    continue;
                };
                let sig = method_signature.map_or(0, |f| f(method));
                if sig == 0 {
                    continue;
                }

                let cnt = param_count.map_or(0, |f| f(sig));
                if cnt == 0 {
                    continue;
                }

                let Some(signature_get_params) = signature_get_params else {
                    continue;
                };
                let mut type_iter: *mut std::ffi::c_void = std::ptr::null_mut();
                loop {
                    let ty = signature_get_params(sig, &raw mut type_iter);
                    if ty == 0 {
                        break;
                    }
                    let Some(tp) = type_get_name.and_then(|f| copy_c_string(f(ty))) else {
                        continue;
                    };
                    if tp == "System.String" {
                        let ptr = compile_method.map_or(0, |f| f(method));
                        if ptr != 0 {
                            let mut meth = method_name.clone();
                            if let Some(pos) = meth.find(" (") {
                                meth.truncate(pos);
                                let parts: Vec<&str> = meth.split(':').collect();
                                if parts.len() >= 2 {
                                    let m = parts[parts.len() - 1];
                                    hps.push((
                                        ptr,
                                        format!("{imagen}:{names}:{classname}:{m}:{cnt}"),
                                    ));
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
        hps
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Il2CppLoopApis {
    pub il2cpp_domain_get: Option<usize>,
    pub il2cpp_thread_attach: Option<usize>,
    pub il2cpp_thread_detach: Option<usize>,
    pub il2cpp_class_for_each: Option<usize>,
    pub il2cpp_domain_get_assemblies: Option<usize>,
    pub il2cpp_assembly_get_image: Option<usize>,
    pub il2cpp_image_get_class_count: Option<usize>,
    pub il2cpp_image_get_class: Option<usize>,
    pub il2cpp_class_get_image: Option<usize>,
    pub il2cpp_image_get_name: Option<usize>,
    pub il2cpp_class_get_namespace: Option<usize>,
    pub il2cpp_class_get_name: Option<usize>,
    pub il2cpp_class_get_methods: Option<usize>,
    pub il2cpp_method_get_name: Option<usize>,
    pub il2cpp_method_get_param_count: Option<usize>,
    pub il2cpp_method_get_param: Option<usize>,
    pub il2cpp_type_get_name: Option<usize>,

    pub il2cpp_method_get_return_type: Option<usize>,
}

impl Il2CppLoopApis {
    pub fn resolve(mut resolve: impl FnMut(&str) -> Option<usize>) -> Self {
        Self {
            il2cpp_domain_get: resolve("il2cpp_domain_get"),
            il2cpp_thread_attach: resolve("il2cpp_thread_attach"),
            il2cpp_thread_detach: resolve("il2cpp_thread_detach"),
            il2cpp_class_for_each: resolve("il2cpp_class_for_each"),
            il2cpp_domain_get_assemblies: resolve("il2cpp_domain_get_assemblies"),
            il2cpp_assembly_get_image: resolve("il2cpp_assembly_get_image"),
            il2cpp_image_get_class_count: resolve("il2cpp_image_get_class_count"),
            il2cpp_image_get_class: resolve("il2cpp_image_get_class"),
            il2cpp_class_get_image: resolve("il2cpp_class_get_image"),
            il2cpp_image_get_name: resolve("il2cpp_image_get_name"),
            il2cpp_class_get_namespace: resolve("il2cpp_class_get_namespace"),
            il2cpp_class_get_name: resolve("il2cpp_class_get_name"),
            il2cpp_class_get_methods: resolve("il2cpp_class_get_methods"),
            il2cpp_method_get_name: resolve("il2cpp_method_get_name"),
            il2cpp_method_get_param_count: resolve("il2cpp_method_get_param_count"),
            il2cpp_method_get_param: resolve("il2cpp_method_get_param"),
            il2cpp_type_get_name: resolve("il2cpp_type_get_name"),
            il2cpp_method_get_return_type: resolve("il2cpp_method_get_return_type"),
        }
    }
}

pub type Il2CppMethodEntry = (u32, usize);

pub unsafe fn il2cpp_loop_all_methods(
    apis: &Il2CppLoopApis,
    game_dll_base: usize,
    mut show: Option<&mut dyn FnMut(&str)>,
) -> Vec<Il2CppMethodEntry> {
    unsafe {
        let domain_get = extern_fn!(apis.il2cpp_domain_get, extern "C" fn() -> usize);
        let attach = extern_fn!(apis.il2cpp_thread_attach, extern "C" fn(usize) -> usize);
        let detach = extern_fn!(apis.il2cpp_thread_detach, extern "C" fn(usize));
        let (Some(domain_get), Some(attach)) = (domain_get, attach) else {
            return Vec::new();
        };
        let domain = domain_get();
        if domain == 0 {
            return Vec::new();
        }
        let thread = attach(domain);
        if thread == 0 {
            return Vec::new();
        }
        struct Detach(Option<extern "C" fn(usize)>, usize);
        impl Drop for Detach {
            fn drop(&mut self) {
                if let Some(detach) = self.0 {
                    detach(self.1);
                }
            }
        }
        let _auto_thread = Detach(detach, thread);

        let mut klasses: Vec<usize> = Vec::new();
        if let Some(for_each) = extern_fn!(
            apis.il2cpp_class_for_each,
            extern "C" fn(extern "C" fn(usize, *mut std::ffi::c_void), *mut std::ffi::c_void)
        ) {
            extern "C" fn push_klass(klass: usize, user_data: *mut std::ffi::c_void) {
                let out = unsafe { &mut *(user_data as *mut Vec<usize>) };
                out.push(klass);
            }
            for_each(push_klass, &raw mut klasses as *mut std::ffi::c_void);
        }
        if klasses.is_empty()
            && let Some(get_assemblies) = extern_fn!(
                apis.il2cpp_domain_get_assemblies,
                extern "C" fn(usize, *mut usize) -> *mut usize
            )
        {
            let get_image = extern_fn!(
                apis.il2cpp_assembly_get_image,
                extern "C" fn(usize) -> usize
            );
            let class_count = extern_fn!(
                apis.il2cpp_image_get_class_count,
                extern "C" fn(usize) -> usize
            );
            let image_class = extern_fn!(
                apis.il2cpp_image_get_class,
                extern "C" fn(usize, usize) -> usize
            );
            let mut count = 0usize;
            let assemblies = get_assemblies(domain, &raw mut count);
            if !assemblies.is_null() {
                for i in 0..count {
                    let assembly = *assemblies.add(i);

                    let Some(image) = get_image.map(|f| f(assembly)).filter(|image| *image != 0)
                    else {
                        continue;
                    };
                    let total = class_count.map_or(0, |f| f(image));
                    for ci in 0..total {
                        let klass = image_class.map_or(0, |f| f(image, ci));
                        if klass != 0 {
                            klasses.push(klass);
                        }
                    }
                }
            }
        }

        let class_get_image =
            extern_fn!(apis.il2cpp_class_get_image, extern "C" fn(usize) -> usize);
        let image_get_name = extern_fn!(
            apis.il2cpp_image_get_name,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let class_get_namespace = extern_fn!(
            apis.il2cpp_class_get_namespace,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let class_get_name = extern_fn!(
            apis.il2cpp_class_get_name,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let class_get_methods = extern_fn!(
            apis.il2cpp_class_get_methods,
            extern "C" fn(usize, *mut *mut std::ffi::c_void) -> usize
        );
        let param_count = extern_fn!(
            apis.il2cpp_method_get_param_count,
            extern "C" fn(usize) -> u32
        );
        let method_get_param = extern_fn!(
            apis.il2cpp_method_get_param,
            extern "C" fn(usize, u32) -> usize
        );
        let type_get_name = extern_fn!(
            apis.il2cpp_type_get_name,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let method_get_name = extern_fn!(
            apis.il2cpp_method_get_name,
            extern "C" fn(usize) -> MonoStringPtr
        );
        let method_get_return_type = extern_fn!(
            apis.il2cpp_method_get_return_type,
            extern "C" fn(usize) -> usize
        );

        let mut hps: Vec<Il2CppMethodEntry> = Vec::new();
        for klass in klasses {
            let image = class_get_image.map_or(0, |f| f(klass));
            if image == 0 {
                continue;
            }
            let (Some(imagen), Some(names), Some(classname)) = (
                image_get_name.and_then(|f| copy_c_string(f(image))),
                class_get_namespace.and_then(|f| copy_c_string(f(klass))),
                class_get_name.and_then(|f| copy_c_string(f(klass))),
            ) else {
                continue;
            };
            let class_info = format!("{imagen}:{names}:{classname}");
            if let Some(show) = show.as_deref_mut() {
                show(&class_info);
            }

            let Some(class_get_methods) = class_get_methods else {
                continue;
            };
            let mut iter: *mut std::ffi::c_void = std::ptr::null_mut();
            loop {
                let method = class_get_methods(klass, &raw mut iter);
                if method == 0 {
                    break;
                }
                if let Some(log) = show.as_deref_mut() {
                    let method_pointer = *(method as *const usize);
                    let mut info = String::new();
                    if method_pointer != 0 {
                        info.push_str(&format!("{:x}", method_pointer.wrapping_sub(game_dll_base)));
                    } else {
                        info.push_str("??");
                    }
                    if let Some(name) = method_get_name.and_then(|f| copy_c_string(f(method))) {
                        info.push(' ');
                        info.push_str(&name);
                    }
                    info.push_str(" (");
                    let count = param_count.map_or(0, |f| f(method));
                    for i in 0..count {
                        if i != 0 {
                            info.push_str(", ");
                        }
                        let rt = method_get_param.map_or(0, |f| f(method, i));
                        if rt != 0
                            && let Some(tp) = type_get_name.and_then(|f| copy_c_string(f(rt)))
                        {
                            info.push_str(&tp);
                        }
                    }
                    info.push(')');
                    if let Some(ret_type) = method_get_return_type
                        .map(|f| f(method))
                        .filter(|ret| *ret != 0)
                        && let Some(ret) = type_get_name.and_then(|f| copy_c_string(f(ret_type)))
                    {
                        info.push_str(" -> ");
                        info.push_str(&ret);
                    }
                    log(&info);
                    continue;
                }

                let method_pointer = *(method as *const usize);
                if method_pointer == 0 {
                    continue;
                }
                let count = param_count.map_or(0, |f| f(method));
                for i in 0..count {
                    let rt = method_get_param.map_or(0, |f| f(method, i));
                    if rt == 0 {
                        continue;
                    }
                    if let Some(tp) = type_get_name.and_then(|f| copy_c_string(f(rt)))
                        && tp == "System.String"
                    {
                        hps.push((i + 1, method_pointer));
                        break;
                    }
                }
            }
        }
        hps
    }
}
pub(crate) fn mono_csharp_embed_callback(
    config: &HookConfig,
    context: &HookContext,
    translated: &[u8],
) -> Option<EmbedWrite> {
    let units: Vec<u16> = translated
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();

    match config.extraction.source {
        ExtractionSource::Register(register) => {
            let origin = csharp_arg_register_value(context, register)?;
            let ptr = crate::engine::unity_runtime::create_string_csharp(&units, Some(origin))?;
            Some(EmbedWrite {
                ops: vec![EmbedOp::RegisterValue {
                    register,
                    value: ptr,
                }],
            })
        }
        ExtractionSource::Stack(slot) => {
            let index = match slot {
                StackSlot::X64(X64StackSlot(n)) => n,
                StackSlot::X86(X86StackSlot(n)) => n,
            };
            let address = context.stack_slot_address(index)?;
            let origin = unsafe { context.read_stack_slot(index) }?;
            let ptr = crate::engine::unity_runtime::create_string_csharp(&units, Some(origin))?;
            Some(EmbedWrite::in_place(address, ptr.to_ne_bytes().to_vec()))
        }
        _ => None,
    }
}

#[cfg(target_arch = "x86_64")]
fn csharp_arg_register_value(context: &HookContext, register: Register) -> Option<usize> {
    match register {
        Register::Rcx => Some(context.rcx),
        Register::Rdx => Some(context.rdx),
        Register::R8 => Some(context.r8),
        Register::R9 => Some(context.r9),
        _ => None,
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn csharp_arg_register_value(_context: &HookContext, _register: Register) -> Option<usize> {
    None
}

#[cfg(test)]
#[path = "../../tests/unit/engine/mono.rs"]
mod tests;
