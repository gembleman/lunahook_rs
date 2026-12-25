use super::check::CheckBy;
use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, SplitSpec, StackSlot, X86StackSlot,
};
use super::python2::renpy_common_filter;
use super::{
    Architecture, DetectionInput, DetectionResult, DiscoveryResult as CommonDiscoveryResult,
    ExportInput,
};
use crate::params::HookType;
use crate::protocol::EmbedThreadParam;
use std::ffi::CString;

pub const RENPY_HOOK_TEXT_SOURCE: &str = include_str!("renpy_hook_text.py");

pub const RENPY_HOOK_FONT_SOURCE: &str = include_str!("renpy_hook_font.py");

pub const RENPY_CALL_HOST: &str = "luna_internal_renpy_call_host";

pub const PY_GIL_STATE_ENSURE: &str = "PyGILState_Ensure";
pub const PY_GIL_STATE_RELEASE: &str = "PyGILState_Release";
pub const PY_RUN_SIMPLE_STRING: &str = "PyRun_SimpleString";
pub const PY_IMPORT_IMPORT_MODULE: &str = "PyImport_ImportModule";

pub static PYTHON_MODULE_CANDIDATES: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| {
        let mut modules = Vec::with_capacity(9 + 9 + 21 + 21);
        for minor in 0..=8u32 {
            modules.push(format!("python2{minor}.dll"));
        }
        for minor in 0..=8u32 {
            modules.push(format!("libpython2.{minor}.dll"));
        }
        for minor in 0..=20u32 {
            modules.push(format!("python3{minor}.dll"));
        }
        for minor in 0..=20u32 {
            modules.push(format!("libpython3.{minor}.dll"));
        }
        modules
    });

pub fn hookrenpy_module_allowed(module: &str) -> bool {
    const LAST_PYTHON2_MINOR_WITHOUT_HOOKRENPY: u8 = 6;
    if !super::python2::is_python2_module(module) {
        return true;
    }
    super::python2::python2_minor(module)
        .is_some_and(|minor| minor > LAST_PYTHON2_MINOR_WITHOUT_HOOKRENPY)
}

#[derive(Clone, Copy)]
pub struct RenpyPythonExports {
    pub gil_state_ensure: usize,
    pub gil_state_release: usize,
    pub run_simple_string: usize,
    pub import_module: usize,
}

impl std::fmt::Debug for RenpyPythonExports {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RenpyPythonExports")
            .field(
                "gil_state_ensure",
                &format_args!("0x{:x}", self.gil_state_ensure),
            )
            .field(
                "gil_state_release",
                &format_args!("0x{:x}", self.gil_state_release),
            )
            .field(
                "run_simple_string",
                &format_args!("0x{:x}", self.run_simple_string),
            )
            .field("import_module", &format_args!("0x{:x}", self.import_module))
            .finish()
    }
}

impl RenpyPythonExports {
    pub fn from_input(input: &dyn ExportInput, module: &str) -> Option<Self> {
        let module = module_key(module);
        let address = |symbol: &str| {
            input
                .exports()
                .iter()
                .find(|export| {
                    module_key(export.module.as_str()) == module && export.symbol == symbol
                })
                .map(|export| export.address)
        };
        Some(Self {
            gil_state_ensure: address(PY_GIL_STATE_ENSURE)?,
            gil_state_release: address(PY_GIL_STATE_RELEASE)?,
            run_simple_string: address(PY_RUN_SIMPLE_STRING)?,
            import_module: address(PY_IMPORT_IMPORT_MODULE)?,
        })
    }

    pub unsafe fn run_script(&self, source: &str) -> bool {
        let Ok(source) = CString::new(source) else {
            return false;
        };

        unsafe {
            let gil_state_ensure: unsafe extern "C" fn() -> usize =
                std::mem::transmute(self.gil_state_ensure);
            let gil_state_release: unsafe extern "C" fn(usize) =
                std::mem::transmute(self.gil_state_release);
            let run_simple_string: unsafe extern "C" fn(*const std::ffi::c_char) -> i32 =
                std::mem::transmute(self.run_simple_string);
            let state = gil_state_ensure();
            let _result = run_simple_string(source.as_ptr());
            gil_state_release(state);
        }
        true
    }
}

pub trait RenpyRuntimeHost {
    fn install_call_host_hook(&mut self, architecture: Architecture) -> bool;

    fn run_python_source(&mut self, source: &str) -> bool;

    fn set_font_patch_source(&mut self, source: &'static str);

    fn set_dont_detach(&mut self);
}

pub fn hookrenpy_runtime(host: &mut dyn RenpyRuntimeHost, architecture: Architecture) -> bool {
    if !host.install_call_host_hook(architecture) {
        return false;
    }
    if !host.run_python_source(RENPY_HOOK_TEXT_SOURCE) {
        return false;
    }
    host.set_font_patch_source(RENPY_HOOK_FONT_SOURCE);
    host.set_dont_detach();
    true
}

pub fn run_font_patch(host: &mut dyn RenpyRuntimeHost) -> bool {
    host.run_python_source(RENPY_HOOK_FONT_SOURCE)
}

#[allow(non_snake_case)]
#[unsafe(no_mangle)]
pub extern "C" fn luna_internal_renpy_call_host(text: *const u16, _split: i32) -> *const u16 {
    text
}

#[cfg(windows)]
#[unsafe(no_mangle)]
pub extern "C" fn luna_internal_renpy_call_is_embed_using(split: i32, usingsplit: bool) -> bool {
    let view = crate::dllmain::shared_mem_view();
    if view.is_null() {
        return false;
    }
    let shared = unsafe { &*view };
    renpy_is_using_embed(
        &shared.embed_tps,
        luna_internal_renpy_call_host as *const () as usize as u64,
        split as u64,
        usingsplit,
    )
}

#[cfg(windows)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn luna_internal_renpy_get_font(font: *mut *const u16, relsize: *mut f32) {
    if font.is_null() || relsize.is_null() {
        return;
    }
    let view = crate::dllmain::shared_mem_view();
    unsafe {
        *font = std::ptr::null();
        *relsize = if view.is_null() {
            1.0
        } else {
            (*view).font_size_relative
        };
    }
}

pub fn py_runtime_modules(input: &dyn ExportInput) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for module in input
        .exports()
        .iter()
        .map(|e| module_key(e.module.as_str()))
    {
        if names.iter().any(|n| n == &module) {
            continue;
        }
        let mut have = [false; 4];
        for export in input.exports() {
            if !module_key(export.module.as_str()).eq_ignore_ascii_case(&module) {
                continue;
            }
            match export.symbol.as_str() {
                PY_GIL_STATE_ENSURE => have[0] = true,
                PY_GIL_STATE_RELEASE => have[1] = true,
                PY_RUN_SIMPLE_STRING => have[2] = true,
                PY_IMPORT_IMPORT_MODULE => have[3] = true,
                _ => {}
            }
        }
        if have == [true; 4] {
            names.push(module);
        }
    }
    names
}

fn module_key(module: &str) -> String {
    module.to_ascii_lowercase()
}

pub fn self_export_address(input: &dyn ExportInput) -> Option<usize> {
    input
        .exports()
        .iter()
        .find(|e| e.symbol == RENPY_CALL_HOST)
        .map(|e| e.address)
}

pub fn renpy_is_using_embed(
    embedtps: &[EmbedThreadParam],
    address: u64,
    ctx2: u64,
    usingsplit: bool,
) -> bool {
    embedtps.iter().any(|entry| {
        if entry.used == 0 {
            return false;
        }
        if usingsplit {
            entry.tp.addr == address && entry.tp.ctx2 == ctx2
        } else {
            true
        }
    })
}

impl HookConfig {
    pub fn call_host_config(architecture: Architecture) -> Self {
        let (source, split_source) = match architecture {
            Architecture::X64 => (
                ExtractionSource::Register(Register::Rcx),
                ExtractionSource::Register(Register::Rdx),
            ),
            Architecture::X86 => (
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
                ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
            ),
        };
        Self {
            architecture,
            name: "hookrenpy",
            hook_type: HookType::USING_STRING
                .union(HookType::CODEC_UTF16)
                .union(HookType::EMBED_ABLE)
                .union(HookType::EMBED_AFTER_NEW)
                .union(HookType::NO_CONTEXT)
                .union(HookType::FULL_STRING),
            extraction: ExtractionSpec::new(source, SourceEncoding::Utf16, Indirection::Direct),
            split: Some(SplitSpec {
                source: split_source,
                indirect: None,
            }),

            filter: Some(renpy_common_filter),
            text_fun: None,
            line_separator: &[],
        }
    }
}

pub type DiscoveryResult = CommonDiscoveryResult<HookCandidate>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RenpyHostBridge;

impl RenpyHostBridge {
    pub const fn name(self) -> &'static str {
        "hookrenpy"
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

    pub fn call_host_candidate(self, architecture: Architecture, address: usize) -> HookCandidate {
        HookCandidate {
            address,
            config: HookConfig::call_host_config(architecture),
        }
    }

    pub fn discover_py(
        self,
        input: &dyn ExportInput,
        module_ok: impl Fn(&str) -> bool,
    ) -> DiscoveryResult {
        if py_runtime_modules(input).iter().any(|m| module_ok(m))
            && let Some(address) = self_export_address(input)
        {
            return DiscoveryResult::Found(vec![
                self.call_host_candidate(input.architecture(), address),
            ]);
        }
        DiscoveryResult::NoMatch
    }

    pub fn discover(self, input: &dyn ExportInput) -> DiscoveryResult {
        self.discover_py(input, |_| true)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/renpy_host.rs"]
mod tests;
