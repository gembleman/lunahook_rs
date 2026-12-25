use super::*;

struct SessionPcInstaller<'a> {
    session: &'a HostSession,
    io: Arc<dyn PipeIo>,
}

impl PcHookInstaller for SessionPcInstaller<'_> {
    fn log(&self, message: &str) {
        host_log(&self.io, HostInfo::Console, message.as_bytes());
    }

    fn module_loaded(&self, module: &str) -> bool {
        let units: Vec<u16> = module.encode_utf16().collect();
        self.session.modules.module_base(&units).is_some()
    }

    fn resolve_export(&self, module: &str, function: &str) -> Option<usize> {
        let units: Vec<u16> = module.encode_utf16().collect();
        self.session
            .modules
            .function_address(&units, function.as_bytes())
    }

    fn install(&self, raw: &RawHookParam, address: usize) -> bool {
        match raw_hook_to_config(raw) {
            Ok(config) => match install_with_wire(self.session, address, config, *raw) {
                Ok(_) => true,
                Err(error) => {
                    self.log(&format!("PC fallback hook failed at {address:#x}: {error}"));
                    false
                }
            },
            Err(error) => {
                self.log(&format!("PC fallback hook rejected: {error}"));
                false
            }
        }
    }
}

pub(crate) fn install_pc_hooks(
    session: &HostSession,
    io: Arc<dyn PipeIo>,
    which: i32,
) -> Option<(&'static str, usize)> {
    let installer = SessionPcInstaller { session, io };
    match crate::pchooks::PcHookGroup::from_wire_value(which) {
        Some(crate::pchooks::PcHookGroup::GdiGdiPlusD3dx) => Some((
            "GDI/GDI+/D3DX fallback hooks installed",
            hijackfuns::hook_gdi_gdiplus_d3dx(&installer, None),
        )),
        Some(crate::pchooks::PcHookGroup::Other) => Some((
            "other PC fallback hooks installed",
            hijackfuns::hook_other_pc(&installer, None),
        )),
        None => None,
    }
}

pub(crate) fn install_font_hooks(
    session: &HostSession,
    io: Arc<dyn PipeIo>,
    flags: crate::embed::HookFontType,
) -> usize {
    #[cfg(windows)]
    if let Some(installed) = hijackfuns::hook_windows_font_functions(flags) {
        return installed;
    }

    let installer = SessionPcInstaller { session, io };
    hijackfuns::hook_font_functions(&installer, flags)
}

#[cfg(windows)]
pub(crate) fn renpy_font_patch_callback() -> Option<fn()> {
    RENPY_FONT_PATCH
        .lock()
        .expect("RenPy font patch lock poisoned")
        .is_some()
        .then_some(run_renpy_font_patch_callback)
}

pub(super) struct SessionAttach<'a> {
    session: &'a HostSession,
    io: Arc<dyn PipeIo>,
}

impl HijackAttach for SessionAttach<'_> {
    fn log(&self, message: &str) {
        host_log(&self.io, HostInfo::Console, message.as_bytes());
    }

    fn attach(&self, candidate: &HookCandidate) -> crate::backend::HookResult<HookId> {
        use crate::backend::HookError;
        let address = candidate.address;
        let config = candidate.config;
        let raw = RawHookParam::from(
            &config
                .hook_param(address)
                .ok_or(HookError::InvalidAddress)?,
        );
        install_with_wire(self.session, address, config, raw)
    }

    fn arm_pc_hook_group(&self, request: crate::pchooks::PcHookGroupRequest) -> usize {
        let installer = SessionPcInstaller {
            session: self.session,
            io: self.io.clone(),
        };
        match request.group {
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx => {
                hijackfuns::hook_gdi_gdiplus_d3dx(&installer, request.only_function)
            }
            crate::pchooks::PcHookGroup::Other => {
                hijackfuns::hook_other_pc(&installer, request.only_function)
            }
        }
    }

    fn arm_live_trigger(&self, request: crate::install::LiveTriggerRequest) -> bool {
        request.arm(|module, function| {
            let units: Vec<u16> = module.encode_utf16().collect();
            self.session
                .modules
                .function_address(&units, function.as_bytes())
        })
    }
}

#[cfg(windows)]
struct LiveV8Host<'a> {
    session: &'a HostSession,
    io: Arc<dyn PipeIo>,
}

#[cfg(windows)]
impl crate::engine::v8::V8Host for LiveV8Host<'_> {
    fn architecture(&self) -> Architecture {
        Architecture::host()
    }

    fn resolve_export(&self, module: &str, function: &str) -> Option<usize> {
        let units: Vec<u16> = module.encode_utf16().collect();
        self.session
            .modules
            .function_address(&units, function.as_bytes())
    }

    fn module_filename(&self) -> Option<String> {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
        let module = unsafe { GetModuleHandleW(std::ptr::null()) };
        if module.is_null() {
            return None;
        }
        let mut units = [0u16; 32768];
        let len = unsafe { GetModuleFileNameW(module, units.as_mut_ptr(), units.len() as u32) };
        (len != 0).then(|| String::from_utf16_lossy(&units[..len as usize]))
    }

    fn module_file_size(&self) -> Option<i64> {
        self.module_filename()
            .and_then(|path| std::fs::metadata(path).ok())
            .map(|metadata| metadata.len() as i64)
    }

    fn file_exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }

    fn font_family(&self) -> Vec<u16> {
        let view = crate::dllmain::shared_mem_view();
        if view.is_null() {
            return Vec::new();
        }
        let shared = unsafe { &*view };
        nul_terminated_u16(&shared.font_family).to_vec()
    }

    fn font_size_relative(&self) -> f32 {
        let view = crate::dllmain::shared_mem_view();
        if view.is_null() {
            1.0
        } else {
            unsafe { (*view).font_size_relative }
        }
    }

    fn http_port(&mut self) -> i32 {
        super::jsbridge::listening_port()
    }

    fn log(&self, message: &str) {
        host_log(&self.io, HostInfo::Console, message.as_bytes());
    }

    fn process_id(&self) -> u32 {
        self.session.process_id()
    }

    fn install_hook(&mut self, request: &crate::engine::v8::V8HookRequest) -> bool {
        use crate::engine::v8::{
            V8HookKind, X64_STRING_NAMES, X86_STRING_NAMES, configure_v8_string_runtime,
        };
        if request.kind == V8HookKind::ContentBypass {
            let config = HookConfig::v8_content_bypass(self.architecture());
            let Some(param) = config.hook_param(request.address) else {
                return false;
            };
            return install_with_wire(
                self.session,
                request.address,
                config,
                RawHookParam::from(&param),
            )
            .is_ok();
        }
        if request.kind == V8HookKind::Clipboard {
            let config = HookConfig::v8_clipboard(self.architecture());
            let Some(param) = config.hook_param(request.address) else {
                return false;
            };
            return install_with_wire(
                self.session,
                request.address,
                config,
                RawHookParam::from(&param),
            )
            .is_ok();
        }
        if request.kind == V8HookKind::IsolateGetter {
            let config = HookConfig::v8_isolate_getter(self.architecture());
            let Some(param) = config.hook_param(request.address) else {
                return false;
            };
            return install_with_wire(
                self.session,
                request.address,
                config,
                RawHookParam::from(&param),
            )
            .is_ok();
        }
        if request.kind != V8HookKind::StringAccessor {
            return false;
        }
        let strings = match self.architecture() {
            Architecture::X64 => &X64_STRING_NAMES,
            Architecture::X86 => &X86_STRING_NAMES,
        };
        let module = crate::engine::v8::V8_MODULE_CANDIDATES
            .iter()
            .find(|&&module| {
                self.resolve_export(module, strings.length)
                    .is_some_and(|address| address == request.address)
            })
            .copied()
            .unwrap_or("");
        let Some(write_utf8) = self.resolve_export(module, strings.write_utf8) else {
            return false;
        };
        let Some(utf8_length) = self.resolve_export(module, strings.utf8_length) else {
            return false;
        };
        let (get_current, try_get_current) =
            crate::engine::v8::get_isolate_names(self.architecture());
        configure_v8_string_runtime(crate::engine::v8::V8StringRuntime {
            utf8_length,
            write_utf8,
            utf8_length_isolate: self
                .resolve_export(module, strings.utf8_length_isolate)
                .unwrap_or(0),
            write_utf8_isolate: self
                .resolve_export(module, strings.write_utf8_isolate)
                .unwrap_or(0),
            get_current_isolate: self
                .resolve_export(module, get_current)
                .or_else(|| self.resolve_export(module, try_get_current))
                .unwrap_or(0),
        });
        if self.session.wire_state(request.address).is_some() {
            return true;
        }
        let config = HookConfig::v8_string_accessor_for(self.architecture(), request.name);
        let Some(param) = config.hook_param(request.address) else {
            return false;
        };
        let raw = RawHookParam::from(&param);
        install_with_wire(self.session, request.address, config, raw).is_ok()
    }

    fn content_bypass_address(&self) -> Option<usize> {
        Some(crate::engine::v8::luna_content_bypass as *const () as usize)
    }

    fn set_dont_detach(&mut self) {
        crate::dllmain::DONT_DETACH.store(true, Ordering::SeqCst);
    }

    fn run_interrupt_script(
        &mut self,
        functions: &crate::engine::v8::V8FunctionSet,
        isolate: usize,
        script_source: &str,
    ) -> bool {
        let Ok(script_source) = std::ffi::CString::new(script_source) else {
            return false;
        };
        unsafe { crate::engine::v8::run_v8_script(functions, isolate, &script_source) }
    }

    fn call_get_current_isolate(&self, address: usize) -> Option<usize> {
        let get_current: unsafe extern "C" fn() -> usize = unsafe { std::mem::transmute(address) };
        let isolate = unsafe { get_current() };
        (isolate != 0).then_some(isolate)
    }
}

#[cfg(windows)]
struct LiveRenpyRuntime<'a> {
    session: &'a HostSession,
    exports: crate::engine::renpy_host::RenpyPythonExports,
    font_patch_registered: bool,
}

#[cfg(windows)]
static RENPY_FONT_PATCH: std::sync::LazyLock<
    Mutex<Option<crate::engine::renpy_host::RenpyPythonExports>>,
> = std::sync::LazyLock::new(|| Mutex::new(None));

#[cfg(windows)]
fn run_renpy_font_patch_callback() {
    let exports = RENPY_FONT_PATCH
        .lock()
        .expect("RenPy font patch lock poisoned")
        .take();
    if let Some(exports) = exports {
        let _ = unsafe { exports.run_script(crate::engine::renpy_host::RENPY_HOOK_FONT_SOURCE) };
    }
}

#[cfg(windows)]
impl crate::engine::renpy_host::RenpyRuntimeHost for LiveRenpyRuntime<'_> {
    fn install_call_host_hook(&mut self, architecture: Architecture) -> bool {
        let address =
            crate::engine::renpy_host::luna_internal_renpy_call_host as *const () as usize;
        let config = HookConfig::call_host_config(architecture);
        let Some(param) = config.hook_param(address) else {
            return false;
        };
        install_with_wire(self.session, address, config, RawHookParam::from(&param)).is_ok()
    }

    fn run_python_source(&mut self, source: &str) -> bool {
        unsafe { self.exports.run_script(source) }
    }

    fn set_font_patch_source(&mut self, _source: &'static str) {
        *RENPY_FONT_PATCH
            .lock()
            .expect("RenPy font patch lock poisoned") = Some(self.exports);
        self.font_patch_registered = true;
    }

    fn set_dont_detach(&mut self) {
        crate::dllmain::DONT_DETACH.store(true, Ordering::SeqCst);
    }
}

pub(super) fn hijack_on_connect(session: &HostSession, io: &Arc<dyn PipeIo>) {
    let scan = live_scan_evidence(Architecture::host());
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::host(), check_files())
            .with_resource_bytes(live_main_resource_bytes())
            .with_string_file_info(live_main_string_file_info()),
        scan,
        live_export_evidence(session, Architecture::host()),
    );
    let attach = SessionAttach {
        session,
        io: io.clone(),
    };
    #[cfg(windows)]
    configure_live_v8_string_callbacks(session);
    let report = hijack::hijack(&inputs, &attach);
    for engine_name in &report.matched {
        notify_engine_detected(io, engine_name);
    }
    let mut attached = report.any_attached();
    #[cfg(windows)]
    {
        let mut v8 = LiveV8Host {
            session,
            io: io.clone(),
        };
        if crate::engine::v8::try_hook_v8(&mut v8) {
            notify_engine_detected(io, "V8");
            host_log(
                io,
                HostInfo::Console,
                b"attach success: V8 runtime script path",
            );
            attached = true;
        }
    }
    #[cfg(windows)]
    if try_attach_renpy(session, io, &inputs.exports) {
        notify_engine_detected(io, "RenPy");
        host_log(
            io,
            HostInfo::Console,
            b"attach success: RenPy Python bridge",
        );
        attached = true;
    }
    #[cfg(windows)]
    if try_attach_unity(session) {
        notify_engine_detected(io, "Unity");
        host_log(
            io,
            HostInfo::Console,
            b"attach success: Unity mono/il2cpp C# hook",
        );
        attached = true;
    }
    if !attached {
        if kirikiri::try_attach_kirikiri32(session, &inputs.detection, &attach) {
            notify_engine_detected(io, "KiriKiri");
            host_log(io, HostInfo::Console, b"attach success: KiriKiri");
            return;
        }

        let installer = SessionPcInstaller {
            session,
            io: io.clone(),
        };
        let gdi = hijackfuns::hook_gdi_gdiplus_d3dx(&installer, None);
        let other = hijackfuns::hook_other_pc(&installer, None);
        host_log(
            io,
            HostInfo::Console,
            format!("no engine matched; GDI/PC fallback hooks installed: {gdi} + {other}")
                .as_bytes(),
        );
    }
}

fn live_main_string_file_info() -> Vec<String> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    module_string_file_info(base)
}

fn module_string_file_info(base: usize) -> Vec<String> {
    use pelite::resources::Name;

    if base == 0 {
        return Vec::new();
    }
    let view = unsafe { pelite::pe::PeView::module(base as *const u8) };
    let Ok(resources) = pelite::pe::Pe::resources(view) else {
        return Vec::new();
    };
    let Ok(version_dir) = resources
        .root()
        .map_err(|_| ())
        .and_then(|root| root.get_dir(Name::VERSION).map_err(|_| ()))
    else {
        return Vec::new();
    };
    let mut values = Vec::new();
    for name_entry in version_dir.entries() {
        let Some(Ok(name_dir)) = name_entry.entry().ok().map(|entry| entry.dir().ok_or(())) else {
            continue;
        };
        for lang_entry in name_dir.entries() {
            let Some(data) = lang_entry.entry().ok().and_then(|entry| entry.data()) else {
                continue;
            };
            if let Ok(bytes) = data.bytes() {
                values.extend(crate::engine::check::string_file_info_values(bytes));
            }
        }
    }
    values
}

fn live_main_resource_bytes() -> Vec<u8> {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    const MAX_RESOURCE_BYTES: usize = 64 * 1024 * 1024;
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
    if base == 0 {
        return Vec::new();
    }
    let Some(dos) = read_live_bytes(base, 64) else {
        return Vec::new();
    };
    if dos.get(..2) != Some(b"MZ") {
        return Vec::new();
    }
    let Some(pe_offset) = read_u32_at(&dos, 0x3c).map(|value| value as usize) else {
        return Vec::new();
    };
    if pe_offset > 16 * 1024 * 1024 {
        return Vec::new();
    }
    let Some(nt_address) = base.checked_add(pe_offset) else {
        return Vec::new();
    };
    let Some(coff) = read_live_bytes(nt_address, 24) else {
        return Vec::new();
    };
    if coff.get(..4) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let optional_size = u16::from_le_bytes([coff[20], coff[21]]) as usize;
    let Some(nt_len) = 24usize.checked_add(optional_size) else {
        return Vec::new();
    };
    let Some(nt) = read_live_bytes(nt_address, nt_len) else {
        return Vec::new();
    };
    let Some(magic_bytes) = nt.get(24..26) else {
        return Vec::new();
    };
    let magic = u16::from_le_bytes([magic_bytes[0], magic_bytes[1]]);
    let directory_offset = match magic {
        0x10b => 24 + 96,
        0x20b => 24 + 112,
        _ => return Vec::new(),
    };
    let resource_entry = directory_offset + 2 * 8;
    if optional_size < resource_entry + 8 - 24 || nt.len() < resource_entry + 8 {
        return Vec::new();
    }
    let Some(resource_rva) = read_u32_at(&nt, resource_entry).map(|value| value as usize) else {
        return Vec::new();
    };
    let Some(resource_size) = read_u32_at(&nt, resource_entry + 4).map(|value| value as usize)
    else {
        return Vec::new();
    };
    let size_of_image = read_u32_at(&nt, 24 + 56).unwrap_or(0) as usize;
    if resource_rva == 0
        || resource_size == 0
        || resource_size > MAX_RESOURCE_BYTES
        || resource_rva
            .checked_add(resource_size)
            .is_none_or(|end| end > size_of_image)
    {
        return Vec::new();
    }
    let Some(address) = base.checked_add(resource_rva) else {
        return Vec::new();
    };
    read_live_bytes(address, resource_size).unwrap_or_default()
}

#[cfg(windows)]
fn read_live_bytes(address: usize, len: usize) -> Option<Vec<u8>> {
    if address == 0 || len == 0 {
        return None;
    }
    let end = address.checked_add(len)?;
    let mut cursor = address;
    let mut bytes = Vec::with_capacity(len);
    while cursor < end {
        let span = crate::discovery::readable_span_from(cursor)?;
        let take = (end - cursor).min(span.len());
        if take == 0 {
            return None;
        }

        let part = unsafe { std::slice::from_raw_parts(cursor as *const u8, take) };
        bytes.extend_from_slice(part);
        cursor = cursor.checked_add(take)?;
    }
    Some(bytes)
}

#[cfg(windows)]
fn read_u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn try_attach_renpy(
    session: &HostSession,
    _io: &Arc<dyn PipeIo>,
    evidence: &ExportEvidence,
) -> bool {
    let python2_format_hooked = install_python2_format_hook(session, evidence);

    let hookrenpy_ok = attach_hookrenpy(session, evidence);

    let python3_format_hooked =
        if !python2_format_hooked && Architecture::host() == Architecture::X64 {
            install_python3_format_hook(session, evidence)
        } else {
            false
        };

    python2_format_hooked || hookrenpy_ok || python3_format_hooked
}

fn attach_hookrenpy(session: &HostSession, evidence: &ExportEvidence) -> bool {
    let Some(module) = crate::engine::renpy_host::py_runtime_modules(evidence)
        .into_iter()
        .find(|module| crate::engine::renpy_host::hookrenpy_module_allowed(module))
    else {
        return false;
    };
    let Some(exports) =
        crate::engine::renpy_host::RenpyPythonExports::from_input(evidence, &module)
    else {
        return false;
    };
    let mut runtime = LiveRenpyRuntime {
        session,
        exports,
        font_patch_registered: false,
    };
    if !crate::engine::renpy_host::hookrenpy_runtime(&mut runtime, Architecture::host()) {
        return false;
    }

    let _ = runtime.font_patch_registered;
    true
}

fn install_python2_format_hook(session: &HostSession, evidence: &ExportEvidence) -> bool {
    let Some(found) = crate::engine::python2::find_format_hook_candidate(evidence) else {
        return false;
    };
    if let Some(address) = found.from_unicode {
        crate::engine::python2::set_py2_from_unicode(address);
    }
    install_format_candidate(session, &found.candidate)
}

fn install_python3_format_hook(session: &HostSession, evidence: &ExportEvidence) -> bool {
    let Some(found) = crate::engine::python3::find_format_hook_candidate(evidence) else {
        return false;
    };
    if let Some(address) = found.from_kind_and_data {
        crate::engine::python3::set_py3_from_kind_and_data(address);
    }
    install_format_candidate(session, &found.candidate)
}

#[cfg(windows)]
fn try_attach_unity(session: &HostSession) -> bool {
    use crate::engine::mono::csharp_hook_groups;
    use crate::engine::unity_runtime::{
        Il2CppRuntimeApis, MonoRuntimeApis, UnityRuntime, clear_unity_runtime, set_unity_runtime,
    };

    const MODULES: &[(&str, bool)] = &[
        ("mono.dll", false),
        ("mono-2.0-bdwgc.dll", false),
        ("GameAssembly.dll", true),
    ];

    for &(module_name, is_il2cpp) in MODULES {
        let units: Vec<u16> = module_name.encode_utf16().collect();
        let probe: &[u8] = if is_il2cpp {
            b"il2cpp_domain_get"
        } else {
            b"mono_get_root_domain"
        };
        if session.modules.function_address(&units, probe).is_none() {
            continue;
        }

        let resolve = |name: &str| session.modules.function_address(&units, name.as_bytes());
        let runtime = if is_il2cpp {
            UnityRuntime::Il2Cpp(Il2CppRuntimeApis::resolve(resolve))
        } else {
            UnityRuntime::Mono(MonoRuntimeApis::resolve(resolve))
        };
        set_unity_runtime(runtime);

        let mut succeeded = false;
        for group in csharp_hook_groups(Architecture::host()) {
            for info in group.hooks {
                let Some(address) = runtime.get_method_pointer(
                    info.dll,
                    info.namespace,
                    info.class,
                    info.method,
                    info.args_count,
                    group.strict,
                ) else {
                    continue;
                };
                let config = HookConfig::csharp_hook(Architecture::host(), info);
                succeeded |= install_format_candidate(session, &HookCandidate { address, config });
            }
        }

        if succeeded {
            return true;
        }
        clear_unity_runtime();
    }
    false
}

fn install_format_candidate(session: &HostSession, candidate: &HookCandidate) -> bool {
    let address = candidate.address;
    let config = candidate.config;
    let Some(param) = config.hook_param(address) else {
        return false;
    };
    install_with_wire(session, address, config, RawHookParam::from(&param)).is_ok()
}

#[cfg(windows)]
fn configure_live_v8_string_callbacks(session: &HostSession) {
    use crate::engine::v8::{
        V8_MODULE_CANDIDATES, V8StringRuntime, X64_STRING_NAMES, X86_STRING_NAMES,
        configure_v8_string_runtime, get_isolate_names,
    };
    let strings = match Architecture::host() {
        Architecture::X64 => &X64_STRING_NAMES,
        Architecture::X86 => &X86_STRING_NAMES,
    };
    let (get_current, try_get_current) = get_isolate_names(Architecture::host());
    for module in V8_MODULE_CANDIDATES {
        let units: Vec<u16> = module.encode_utf16().collect();
        let resolve = |name: &str| session.modules.function_address(&units, name.as_bytes());
        let Some(write_utf8) = resolve(strings.write_utf8) else {
            continue;
        };
        let Some(utf8_length) = resolve(strings.utf8_length) else {
            continue;
        };
        configure_v8_string_runtime(V8StringRuntime {
            utf8_length,
            write_utf8,
            utf8_length_isolate: resolve(strings.utf8_length_isolate).unwrap_or(0),
            write_utf8_isolate: resolve(strings.write_utf8_isolate).unwrap_or(0),
            get_current_isolate: resolve(get_current)
                .or_else(|| resolve(try_get_current))
                .unwrap_or(0),
        });
        return;
    }
}

pub(super) fn live_scan_evidence(architecture: Architecture) -> ScanEvidence {
    use crate::discovery::{PageProtection, query_module_limits, readable_ranges};
    use windows_sys::Win32::System::LibraryLoader::{GetModuleFileNameW, GetModuleHandleW};
    let empty = || ScanEvidence::new(architecture, [] as [ScanRange; 0]);
    let module = unsafe { GetModuleHandleW(std::ptr::null()) };
    if module.is_null() {
        return empty();
    }
    let process_name = {
        let mut name_buf = [0u16; 260];
        let len =
            unsafe { GetModuleFileNameW(module, name_buf.as_mut_ptr(), name_buf.len() as u32) };
        if len == 0 {
            None
        } else {
            Some(String::from_utf16_lossy(&name_buf[..len as usize]))
        }
    };
    let empty = || {
        let evidence = ScanEvidence::new(architecture, [] as [ScanRange; 0]);
        match &process_name {
            Some(name) => evidence.with_process_name(name.clone()),
            None => evidence,
        }
    };
    let Ok((start, stop)) = query_module_limits(module as usize, 0, PageProtection::ReadOnly)
    else {
        return empty();
    };
    if stop <= start {
        return empty();
    }
    let Ok(ranges) = readable_ranges(start, stop - start) else {
        return empty();
    };
    let mut scan = Vec::new();
    let mut readable_main = Vec::new();
    for range in ranges {
        if let Ok(bytes) = range.read()
            && let Some(scan_range) = ScanRange::new(range.base(), bytes, range.is_executable())
        {
            readable_main.push(scan_range.clone());
            if range.is_executable() {
                scan.push(scan_range);
            }
        }
    }

    let mut loaded_modules = Vec::new();
    for &module_name in crate::engine::evidence_snapshot::LIVE_HELPER_MODULES {
        let Ok(module) = crate::discovery::loaded_module(module_name) else {
            continue;
        };
        loaded_modules.push(module_name.to_string());
        let Ok(memory_ranges) = module.ranges(false) else {
            continue;
        };
        for range in memory_ranges {
            if let Ok(bytes) = range.read()
                && let Some(scan_range) = ScanRange::new(range.base(), bytes, range.is_executable())
            {
                scan.push(scan_range.with_module_base(module_name, module.base()));
            }
        }
    }
    for &(prefix, suffix) in crate::engine::evidence_snapshot::LIVE_HELPER_MODULE_GLOBS {
        let Ok((module_name, module)) = crate::discovery::loaded_module_glob(prefix, suffix) else {
            continue;
        };
        loaded_modules.push(module_name.clone());
        let Ok(memory_ranges) = module.ranges(false) else {
            continue;
        };
        for range in memory_ranges {
            if let Ok(bytes) = range.read()
                && let Some(scan_range) = ScanRange::new(range.base(), bytes, range.is_executable())
            {
                scan.push(scan_range.with_module_base(module_name.clone(), module.base()));
            }
        }
    }
    let evidence = ScanEvidence::new(architecture, scan)
        .with_readable_main_ranges(readable_main)
        .with_loaded_modules(loaded_modules);
    match process_name {
        Some(name) => evidence.with_process_name(name),
        None => evidence,
    }
}

fn live_export_evidence(session: &HostSession, architecture: Architecture) -> ExportEvidence {
    let mut exports = Vec::new();
    for (module, symbol) in hijack::required_exports() {
        let module_units: Vec<u16> = module.encode_utf16().collect();
        if let Some(address) = session
            .modules
            .function_address(&module_units, symbol.as_bytes())
        {
            exports.push(ExportSymbol::new(*module, *symbol, address));
        }
    }
    for module in crate::engine::renpy_host::PYTHON_MODULE_CANDIDATES.iter() {
        let module_units: Vec<u16> = module.encode_utf16().collect();
        for symbol in [
            crate::engine::renpy_host::PY_GIL_STATE_ENSURE,
            crate::engine::renpy_host::PY_GIL_STATE_RELEASE,
            crate::engine::renpy_host::PY_RUN_SIMPLE_STRING,
            crate::engine::renpy_host::PY_IMPORT_IMPORT_MODULE,
            crate::engine::python2::SYMBOL,
            crate::engine::python2::FROM_OBJECT,
            crate::engine::python2::FROM_UNICODE,
            crate::engine::python3::SYMBOL,
            crate::engine::python3::FROM_KIND_AND_DATA,
        ] {
            if let Some(address) = session
                .modules
                .function_address(&module_units, symbol.as_bytes())
            {
                exports.push(ExportSymbol::new(module.as_str(), symbol, address));
            }
        }
    }
    ExportEvidence::new(architecture, exports)
}

#[cfg(test)]
mod string_file_info_tests {
    #[test]
    fn module_string_file_info_reads_loaded_kernel32() {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        let name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let base = unsafe { GetModuleHandleW(name.as_ptr()) } as usize;
        let values = super::module_string_file_info(base);
        assert!(values.iter().any(|v| v.contains("Microsoft")), "{values:?}");
    }
}
