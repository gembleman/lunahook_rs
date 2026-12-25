use super::*;
use crate::engine::{
    ExportEvidence, ExportSymbol,
    python2::{Python2Adapter, is_python2_module, python2_minor},
    python3::{Python3Adapter, is_python3_module},
};
use crate::params::FilterFun;
use std::sync::atomic::{AtomicUsize, Ordering};

static FAKE_GIL_ENSURE: AtomicUsize = AtomicUsize::new(0);
static FAKE_GIL_RELEASE: AtomicUsize = AtomicUsize::new(0);
static FAKE_RUN: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn fake_gil_ensure() -> usize {
    FAKE_GIL_ENSURE.fetch_add(1, Ordering::Relaxed);
    7
}

unsafe extern "C" fn fake_gil_release(_state: usize) {
    FAKE_GIL_RELEASE.fetch_add(1, Ordering::Relaxed);
}

unsafe extern "C" fn fake_run(_source: *const std::ffi::c_char) -> i32 {
    FAKE_RUN.fetch_add(1, Ordering::Relaxed);
    -1
}

struct FakeRuntime {
    installed: bool,
    ran: Vec<String>,
    patch: Option<&'static str>,
    dont_detach: bool,
}

impl RenpyRuntimeHost for FakeRuntime {
    fn install_call_host_hook(&mut self, _architecture: Architecture) -> bool {
        self.installed = true;
        true
    }

    fn run_python_source(&mut self, source: &str) -> bool {
        self.ran.push(source.to_owned());
        true
    }

    fn set_font_patch_source(&mut self, source: &'static str) {
        self.patch = Some(source);
    }

    fn set_dont_detach(&mut self) {
        self.dont_detach = true;
    }
}

#[test]
fn python_exports_run_script_with_gil_and_allow_python_error() {
    FAKE_GIL_ENSURE.store(0, Ordering::Relaxed);
    FAKE_GIL_RELEASE.store(0, Ordering::Relaxed);
    FAKE_RUN.store(0, Ordering::Relaxed);
    let exports = RenpyPythonExports {
        gil_state_ensure: fake_gil_ensure as *const () as usize,
        gil_state_release: fake_gil_release as *const () as usize,
        run_simple_string: fake_run as *const () as usize,
        import_module: 0x4000,
    };
    assert!(unsafe { exports.run_script("pass") });
    assert_eq!(FAKE_GIL_ENSURE.load(Ordering::Relaxed), 1);
    assert_eq!(FAKE_RUN.load(Ordering::Relaxed), 1);
    assert_eq!(FAKE_GIL_RELEASE.load(Ordering::Relaxed), 1);

    assert!(!unsafe { exports.run_script("bad\0source") });
    assert_eq!(FAKE_RUN.load(Ordering::Relaxed), 1);
}

#[test]
fn hookrenpy_runtime_runs_text_then_defers_font_and_keeps_dll_alive() {
    let mut host = FakeRuntime {
        installed: false,
        ran: Vec::new(),
        patch: None,
        dont_detach: false,
    };
    assert!(hookrenpy_runtime(&mut host, Architecture::X64));
    assert!(host.installed);
    assert_eq!(host.ran, vec![RENPY_HOOK_TEXT_SOURCE.to_owned()]);
    assert_eq!(host.patch, Some(RENPY_HOOK_FONT_SOURCE));
    assert!(host.dont_detach);
    assert!(run_font_patch(&mut host));
    assert_eq!(host.ran.len(), 2);
    assert_eq!(host.ran[1], RENPY_HOOK_FONT_SOURCE);
}

fn runtime_exports(base: usize) -> Vec<ExportSymbol> {
    [
        PY_GIL_STATE_ENSURE,
        PY_GIL_STATE_RELEASE,
        PY_RUN_SIMPLE_STRING,
        PY_IMPORT_IMPORT_MODULE,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, s)| ExportSymbol::new("python27.dll", s, base + i * 0x1000))
    .collect()
}

fn py27_evidence(arch: Architecture, base: usize) -> ExportEvidence {
    let mut exports = runtime_exports(base);
    exports.push(ExportSymbol::new(
        "lunahook_rs.dll",
        RENPY_CALL_HOST,
        0x2000,
    ));
    ExportEvidence::new(arch, exports)
}

#[test]
fn export_returns_its_argument() {
    let units: [u16; 3] = ['a' as u16, 0x3069, 0];
    assert_eq!(
        luna_internal_renpy_call_host(units.as_ptr(), 0),
        units.as_ptr()
    );

    assert_eq!(
        luna_internal_renpy_call_host(units.as_ptr(), 7),
        units.as_ptr()
    );
}

#[test]
fn call_host_config_matches_original_flags_and_getarg_sources() {
    let expected = HookType::USING_STRING
        | HookType::CODEC_UTF16
        | HookType::EMBED_ABLE
        | HookType::EMBED_AFTER_NEW
        | HookType::NO_CONTEXT
        | HookType::FULL_STRING;
    for arch in [Architecture::X64, Architecture::X86] {
        let config = HookConfig::call_host_config(arch);
        assert_eq!(config.hook_type, expected, "{arch:?}");
        assert_eq!(config.architecture, arch);
        assert_eq!(config.extraction.encoding, SourceEncoding::Utf16);
        assert!(config.filter.is_some());
        assert!(config.text_fun.is_none());
    }

    let x64 = HookConfig::call_host_config(Architecture::X64);
    assert_eq!(
        x64.extraction.source,
        ExtractionSource::Register(Register::Rcx)
    );
    assert_eq!(
        x64.split,
        Some(SplitSpec {
            source: ExtractionSource::Register(Register::Rdx),
            indirect: None,
        })
    );

    let x86 = HookConfig::call_host_config(Architecture::X86);
    assert_eq!(
        x86.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    assert_eq!(
        x86.split,
        Some(SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
            indirect: None,
        })
    );
}

#[test]
#[allow(unpredictable_function_pointer_comparisons)]
fn call_host_hook_param_carries_original_offsets_and_split() {
    let param = HookConfig::call_host_config(Architecture::X64)
        .hook_param(0x1000)
        .unwrap();

    assert_eq!(param.offset, Register::Rcx.reg_offset());
    assert_eq!(param.split, Register::Rdx.reg_offset());
    assert_eq!(param.name[..11], *b"hookrenpy\0\0");
    let flags = param.flags;
    assert!(flags.contains(HookType::USING_SPLIT));
    assert!(flags.contains(HookType::USING_STRING));
    assert!(flags.contains(HookType::CODEC_UTF16));
    assert!(flags.contains(HookType::EMBED_ABLE));
    assert!(flags.contains(HookType::EMBED_AFTER_NEW));
    assert!(flags.contains(HookType::NO_CONTEXT));
    assert!(flags.contains(HookType::FULL_STRING));
    assert!(!flags.contains(HookType::SPLIT_INDIRECT));
    assert!(param.filter_fun == Some(renpy_common_filter as FilterFun));

    let x86p = HookConfig::call_host_config(Architecture::X86)
        .hook_param(0x1000)
        .unwrap();
    assert_eq!(x86p.offset, 4);
    assert_eq!(x86p.split, 8);
}

#[test]
fn py_runtime_modules_requires_all_four_on_one_module() {
    let input = ExportEvidence::new(Architecture::X64, runtime_exports(0x1000));
    assert_eq!(py_runtime_modules(&input), vec!["python27.dll"]);

    let mut exports: Vec<ExportSymbol> = runtime_exports(0x1000)
        .into_iter()
        .filter(|e| e.symbol != PY_IMPORT_IMPORT_MODULE)
        .map(|e| ExportSymbol::new("python310.dll", e.symbol, e.address))
        .collect();
    exports.push(ExportSymbol::new(
        "python310.dll",
        PY_IMPORT_IMPORT_MODULE,
        0x4000,
    ));
    let input = ExportEvidence::new(Architecture::X64, exports);
    assert_eq!(py_runtime_modules(&input), vec!["python310.dll"]);

    let split = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("python27.dll", PY_GIL_STATE_ENSURE, 0x1000),
            ExportSymbol::new("python27.dll", PY_GIL_STATE_RELEASE, 0x2000),
            ExportSymbol::new("python310.dll", PY_RUN_SIMPLE_STRING, 0x3000),
            ExportSymbol::new("python310.dll", PY_IMPORT_IMPORT_MODULE, 0x4000),
        ],
    );
    assert!(py_runtime_modules(&split).is_empty());
}

#[test]
fn self_export_lookup_is_case_sensitive_on_symbol_case_insensitive_module() {
    let input = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "LunaHook_RS.DLL",
            RENPY_CALL_HOST,
            0x2000,
        )],
    );
    assert_eq!(self_export_address(&input), Some(0x2000));

    let wrong = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new(
            "lunahook_rs.dll",
            "Luna_Internal_Renpy_Call_Host",
            0x2000,
        )],
    );
    assert_eq!(self_export_address(&wrong), None);
}

#[test]
fn discover_requires_both_runtime_gate_and_self_export() {
    let bridge = RenpyHostBridge;

    let input = py27_evidence(Architecture::X64, 0x1000);
    let found = bridge.discover(&input).candidates().to_vec();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].address, 0x2000);
    assert_eq!(found[0].config.name, "hookrenpy");

    let no_self = ExportEvidence::new(Architecture::X64, runtime_exports(0x1000));
    assert_eq!(bridge.discover(&no_self), DiscoveryResult::NoMatch);

    let partial: Vec<ExportSymbol> = runtime_exports(0x1000)
        .into_iter()
        .take(3)
        .chain([ExportSymbol::new(
            "lunahook_rs.dll",
            RENPY_CALL_HOST,
            0x2000,
        )])
        .collect();
    let input = ExportEvidence::new(Architecture::X64, partial);
    assert_eq!(bridge.discover(&input), DiscoveryResult::NoMatch);

    let empty = ExportEvidence::new(Architecture::X86, []);
    assert_eq!(bridge.discover(&empty), DiscoveryResult::NoMatch);
}

#[test]
fn discover_py_accepts_only_gated_modules() {
    let bridge = RenpyHostBridge;

    let input = py27_evidence(Architecture::X64, 0x1000);
    let gate_accepts = |_module: &str| true;
    let found = bridge
        .discover_py(&input, gate_accepts)
        .candidates()
        .to_vec();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].address, 0x2000);

    let gate_rejects_py27 = |module: &str| module.eq_ignore_ascii_case("python310.dll");
    assert_eq!(
        bridge.discover_py(&input, gate_rejects_py27),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn is_using_embed_walks_used_entries() {
    use crate::protocol::ThreadParam;
    let mut table: Vec<EmbedThreadParam> = (0..32)
        .map(|_| EmbedThreadParam {
            used: 0,
            tp: ThreadParam {
                process_id: 0,
                addr: 0,
                ctx: 0,
                ctx2: 0,
            },
        })
        .collect();

    assert!(!renpy_is_using_embed(&table, 0x1000, 0, true));
    assert!(!renpy_is_using_embed(&table, 0x1000, 0, false));

    table[3].used = 1;
    table[3].tp.addr = 0x9999;
    assert!(renpy_is_using_embed(&table, 0x1000, 0, false));

    assert!(!renpy_is_using_embed(&table, 0x1000, 0, true));
    table[3].tp.addr = 0x1000;
    assert!(!renpy_is_using_embed(&table, 0x1000, 7, true));
    table[3].tp.ctx2 = 5;
    assert!(renpy_is_using_embed(&table, 0x1000, 5, true));
}

#[test]
fn x86_python2_half_falls_back_to_bridge_when_format_absent() {
    let input = py27_evidence(Architecture::X86, 0x1000);
    let result = Python2Adapter.discover(&input);
    let candidates = result.candidates().to_vec();
    assert_eq!(candidates.len(), 1, "f3 bridge covers x86 python2.7");
    assert_eq!(candidates[0].address, 0x2000);
    assert_eq!(candidates[0].config.name, "hookrenpy");
    assert_eq!(candidates[0].config.architecture, Architecture::X86);
}

#[test]
fn x64_python3_half_falls_back_to_bridge_when_format_absent() {
    let mut exports = runtime_exports(0x1000)
        .into_iter()
        .map(|e| ExportSymbol::new("python310.dll", e.symbol, e.address))
        .collect::<Vec<_>>();
    exports.push(ExportSymbol::new(
        "lunahook_rs.dll",
        RENPY_CALL_HOST,
        0x2000,
    ));
    let input = ExportEvidence::new(Architecture::X64, exports);
    let result = Python3Adapter.discover(&input);
    let candidates = result.candidates().to_vec();
    assert_eq!(candidates.len(), 1, "f2 bridge covers python3");
    assert_eq!(candidates[0].address, 0x2000);
    assert_eq!(candidates[0].config.name, "hookrenpy");
}

#[test]
fn python_module_candidates_covers_full_original_range_in_order() {
    let modules = PYTHON_MODULE_CANDIDATES.as_slice();
    assert_eq!(modules.len(), 60);

    assert_eq!(modules[0], "python20.dll");
    assert_eq!(modules[8], "python28.dll");
    assert_eq!(modules[9], "libpython2.0.dll");
    assert_eq!(modules[17], "libpython2.8.dll");
    assert_eq!(modules[18], "python30.dll");
    assert_eq!(modules[38], "python320.dll");
    assert_eq!(modules[39], "libpython3.0.dll");
    assert_eq!(modules[59], "libpython3.20.dll");

    let last_python2_index = 17;
    let first_python3_index = 18;
    assert!(last_python2_index < first_python3_index);
}

#[test]
fn python_module_candidates_matches_is_python2_module_and_is_python3_module() {
    let modules = PYTHON_MODULE_CANDIDATES.as_slice();

    for module in modules {
        let is_py2 = is_python2_module(module);
        let is_py3 = is_python3_module(module);
        assert!(
            is_py2 ^ is_py3,
            "{module} must match exactly one of is_python2_module/is_python3_module"
        );
    }

    for minor in 0..=8u8 {
        let python2x = format!("python2{minor}.dll");
        let libpython2 = format!("libpython2.{minor}.dll");
        assert!(is_python2_module(&python2x));
        assert!(is_python2_module(&libpython2));
        assert!(modules.iter().any(|m| m == &python2x));
        assert!(modules.iter().any(|m| m == &libpython2));
    }
    for minor in 0..=20u8 {
        let python3x = format!("python3{minor}.dll");
        let libpython3 = format!("libpython3.{minor}.dll");
        assert!(is_python3_module(&python3x));
        assert!(is_python3_module(&libpython3));
        assert!(modules.iter().any(|m| m == &python3x));
        assert!(modules.iter().any(|m| m == &libpython3));
    }
}

#[test]
fn hookrenpy_module_allowed_skips_only_python2_minor_six_or_less() {
    for minor in 0..=6u8 {
        let module = format!("python2{minor}.dll");
        assert!(python2_minor(&module).is_some_and(|m| m <= 6));
        assert!(
            !hookrenpy_module_allowed(&module),
            "{module} must be skipped"
        );
        let lib_module = format!("libpython2.{minor}.dll");
        assert!(!hookrenpy_module_allowed(&lib_module));
    }
    for minor in 7..=8u8 {
        let module = format!("python2{minor}.dll");
        assert!(
            hookrenpy_module_allowed(&module),
            "{module} must be allowed"
        );
    }

    assert!(hookrenpy_module_allowed("python310.dll"));
    assert!(hookrenpy_module_allowed("libpython3.12.dll"));
    assert!(hookrenpy_module_allowed("kernel32.dll"));
}
