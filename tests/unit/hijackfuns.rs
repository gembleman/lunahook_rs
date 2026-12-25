use super::*;
use crate::embed::HookFontType;
use crate::pchooks::PcHookGroup;
use std::sync::Mutex as StdMutex;

#[derive(Debug, Default)]
struct FakeInstaller {
    modules: Vec<String>,
    exports: Vec<(&'static str, &'static str, usize)>,
    installed: StdMutex<Vec<(String, String, usize)>>,
    logs: StdMutex<Vec<String>>,
    rejected_function: Option<&'static str>,
}

impl FakeInstaller {
    fn new(modules: &[&str], exports: &[(&'static str, &'static str, usize)]) -> Self {
        Self {
            modules: modules.iter().map(|m| m.to_string()).collect(),
            exports: exports.to_vec(),
            installed: StdMutex::new(Vec::new()),
            logs: StdMutex::new(Vec::new()),
            rejected_function: None,
        }
    }
    fn installed(&self) -> Vec<(String, String, usize)> {
        self.installed.lock().unwrap().clone()
    }
    fn logs(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }
}

impl PcHookInstaller for FakeInstaller {
    fn log(&self, message: &str) {
        self.logs.lock().unwrap().push(message.to_string());
    }
    fn module_loaded(&self, module: &str) -> bool {
        self.modules.iter().any(|m| m == module)
    }
    fn resolve_export(&self, module: &str, function: &str) -> Option<usize> {
        if !self.module_loaded(module) {
            return None;
        }
        self.exports
            .iter()
            .find(|(m, f, _)| *m == module && *f == function)
            .map(|(_, _, address)| *address)
    }
    fn install(&self, raw: &RawHookParam, address: usize) -> bool {
        let module = String::from_utf16_lossy(nul_terminated_u16(&raw.module));
        let function = String::from_utf8_lossy(nul_terminated_u8(&raw.function));
        if self.rejected_function == Some(function.as_ref()) {
            return false;
        }
        self.installed
            .lock()
            .unwrap()
            .push((module, function.to_string(), address));
        true
    }
}

fn group_exports(group: PcHookGroup, base: usize) -> Vec<(&'static str, &'static str, usize)> {
    group
        .fixed_hook_defs()
        .into_iter()
        .enumerate()
        .map(|(index, def)| (def.module, def.function, base + index))
        .collect()
}

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn other_exports() -> Vec<(&'static str, &'static str, usize)> {
    group_exports(PcHookGroup::Other, 0x1000)
}

#[test]
fn font_plan_matches_gdi_and_conversion_exports() {
    let requested = HookFontType::F_CREATE_FONT_A
        | HookFontType::F_GET_GLYPH_OUTLINE_A
        | HookFontType::F_GET_TEXT_EXTENT_EX_POINT_W
        | HookFontType::F_TEXTOUT_W
        | HookFontType::F_EXTTEXTOUT_W
        | HookFontType::F_CHARNEXT_A
        | HookFontType::F_MULTIBYTE_TO_WIDE_CHAR;
    let plan = font_hook_plan(requested);
    assert!(
        plan.installable
            .contains(HookFontType::F_GET_GLYPH_OUTLINE_A)
    );
    assert!(
        plan.installable
            .contains(HookFontType::F_GET_TEXT_EXTENT_EX_POINT_W)
    );
    assert!(plan.installable.contains(HookFontType::F_TEXTOUT_W));
    assert!(plan.installable.contains(HookFontType::F_CHARNEXT_A));
    assert!(
        plan.installable
            .contains(HookFontType::F_MULTIBYTE_TO_WIDE_CHAR)
    );
    #[cfg(windows)]
    {
        assert!(plan.installable.contains(HookFontType::F_CREATE_FONT_A));
        assert!(plan.installable.contains(HookFontType::F_EXTTEXTOUT_W));
    }
    #[cfg(not(windows))]
    {
        assert!(plan.unsupported.contains(HookFontType::F_CREATE_FONT_A));
        assert!(plan.unsupported.contains(HookFontType::F_EXTTEXTOUT_W));
    }
    assert_eq!(plan.installable & plan.unsupported, HookFontType::empty());
}

#[test]
fn font_hooks_install_only_requested_exports_and_respect_hookonce() {
    let _serial = serial();
    clear_hookonce();
    let exports = vec![
        ("gdi32.dll", "GetGlyphOutlineA", 0x5100),
        ("gdi32.dll", "TextOutW", 0x5101),
        ("user32.dll", "DrawTextA", 0x5102),
        ("kernel32.dll", "MultiByteToWideChar", 0x5103),
    ];
    let installer = FakeInstaller::new(&["gdi32.dll", "user32.dll", "kernel32.dll"], &exports);
    let flags = HookFontType::F_GET_GLYPH_OUTLINE_A
        | HookFontType::F_TEXTOUT_W
        | HookFontType::F_DRAWTEXT_A
        | HookFontType::F_MULTIBYTE_TO_WIDE_CHAR;
    assert_eq!(hook_font_functions(&installer, flags), exports.len());
    assert_eq!(hook_font_functions(&installer, flags), 0);
    assert_eq!(installer.installed().len(), exports.len());
    assert_eq!(
        installer
            .installed()
            .iter()
            .map(|(_, function, _)| function.as_str())
            .collect::<HashSet<_>>(),
        [
            "GetGlyphOutlineA",
            "TextOutW",
            "DrawTextA",
            "MultiByteToWideChar",
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn other_pc_installs_every_table_entry_in_order() {
    let _serial = serial();
    clear_hookonce();
    let exports = other_exports();
    let installer = FakeInstaller::new(&["kernel32.dll", "user32.dll", "OLEAUT32.dll"], &exports);
    let count = hook_other_pc(&installer, None);
    assert_eq!(count, exports.len());
    let installed = installer.installed();
    assert_eq!(installed.len(), exports.len());
    for (index, (module, function, address)) in exports.iter().enumerate() {
        assert_eq!(
            &installed[index],
            &(module.to_string(), function.to_string(), *address)
        );
    }

    let addresses: Vec<usize> = installed.iter().map(|(_, _, a)| *a).collect();
    assert_eq!(
        addresses,
        (0x1000..0x1000 + exports.len()).collect::<Vec<_>>()
    );
}

#[test]
fn a_rejected_install_is_not_counted() {
    let _serial = serial();
    clear_hookonce();
    let exports = other_exports();
    let mut installer =
        FakeInstaller::new(&["kernel32.dll", "user32.dll", "OLEAUT32.dll"], &exports);
    installer.rejected_function = Some("lstrlenA");
    assert_eq!(hook_other_pc(&installer, None), exports.len() - 1);
    assert_eq!(installer.installed().len(), exports.len() - 1);
}

#[test]
fn hookonce_prevents_a_second_install() {
    let _serial = serial();
    clear_hookonce();
    let exports = other_exports();
    let installer = FakeInstaller::new(&["kernel32.dll", "user32.dll", "OLEAUT32.dll"], &exports);
    let first = hook_other_pc(&installer, None);
    assert_eq!(first, exports.len());

    let second = hook_other_pc(&installer, None);
    assert_eq!(second, 0);
    assert_eq!(installer.installed().len(), exports.len());
}

#[test]
fn unresolved_modules_are_skipped_silently() {
    let _serial = serial();
    clear_hookonce();

    let installer = FakeInstaller::new(&[], &[]);
    let count = hook_other_pc(&installer, None);
    assert_eq!(count, 0);
    assert!(installer.installed().is_empty());
    assert!(installer.logs().is_empty());
}

#[test]
fn gdi_group_combines_gdi_gdiplus_and_d3dx() {
    let _serial = serial();
    clear_hookonce();
    let mut exports: Vec<(&'static str, &'static str, usize)> =
        group_exports(PcHookGroup::GdiGdiPlusD3dx, 0x2000);
    exports.push(("d3dx9_42", "D3DXCreateTextA", 0x3000));
    exports.push(("d3dx9_42", "D3DXCreateTextW", 0x3001));
    exports.push(("d3dx9_42", "D3DXCreateFontIndirectA", 0x3002));
    let installer = FakeInstaller::new(
        &["gdi32.dll", "gdiplus.dll", "user32.dll", "d3dx9_42"],
        &exports,
    );

    let count = hook_gdi_gdiplus_d3dx(&installer, None);
    let expected = group_exports(PcHookGroup::GdiGdiPlusD3dx, 0x2000).len() + 2;
    assert_eq!(count, expected);
    let installed = installer.installed();

    assert_eq!(
        installed[0],
        (
            "d3dx9_42".to_string(),
            "D3DXCreateTextA".to_string(),
            0x3000
        )
    );
    assert_eq!(
        installed[1],
        (
            "d3dx9_42".to_string(),
            "D3DXCreateTextW".to_string(),
            0x3001
        )
    );

    assert!(installer.logs().iter().any(|log| log.contains("vtable")));
}

#[test]
fn gdi_filtered_by_function_name_installs_only_that_export() {
    let _serial = serial();
    clear_hookonce();
    let exports = group_exports(PcHookGroup::GdiGdiPlusD3dx, 0x2000);
    let installer = FakeInstaller::new(&["gdi32.dll", "gdiplus.dll", "user32.dll"], &exports);

    let count = hook_gdi_gdiplus_d3dx(&installer, Some("GetGlyphOutlineW"));
    assert_eq!(count, 1);
    let installed = installer.installed();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].1, "GetGlyphOutlineW");

    assert!(installer.logs().is_empty());
}

#[test]
fn gdi_filter_matching_nothing_installs_zero() {
    let _serial = serial();
    clear_hookonce();
    let exports = group_exports(PcHookGroup::GdiGdiPlusD3dx, 0x2000);
    let installer = FakeInstaller::new(&["gdi32.dll", "gdiplus.dll", "user32.dll"], &exports);

    let count = hook_gdi_gdiplus_d3dx(&installer, Some("NoSuchFunction"));
    assert_eq!(count, 0);
    assert!(installer.installed().is_empty());
}

#[test]
fn gdi_filter_does_not_reach_into_gdi_plus_table() {
    let _serial = serial();
    clear_hookonce();
    let exports = group_exports(PcHookGroup::GdiGdiPlusD3dx, 0x2000);
    let installer = FakeInstaller::new(&["gdi32.dll", "gdiplus.dll", "user32.dll"], &exports);

    let count = hook_gdi_gdiplus_d3dx(&installer, Some("GdipDrawString"));
    assert_eq!(count, 0);
    assert!(installer.installed().is_empty());
}

#[test]
fn other_filtered_by_function_name_installs_only_that_export() {
    let _serial = serial();
    clear_hookonce();
    let exports = other_exports();
    let installer = FakeInstaller::new(&["kernel32.dll", "user32.dll", "OLEAUT32.dll"], &exports);

    let count = hook_other_pc(&installer, Some("lstrlenA"));
    assert_eq!(count, 1);
    let installed = installer.installed();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].1, "lstrlenA");
}

#[test]
fn filtered_install_then_group_install_does_not_double_install() {
    let _serial = serial();
    clear_hookonce();
    let exports = other_exports();
    let installer = FakeInstaller::new(&["kernel32.dll", "user32.dll", "OLEAUT32.dll"], &exports);

    let filtered = hook_other_pc(&installer, Some("lstrlenA"));
    assert_eq!(filtered, 1);

    let rest = hook_other_pc(&installer, None);
    assert_eq!(rest, exports.len() - 1);
    assert_eq!(installer.installed().len(), exports.len());

    let installed = installer.installed();
    assert_eq!(
        installed
            .iter()
            .filter(|(_, function, _)| function == "lstrlenA")
            .count(),
        1
    );
}

#[test]
fn d3dx_probe_falls_back_to_versioned_names() {
    let _serial = serial();
    clear_hookonce();

    let installer = FakeInstaller::new(
        &["d3dx9_42"],
        &[
            ("d3dx9_42", "D3DXCreateTextA", 0x4000),
            ("d3dx9_42", "D3DXCreateTextW", 0x4001),
            ("d3dx9_42", "D3DX10CreateFontIndirectA", 0x4002),
        ],
    );
    let count = hook_d3dx(&installer);
    assert_eq!(count, 2);
    let installed = installer.installed();
    assert!(installed.iter().all(|(module, _, _)| module == "d3dx9_42"));
    assert!(installer.logs().iter().any(|log| log.contains("vtable")));
}

#[test]
fn d3dx_missing_create_font_logs_the_upstream_message() {
    let _serial = serial();
    clear_hookonce();

    let installer = FakeInstaller::new(
        &["d3dx10_43"],
        &[
            ("d3dx10_43", "D3DXCreateTextA", 0x5000),
            ("d3dx10_43", "D3DXCreateTextW", 0x5001),
        ],
    );
    let count = hook_d3dx(&installer);
    assert_eq!(count, 2);
    assert!(
        installer
            .logs()
            .iter()
            .any(|log| log.contains("couldn't find entry function"))
    );
}

#[test]
fn no_d3dx_module_is_a_silent_noop() {
    let _serial = serial();
    clear_hookonce();
    let installer = FakeInstaller::new(&[], &[]);
    let count = hook_d3dx(&installer);
    assert_eq!(count, 0);
    assert!(installer.installed().is_empty());
    assert!(installer.logs().is_empty());
}

#[test]
fn d3dx_hooks_every_loaded_suffixed_variant() {
    let _serial = serial();
    clear_hookonce();

    let installer = FakeInstaller::new(
        &["d3dx9_43", "d3dx9_44"],
        &[
            ("d3dx9_43", "D3DXCreateTextA", 0x7000),
            ("d3dx9_43", "D3DXCreateTextW", 0x7001),
            ("d3dx9_44", "D3DXCreateTextA", 0x7100),
            ("d3dx9_44", "D3DXCreateTextW", 0x7101),
        ],
    );
    let count = hook_d3dx(&installer);
    assert_eq!(count, 4);
    let installed = installer.installed();
    assert_eq!(installed.len(), 4);
    for (module, base) in [("d3dx9_43", 0x7000usize), ("d3dx9_44", 0x7100)] {
        let own: Vec<_> = installed
            .iter()
            .filter(|(m, _, _)| m == module)
            .cloned()
            .collect();
        assert_eq!(
            own,
            vec![
                (module.to_string(), "D3DXCreateTextA".to_string(), base),
                (module.to_string(), "D3DXCreateTextW".to_string(), base + 1)
            ],
        );

        assert_eq!(
            installer
                .logs()
                .iter()
                .filter(|l| l.contains(module))
                .count(),
            1,
            "{:?}",
            installer.logs()
        );
    }
}

#[test]
fn d3dx_bare_module_still_gates_the_suffix_probe() {
    let _serial = serial();
    clear_hookonce();

    let installer = FakeInstaller::new(
        &["d3dx9", "d3dx9_43"],
        &[
            ("d3dx9", "D3DXCreateTextA", 0x7200),
            ("d3dx9", "D3DXCreateTextW", 0x7201),
        ],
    );
    let count = hook_d3dx(&installer);
    assert_eq!(count, 2);
    assert!(installer.installed().iter().all(|(m, _, _)| m == "d3dx9"));
}

#[test]
fn materialized_params_match_the_wire_path() {
    let _serial = serial();
    clear_hookonce();

    let raw = crate::pchooks::GDI_HOOKS[0].to_raw_hook_param();
    let module = String::from_utf16_lossy(nul_terminated_u16(&raw.module));
    let function = String::from_utf8_lossy(nul_terminated_u8(&raw.function));
    assert_eq!(module, "gdi32.dll");
    assert_eq!(function, "GetTextExtentPoint32A");
    assert_ne!(
        raw.hook_type & crate::params::HookType::MODULE_OFFSET.bits(),
        0
    );
    assert_ne!(
        raw.hook_type & crate::params::HookType::FUNCTION_OFFSET.bits(),
        0
    );
    assert_eq!(
        raw.hook_type & crate::params::HookType::USING_SPLIT.bits(),
        0
    );
    assert_eq!(raw.offset, crate::pchooks::getarg(2));
    assert_eq!(raw.split, crate::pchooks::getarg(1));

    let installer = FakeInstaller::new(
        &["gdi32.dll"],
        &[("gdi32.dll", "GetTextExtentPoint32A", 0x6000)],
    );
    assert_eq!(installer.resolve(&raw), Some(0x6000));
}

struct FakeCp932;

impl crate::dyncodec::CodepageConverter for FakeCp932 {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        match codepage {
            932 => match bytes {
                [0x82, 0xa0] => Some(vec![0x3042]),
                [b] => Some(vec![*b as u16]),
                _ => None,
            },
            _ => Some(bytes.iter().map(|&b| b as u16).collect()),
        }
    }
    fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8> {
        match codepage {
            932 => match text {
                [0x3042] => vec![0x82, 0xa0],
                [c] if *c <= 127 => vec![*c as u8],
                _ => vec![],
            },
            _ => text.iter().map(|&c| c as u8).collect(),
        }
    }
    fn get_acp(&self) -> u32 {
        936
    }
}

struct RecordingCp932 {
    fed: StdMutex<Vec<Vec<u8>>>,
}

impl crate::dyncodec::CodepageConverter for RecordingCp932 {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        self.fed.lock().unwrap().push(bytes.to_vec());
        FakeCp932.to_wide(codepage, bytes)
    }
    fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8> {
        FakeCp932.from_wide(codepage, text)
    }
    fn get_acp(&self) -> u32 {
        936
    }
}

#[test]
fn char_stepping_wrappers_delegate_to_dynsjis() {
    let bytes = [0x82, 0xa0, 0x41, 0x82, 0xa2];
    assert_eq!(char_next_a_off(&bytes, 0), 2);
    assert_eq!(char_next_a_off(&bytes, 2), 3);
    assert_eq!(char_prev_a_off(&bytes, 4), 3);
    assert_eq!(char_prev_a_off(&bytes, 2), 0);
}

#[test]
fn scale_font_preserves_sign_and_clamps_the_zero_rounding() {
    let mut h = 100i32;
    let mut w = -50i32;
    scale_font(&mut h, &mut w, 0.5);
    assert_eq!(h, 50);
    assert_eq!(w, -25);

    let mut h = 1i32;
    let mut w = -1i32;
    scale_font(&mut h, &mut w, 0.4);
    assert_eq!(h, 1);
    assert_eq!(w, -1);

    let mut h = 10i32;
    let mut w = 20i32;
    scale_font(&mut h, &mut w, 1.0);
    assert_eq!((h, w), (10, 20));

    assert_eq!(scale_font_dimension(0, 0.5), 0);
}

#[test]
fn multi_byte_to_wide_char_returns_the_dynamic_decode() {
    let convert = FakeCp932;
    let mut codec = crate::dyncodec::DynamicShiftJisCodec::new(932);

    codec.encode_char_std(0x2603);

    let decoded = multi_byte_to_wide_char(&codec, &convert, 932, 2, 2, &[0x81, 0x01]);
    assert_eq!(decoded, Some(vec![0x2603]));

    assert_eq!(
        multi_byte_to_wide_char(&codec, &convert, 950, 2, 2, &[0x81, 0x01]),
        None
    );
    assert_eq!(
        multi_byte_to_wide_char(&codec, &convert, 932, 2, 0, &[0x81, 0x01]),
        None
    );
    assert_eq!(
        multi_byte_to_wide_char(&codec, &convert, 932, 1, 2, &[0x81]),
        None
    );

    assert_eq!(
        multi_byte_to_wide_char(&codec, &convert, 932, 2, 2, &[0x82, 0xa0]),
        None
    );

    assert_eq!(
        multi_byte_to_wide_char(&codec, &convert, CP_THREAD_ACP, 2, 2, &[0x81, 0x01]),
        Some(vec![0x2603])
    );
}

#[test]
fn wide_char_to_multi_byte_assigns_dynamic_characters() {
    let convert = FakeCp932;
    let mut codec = crate::dyncodec::DynamicShiftJisCodec::new(932);

    assert_eq!(
        wide_char_to_multi_byte(&mut codec, &convert, 932, 1, 1, &[0x3042]),
        None
    );

    assert_eq!(
        wide_char_to_multi_byte(&mut codec, &convert, 932, 1, 1, &[0x2603]),
        Some(vec![0x81, 0x01])
    );

    assert_eq!(
        wide_char_to_multi_byte(&mut codec, &convert, 932, 1, 1, &[0x2603]),
        Some(vec![0x81, 0x01])
    );

    assert_eq!(
        wide_char_to_multi_byte(&mut codec, &convert, 932, 1, -1, &[0x2603]),
        None
    );
}

use super::{
    CreateFontArgs, FaceOverride, FontSettings, LogFontA, LogFontUnion, LogFontW, TextMetricW,
};
use crate::dyncodec::{CodepageConverter, DynamicShiftJisCodec};

struct FakeGdi {
    settings: FontSettings<'static>,
    acp: u32,
    metrics: Option<TextMetricW>,
    face: Option<Vec<u16>>,
    next_font: std::cell::Cell<usize>,
    calls: std::sync::Mutex<Vec<String>>,
    codec: crate::dyncodec::DynamicShiftJisCodec,
    convert: FakeCp932,
}

impl FakeGdi {
    fn new(settings: FontSettings<'static>) -> Self {
        Self {
            settings,
            acp: 932,
            metrics: Some(TextMetricW {
                tm_height: -12,
                tm_weight: 400,
                tm_italic: 0,
                tm_underlined: 0,
                tm_struck_out: 0,
                tm_char_set: 128,
                tm_pitch_and_family: 0,
            }),
            face: None,
            next_font: std::cell::Cell::new(0x100),
            calls: std::sync::Mutex::new(Vec::new()),
            codec: crate::dyncodec::DynamicShiftJisCodec::new(932),
            convert: FakeCp932,
        }
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
    fn clear_calls(&self) {
        self.calls.lock().unwrap().clear();
    }
    fn prime_dynamic(&mut self) {
        self.codec.encode_char_std(0x2603);
    }
}

impl HijackGdiHost for FakeGdi {
    fn font_settings(&self) -> FontSettings<'_> {
        FontSettings {
            font_family: self.settings.font_family,
            disable_font_switch: self.settings.disable_font_switch,
            font_size_relative: self.settings.font_size_relative,
            font_char_set_enabled: self.settings.font_char_set_enabled,
            font_char_set: self.settings.font_char_set,
        }
    }
    fn system_codepage(&self) -> u32 {
        self.acp
    }
    fn codec(&self) -> &DynamicShiftJisCodec {
        &self.codec
    }
    fn converter(&self) -> &dyn CodepageConverter {
        &self.convert
    }
    fn get_text_metrics_w(&self, _hdc: usize) -> Option<TextMetricW> {
        self.metrics
    }
    fn get_text_face_w(&self, _hdc: usize) -> Option<Vec<u16>> {
        self.face.clone()
    }
    fn select_object(&self, hdc: usize, hfont: usize) -> usize {
        self.calls
            .lock()
            .unwrap()
            .push(format!("select {hdc:#x} {hfont:#x}"));
        1
    }
    fn old_create_font_indirect_a(&self, lf: Option<&LogFontA>) -> usize {
        match lf {
            Some(lf) => self.calls.lock().unwrap().push(format!(
                "cfia charset={} face={:?}",
                lf.lf_char_set,
                String::from_utf8_lossy(&lf.lf_face_name).to_string()
            )),
            None => self.calls.lock().unwrap().push("cfia null".into()),
        }
        self.next_font.set(self.next_font.get() + 1);
        self.next_font.get()
    }
    fn old_create_font_indirect_w(&self, lf: Option<&LogFontW>) -> usize {
        match lf {
            Some(lf) => {
                let end = lf
                    .lf_face_name
                    .iter()
                    .position(|&u| u == 0)
                    .unwrap_or(LF_FACESIZE);
                self.calls.lock().unwrap().push(format!(
                    "cfiw charset={} face={}",
                    lf.lf_char_set,
                    String::from_utf16_lossy(&lf.lf_face_name[..end])
                ))
            }
            None => self.calls.lock().unwrap().push("cfiw null".into()),
        }
        self.next_font.set(self.next_font.get() + 1);
        self.next_font.get()
    }
    fn old_create_font_a(&self, args: &CreateFontArgs, face: Option<&[u8]>) -> usize {
        self.calls.lock().unwrap().push(format!(
            "cfa charset={} h={} face={:?}",
            args.fdw_char_set,
            args.n_height,
            face.map(|f| String::from_utf8_lossy(f).to_string())
        ));
        7
    }
    fn old_create_font_w(&self, args: &CreateFontArgs, shared_mem_base: bool) -> usize {
        self.calls.lock().unwrap().push(format!(
            "cfw charset={} h={} smb={shared_mem_base}",
            args.fdw_char_set, args.n_height
        ));
        8
    }
    fn old_get_glyph_outline_a(&self, _hdc: usize, uchar: u32) -> u32 {
        self.calls.lock().unwrap().push(format!("ggoa {uchar:#x}"));
        1
    }
    fn old_get_glyph_outline_w(&self, _hdc: usize, uchar: u32) -> u32 {
        self.calls.lock().unwrap().push(format!("ggow {uchar:#x}"));
        2
    }
    fn old_get_text_extent_point32_a(&self, _hdc: usize, string: &[u8]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("tep32a {}", String::from_utf8_lossy(string)));
        true
    }
    fn old_get_text_extent_point32_w(&self, _hdc: usize, string: &[u16]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("tep32w {}", String::from_utf16_lossy(string)));
        true
    }
    fn old_get_text_extent_ex_point_a(&self, _hdc: usize, string: &[u8]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("teexa {}", String::from_utf8_lossy(string)));
        true
    }
    fn old_get_text_extent_ex_point_w(&self, _hdc: usize, string: &[u16]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("teexw {}", String::from_utf16_lossy(string)));
        true
    }
    fn old_draw_text_a(&self, _hdc: usize, string: &[u8]) -> i32 {
        self.calls
            .lock()
            .unwrap()
            .push(format!("dta {}", String::from_utf8_lossy(string)));
        10
    }
    fn old_draw_text_w(&self, _hdc: usize, string: &[u16]) -> i32 {
        self.calls
            .lock()
            .unwrap()
            .push(format!("dtw {}", String::from_utf16_lossy(string)));
        11
    }
    fn old_draw_text_ex_a(&self, _hdc: usize, string: &[u8]) -> i32 {
        self.calls
            .lock()
            .unwrap()
            .push(format!("dtea {}", String::from_utf8_lossy(string)));
        12
    }
    fn old_draw_text_ex_w(&self, _hdc: usize, string: &[u16]) -> i32 {
        self.calls
            .lock()
            .unwrap()
            .push(format!("dtew {}", String::from_utf16_lossy(string)));
        13
    }
    fn old_text_out_a(&self, _hdc: usize, x: i32, y: i32, string: &[u8]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("toa {x},{y} {}", String::from_utf8_lossy(string)));
        true
    }
    fn old_text_out_w(&self, _hdc: usize, x: i32, y: i32, string: &[u16]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("tow {x},{y} {}", String::from_utf16_lossy(string)));
        true
    }
    fn old_ext_text_out_a(&self, _hdc: usize, x: i32, y: i32, string: &[u8]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("etoa {x},{y} {}", String::from_utf8_lossy(string)));
        true
    }
    fn old_ext_text_out_w(&self, _hdc: usize, x: i32, y: i32, string: &[u16]) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(format!("etow {x},{y} {}", String::from_utf16_lossy(string)));
        true
    }
    fn old_multi_byte_to_wide_char(
        &self,
        codepage: u32,
        _flags: u32,
        bytes: &[u8],
        _wide_out: &mut [u16],
    ) -> i32 {
        self.calls
            .lock()
            .unwrap()
            .push(format!("mbwc cp{codepage} {}", bytes.len()));
        0
    }
    fn old_wide_char_to_multi_byte(
        &self,
        codepage: u32,
        _flags: u32,
        text: &[u16],
        _byte_out: &mut [u8],
    ) -> i32 {
        self.calls
            .lock()
            .unwrap()
            .push(format!("wcmb cp{codepage} {}", text.len()));
        0
    }
}

const NO_SETTINGS: FontSettings<'static> = FontSettings {
    font_family: &[],
    disable_font_switch: false,
    font_size_relative: 1.0,
    font_char_set_enabled: false,
    font_char_set: 0,
};

#[test]
fn logfont_union_overlays_the_aw_views() {
    let a = LogFontA {
        lf_height: -9,
        lf_width: 3,
        lf_escapement: 0,
        lf_orientation: 0,
        lf_weight: 700,
        lf_italic: 1,
        lf_underline: 0,
        lf_strike_out: 0,
        lf_char_set: 128,
        lf_out_precision: 0,
        lf_clip_precision: 0,
        lf_quality: 0,
        lf_pitch_and_family: 34,
        lf_face_name: *b"MS\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    };
    let mut uni = LogFontUnion::from_logfont_a(&a);

    assert_eq!(uni.as_a().lf_height, -9);
    assert_eq!(uni.as_a().lf_weight, 700);

    assert_eq!(a.lf_face_name[0], b'M');
    uni.as_w_mut().lf_face_name[0] = 0x3042;
    assert_eq!(uni.as_a().lf_face_name[0], 0x42);
    assert_eq!(uni.as_a().lf_face_name[1], 0x30);
}

#[test]
fn customize_log_font_substitutes_charset_and_family() {
    let mut lf = LogFontW {
        lf_height: 10,
        lf_width: 0,
        lf_escapement: 0,
        lf_orientation: 0,
        lf_weight: 0,
        lf_italic: 0,
        lf_underline: 0,
        lf_strike_out: 0,
        lf_char_set: 1,
        lf_out_precision: 0,
        lf_clip_precision: 0,
        lf_quality: 0,
        lf_pitch_and_family: 0,
        lf_face_name: [0; LF_FACESIZE],
    };

    let s = FontSettings {
        font_family: &[],
        disable_font_switch: false,
        font_size_relative: 1.0,
        font_char_set_enabled: true,
        font_char_set: 136,
    };
    customize_log_font_w(&mut lf, &s, 936);
    assert_eq!(lf.lf_char_set, 136);

    let s = FontSettings {
        font_family: &[],
        disable_font_switch: false,
        font_size_relative: 1.0,
        font_char_set_enabled: true,
        font_char_set: 0,
    };
    customize_log_font_w(&mut lf, &s, 936);
    assert_eq!(lf.lf_char_set, 134);

    customize_log_font_w(&mut lf, &NO_SETTINGS, 936);
    assert_eq!(lf.lf_char_set, 134);

    let s = FontSettings {
        font_family: &[0x3081, 0x3093],
        disable_font_switch: false,
        font_size_relative: 1.0,
        font_char_set_enabled: false,
        font_char_set: 0,
    };
    customize_log_font_w(&mut lf, &s, 936);
    assert_eq!(&lf.lf_face_name[..3], &[0x3081, 0x3093, 0]);

    let s = FontSettings {
        font_family: &[0x3081],
        disable_font_switch: true,
        font_size_relative: 1.0,
        font_char_set_enabled: false,
        font_char_set: 0,
    };
    assert!(s.maybe_disabled_font_family().is_empty());
    assert!(!s.is_font_customized());
}

#[test]
fn dc_font_switcher_selects_and_caches() {
    let _serial = serial();
    clear_font_manager();
    let mut host = FakeGdi::new(NO_SETTINGS);
    dc_font_switcher(&host, 0xabc);

    let calls = host.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[0].starts_with("cfiw charset=128"), "{calls:?}");
    assert_eq!(calls[1], "select 0xabc 0x101");

    dc_font_switcher(&host, 0xabc);
    let calls = host.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(calls[2], "select 0xabc 0x101");

    host.metrics = Some(TextMetricW {
        tm_height: -24,
        ..host.metrics.unwrap()
    });
    dc_font_switcher(&host, 0xabc);
    let calls = host.calls();
    assert_eq!(calls.len(), 5, "{calls:?}");
    assert!(calls[3].starts_with("cfiw"), "{calls:?}");
    assert_eq!(calls[4], "select 0xabc 0x102");

    clear_font_manager();
    let family: &'static [u16] = Box::leak(vec![0xFF70].into_boxed_slice());
    let mut host = FakeGdi::new(FontSettings {
        font_family: family,
        ..NO_SETTINGS
    });
    dc_font_switcher(&host, 7);
    dc_font_switcher(&host, 7);
    let calls = host.calls();
    assert_eq!(
        calls.iter().filter(|c| c.starts_with("cfiw")).count(),
        1,
        "{calls:?}"
    );

    assert!(calls[0].contains("face=\u{ff70}"), "{calls:?}");

    dc_font_switcher(&host, 0);
    host.metrics = None;
    dc_font_switcher(&host, 7);
    assert_eq!(host.calls().len(), 3, "{calls:?}");
}

#[test]
fn new_create_font_indirect_a_scales_and_routes_the_union() {
    let _serial = serial();
    clear_font_manager();
    let host = FakeGdi::new(FontSettings {
        font_size_relative: 0.5,
        ..NO_SETTINGS
    });
    let lf = LogFontA {
        lf_height: -20,
        lf_width: 10,
        lf_escapement: 0,
        lf_orientation: 0,
        lf_weight: 400,
        lf_italic: 0,
        lf_underline: 0,
        lf_strike_out: 0,
        lf_char_set: 1,
        lf_out_precision: 0,
        lf_clip_precision: 0,
        lf_quality: 0,
        lf_pitch_and_family: 0,
        lf_face_name: *b"Arial\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    };

    new_create_font_indirect_a(&host, Some(&lf));
    let calls = host.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(calls[0].contains("charset=1"), "{calls:?}");

    clear_font_manager();
    let host = FakeGdi::new(FontSettings {
        font_char_set_enabled: true,
        font_char_set: 0,
        ..NO_SETTINGS
    });
    new_create_font_indirect_a(&host, Some(&lf));
    let calls = host.calls();
    assert!(calls[0].contains("charset=128"), "{calls:?}");

    clear_font_manager();
    let family: &'static [u16] = Box::leak(vec![0x30E1, 0x30EA].into_boxed_slice());
    let host = FakeGdi::new(FontSettings {
        font_family: family,
        ..NO_SETTINGS
    });
    new_create_font_indirect_a(&host, Some(&lf));
    let calls = host.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[0].starts_with("cfiw"), "{calls:?}");
    assert!(calls[0].contains("メリ"), "{calls:?}");
    assert!(calls[1].starts_with("cfia"), "{calls:?}");

    clear_font_manager();
    let family: &'static [u16] = Box::leak(vec![0x41, 0x42].into_boxed_slice());
    let host = FakeGdi::new(FontSettings {
        font_family: family,
        ..NO_SETTINGS
    });
    new_create_font_indirect_a(&host, Some(&lf));
    let calls = host.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");

    assert!(calls[0].contains("face=\"AB"), "{calls:?}");

    clear_font_manager();
    let host = FakeGdi::new(NO_SETTINGS);
    new_create_font_indirect_a(&host, Some(&lf));
    assert_eq!(host.calls().len(), 1);
    new_create_font_indirect_a(&host, None);
    let calls = host.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1], "cfia null");
}

#[test]
fn new_create_font_indirect_w_scales_and_customizes() {
    let _serial = serial();
    clear_font_manager();
    let host = FakeGdi::new(FontSettings {
        font_size_relative: 2.0,
        font_char_set_enabled: true,
        font_char_set: 130,
        ..NO_SETTINGS
    });
    let lf = LogFontW {
        lf_height: -10,
        lf_width: 0,
        lf_escapement: 0,
        lf_orientation: 0,
        lf_weight: 0,
        lf_italic: 0,
        lf_underline: 0,
        lf_strike_out: 0,
        lf_char_set: 1,
        lf_out_precision: 0,
        lf_clip_precision: 0,
        lf_quality: 0,
        lf_pitch_and_family: 0,
        lf_face_name: [0; LF_FACESIZE],
    };
    new_create_font_indirect_w(&host, Some(&lf));
    let calls = host.calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].contains("charset=130"), "{calls:?}");

    let host = FakeGdi::new(NO_SETTINGS);
    new_create_font_indirect_w(&host, Some(&lf));
    new_create_font_indirect_w(&host, None);
    let calls = host.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1], "cfiw null");
}

#[test]
fn new_create_font_a_routes_the_three_arms() {
    let args = CreateFontArgs {
        n_height: -30,
        n_width: 4,
        n_escapement: 0,
        n_orientation: 0,
        fn_weight: 400,
        fdw_italic: 0,
        fdw_underline: 0,
        fdw_strike_out: 0,
        fdw_char_set: 1,
        fdw_output_precision: 0,
        fdw_clip_precision: 0,
        fdw_quality: 0,
        fdw_pitch_and_family: 0,
    };

    let family: &'static [u16] = Box::leak(vec![0x41].into_boxed_slice());
    let host = FakeGdi::new(FontSettings {
        font_family: family,
        ..NO_SETTINGS
    });
    let (args2, face, use_w) = new_create_font_a(&host, &args);
    assert!(!use_w);
    assert_eq!(face, FaceOverride::AnsiBytes(b"A".to_vec()));

    assert_eq!(args2.fdw_char_set, 1);

    let host = FakeGdi::new(FontSettings {
        font_family: family,
        font_char_set_enabled: true,
        ..NO_SETTINGS
    });
    let (args2, _, _) = new_create_font_a(&host, &args);
    assert_eq!(args2.fdw_char_set, 128);

    let family: &'static [u16] = Box::leak(vec![0x3042].into_boxed_slice());
    let host = FakeGdi::new(FontSettings {
        font_family: family,
        ..NO_SETTINGS
    });
    let (_, face, use_w) = new_create_font_a(&host, &args);
    assert!(use_w);
    assert_eq!(face, FaceOverride::Wide(vec![0x3042]));

    let host = FakeGdi::new(FontSettings {
        font_size_relative: 0.5,
        ..NO_SETTINGS
    });
    let (args2, face, use_w) = new_create_font_a(&host, &args);
    assert!(!use_w);
    assert_eq!(face, FaceOverride::None);
    assert_eq!(args2.n_height, -15);
    assert_eq!(args2.n_width, 2);
}

#[test]
fn new_create_font_w_marks_the_shared_mem_quirk() {
    let args = CreateFontArgs {
        n_height: -10,
        n_width: 0,
        n_escapement: 0,
        n_orientation: 0,
        fn_weight: 0,
        fdw_italic: 0,
        fdw_underline: 0,
        fdw_strike_out: 0,
        fdw_char_set: 1,
        fdw_output_precision: 0,
        fdw_clip_precision: 0,
        fdw_quality: 0,
        fdw_pitch_and_family: 0,
    };
    let family: &'static [u16] = Box::leak(vec![0x3042].into_boxed_slice());
    let settings = FontSettings {
        font_family: family,
        ..NO_SETTINGS
    };
    assert!(new_create_font_w_overrides_face(&settings));
    let args2 = new_create_font_w(&FakeGdi::new(settings), &args);

    assert_eq!(args2.fdw_char_set, 1);

    assert!(!new_create_font_w_overrides_face(&NO_SETTINGS));
}

#[test]
fn decode_routes_pick_the_w_api() {
    let convert = FakeCp932;
    let mut codec = crate::dyncodec::DynamicShiftJisCodec::new(932);
    codec.encode_char_std(0x2603);

    assert_eq!(decode_char_route(&codec, &convert, 0x8101), Some(0x2603));

    assert_eq!(decode_char_route(&codec, &convert, 0x41), None);
    assert_eq!(decode_char_route(&codec, &convert, 0x82a0), None);
    assert_eq!(decode_char_route(&codec, &convert, 0), None);

    let sjis_dyn = [0x81, 0x01, 0x00];
    assert_eq!(
        decode_text_route(&codec, &convert, &sjis_dyn, -1),
        Some(vec![0x2603])
    );
    assert_eq!(
        decode_text_route(&codec, &convert, &[0x81, 0x01, 0x41, 0x00], 3),
        Some(vec![0x2603, 0x41])
    );

    assert_eq!(decode_text_route(&codec, &convert, &sjis_dyn, 1), None);
    assert_eq!(decode_text_route(&codec, &convert, &sjis_dyn, 0), None);

    assert_eq!(decode_text_route(&codec, &convert, &[0x81], 1), None);

    assert_eq!(
        decode_text_route(&codec, &convert, &[0x82, 0xa0, 0x00], -1),
        None
    );

    assert_eq!(decode_text_len(&sjis_dyn, -1), 2);
    assert_eq!(decode_text_len(&sjis_dyn, 3), 3);
    assert_eq!(decode_text_len(&sjis_dyn, 99), 3);
    assert_eq!(decode_text_len(&sjis_dyn, 1), 1);
}

#[test]
fn decode_char_truncates_a_zero_low_byte_like_strlen() {
    let codec = crate::dyncodec::DynamicShiftJisCodec::new(932);
    let convert = RecordingCp932 {
        fed: StdMutex::new(Vec::new()),
    };
    assert_eq!(decode_char(&codec, &convert, 0x8100), (0x8100, false));
    assert_eq!(*convert.fed.lock().unwrap(), vec![vec![0x81]]);

    assert_eq!(decode_char(&codec, &convert, 0x82a0), (0x82a0, false));
    assert_eq!(
        *convert.fed.lock().unwrap(),
        vec![vec![0x81], vec![0x82, 0xa0]]
    );

    convert.fed.lock().unwrap().clear();
    assert_eq!(decode_char_route(&codec, &convert, 0x8100), None);
    assert_eq!(decode_char_route(&codec, &convert, 0x41), None);
    assert_eq!(*convert.fed.lock().unwrap(), vec![vec![0x81]]);
}

#[test]
fn text_wrappers_route_between_the_old_apis() {
    let _serial = serial();
    clear_font_manager();
    let mut host = FakeGdi::new(NO_SETTINGS);
    host.prime_dynamic();

    let r = new_text_out_a(&mut host, 5, 0x10, 0x20, &[0x81, 0x01, 0x00], -1);
    assert!(r);
    let calls = host.calls();
    assert!(calls.iter().any(|c| c == "tow 16,32 ☃"), "{calls:?}");

    host.clear_calls();
    let r = new_text_out_a(&mut host, 5, 1, 2, &[0x82, 0xa0, 0x41, 0x00], 3);
    assert!(r);
    let calls = host.calls();
    assert!(calls.iter().any(|c| c.starts_with("toa 1,2 ")), "{calls:?}");

    host.clear_calls();
    new_ext_text_out_a(&mut host, 5, 0, 0, &[0x81, 0x01, 0x00], -1);
    new_draw_text_a(&mut host, 5, &[0x81, 0x01, 0x00], -1);
    new_get_text_extent_point32_a(&mut host, 5, &[0x81, 0x01, 0x00], -1);
    new_get_text_extent_ex_point_a(&mut host, 5, &[0x81, 0x01, 0x00], -1);
    let calls = host.calls();
    assert!(calls.iter().any(|c| c.starts_with("etow")), "{calls:?}");
    assert!(calls.iter().any(|c| c.starts_with("dtw")), "{calls:?}");
    assert!(calls.iter().any(|c| c.starts_with("tep32w")), "{calls:?}");

    assert_eq!(
        calls.iter().filter(|c| c.starts_with("select")).count(),
        3,
        "{calls:?}"
    );

    host.clear_calls();
    let v = new_draw_text_ex_a(&mut host, 5, &[0x81, 0x01, 0x00], -1, DT_MODIFYSTRING);
    assert_eq!(v, 12);
    let calls = host.calls();
    assert!(calls.iter().all(|c| !c.starts_with("dtew")), "{calls:?}");
    assert!(calls.iter().any(|c| c.starts_with("dtea")), "{calls:?}");

    host.clear_calls();
    let v = new_draw_text_ex_a(&mut host, 5, &[0x81, 0x01, 0x00], -1, 0);
    assert_eq!(v, 13);
    let calls = host.calls();
    assert!(calls.iter().any(|c| c.starts_with("dtew")), "{calls:?}");
    assert!(calls.iter().all(|c| !c.starts_with("dtea")), "{calls:?}");

    host.clear_calls();
    let v = new_draw_text_ex_a(&mut host, 5, &[0x82, 0xa0, 0x00], -1, 0);
    assert_eq!(v, 12);
    let calls = host.calls();
    assert!(calls.iter().all(|c| !c.starts_with("dtew")), "{calls:?}");
    assert!(calls.iter().any(|c| c.starts_with("dtea")), "{calls:?}");

    host.clear_calls();
    new_get_glyph_outline_w(&mut host, 5, 0x3042);
    new_get_text_extent_point32_w(&mut host, 5, &[0x3042]);
    new_draw_text_w(&mut host, 5, &[0x3042]);
    new_text_out_w(&mut host, 5, 1, 1, &[0x3042]);
    new_ext_text_out_w(&mut host, 5, 1, 1, &[0x3042]);
    new_get_text_extent_ex_point_w(&mut host, 5, &[0x3042]);
    let calls = host.calls();
    assert!(calls.iter().any(|c| c == "ggow 0x3042"), "{calls:?}");
    assert_eq!(
        calls.iter().filter(|c| c.starts_with("select")).count(),
        6,
        "{calls:?}"
    );

    host.clear_calls();
    new_get_glyph_outline_a(&mut host, 5, 0x8101);
    let calls = host.calls();
    assert!(calls.iter().any(|c| c == "ggow 0x2603"), "{calls:?}");
    assert!(calls.iter().all(|c| !c.contains("ggoa")), "{calls:?}");
    host.clear_calls();
    new_get_glyph_outline_a(&mut host, 5, 0x41);
    let calls = host.calls();
    assert!(calls.iter().any(|c| c == "ggoa 0x41"), "{calls:?}");
}

#[test]
fn dynamic_copy_plans_reproduce_the_min_clamps() {
    assert_eq!(dynamic_mbwc_copy_plan(&[0x41], 10), (4, 1));
    assert_eq!(dynamic_mbwc_copy_plan(&[0x41; 5], 3), (6, 2));
    assert_eq!(dynamic_mbwc_copy_plan(&[], 0), (0, -1));

    assert_eq!(dynamic_wcmb_copy_plan(&[0x81, 0x01], 100), (3, 2));
    assert_eq!(dynamic_wcmb_copy_plan(&[0x81, 0x01], 2), (2, 1));
    assert_eq!(dynamic_wcmb_copy_plan(&[0x81, 0x01], 0), (3, 2));
}
