use crate::dyncodec::{CodepageConverter, DynamicShiftJisCodec};
use crate::embed::HookFontType;
use crate::host::nul_terminated_u16;
use crate::params::RawHookParam;
use crate::pchooks::{D3DX_HOOKS, GDI_HOOKS, GDI_PLUS_HOOKS, OTHER_HOOKS};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

pub trait PcHookInstaller: Send + Sync {
    fn log(&self, message: &str);

    fn module_loaded(&self, module: &str) -> bool;

    fn resolve_export(&self, module: &str, function: &str) -> Option<usize>;

    fn resolve(&self, raw: &RawHookParam) -> Option<usize> {
        let module = String::from_utf16_lossy(nul_terminated_u16(&raw.module));
        let function = String::from_utf8_lossy(nul_terminated_u8(&raw.function));
        self.resolve_export(&module, &function)
    }

    fn install(&self, raw: &RawHookParam, address: usize);
}

static HOOKONCE: LazyLock<Mutex<HashSet<usize>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

static DISABLE_FONT_SWITCH: AtomicBool = AtomicBool::new(false);
static LIVE_FONT_CODEC: LazyLock<Mutex<DynamicShiftJisCodec>> =
    LazyLock::new(|| Mutex::new(DynamicShiftJisCodec::new(932)));

pub(crate) fn set_disable_font_switch() {
    DISABLE_FONT_SWITCH.store(true, Ordering::Release);
}

#[cfg(windows)]
fn lock_live_font_codec() -> std::sync::MutexGuard<'static, DynamicShiftJisCodec> {
    LIVE_FONT_CODEC
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(windows)]
pub(crate) fn live_font_codec_snapshot() -> DynamicShiftJisCodec {
    lock_live_font_codec().clone()
}

#[cfg(windows)]
pub(crate) use live_font_hooks::with_live_font_codec;

#[cfg(test)]
pub(crate) fn clear_hookonce() {
    HOOKONCE.lock().expect("hookonce poisoned").clear();
}

pub const CP_ACP: u32 = 0;
pub const CP_OEMCP: u32 = 1;
pub const CP_MACCP: u32 = 2;
pub const CP_THREAD_ACP: u32 = 3;

pub fn char_next_a_off(bytes: &[u8], cur: usize) -> usize {
    crate::dyncodec::next_char(bytes, cur)
}

pub fn char_prev_a_off(bytes: &[u8], cur: usize) -> usize {
    crate::dyncodec::prev_char(bytes, cur, 0)
}

pub fn scale_font_dimension(value: i32, scale: f32) -> i32 {
    if value == 0 {
        return 0;
    }
    let positive = value > 0;
    let scaled = (value as f32 * scale) as i32;
    if scaled == 0 {
        if positive { 1 } else { -1 }
    } else {
        scaled
    }
}

pub fn scale_font(height: &mut i32, width: &mut i32, scale: f32) {
    if scale == 1.0 {
        return;
    }
    *height = scale_font_dimension(*height, scale);
    *width = scale_font_dimension(*width, scale);
}

pub const fn system_char_set(system_codepage: u32) -> u8 {
    match system_codepage {
        874 => 222,
        866 => 204,
        932 => 128,
        936 => 134,
        949 => 129,
        950 => 136,
        1361 => 130,
        1250 => 238,
        1251 => 204,
        1253 => 161,
        1254 => 162,
        862 => 177,
        1255 => 177,
        1256 => 178,
        1257 => 186,
        1258 => 163,
        _ => 0,
    }
}

pub fn multi_byte_to_wide_char(
    codec: &crate::dyncodec::DynamicShiftJisCodec,
    convert: &dyn crate::dyncodec::CodepageConverter,
    codepage: u32,
    cb_multi_byte: i32,
    cch_wide_char: usize,
    bytes: &[u8],
) -> Option<Vec<u16>> {
    let codepage = crate::dyncodec::normalize_codepage(codepage);
    if !(codepage <= 3 || codepage == 932) || cch_wide_char == 0 || cb_multi_byte <= 1 {
        return None;
    }
    let (text, dynamic) = codec.decode(bytes, convert);
    if dynamic && !text.is_empty() {
        Some(text)
    } else {
        None
    }
}

pub fn wide_char_to_multi_byte(
    codec: &mut crate::dyncodec::DynamicShiftJisCodec,
    convert: &dyn crate::dyncodec::CodepageConverter,
    codepage: u32,
    cch_wide_char: usize,
    cb_multi_byte: i32,
    text: &[u16],
) -> Option<Vec<u8>> {
    let codepage = crate::dyncodec::normalize_codepage(codepage);
    if !(codepage <= 3 || codepage == 932) || cch_wide_char == 0 || cb_multi_byte < 0 {
        return None;
    }
    let (data, dynamic) = codec.encode_std(text, convert);
    if dynamic && !data.is_empty() {
        Some(data)
    } else {
        None
    }
}

fn install_once(installer: &dyn PcHookInstaller, raw: &RawHookParam) -> bool {
    let Some(address) = installer.resolve(raw) else {
        return false;
    };
    let mut once = HOOKONCE.lock().expect("hookonce poisoned");
    if !once.insert(address) {
        return false;
    }
    drop(once);
    installer.install(raw, address);
    true
}

pub fn hook_gdi_gdiplus_d3dx(
    installer: &dyn PcHookInstaller,
    only_function: Option<&str>,
) -> usize {
    if let Some(name) = only_function {
        let mut installed = 0;
        for def in GDI_HOOKS {
            if def.function == name && install_once(installer, &def.to_raw_hook_param()) {
                installed += 1;
            }
        }
        return installed;
    }
    let mut installed = 0;
    installed += hook_d3dx(installer);
    for def in GDI_HOOKS {
        if install_once(installer, &def.to_raw_hook_param()) {
            installed += 1;
        }
    }
    for def in GDI_PLUS_HOOKS {
        if install_once(installer, &def.to_raw_hook_param()) {
            installed += 1;
        }
    }
    installed
}

pub fn hook_other_pc(installer: &dyn PcHookInstaller, only_function: Option<&str>) -> usize {
    let mut installed = 0;
    for def in OTHER_HOOKS {
        if let Some(name) = only_function
            && def.function != name
        {
            continue;
        }
        if install_once(installer, &def.to_raw_hook_param()) {
            installed += 1;
        }
    }
    installed
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FontHookPlan {
    pub requested: HookFontType,

    pub installable: HookFontType,

    pub unsupported: HookFontType,
}

fn font_flag(function: &str) -> Option<HookFontType> {
    Some(match function {
        "GetTextExtentPoint32A" => HookFontType::F_GET_TEXT_EXTENT_POINT32_A,
        "GetTextExtentPoint32W" => HookFontType::F_GET_TEXT_EXTENT_POINT32_W,
        "GetTextExtentExPointA" => HookFontType::F_GET_TEXT_EXTENT_EX_POINT_A,
        "GetTextExtentExPointW" => HookFontType::F_GET_TEXT_EXTENT_EX_POINT_W,
        "GetGlyphOutlineA" => HookFontType::F_GET_GLYPH_OUTLINE_A,
        "GetGlyphOutlineW" => HookFontType::F_GET_GLYPH_OUTLINE_W,
        "TextOutA" => HookFontType::F_TEXTOUT_A,
        "TextOutW" => HookFontType::F_TEXTOUT_W,
        "ExtTextOutA" => HookFontType::F_EXTTEXTOUT_A,
        "DrawTextA" => HookFontType::F_DRAWTEXT_A,
        "DrawTextW" => HookFontType::F_DRAWTEXT_W,
        "DrawTextExA" => HookFontType::F_DRAWTEXT_EX_A,
        "DrawTextExW" => HookFontType::F_DRAWTEXT_EX_W,
        "CharNextA" => HookFontType::F_CHARNEXT_A,
        "CharPrevA" => HookFontType::F_CHARPREV_A,
        "MultiByteToWideChar" => HookFontType::F_MULTIBYTE_TO_WIDE_CHAR,
        "WideCharToMultiByte" => HookFontType::F_WIDE_CHAR_TO_MULTIBYTE,
        _ => return None,
    })
}

#[cfg(windows)]
const fn direct_font_flags() -> HookFontType {
    HookFontType::F_CREATE_FONT_A
        .union(HookFontType::F_CREATE_FONT_W)
        .union(HookFontType::F_CREATE_FONT_INDIRECT_A)
        .union(HookFontType::F_CREATE_FONT_INDIRECT_W)
        .union(HookFontType::F_GET_GLYPH_OUTLINE_A)
        .union(HookFontType::F_GET_GLYPH_OUTLINE_W)
        .union(HookFontType::F_GET_TEXT_EXTENT_POINT32_A)
        .union(HookFontType::F_GET_TEXT_EXTENT_POINT32_W)
        .union(HookFontType::F_GET_TEXT_EXTENT_EX_POINT_A)
        .union(HookFontType::F_GET_TEXT_EXTENT_EX_POINT_W)
        .union(HookFontType::F_TEXTOUT_A)
        .union(HookFontType::F_TEXTOUT_W)
        .union(HookFontType::F_EXTTEXTOUT_A)
        .union(HookFontType::F_EXTTEXTOUT_W)
        .union(HookFontType::F_DRAWTEXT_A)
        .union(HookFontType::F_DRAWTEXT_W)
        .union(HookFontType::F_DRAWTEXT_EX_A)
        .union(HookFontType::F_DRAWTEXT_EX_W)
        .union(HookFontType::F_CHARNEXT_A)
        .union(HookFontType::F_CHARPREV_A)
        .union(HookFontType::F_MULTIBYTE_TO_WIDE_CHAR)
        .union(HookFontType::F_WIDE_CHAR_TO_MULTIBYTE)
}

#[cfg(not(windows))]
const fn direct_font_flags() -> HookFontType {
    HookFontType::empty()
}

pub fn font_hook_plan(requested: HookFontType) -> FontHookPlan {
    let mut installable = HookFontType::empty();
    for def in GDI_HOOKS.iter().chain(OTHER_HOOKS.iter()) {
        if let Some(flag) = font_flag(def.function) {
            installable |= flag;
        }
    }
    installable |= direct_font_flags();
    let supported = installable | HookFontType::DISABLE_FONT_SWITCH;
    FontHookPlan {
        requested,
        installable: requested & installable,
        unsupported: requested & !supported,
    }
}

pub fn hook_font_functions(installer: &dyn PcHookInstaller, requested: HookFontType) -> usize {
    let plan = font_hook_plan(requested);
    let mut installed = 0;
    for def in GDI_HOOKS.iter().chain(OTHER_HOOKS.iter()) {
        let Some(flag) = font_flag(def.function) else {
            continue;
        };
        if plan.installable.contains(flag) && install_once(installer, &def.to_raw_hook_param()) {
            installed += 1;
        }
    }
    installed
}

pub fn hook_d3dx(installer: &dyn PcHookInstaller) -> usize {
    let mut installed = 0;
    for version in ["d3dx9", "d3dx10"] {
        let modules: Vec<String> = if installer.module_loaded(version) {
            vec![version.to_string()]
        } else {
            (0..50)
                .map(|index| format!("{version}_{index}"))
                .filter(|name| installer.module_loaded(name))
                .collect()
        };
        for module in modules {
            for def in D3DX_HOOKS {
                if install_once(installer, &def.to_raw_hook_param(&module)) {
                    installed += 1;
                }
            }

            let has_create_font = ["D3DXCreateFontIndirectA", "D3DX10CreateFontIndirectA"]
                .iter()
                .any(|symbol| installer.resolve_export(&module, symbol).is_some());
            if has_create_font {
                installer.log(&format!(
                    "D3DX font vtable hooks (ID3DXFont::DrawTextA/W) not ported: \
                     runtime vtable recovery in {module} is out of scope"
                ));
            } else {
                installer.log(&format!(
                    "D3DX failed: couldn't find entry function in {module}"
                ));
            }
        }
    }
    installed
}

pub const LF_FACESIZE: usize = 32;

pub const DT_MODIFYSTRING: u32 = 0x0001_0000;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogFontA {
    pub lf_height: i32,
    pub lf_width: i32,
    pub lf_escapement: i32,
    pub lf_orientation: i32,
    pub lf_weight: i32,
    pub lf_italic: u8,
    pub lf_underline: u8,
    pub lf_strike_out: u8,
    pub lf_char_set: u8,
    pub lf_out_precision: u8,
    pub lf_clip_precision: u8,
    pub lf_quality: u8,
    pub lf_pitch_and_family: u8,
    pub lf_face_name: [u8; LF_FACESIZE],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogFontW {
    pub lf_height: i32,
    pub lf_width: i32,
    pub lf_escapement: i32,
    pub lf_orientation: i32,
    pub lf_weight: i32,
    pub lf_italic: u8,
    pub lf_underline: u8,
    pub lf_strike_out: u8,
    pub lf_char_set: u8,
    pub lf_out_precision: u8,
    pub lf_clip_precision: u8,
    pub lf_quality: u8,
    pub lf_pitch_and_family: u8,
    pub lf_face_name: [u16; LF_FACESIZE],
}

#[derive(Clone, Copy)]
#[repr(align(4))]
pub struct LogFontUnion {
    raw: [u8; std::mem::size_of::<LogFontW>()],
}

impl LogFontUnion {
    pub fn from_logfont_a(a: &LogFontA) -> Self {
        let mut raw = [0u8; std::mem::size_of::<LogFontW>()];
        let bytes = unsafe {
            std::slice::from_raw_parts(
                a as *const LogFontA as *const u8,
                std::mem::size_of::<LogFontA>(),
            )
        };
        raw[..bytes.len()].copy_from_slice(bytes);
        Self { raw }
    }

    pub fn as_a(&self) -> &LogFontA {
        unsafe { &*self.raw.as_ptr().cast::<LogFontA>() }
    }

    pub fn as_a_mut(&mut self) -> &mut LogFontA {
        unsafe { &mut *self.raw.as_mut_ptr().cast::<LogFontA>() }
    }

    pub fn as_w(&self) -> &LogFontW {
        unsafe { &*self.raw.as_ptr().cast::<LogFontW>() }
    }

    pub fn as_w_mut(&mut self) -> &mut LogFontW {
        unsafe { &mut *self.raw.as_mut_ptr().cast::<LogFontW>() }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TextMetricW {
    pub tm_height: i32,
    pub tm_weight: i32,
    pub tm_italic: u8,
    pub tm_underlined: u8,
    pub tm_struck_out: u8,
    pub tm_char_set: u8,
    pub tm_pitch_and_family: u8,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FontSettings<'a> {
    pub font_family: &'a [u16],

    pub disable_font_switch: bool,

    pub font_size_relative: f32,

    pub font_char_set_enabled: bool,

    pub font_char_set: u8,
}

impl<'a> FontSettings<'a> {
    pub fn maybe_disabled_font_family(&self) -> &'a [u16] {
        if self.disable_font_switch {
            &[]
        } else {
            self.font_family
        }
    }

    pub fn is_font_customized(&self) -> bool {
        self.font_char_set_enabled || !self.maybe_disabled_font_family().is_empty()
    }

    pub fn is_font_size_customized(&self) -> bool {
        self.font_size_relative != 1.0
    }
}

pub fn customize_log_font_a(lplf: &mut LogFontA, settings: &FontSettings, system_codepage: u32) {
    if settings.font_char_set_enabled {
        let mut char_set = settings.font_char_set;
        if char_set == 0 {
            char_set = system_char_set(system_codepage);
        }
        if char_set != 0 {
            lplf.lf_char_set = char_set;
        }
    }
}

pub fn customize_log_font_w(lplf: &mut LogFontW, settings: &FontSettings, system_codepage: u32) {
    let mut prefix_a = LogFontA {
        lf_height: lplf.lf_height,
        lf_width: lplf.lf_width,
        lf_escapement: lplf.lf_escapement,
        lf_orientation: lplf.lf_orientation,
        lf_weight: lplf.lf_weight,
        lf_italic: lplf.lf_italic,
        lf_underline: lplf.lf_underline,
        lf_strike_out: lplf.lf_strike_out,
        lf_char_set: lplf.lf_char_set,
        lf_out_precision: lplf.lf_out_precision,
        lf_clip_precision: lplf.lf_clip_precision,
        lf_quality: lplf.lf_quality,
        lf_pitch_and_family: lplf.lf_pitch_and_family,
        lf_face_name: [0; LF_FACESIZE],
    };
    customize_log_font_a(&mut prefix_a, settings, system_codepage);
    lplf.lf_char_set = prefix_a.lf_char_set;

    let family = settings.maybe_disabled_font_family();
    if !family.is_empty() {
        let len = family.len().min(LF_FACESIZE - 1);
        lplf.lf_face_name[len] = 0;
        lplf.lf_face_name[..len].copy_from_slice(&family[..len]);
    }
}

#[derive(Default)]
pub struct LogFontManager {
    fonts: Vec<(usize, LogFontW)>,
}

fn logfont_w_eq(x: &LogFontW, y: &LogFontW) -> bool {
    let mut i = 0usize;
    loop {
        let (a, b) = (x.lf_face_name[i], y.lf_face_name[i]);
        if a != b {
            return false;
        }
        if a == 0 {
            break;
        }
        i += 1;
        if i == LF_FACESIZE {
            break;
        }
    }

    let px = unsafe {
        std::slice::from_raw_parts(
            x as *const LogFontW as *const u8,
            std::mem::offset_of!(LogFontW, lf_face_name),
        )
    };
    let py = unsafe {
        std::slice::from_raw_parts(
            y as *const LogFontW as *const u8,
            std::mem::offset_of!(LogFontW, lf_face_name),
        )
    };
    px == py
}

impl LogFontManager {
    pub fn get(&self, lf: &LogFontW) -> Option<usize> {
        self.fonts
            .iter()
            .find(|(_, cached)| logfont_w_eq(cached, lf))
            .map(|(handle, _)| *handle)
    }

    pub fn add(&mut self, handle: usize, lf: LogFontW) {
        self.fonts.push((handle, lf));
    }

    pub fn remove_handle(&mut self, handle: usize) {
        self.fonts.retain(|(h, _)| *h != handle);
    }

    pub fn remove_logfont(&mut self, lf: &LogFontW) {
        self.fonts.retain(|(_, cached)| !logfont_w_eq(cached, lf));
    }

    pub fn len(&self) -> usize {
        self.fonts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fonts.is_empty()
    }
}

static FONT_MANAGER: LazyLock<Mutex<LogFontManager>> =
    LazyLock::new(|| Mutex::new(LogFontManager::default()));

#[cfg(test)]
pub(crate) fn clear_font_manager() {
    *FONT_MANAGER.lock().expect("font manager poisoned") = LogFontManager::default();
}

pub fn dc_font_switcher(host: &dyn HijackGdiHost, hdc: usize) {
    if hdc == 0 {
        return;
    }
    let Some(tm) = host.get_text_metrics_w(hdc) else {
        return;
    };
    let settings = host.font_settings();

    let mut lf = LogFontW {
        lf_height: tm.tm_height,
        lf_width: 0,
        lf_escapement: 0,
        lf_orientation: 0,
        lf_weight: tm.tm_weight,
        lf_italic: tm.tm_italic,
        lf_underline: tm.tm_underlined,
        lf_strike_out: tm.tm_struck_out,
        lf_char_set: tm.tm_char_set,
        lf_out_precision: 0,
        lf_clip_precision: 0,
        lf_quality: 0,
        lf_pitch_and_family: tm.tm_pitch_and_family,
        lf_face_name: [0; LF_FACESIZE],
    };
    customize_log_font_w(&mut lf, &settings, host.system_codepage());
    scale_font(
        &mut lf.lf_height,
        &mut lf.lf_width,
        settings.font_size_relative,
    );

    let family = settings.maybe_disabled_font_family();
    if family.is_empty() {
        if let Some(face) = host.get_text_face_w(hdc) {
            let len = face.len().min(LF_FACESIZE);
            lf.lf_face_name[..len].copy_from_slice(&face[..len]);
        }
    } else {
        let len = family.len().min(LF_FACESIZE - 1);
        lf.lf_face_name[..len].copy_from_slice(&family[..len]);
        if len < LF_FACESIZE {
            lf.lf_face_name[len] = 0;
        }
    }

    let mut new_font = FONT_MANAGER.lock().expect("font manager poisoned").get(&lf);

    if new_font.is_none() {
        let created = host.old_create_font_indirect_w(Some(&lf));
        FONT_MANAGER
            .lock()
            .expect("font manager poisoned")
            .add(created, lf);
        new_font = Some(created);
    }
    host.select_object(hdc, new_font.expect("new_font set above"));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateFontArgs {
    pub n_height: i32,
    pub n_width: i32,
    pub n_escapement: i32,
    pub n_orientation: i32,
    pub fn_weight: i32,
    pub fdw_italic: u32,
    pub fdw_underline: u32,
    pub fdw_strike_out: u32,
    pub fdw_char_set: u32,
    pub fdw_output_precision: u32,
    pub fdw_clip_precision: u32,
    pub fdw_quality: u32,
    pub fdw_pitch_and_family: u32,
}

impl CreateFontArgs {
    fn apply_charset(&mut self, settings: &FontSettings, system_codepage: u32) {
        if settings.font_char_set_enabled {
            let mut char_set = settings.font_char_set;
            if char_set == 0 {
                char_set = system_char_set(system_codepage);
            }
            if char_set != 0 {
                self.fdw_char_set = char_set as u32;
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaceOverride {
    None,

    AnsiBytes(Vec<u8>),

    Wide(Vec<u16>),
}

pub fn new_create_font_indirect_a(host: &dyn HijackGdiHost, lplf: Option<&LogFontA>) -> usize {
    let settings = host.font_settings();
    if let Some(lplf) = lplf
        && (settings.is_font_customized() || settings.is_font_size_customized())
    {
        let mut lf = LogFontUnion::from_logfont_a(lplf);
        {
            let a = lf.as_a_mut();
            scale_font(
                &mut a.lf_height,
                &mut a.lf_width,
                settings.font_size_relative,
            );
        }
        let mut usewapi = false;
        if settings.is_font_customized() {
            let family = settings.maybe_disabled_font_family();
            customize_log_font_a(lf.as_a_mut(), &settings, host.system_codepage());
            if !family.is_empty() {
                if crate::filters::all_ascii_utf16(family) {
                    let bytes = host
                        .converter()
                        .from_wide(host.converter().get_acp(), family);
                    let len = bytes.len().min(LF_FACESIZE - 1);
                    let a = lf.as_a_mut();
                    a.lf_face_name[..len].copy_from_slice(&bytes[..len]);
                    a.lf_face_name[len] = 0;
                } else {
                    let w = lf.as_w_mut();
                    let len = family.len().min(LF_FACESIZE - 1);
                    w.lf_face_name[len] = 0;
                    w.lf_face_name[..len].copy_from_slice(&family[..len]);
                    usewapi = true;
                }
            }
        }
        if usewapi {
            host.old_create_font_indirect_w(Some(lf.as_w()));
        }
        return host.old_create_font_indirect_a(Some(lf.as_a()));
    }
    host.old_create_font_indirect_a(lplf)
}

pub fn new_create_font_indirect_w(host: &dyn HijackGdiHost, lplf: Option<&LogFontW>) -> usize {
    let settings = host.font_settings();
    if let Some(lplf) = lplf
        && (settings.is_font_customized() || settings.is_font_size_customized())
    {
        let mut lf = *lplf;
        scale_font(
            &mut lf.lf_height,
            &mut lf.lf_width,
            settings.font_size_relative,
        );
        if settings.is_font_customized() {
            customize_log_font_w(&mut lf, &settings, host.system_codepage());
        }
        return host.old_create_font_indirect_w(Some(&lf));
    }
    host.old_create_font_indirect_w(lplf)
}

pub fn new_create_font_a(
    host: &dyn HijackGdiHost,
    args: &CreateFontArgs,
) -> (CreateFontArgs, FaceOverride, bool) {
    let settings = host.font_settings();
    let mut args = *args;
    scale_font(
        &mut args.n_height,
        &mut args.n_width,
        settings.font_size_relative,
    );
    if settings.is_font_customized() {
        args.apply_charset(&settings, host.system_codepage());
        let family = settings.maybe_disabled_font_family();
        if !family.is_empty() {
            if crate::filters::all_ascii_utf16(family) {
                let bytes = host
                    .converter()
                    .from_wide(host.converter().get_acp(), family);
                return (args, FaceOverride::AnsiBytes(bytes), false);
            }

            return (args, FaceOverride::Wide(family.to_vec()), true);
        }
    }
    (args, FaceOverride::None, false)
}

pub fn new_create_font_w(host: &dyn HijackGdiHost, args: &CreateFontArgs) -> CreateFontArgs {
    let settings = host.font_settings();
    let mut args = *args;
    scale_font(
        &mut args.n_height,
        &mut args.n_width,
        settings.font_size_relative,
    );
    if settings.is_font_customized() {
        args.apply_charset(&settings, host.system_codepage());
    }
    args
}

pub fn new_create_font_w_overrides_face(settings: &FontSettings) -> bool {
    settings.is_font_customized() && !settings.maybe_disabled_font_family().is_empty()
}

pub fn decode_char(
    codec: &DynamicShiftJisCodec,
    convert: &dyn CodepageConverter,
    ch: u32,
) -> (u32, bool) {
    if ch > 0xff {
        let hi = ((ch >> 8) & 0xff) as u8;
        let lo = (ch & 0xff) as u8;
        let data: &[u8] = if lo == 0 { &[hi] } else { &[hi, lo] };
        let (text, t) = codec.decode(data, convert);
        if t && text.len() == 1 {
            return (text[0] as u32, true);
        }
    }
    (ch, false)
}

pub fn decode_char_route(
    codec: &DynamicShiftJisCodec,
    convert: &dyn CodepageConverter,
    uchar: u32,
) -> Option<u32> {
    if uchar > 0xff {
        let (ch, dynamic) = decode_char(codec, convert, uchar);
        if dynamic && ch != 0 {
            return Some(ch);
        }
    }
    None
}

pub fn decode_text_len(lp_string: &[u8], cch_string: i32) -> usize {
    if cch_string == -1 {
        lp_string
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(lp_string.len())
    } else {
        (cch_string.max(0) as usize).min(lp_string.len())
    }
}

pub fn decode_text_route(
    codec: &DynamicShiftJisCodec,
    convert: &dyn CodepageConverter,
    lp_string: &[u8],
    cch_string: i32,
) -> Option<Vec<u16>> {
    if cch_string == -1 || cch_string > 1 {
        let len = decode_text_len(lp_string, cch_string);
        let data = &lp_string[..len];
        if data.len() > 1 {
            let (text, dynamic) = codec.decode(data, convert);
            if dynamic && !text.is_empty() {
                return Some(text);
            }
        }
    }
    None
}

pub fn new_get_glyph_outline_a(host: &mut dyn HijackGdiHost, hdc: usize, uchar: u32) -> u32 {
    dc_font_switcher(host, hdc);
    if let Some(ch) = decode_char_route(host.codec(), host.converter(), uchar) {
        return host.old_get_glyph_outline_w(hdc, ch);
    }
    host.old_get_glyph_outline_a(hdc, uchar)
}

pub fn new_get_glyph_outline_w(host: &mut dyn HijackGdiHost, hdc: usize, uchar: u32) -> u32 {
    dc_font_switcher(host, hdc);
    host.old_get_glyph_outline_w(hdc, uchar)
}

pub fn new_get_text_extent_point32_a(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    lp_string: &[u8],
    cch_string: i32,
) -> bool {
    dc_font_switcher(host, hdc);
    if let Some(text) = decode_text_route(host.codec(), host.converter(), lp_string, cch_string) {
        return host.old_get_text_extent_point32_w(hdc, &text);
    }
    let len = decode_text_len(lp_string, cch_string);
    host.old_get_text_extent_point32_a(hdc, &lp_string[..len])
}

pub fn new_get_text_extent_point32_w(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    lp_string: &[u16],
) -> bool {
    dc_font_switcher(host, hdc);
    host.old_get_text_extent_point32_w(hdc, lp_string)
}

pub fn new_get_text_extent_ex_point_a(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    lp_string: &[u8],
    cch_string: i32,
) -> bool {
    if let Some(text) = decode_text_route(host.codec(), host.converter(), lp_string, cch_string) {
        return host.old_get_text_extent_ex_point_w(hdc, &text);
    }
    let len = decode_text_len(lp_string, cch_string);
    host.old_get_text_extent_ex_point_a(hdc, &lp_string[..len])
}

pub fn new_get_text_extent_ex_point_w(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    lp_string: &[u16],
) -> bool {
    dc_font_switcher(host, hdc);
    host.old_get_text_extent_ex_point_w(hdc, lp_string)
}

pub fn new_draw_text_a(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    lp_string: &[u8],
    cch_string: i32,
) -> i32 {
    dc_font_switcher(host, hdc);
    if let Some(text) = decode_text_route(host.codec(), host.converter(), lp_string, cch_string) {
        return host.old_draw_text_w(hdc, &text);
    }
    let len = decode_text_len(lp_string, cch_string);
    host.old_draw_text_a(hdc, &lp_string[..len])
}

pub fn new_draw_text_w(host: &mut dyn HijackGdiHost, hdc: usize, lp_string: &[u16]) -> i32 {
    dc_font_switcher(host, hdc);
    host.old_draw_text_w(hdc, lp_string)
}

pub fn new_draw_text_ex_a(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    lp_string: &[u8],
    cch_string: i32,
    dw_dt_format: u32,
) -> i32 {
    dc_font_switcher(host, hdc);
    if dw_dt_format & DT_MODIFYSTRING == 0
        && let Some(text) = decode_text_route(host.codec(), host.converter(), lp_string, cch_string)
    {
        return host.old_draw_text_ex_w(hdc, &text);
    }
    let len = decode_text_len(lp_string, cch_string);
    host.old_draw_text_ex_a(hdc, &lp_string[..len])
}

pub fn new_draw_text_ex_w(host: &mut dyn HijackGdiHost, hdc: usize, lp_string: &[u16]) -> i32 {
    dc_font_switcher(host, hdc);
    host.old_draw_text_ex_w(hdc, lp_string)
}

pub fn new_text_out_a(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    x: i32,
    y: i32,
    lp_string: &[u8],
    cch_string: i32,
) -> bool {
    dc_font_switcher(host, hdc);
    if let Some(text) = decode_text_route(host.codec(), host.converter(), lp_string, cch_string) {
        return host.old_text_out_w(hdc, x, y, &text);
    }
    let len = decode_text_len(lp_string, cch_string);
    host.old_text_out_a(hdc, x, y, &lp_string[..len])
}

pub fn new_text_out_w(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    x: i32,
    y: i32,
    lp_string: &[u16],
) -> bool {
    dc_font_switcher(host, hdc);
    host.old_text_out_w(hdc, x, y, lp_string)
}

pub fn new_ext_text_out_a(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    x: i32,
    y: i32,
    lp_string: &[u8],
    cch_string: i32,
) -> bool {
    dc_font_switcher(host, hdc);
    if let Some(text) = decode_text_route(host.codec(), host.converter(), lp_string, cch_string) {
        return host.old_ext_text_out_w(hdc, x, y, &text);
    }
    let len = decode_text_len(lp_string, cch_string);
    host.old_ext_text_out_a(hdc, x, y, &lp_string[..len])
}

pub fn new_ext_text_out_w(
    host: &mut dyn HijackGdiHost,
    hdc: usize,
    x: i32,
    y: i32,
    lp_string: &[u16],
) -> bool {
    dc_font_switcher(host, hdc);
    host.old_ext_text_out_w(hdc, x, y, lp_string)
}

pub fn dynamic_mbwc_copy_plan(text: &[u16], cch_wide_char: i32) -> (usize, i32) {
    let size = (text.len() + 1).min(cch_wide_char.max(0) as usize);
    (size * 2, size as i32 - 1)
}

pub fn dynamic_wcmb_copy_plan(data: &[u8], cb_multi_byte: i32) -> (usize, i32) {
    let mut size = data.len() + 1;
    if cb_multi_byte != 0 && (cb_multi_byte as usize) < size {
        size = cb_multi_byte as usize;
    }
    (size, size as i32 - 1)
}

pub trait HijackGdiHost {
    fn font_settings(&self) -> FontSettings<'_>;

    fn system_codepage(&self) -> u32;

    fn codec(&self) -> &DynamicShiftJisCodec;

    fn converter(&self) -> &dyn CodepageConverter;

    fn get_text_metrics_w(&self, hdc: usize) -> Option<TextMetricW>;

    fn get_text_face_w(&self, hdc: usize) -> Option<Vec<u16>>;

    fn select_object(&self, hdc: usize, hfont: usize) -> usize;

    fn old_create_font_indirect_a(&self, lf: Option<&LogFontA>) -> usize;
    fn old_create_font_indirect_w(&self, lf: Option<&LogFontW>) -> usize;
    fn old_create_font_a(&self, args: &CreateFontArgs, face: Option<&[u8]>) -> usize;
    fn old_create_font_w(&self, args: &CreateFontArgs, face_shared_mem_base: bool) -> usize;

    fn old_get_glyph_outline_a(&self, hdc: usize, uchar: u32) -> u32;
    fn old_get_glyph_outline_w(&self, hdc: usize, uchar: u32) -> u32;
    fn old_get_text_extent_point32_a(&self, hdc: usize, string: &[u8]) -> bool;
    fn old_get_text_extent_point32_w(&self, hdc: usize, string: &[u16]) -> bool;
    fn old_get_text_extent_ex_point_a(&self, hdc: usize, string: &[u8]) -> bool;
    fn old_get_text_extent_ex_point_w(&self, hdc: usize, string: &[u16]) -> bool;
    fn old_draw_text_a(&self, hdc: usize, string: &[u8]) -> i32;
    fn old_draw_text_w(&self, hdc: usize, string: &[u16]) -> i32;
    fn old_draw_text_ex_a(&self, hdc: usize, string: &[u8]) -> i32;
    fn old_draw_text_ex_w(&self, hdc: usize, string: &[u16]) -> i32;
    fn old_text_out_a(&self, hdc: usize, x: i32, y: i32, string: &[u8]) -> bool;
    fn old_text_out_w(&self, hdc: usize, x: i32, y: i32, string: &[u16]) -> bool;
    fn old_ext_text_out_a(&self, hdc: usize, x: i32, y: i32, string: &[u8]) -> bool;
    fn old_ext_text_out_w(&self, hdc: usize, x: i32, y: i32, string: &[u16]) -> bool;

    fn old_multi_byte_to_wide_char(
        &self,
        codepage: u32,
        flags: u32,
        bytes: &[u8],
        wide_out: &mut [u16],
    ) -> i32;
    fn old_wide_char_to_multi_byte(
        &self,
        codepage: u32,
        flags: u32,
        text: &[u16],
        byte_out: &mut [u8],
    ) -> i32;
}

#[cfg(windows)]
mod live_font_hooks {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::AtomicUsize;

    type CreateFontIndirectAFn = unsafe extern "system" fn(*const LogFontA) -> usize;
    type CreateFontIndirectWFn = unsafe extern "system" fn(*const LogFontW) -> usize;
    type CreateFontAFn = unsafe extern "system" fn(
        i32,
        i32,
        i32,
        i32,
        i32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        *const u8,
    ) -> usize;
    type CreateFontWFn = unsafe extern "system" fn(
        i32,
        i32,
        i32,
        i32,
        i32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        u32,
        *const u16,
    ) -> usize;
    type GetGlyphOutlineFn = unsafe extern "system" fn(
        usize,
        u32,
        u32,
        *mut c_void,
        u32,
        *mut c_void,
        *const c_void,
    ) -> u32;
    type GetTextExtentPoint32AFn =
        unsafe extern "system" fn(usize, *const u8, i32, *mut c_void) -> i32;
    type GetTextExtentPoint32WFn =
        unsafe extern "system" fn(usize, *const u16, i32, *mut c_void) -> i32;
    type GetTextExtentExPointAFn = unsafe extern "system" fn(
        usize,
        *const u8,
        i32,
        i32,
        *mut i32,
        *mut i32,
        *mut c_void,
    ) -> i32;
    type GetTextExtentExPointWFn = unsafe extern "system" fn(
        usize,
        *const u16,
        i32,
        i32,
        *mut i32,
        *mut i32,
        *mut c_void,
    ) -> i32;
    type TextOutAFn = unsafe extern "system" fn(usize, i32, i32, *const u8, i32) -> i32;
    type TextOutWFn = unsafe extern "system" fn(usize, i32, i32, *const u16, i32) -> i32;
    type ExtTextOutAFn = unsafe extern "system" fn(
        usize,
        i32,
        i32,
        u32,
        *const c_void,
        *const u8,
        u32,
        *const i32,
    ) -> i32;
    type ExtTextOutWFn = unsafe extern "system" fn(
        usize,
        i32,
        i32,
        u32,
        *const c_void,
        *const u16,
        u32,
        *const i32,
    ) -> i32;
    type DrawTextAFn = unsafe extern "system" fn(usize, *const u8, i32, *mut c_void, u32) -> i32;
    type DrawTextWFn = unsafe extern "system" fn(usize, *const u16, i32, *mut c_void, u32) -> i32;
    type DrawTextExAFn =
        unsafe extern "system" fn(usize, *mut u8, i32, *mut c_void, u32, *mut c_void) -> i32;
    type DrawTextExWFn =
        unsafe extern "system" fn(usize, *mut u16, i32, *mut c_void, u32, *mut c_void) -> i32;
    type CharNextAFn = unsafe extern "system" fn(*const u8) -> *mut u8;
    type CharPrevAFn = unsafe extern "system" fn(*const u8, *const u8) -> *mut u8;
    type MultiByteToWideCharFn =
        unsafe extern "system" fn(u32, u32, *const u8, i32, *mut u16, i32) -> i32;
    type WideCharToMultiByteFn = unsafe extern "system" fn(
        u32,
        u32,
        *const u16,
        i32,
        *mut u8,
        i32,
        *const u8,
        *mut i32,
    ) -> i32;

    static OLD_CREATE_FONT_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_CREATE_FONT_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_CREATE_FONT_INDIRECT_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_CREATE_FONT_INDIRECT_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_GET_GLYPH_OUTLINE_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_GET_GLYPH_OUTLINE_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_GET_TEXT_EXTENT_POINT32_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_GET_TEXT_EXTENT_POINT32_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_GET_TEXT_EXTENT_EX_POINT_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_GET_TEXT_EXTENT_EX_POINT_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_TEXTOUT_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_TEXTOUT_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_EXTTEXTOUT_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_EXTTEXTOUT_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_DRAWTEXT_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_DRAWTEXT_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_DRAWTEXT_EX_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_DRAWTEXT_EX_W: AtomicUsize = AtomicUsize::new(0);
    static OLD_CHARNEXT_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_CHARPREV_A: AtomicUsize = AtomicUsize::new(0);
    static OLD_MULTIBYTE_TO_WIDE_CHAR: AtomicUsize = AtomicUsize::new(0);
    static OLD_WIDE_CHAR_TO_MULTIBYTE: AtomicUsize = AtomicUsize::new(0);

    const MAX_FONT_TEXT: usize = 1024 * 1024;

    #[derive(Clone, Copy)]
    struct HookSpec {
        flag: HookFontType,
        module: &'static str,
        function: &'static str,
        detour: usize,
        old: &'static AtomicUsize,
    }

    fn specs() -> [HookSpec; 22] {
        [
            HookSpec {
                flag: HookFontType::F_CREATE_FONT_A,
                module: "gdi32.dll",
                function: "CreateFontA",
                detour: new_create_font_a_detour as *const () as usize,
                old: &OLD_CREATE_FONT_A,
            },
            HookSpec {
                flag: HookFontType::F_CREATE_FONT_W,
                module: "gdi32.dll",
                function: "CreateFontW",
                detour: new_create_font_w_detour as *const () as usize,
                old: &OLD_CREATE_FONT_W,
            },
            HookSpec {
                flag: HookFontType::F_CREATE_FONT_INDIRECT_A,
                module: "gdi32.dll",
                function: "CreateFontIndirectA",
                detour: new_create_font_indirect_a_detour as *const () as usize,
                old: &OLD_CREATE_FONT_INDIRECT_A,
            },
            HookSpec {
                flag: HookFontType::F_CREATE_FONT_INDIRECT_W,
                module: "gdi32.dll",
                function: "CreateFontIndirectW",
                detour: new_create_font_indirect_w_detour as *const () as usize,
                old: &OLD_CREATE_FONT_INDIRECT_W,
            },
            HookSpec {
                flag: HookFontType::F_GET_GLYPH_OUTLINE_A,
                module: "gdi32.dll",
                function: "GetGlyphOutlineA",
                detour: new_get_glyph_outline_a_detour as *const () as usize,
                old: &OLD_GET_GLYPH_OUTLINE_A,
            },
            HookSpec {
                flag: HookFontType::F_GET_GLYPH_OUTLINE_W,
                module: "gdi32.dll",
                function: "GetGlyphOutlineW",
                detour: new_get_glyph_outline_w_detour as *const () as usize,
                old: &OLD_GET_GLYPH_OUTLINE_W,
            },
            HookSpec {
                flag: HookFontType::F_GET_TEXT_EXTENT_POINT32_A,
                module: "gdi32.dll",
                function: "GetTextExtentPoint32A",
                detour: new_get_text_extent_point32_a_detour as *const () as usize,
                old: &OLD_GET_TEXT_EXTENT_POINT32_A,
            },
            HookSpec {
                flag: HookFontType::F_GET_TEXT_EXTENT_POINT32_W,
                module: "gdi32.dll",
                function: "GetTextExtentPoint32W",
                detour: new_get_text_extent_point32_w_detour as *const () as usize,
                old: &OLD_GET_TEXT_EXTENT_POINT32_W,
            },
            HookSpec {
                flag: HookFontType::F_GET_TEXT_EXTENT_EX_POINT_A,
                module: "gdi32.dll",
                function: "GetTextExtentExPointA",
                detour: new_get_text_extent_ex_point_a_detour as *const () as usize,
                old: &OLD_GET_TEXT_EXTENT_EX_POINT_A,
            },
            HookSpec {
                flag: HookFontType::F_GET_TEXT_EXTENT_EX_POINT_W,
                module: "gdi32.dll",
                function: "GetTextExtentExPointW",
                detour: new_get_text_extent_ex_point_w_detour as *const () as usize,
                old: &OLD_GET_TEXT_EXTENT_EX_POINT_W,
            },
            HookSpec {
                flag: HookFontType::F_TEXTOUT_A,
                module: "gdi32.dll",
                function: "TextOutA",
                detour: new_text_out_a_detour as *const () as usize,
                old: &OLD_TEXTOUT_A,
            },
            HookSpec {
                flag: HookFontType::F_TEXTOUT_W,
                module: "gdi32.dll",
                function: "TextOutW",
                detour: new_text_out_w_detour as *const () as usize,
                old: &OLD_TEXTOUT_W,
            },
            HookSpec {
                flag: HookFontType::F_EXTTEXTOUT_A,
                module: "gdi32.dll",
                function: "ExtTextOutA",
                detour: new_ext_text_out_a_detour as *const () as usize,
                old: &OLD_EXTTEXTOUT_A,
            },
            HookSpec {
                flag: HookFontType::F_EXTTEXTOUT_W,
                module: "gdi32.dll",
                function: "ExtTextOutW",
                detour: new_ext_text_out_w_detour as *const () as usize,
                old: &OLD_EXTTEXTOUT_W,
            },
            HookSpec {
                flag: HookFontType::F_DRAWTEXT_A,
                module: "user32.dll",
                function: "DrawTextA",
                detour: new_draw_text_a_detour as *const () as usize,
                old: &OLD_DRAWTEXT_A,
            },
            HookSpec {
                flag: HookFontType::F_DRAWTEXT_W,
                module: "user32.dll",
                function: "DrawTextW",
                detour: new_draw_text_w_detour as *const () as usize,
                old: &OLD_DRAWTEXT_W,
            },
            HookSpec {
                flag: HookFontType::F_DRAWTEXT_EX_A,
                module: "user32.dll",
                function: "DrawTextExA",
                detour: new_draw_text_ex_a_detour as *const () as usize,
                old: &OLD_DRAWTEXT_EX_A,
            },
            HookSpec {
                flag: HookFontType::F_DRAWTEXT_EX_W,
                module: "user32.dll",
                function: "DrawTextExW",
                detour: new_draw_text_ex_w_detour as *const () as usize,
                old: &OLD_DRAWTEXT_EX_W,
            },
            HookSpec {
                flag: HookFontType::F_CHARNEXT_A,
                module: "user32.dll",
                function: "CharNextA",
                detour: new_char_next_a_detour as *const () as usize,
                old: &OLD_CHARNEXT_A,
            },
            HookSpec {
                flag: HookFontType::F_CHARPREV_A,
                module: "user32.dll",
                function: "CharPrevA",
                detour: new_char_prev_a_detour as *const () as usize,
                old: &OLD_CHARPREV_A,
            },
            HookSpec {
                flag: HookFontType::F_MULTIBYTE_TO_WIDE_CHAR,
                module: "kernel32.dll",
                function: "MultiByteToWideChar",
                detour: new_multi_byte_to_wide_char_detour as *const () as usize,
                old: &OLD_MULTIBYTE_TO_WIDE_CHAR,
            },
            HookSpec {
                flag: HookFontType::F_WIDE_CHAR_TO_MULTIBYTE,
                module: "kernel32.dll",
                function: "WideCharToMultiByte",
                detour: new_wide_char_to_multi_byte_detour as *const () as usize,
                old: &OLD_WIDE_CHAR_TO_MULTIBYTE,
            },
        ]
    }

    static FONT_HOOKS: LazyLock<Mutex<HashMap<usize, crate::backend::inline::InlineHook>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    fn resolve(module: &str, function: &str) -> Option<usize> {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        let module: Vec<u16> = module.encode_utf16().chain(Some(0)).collect();
        let function: Vec<u8> = function.as_bytes().iter().copied().chain(Some(0)).collect();
        let module = unsafe { GetModuleHandleW(module.as_ptr()) };
        if module.is_null() {
            return None;
        }
        unsafe { GetProcAddress(module, function.as_ptr()) }.map(|address| address as usize)
    }

    unsafe fn cast<T: Copy>(address: usize) -> T {
        unsafe { std::mem::transmute_copy(&address) }
    }

    unsafe fn old<T: Copy>(slot: &AtomicUsize) -> Option<T> {
        let address = slot.load(Ordering::Acquire);
        (address != 0).then(|| unsafe { cast(address) })
    }

    fn guarded<T>(fallback: impl FnOnce() -> T, operation: impl FnOnce() -> T) -> T {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation))
            .unwrap_or_else(|_| fallback())
    }

    fn read_ansi(pointer: *const u8, count: i32) -> Option<Vec<u8>> {
        if pointer.is_null() {
            return None;
        }
        let span = crate::discovery::readable_span_from(pointer as usize)?.len();
        let max = span.min(MAX_FONT_TEXT);
        let address = pointer as usize;
        if count < 0 {
            Some(crate::engine::safe_read::c_string(address, max))
        } else {
            let len = count as usize;
            if len > max {
                return None;
            }
            crate::engine::safe_read::bytes(address, len)
        }
    }

    fn read_wide(pointer: *const u16, count: i32) -> Option<Vec<u16>> {
        if pointer.is_null() {
            return None;
        }
        let span = crate::discovery::readable_span_from(pointer as usize)?.len() / 2;
        let max = span.min(MAX_FONT_TEXT / 2);
        let address = pointer as usize;
        if count < 0 {
            Some(crate::engine::safe_read::wide_string(address, max))
        } else {
            let len = count as usize;
            if len > max {
                return None;
            }
            let bytes = crate::engine::safe_read::bytes(address, len * 2)?;
            Some(
                bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes(*pair))
                    .collect(),
            )
        }
    }

    fn call_multi_byte_to_wide(
        old: MultiByteToWideCharFn,
        codepage: u32,
        bytes: &[u8],
    ) -> Option<Vec<u16>> {
        let len = unsafe {
            old(
                codepage,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                ptr::null_mut(),
                0,
            )
        };
        if len <= 0 {
            return None;
        }
        let mut out = vec![0u16; len as usize];
        let written = unsafe {
            old(
                codepage,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                out.as_mut_ptr(),
                len,
            )
        };
        (written > 0).then(|| {
            out.truncate(written as usize);
            out
        })
    }

    fn call_wide_to_multi_byte(old: WideCharToMultiByteFn, codepage: u32, text: &[u16]) -> Vec<u8> {
        let len = unsafe {
            old(
                codepage,
                0,
                text.as_ptr(),
                text.len() as i32,
                ptr::null_mut(),
                0,
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if len <= 0 {
            return Vec::new();
        }
        let mut out = vec![0u8; len as usize];
        let written = unsafe {
            old(
                codepage,
                0,
                text.as_ptr(),
                text.len() as i32,
                out.as_mut_ptr(),
                len,
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if written <= 0 {
            Vec::new()
        } else {
            out.truncate(written as usize);
            out
        }
    }

    struct SystemConverter;

    impl CodepageConverter for SystemConverter {
        fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
            if bytes.is_empty() {
                return Some(Vec::new());
            }
            let old = unsafe { old::<MultiByteToWideCharFn>(&OLD_MULTIBYTE_TO_WIDE_CHAR) }
                .unwrap_or(windows_sys::Win32::Globalization::MultiByteToWideChar);
            call_multi_byte_to_wide(old, codepage, bytes)
        }

        fn from_wide(&self, codepage: u32, text: &[u16]) -> Vec<u8> {
            if text.is_empty() {
                return Vec::new();
            }
            let old = unsafe { old::<WideCharToMultiByteFn>(&OLD_WIDE_CHAR_TO_MULTIBYTE) }
                .unwrap_or(windows_sys::Win32::Globalization::WideCharToMultiByte);
            call_wide_to_multi_byte(old, codepage, text)
        }

        fn get_acp(&self) -> u32 {
            unsafe { windows_sys::Win32::Globalization::GetACP() }
        }
    }

    pub(crate) fn with_live_font_codec<R>(
        f: impl FnOnce(&mut DynamicShiftJisCodec, &dyn CodepageConverter) -> R,
    ) -> R {
        let converter = SystemConverter;
        let mut codec = super::lock_live_font_codec();
        f(&mut codec, &converter)
    }

    struct LiveGdiHost {
        codec: DynamicShiftJisCodec,
        converter: SystemConverter,
    }

    impl LiveGdiHost {
        fn new() -> Self {
            Self {
                codec: super::live_font_codec_snapshot(),
                converter: SystemConverter,
            }
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct NativeTextMetricW {
        tm_height: i32,
        tm_ascent: i32,
        tm_descent: i32,
        tm_internal_leading: i32,
        tm_external_leading: i32,
        tm_ave_char_width: i32,
        tm_max_char_width: i32,
        tm_weight: i32,
        tm_overhang: i32,
        tm_digitized_aspect_x: i32,
        tm_digitized_aspect_y: i32,
        tm_first_char: u16,
        tm_last_char: u16,
        tm_default_char: u16,
        tm_break_char: u16,
        tm_italic: u8,
        tm_underlined: u8,
        tm_struck_out: u8,
        tm_pitch_and_family: u8,
        tm_char_set: u8,
        _padding: [u8; 3],
    }

    impl HijackGdiHost for LiveGdiHost {
        fn font_settings(&self) -> FontSettings<'_> {
            let view = crate::dllmain::shared_mem_view();
            if view.is_null() {
                return FontSettings {
                    font_family: &[],
                    disable_font_switch: DISABLE_FONT_SWITCH.load(Ordering::Acquire),
                    font_size_relative: 1.0,
                    font_char_set_enabled: false,
                    font_char_set: 0,
                };
            }
            let shared = unsafe { &*view };
            FontSettings {
                font_family: nul_terminated_u16(&shared.font_family),
                disable_font_switch: DISABLE_FONT_SWITCH.load(Ordering::Acquire),
                font_size_relative: shared.font_size_relative,
                font_char_set_enabled: shared.font_char_set_enabled != 0,
                font_char_set: shared.font_char_set,
            }
        }

        fn system_codepage(&self) -> u32 {
            unsafe { windows_sys::Win32::Globalization::GetACP() }
        }

        fn codec(&self) -> &DynamicShiftJisCodec {
            &self.codec
        }
        fn converter(&self) -> &dyn CodepageConverter {
            &self.converter
        }

        fn get_text_metrics_w(&self, hdc: usize) -> Option<TextMetricW> {
            type Fn = unsafe extern "system" fn(usize, *mut NativeTextMetricW) -> i32;
            let address = resolve("gdi32.dll", "GetTextMetricsW")?;
            let function: Fn = unsafe { cast(address) };
            let mut tm = NativeTextMetricW::default();
            (unsafe { function(hdc, &raw mut tm) } != 0).then_some(TextMetricW {
                tm_height: tm.tm_height,
                tm_weight: tm.tm_weight,
                tm_italic: tm.tm_italic,
                tm_underlined: tm.tm_underlined,
                tm_struck_out: tm.tm_struck_out,
                tm_char_set: tm.tm_char_set,
                tm_pitch_and_family: tm.tm_pitch_and_family,
            })
        }

        fn get_text_face_w(&self, hdc: usize) -> Option<Vec<u16>> {
            type Fn = unsafe extern "system" fn(usize, i32, *mut u16) -> i32;
            let address = resolve("gdi32.dll", "GetTextFaceW")?;
            let function: Fn = unsafe { cast(address) };
            let mut face = [0u16; LF_FACESIZE];
            let len = unsafe { function(hdc, face.len() as i32, face.as_mut_ptr()) };
            (len > 0).then(|| face[..(len as usize).min(face.len())].to_vec())
        }

        fn select_object(&self, hdc: usize, hfont: usize) -> usize {
            type Fn = unsafe extern "system" fn(usize, usize) -> usize;
            resolve("gdi32.dll", "SelectObject")
                .map(|address| unsafe { cast::<Fn>(address) })
                .map_or(0, |function| unsafe { function(hdc, hfont) })
        }

        fn old_create_font_indirect_a(&self, lf: Option<&LogFontA>) -> usize {
            let Some(function) =
                (unsafe { old::<CreateFontIndirectAFn>(&OLD_CREATE_FONT_INDIRECT_A) })
            else {
                return 0;
            };
            unsafe { function(lf.map_or(ptr::null(), |value| value as *const _)) }
        }
        fn old_create_font_indirect_w(&self, lf: Option<&LogFontW>) -> usize {
            let Some(function) =
                (unsafe { old::<CreateFontIndirectWFn>(&OLD_CREATE_FONT_INDIRECT_W) })
            else {
                return 0;
            };
            unsafe { function(lf.map_or(ptr::null(), |value| value as *const _)) }
        }
        fn old_create_font_a(&self, args: &CreateFontArgs, face: Option<&[u8]>) -> usize {
            let Some(function) = (unsafe { old::<CreateFontAFn>(&OLD_CREATE_FONT_A) }) else {
                return 0;
            };
            unsafe {
                function(
                    args.n_height,
                    args.n_width,
                    args.n_escapement,
                    args.n_orientation,
                    args.fn_weight,
                    args.fdw_italic,
                    args.fdw_underline,
                    args.fdw_strike_out,
                    args.fdw_char_set,
                    args.fdw_output_precision,
                    args.fdw_clip_precision,
                    args.fdw_quality,
                    args.fdw_pitch_and_family,
                    face.map_or(ptr::null(), |value| value.as_ptr()),
                )
            }
        }
        fn old_create_font_w(&self, args: &CreateFontArgs, _face_shared_mem_base: bool) -> usize {
            let Some(function) = (unsafe { old::<CreateFontWFn>(&OLD_CREATE_FONT_W) }) else {
                return 0;
            };
            unsafe {
                function(
                    args.n_height,
                    args.n_width,
                    args.n_escapement,
                    args.n_orientation,
                    args.fn_weight,
                    args.fdw_italic,
                    args.fdw_underline,
                    args.fdw_strike_out,
                    args.fdw_char_set,
                    args.fdw_output_precision,
                    args.fdw_clip_precision,
                    args.fdw_quality,
                    args.fdw_pitch_and_family,
                    ptr::null(),
                )
            }
        }

        fn old_get_glyph_outline_a(&self, _hdc: usize, _uchar: u32) -> u32 {
            0
        }
        fn old_get_glyph_outline_w(&self, _hdc: usize, _uchar: u32) -> u32 {
            0
        }
        fn old_get_text_extent_point32_a(&self, _hdc: usize, _string: &[u8]) -> bool {
            false
        }
        fn old_get_text_extent_point32_w(&self, _hdc: usize, _string: &[u16]) -> bool {
            false
        }
        fn old_get_text_extent_ex_point_a(&self, _hdc: usize, _string: &[u8]) -> bool {
            false
        }
        fn old_get_text_extent_ex_point_w(&self, _hdc: usize, _string: &[u16]) -> bool {
            false
        }
        fn old_draw_text_a(&self, _hdc: usize, _string: &[u8]) -> i32 {
            0
        }
        fn old_draw_text_w(&self, _hdc: usize, _string: &[u16]) -> i32 {
            0
        }
        fn old_draw_text_ex_a(&self, _hdc: usize, _string: &[u8]) -> i32 {
            0
        }
        fn old_draw_text_ex_w(&self, _hdc: usize, _string: &[u16]) -> i32 {
            0
        }
        fn old_text_out_a(&self, _hdc: usize, _x: i32, _y: i32, _string: &[u8]) -> bool {
            false
        }
        fn old_text_out_w(&self, _hdc: usize, _x: i32, _y: i32, _string: &[u16]) -> bool {
            false
        }
        fn old_ext_text_out_a(&self, _hdc: usize, _x: i32, _y: i32, _string: &[u8]) -> bool {
            false
        }
        fn old_ext_text_out_w(&self, _hdc: usize, _x: i32, _y: i32, _string: &[u16]) -> bool {
            false
        }
        fn old_multi_byte_to_wide_char(
            &self,
            _codepage: u32,
            _flags: u32,
            _bytes: &[u8],
            _wide_out: &mut [u16],
        ) -> i32 {
            0
        }
        fn old_wide_char_to_multi_byte(
            &self,
            _codepage: u32,
            _flags: u32,
            _text: &[u16],
            _byte_out: &mut [u8],
        ) -> i32 {
            0
        }
    }

    fn call_create_font_a(
        function: CreateFontAFn,
        args: &CreateFontArgs,
        face: *const u8,
    ) -> usize {
        unsafe {
            function(
                args.n_height,
                args.n_width,
                args.n_escapement,
                args.n_orientation,
                args.fn_weight,
                args.fdw_italic,
                args.fdw_underline,
                args.fdw_strike_out,
                args.fdw_char_set,
                args.fdw_output_precision,
                args.fdw_clip_precision,
                args.fdw_quality,
                args.fdw_pitch_and_family,
                face,
            )
        }
    }

    fn call_create_font_w(
        function: CreateFontWFn,
        args: &CreateFontArgs,
        face: *const u16,
    ) -> usize {
        unsafe {
            function(
                args.n_height,
                args.n_width,
                args.n_escapement,
                args.n_orientation,
                args.fn_weight,
                args.fdw_italic,
                args.fdw_underline,
                args.fdw_strike_out,
                args.fdw_char_set,
                args.fdw_output_precision,
                args.fdw_clip_precision,
                args.fdw_quality,
                args.fdw_pitch_and_family,
                face,
            )
        }
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_create_font_indirect_a_detour(lf: *const LogFontA) -> usize {
        let Some(original) = (unsafe { old::<CreateFontIndirectAFn>(&OLD_CREATE_FONT_INDIRECT_A) })
        else {
            return 0;
        };
        guarded(
            || unsafe { original(lf) },
            || {
                let host = LiveGdiHost::new();
                unsafe { super::new_create_font_indirect_a(&host, lf.as_ref()) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_create_font_indirect_w_detour(lf: *const LogFontW) -> usize {
        let Some(original) = (unsafe { old::<CreateFontIndirectWFn>(&OLD_CREATE_FONT_INDIRECT_W) })
        else {
            return 0;
        };
        guarded(
            || unsafe { original(lf) },
            || {
                let host = LiveGdiHost::new();
                unsafe { super::new_create_font_indirect_w(&host, lf.as_ref()) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_create_font_a_detour(
        n_height: i32,
        n_width: i32,
        n_escapement: i32,
        n_orientation: i32,
        fn_weight: i32,
        fdw_italic: u32,
        fdw_underline: u32,
        fdw_strike_out: u32,
        fdw_char_set: u32,
        fdw_output_precision: u32,
        fdw_clip_precision: u32,
        fdw_quality: u32,
        fdw_pitch_and_family: u32,
        face: *const u8,
    ) -> usize {
        let Some(original) = (unsafe { old::<CreateFontAFn>(&OLD_CREATE_FONT_A) }) else {
            return 0;
        };
        guarded(
            || unsafe {
                original(
                    n_height,
                    n_width,
                    n_escapement,
                    n_orientation,
                    fn_weight,
                    fdw_italic,
                    fdw_underline,
                    fdw_strike_out,
                    fdw_char_set,
                    fdw_output_precision,
                    fdw_clip_precision,
                    fdw_quality,
                    fdw_pitch_and_family,
                    face,
                )
            },
            || {
                let host = LiveGdiHost::new();
                let args = CreateFontArgs {
                    n_height,
                    n_width,
                    n_escapement,
                    n_orientation,
                    fn_weight,
                    fdw_italic,
                    fdw_underline,
                    fdw_strike_out,
                    fdw_char_set,
                    fdw_output_precision,
                    fdw_clip_precision,
                    fdw_quality,
                    fdw_pitch_and_family,
                };
                let (args, override_face, use_wide) = super::new_create_font_a(&host, &args);
                if use_wide
                    && let FaceOverride::Wide(face) = &override_face
                    && let Some(original_wide) = unsafe { old::<CreateFontWFn>(&OLD_CREATE_FONT_W) }
                {
                    let mut face = face.clone();
                    face.push(0);
                    return call_create_font_w(original_wide, &args, face.as_ptr());
                }
                let face = match override_face {
                    FaceOverride::AnsiBytes(mut face) => {
                        face.push(0);
                        face
                    }
                    FaceOverride::None => return call_create_font_a(original, &args, face),
                    FaceOverride::Wide(_) => return call_create_font_a(original, &args, face),
                };
                call_create_font_a(original, &args, face.as_ptr())
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_create_font_w_detour(
        n_height: i32,
        n_width: i32,
        n_escapement: i32,
        n_orientation: i32,
        fn_weight: i32,
        fdw_italic: u32,
        fdw_underline: u32,
        fdw_strike_out: u32,
        fdw_char_set: u32,
        fdw_output_precision: u32,
        fdw_clip_precision: u32,
        fdw_quality: u32,
        fdw_pitch_and_family: u32,
        face: *const u16,
    ) -> usize {
        let Some(original) = (unsafe { old::<CreateFontWFn>(&OLD_CREATE_FONT_W) }) else {
            return 0;
        };
        guarded(
            || unsafe {
                original(
                    n_height,
                    n_width,
                    n_escapement,
                    n_orientation,
                    fn_weight,
                    fdw_italic,
                    fdw_underline,
                    fdw_strike_out,
                    fdw_char_set,
                    fdw_output_precision,
                    fdw_clip_precision,
                    fdw_quality,
                    fdw_pitch_and_family,
                    face,
                )
            },
            || {
                let host = LiveGdiHost::new();
                let args = CreateFontArgs {
                    n_height,
                    n_width,
                    n_escapement,
                    n_orientation,
                    fn_weight,
                    fdw_italic,
                    fdw_underline,
                    fdw_strike_out,
                    fdw_char_set,
                    fdw_output_precision,
                    fdw_clip_precision,
                    fdw_quality,
                    fdw_pitch_and_family,
                };
                let args = super::new_create_font_w(&host, &args);
                let settings = host.font_settings();
                let family = settings.maybe_disabled_font_family();
                if family.is_empty() {
                    call_create_font_w(original, &args, face)
                } else {
                    let mut family = family.to_vec();
                    family.push(0);
                    call_create_font_w(original, &args, family.as_ptr())
                }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_get_glyph_outline_a_detour(
        hdc: usize,
        uchar: u32,
        format: u32,
        metrics: *mut c_void,
        buffer_size: u32,
        buffer: *mut c_void,
        mat: *const c_void,
    ) -> u32 {
        let Some(original) = (unsafe { old::<GetGlyphOutlineFn>(&OLD_GET_GLYPH_OUTLINE_A) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, uchar, format, metrics, buffer_size, buffer, mat) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                if let Some(ch) = super::decode_char_route(host.codec(), host.converter(), uchar)
                    && let Some(original_wide) =
                        unsafe { old::<GetGlyphOutlineFn>(&OLD_GET_GLYPH_OUTLINE_W) }
                {
                    return unsafe {
                        original_wide(hdc, ch, format, metrics, buffer_size, buffer, mat)
                    };
                }
                unsafe { original(hdc, uchar, format, metrics, buffer_size, buffer, mat) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_get_glyph_outline_w_detour(
        hdc: usize,
        uchar: u32,
        format: u32,
        metrics: *mut c_void,
        buffer_size: u32,
        buffer: *mut c_void,
        mat: *const c_void,
    ) -> u32 {
        let Some(original) = (unsafe { old::<GetGlyphOutlineFn>(&OLD_GET_GLYPH_OUTLINE_W) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, uchar, format, metrics, buffer_size, buffer, mat) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                unsafe { original(hdc, uchar, format, metrics, buffer_size, buffer, mat) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_get_text_extent_point32_a_detour(
        hdc: usize,
        string: *const u8,
        count: i32,
        size: *mut c_void,
    ) -> i32 {
        let Some(original) =
            (unsafe { old::<GetTextExtentPoint32AFn>(&OLD_GET_TEXT_EXTENT_POINT32_A) })
        else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, size) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                if let Some(bytes) = read_ansi(string, count)
                    && let Some(text) =
                        super::decode_text_route(host.codec(), host.converter(), &bytes, count)
                    && let Some(original_wide) =
                        unsafe { old::<GetTextExtentPoint32WFn>(&OLD_GET_TEXT_EXTENT_POINT32_W) }
                {
                    return unsafe { original_wide(hdc, text.as_ptr(), text.len() as i32, size) };
                }
                unsafe { original(hdc, string, count, size) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_get_text_extent_point32_w_detour(
        hdc: usize,
        string: *const u16,
        count: i32,
        size: *mut c_void,
    ) -> i32 {
        let Some(original) =
            (unsafe { old::<GetTextExtentPoint32WFn>(&OLD_GET_TEXT_EXTENT_POINT32_W) })
        else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, size) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                unsafe { original(hdc, string, count, size) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_get_text_extent_ex_point_a_detour(
        hdc: usize,
        string: *const u8,
        count: i32,
        max_extent: i32,
        fit: *mut i32,
        dx: *mut i32,
        size: *mut c_void,
    ) -> i32 {
        let Some(original) =
            (unsafe { old::<GetTextExtentExPointAFn>(&OLD_GET_TEXT_EXTENT_EX_POINT_A) })
        else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, max_extent, fit, dx, size) },
            || {
                let host = LiveGdiHost::new();
                if let Some(bytes) = read_ansi(string, count)
                    && let Some(text) =
                        super::decode_text_route(host.codec(), host.converter(), &bytes, count)
                    && let Some(original_wide) =
                        unsafe { old::<GetTextExtentExPointWFn>(&OLD_GET_TEXT_EXTENT_EX_POINT_W) }
                {
                    return unsafe {
                        original_wide(
                            hdc,
                            text.as_ptr(),
                            text.len() as i32,
                            max_extent,
                            fit,
                            dx,
                            size,
                        )
                    };
                }
                unsafe { original(hdc, string, count, max_extent, fit, dx, size) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_get_text_extent_ex_point_w_detour(
        hdc: usize,
        string: *const u16,
        count: i32,
        max_extent: i32,
        fit: *mut i32,
        dx: *mut i32,
        size: *mut c_void,
    ) -> i32 {
        let Some(original) =
            (unsafe { old::<GetTextExtentExPointWFn>(&OLD_GET_TEXT_EXTENT_EX_POINT_W) })
        else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, max_extent, fit, dx, size) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                unsafe { original(hdc, string, count, max_extent, fit, dx, size) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_text_out_a_detour(
        hdc: usize,
        x: i32,
        y: i32,
        string: *const u8,
        count: i32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<TextOutAFn>(&OLD_TEXTOUT_A) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, x, y, string, count) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                if let Some(bytes) = read_ansi(string, count)
                    && let Some(text) =
                        super::decode_text_route(host.codec(), host.converter(), &bytes, count)
                    && let Some(original_wide) = unsafe { old::<TextOutWFn>(&OLD_TEXTOUT_W) }
                {
                    return unsafe { original_wide(hdc, x, y, text.as_ptr(), text.len() as i32) };
                }
                unsafe { original(hdc, x, y, string, count) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_text_out_w_detour(
        hdc: usize,
        x: i32,
        y: i32,
        string: *const u16,
        count: i32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<TextOutWFn>(&OLD_TEXTOUT_W) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, x, y, string, count) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                unsafe { original(hdc, x, y, string, count) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_ext_text_out_a_detour(
        hdc: usize,
        x: i32,
        y: i32,
        options: u32,
        rect: *const c_void,
        string: *const u8,
        count: u32,
        dx: *const i32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<ExtTextOutAFn>(&OLD_EXTTEXTOUT_A) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, x, y, options, rect, string, count, dx) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                let count_i32 = i32::try_from(count).unwrap_or(i32::MAX);
                if let Some(bytes) = read_ansi(string, count_i32)
                    && let Some(text) =
                        super::decode_text_route(host.codec(), host.converter(), &bytes, count_i32)
                    && let Some(original_wide) = unsafe { old::<ExtTextOutWFn>(&OLD_EXTTEXTOUT_W) }
                {
                    return unsafe {
                        original_wide(
                            hdc,
                            x,
                            y,
                            options,
                            rect,
                            text.as_ptr(),
                            text.len() as u32,
                            dx,
                        )
                    };
                }
                unsafe { original(hdc, x, y, options, rect, string, count, dx) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_ext_text_out_w_detour(
        hdc: usize,
        x: i32,
        y: i32,
        options: u32,
        rect: *const c_void,
        string: *const u16,
        count: u32,
        dx: *const i32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<ExtTextOutWFn>(&OLD_EXTTEXTOUT_W) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, x, y, options, rect, string, count, dx) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                unsafe { original(hdc, x, y, options, rect, string, count, dx) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_draw_text_a_detour(
        hdc: usize,
        string: *const u8,
        count: i32,
        rect: *mut c_void,
        format: u32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<DrawTextAFn>(&OLD_DRAWTEXT_A) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, rect, format) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                if let Some(bytes) = read_ansi(string, count)
                    && let Some(text) =
                        super::decode_text_route(host.codec(), host.converter(), &bytes, count)
                    && let Some(original_wide) = unsafe { old::<DrawTextWFn>(&OLD_DRAWTEXT_W) }
                {
                    return unsafe {
                        original_wide(hdc, text.as_ptr(), text.len() as i32, rect, format)
                    };
                }
                unsafe { original(hdc, string, count, rect, format) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_draw_text_w_detour(
        hdc: usize,
        string: *const u16,
        count: i32,
        rect: *mut c_void,
        format: u32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<DrawTextWFn>(&OLD_DRAWTEXT_W) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, rect, format) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                unsafe { original(hdc, string, count, rect, format) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_draw_text_ex_a_detour(
        hdc: usize,
        string: *mut u8,
        count: i32,
        rect: *mut c_void,
        format: u32,
        params: *mut c_void,
    ) -> i32 {
        let Some(original) = (unsafe { old::<DrawTextExAFn>(&OLD_DRAWTEXT_EX_A) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, rect, format, params) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                if format & super::DT_MODIFYSTRING == 0
                    && let Some(bytes) = read_ansi(string, count)
                    && let Some(text) =
                        super::decode_text_route(host.codec(), host.converter(), &bytes, count)
                    && let Some(original_wide) = unsafe { old::<DrawTextExWFn>(&OLD_DRAWTEXT_EX_W) }
                {
                    return unsafe {
                        original_wide(
                            hdc,
                            text.as_ptr() as *mut u16,
                            text.len() as i32,
                            rect,
                            format,
                            params,
                        )
                    };
                }
                unsafe { original(hdc, string, count, rect, format, params) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_draw_text_ex_w_detour(
        hdc: usize,
        string: *mut u16,
        count: i32,
        rect: *mut c_void,
        format: u32,
        params: *mut c_void,
    ) -> i32 {
        let Some(original) = (unsafe { old::<DrawTextExWFn>(&OLD_DRAWTEXT_EX_W) }) else {
            return 0;
        };
        guarded(
            || unsafe { original(hdc, string, count, rect, format, params) },
            || {
                let host = LiveGdiHost::new();
                super::dc_font_switcher(&host, hdc);
                unsafe { original(hdc, string, count, rect, format, params) }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_char_next_a_detour(string: *const u8) -> *mut u8 {
        let Some(original) = (unsafe { old::<CharNextAFn>(&OLD_CHARNEXT_A) }) else {
            return ptr::null_mut();
        };
        guarded(
            || unsafe { original(string) },
            || {
                let Some(span) = crate::discovery::readable_span_from(string as usize) else {
                    return unsafe { original(string) };
                };
                let len = span.len().min(2);
                if len == 0 {
                    return unsafe { original(string) };
                }
                let Some(bytes) = crate::engine::safe_read::bytes(string as usize, len) else {
                    return unsafe { original(string) };
                };
                let offset = super::char_next_a_off(&bytes, 0);
                unsafe { string.add(offset) as *mut u8 }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_char_prev_a_detour(
        start: *const u8,
        current: *const u8,
    ) -> *mut u8 {
        let Some(original) = (unsafe { old::<CharPrevAFn>(&OLD_CHARPREV_A) }) else {
            return ptr::null_mut();
        };
        guarded(
            || unsafe { original(start, current) },
            || {
                if start.is_null() || current.is_null() || current < start {
                    return unsafe { original(start, current) };
                }
                let offset = unsafe { current.offset_from(start) as usize };
                let Some(span) = crate::discovery::readable_span_from(start as usize) else {
                    return unsafe { original(start, current) };
                };
                let len = span.len().min(offset.max(1));
                if offset > len {
                    return unsafe { original(start, current) };
                }
                let Some(bytes) = crate::engine::safe_read::bytes(start as usize, len) else {
                    return unsafe { original(start, current) };
                };
                let previous = super::char_prev_a_off(&bytes, offset);
                unsafe { start.add(previous) as *mut u8 }
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_multi_byte_to_wide_char_detour(
        codepage: u32,
        flags: u32,
        input: *const u8,
        input_len: i32,
        output: *mut u16,
        output_len: i32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<MultiByteToWideCharFn>(&OLD_MULTIBYTE_TO_WIDE_CHAR) })
        else {
            return 0;
        };
        guarded(
            || unsafe { original(codepage, flags, input, input_len, output, output_len) },
            || {
                let Some(bytes) = read_ansi(input, input_len) else {
                    return unsafe {
                        original(codepage, flags, input, input_len, output, output_len)
                    };
                };
                let converter = SystemConverter;
                let text = {
                    let codec = super::lock_live_font_codec();
                    super::multi_byte_to_wide_char(
                        &codec,
                        &converter,
                        codepage,
                        input_len,
                        output_len.max(0) as usize,
                        &bytes,
                    )
                };
                let Some(text) = text else {
                    return unsafe {
                        original(codepage, flags, input, input_len, output, output_len)
                    };
                };
                if output.is_null() || output_len <= 0 {
                    return unsafe {
                        original(codepage, flags, input, input_len, output, output_len)
                    };
                }
                let mut with_nul = text;
                with_nul.push(0);
                let size = with_nul.len().min(output_len as usize);
                unsafe { ptr::copy_nonoverlapping(with_nul.as_ptr(), output, size) };
                (size as i32 - 1).max(0)
            },
        )
    }

    #[unsafe(no_mangle)]
    unsafe extern "system" fn new_wide_char_to_multi_byte_detour(
        codepage: u32,
        flags: u32,
        input: *const u16,
        input_len: i32,
        output: *mut u8,
        output_len: i32,
        default_char: *const u8,
        used_default: *mut i32,
    ) -> i32 {
        let Some(original) = (unsafe { old::<WideCharToMultiByteFn>(&OLD_WIDE_CHAR_TO_MULTIBYTE) })
        else {
            return 0;
        };
        guarded(
            || unsafe {
                original(
                    codepage,
                    flags,
                    input,
                    input_len,
                    output,
                    output_len,
                    default_char,
                    used_default,
                )
            },
            || {
                let Some(text) = read_wide(input, input_len) else {
                    return unsafe {
                        original(
                            codepage,
                            flags,
                            input,
                            input_len,
                            output,
                            output_len,
                            default_char,
                            used_default,
                        )
                    };
                };
                let converter = SystemConverter;
                let data = {
                    let mut codec = super::lock_live_font_codec();
                    super::wide_char_to_multi_byte(
                        &mut codec,
                        &converter,
                        codepage,
                        input_len.max(0) as usize,
                        output_len,
                        &text,
                    )
                };
                let Some(data) = data else {
                    return unsafe {
                        original(
                            codepage,
                            flags,
                            input,
                            input_len,
                            output,
                            output_len,
                            default_char,
                            used_default,
                        )
                    };
                };
                if output_len == 0 {
                    return data.len() as i32;
                }
                if output.is_null() || output_len < 0 {
                    return unsafe {
                        original(
                            codepage,
                            flags,
                            input,
                            input_len,
                            output,
                            output_len,
                            default_char,
                            used_default,
                        )
                    };
                }
                let mut with_nul = data;
                with_nul.push(0);
                let size = with_nul.len().min(output_len as usize);
                unsafe { ptr::copy_nonoverlapping(with_nul.as_ptr(), output, size) };
                (size as i32 - 1).max(0)
            },
        )
    }

    fn initialize_old_pointers() -> Vec<HookSpec> {
        let mut found = Vec::new();
        for spec in specs() {
            if let Some(address) = resolve(spec.module, spec.function) {
                let _ = spec
                    .old
                    .compare_exchange(0, address, Ordering::AcqRel, Ordering::Acquire);
                found.push(spec);
            }
        }
        found
    }

    pub(super) fn install(requested: HookFontType) -> Option<usize> {
        let known = requested & super::direct_font_flags();
        if known.is_empty() {
            return None;
        }
        let available = initialize_old_pointers();
        let mut hooks = FONT_HOOKS.lock().expect("font hook lock poisoned");
        let mut prepared = Vec::new();
        let mut prepared_specs = Vec::new();
        let mut previous_old = Vec::new();
        for spec in available {
            if !known.contains(spec.flag) {
                continue;
            }
            let Some(target) = resolve(spec.module, spec.function) else {
                continue;
            };
            if hooks.contains_key(&target) {
                continue;
            }
            let old = spec.old.load(Ordering::Acquire);
            let Ok(hook) =
                (unsafe { crate::backend::inline::InlineHook::prepare(target, spec.detour) })
            else {
                continue;
            };
            spec.old.store(hook.trampoline(), Ordering::Release);
            previous_old.push(old);
            prepared_specs.push(spec);
            prepared.push(hook);
        }
        if prepared.is_empty() {
            return Some(0);
        }

        crate::residency::pin();
        if unsafe { crate::backend::inline::InlineHook::enable_batch(&mut prepared) }.is_err() {
            for ((spec, old), hook) in prepared_specs
                .iter()
                .zip(previous_old.iter())
                .zip(prepared.iter())
            {
                if !hook.is_active() {
                    spec.old.store(*old, Ordering::Release);
                }
            }
            let mut installed = 0;
            for hook in prepared {
                if hook.is_active() {
                    installed += 1;
                    hooks.insert(hook.target(), hook);
                }
            }
            return Some(installed);
        }

        let installed = prepared.len();
        for hook in prepared {
            hooks.insert(hook.target(), hook);
        }
        Some(installed)
    }

    pub(super) fn remove_all() -> usize {
        let mut hooks = FONT_HOOKS.lock().expect("font hook lock poisoned");
        if hooks.is_empty() {
            return 0;
        }
        let mut pending: Vec<_> = hooks.drain().map(|(_, hook)| hook).collect();
        let _ = unsafe { crate::backend::inline::InlineHook::disable_batch(&mut pending) };

        let mut removed = 0;
        let mut removed_hooks = Vec::new();
        for mut hook in pending {
            let target = hook.target();
            let trampoline = hook.trampoline();
            if unsafe { hook.remove() }.is_ok() {
                removed += 1;
                removed_hooks.push((target, trampoline));
            } else {
                hooks.insert(target, hook);
            }
        }
        for spec in specs() {
            let export = resolve(spec.module, spec.function).unwrap_or(0);
            let old = spec.old.load(Ordering::Acquire);
            if removed_hooks
                .iter()
                .any(|(target, trampoline)| *target == export || *trampoline == old)
            {
                spec.old.store(export, Ordering::Release);
            }
        }
        removed
    }
}

#[cfg(windows)]
pub(crate) fn hook_windows_font_functions(requested: HookFontType) -> Option<usize> {
    live_font_hooks::install(requested)
}

#[cfg(windows)]
pub(crate) fn remove_windows_font_functions() -> usize {
    live_font_hooks::remove_all()
}

fn nul_terminated_u8(slice: &[u8]) -> &[u8] {
    &slice[..slice
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(slice.len())]
}

#[cfg(test)]
#[path = "../tests/unit/hijackfuns.rs"]
mod tests;
