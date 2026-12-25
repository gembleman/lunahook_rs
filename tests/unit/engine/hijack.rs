use super::*;
use crate::backend::HookError;
use crate::engine::ScanRange;
use crate::engine::config::{
    ExtractionSource, ExtractionSpec, HookConfig, Indirection, Register, SourceEncoding,
};
use crate::install::LiveTriggerRequest;
use crate::params::{HookParam, HookType};
use crate::pchooks::{PcHookGroup, PcHookGroupRequest};
use crate::text::TextReadOptions;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Default)]
struct RecordingAttach {
    logs: Arc<Mutex<Vec<String>>>,
    installed: Arc<Mutex<Vec<usize>>>,
    pc_hook_requests: Arc<Mutex<Vec<PcHookGroupRequest>>>,
    call_order: Arc<Mutex<Vec<&'static str>>>,
    live_trigger_requests: Arc<Mutex<Vec<(&'static str, &'static str)>>>,
    fail: bool,
    panic: bool,
    pc_hook_installed: usize,
    live_trigger_armed: bool,
}

impl RecordingAttach {
    fn new(fail: bool) -> Self {
        Self {
            fail,
            ..Self::default()
        }
    }
    fn panic_on_attach() -> Self {
        Self {
            panic: true,
            ..Self::default()
        }
    }
    fn with_pc_hook_installed(count: usize) -> Self {
        Self {
            pc_hook_installed: count,
            ..Self::default()
        }
    }
    fn with_live_trigger_armed(armed: bool) -> Self {
        Self {
            live_trigger_armed: armed,
            ..Self::default()
        }
    }
    fn logs(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }
    fn installed(&self) -> Vec<usize> {
        self.installed.lock().unwrap().clone()
    }
    fn pc_hook_requests(&self) -> Vec<PcHookGroupRequest> {
        self.pc_hook_requests.lock().unwrap().clone()
    }
    fn live_trigger_requests(&self) -> Vec<(&'static str, &'static str)> {
        self.live_trigger_requests.lock().unwrap().clone()
    }
    fn call_order(&self) -> Vec<&'static str> {
        self.call_order.lock().unwrap().clone()
    }
}

impl HijackAttach for RecordingAttach {
    fn log(&self, message: &str) {
        self.logs.lock().unwrap().push(message.to_string());
    }
    fn attach(&self, candidate: &HookCandidate) -> HookResult<HookId> {
        if self.panic {
            panic!("attach boom");
        }
        if self.fail {
            return Err(HookError::InvalidAddress);
        }
        self.installed.lock().unwrap().push(candidate.address);
        Ok(HookId::from_raw(1))
    }
    fn arm_pc_hook_group(&self, request: PcHookGroupRequest) -> usize {
        self.call_order.lock().unwrap().push("pc_hook_group");
        self.pc_hook_requests.lock().unwrap().push(request);
        self.pc_hook_installed
    }
    fn arm_live_trigger(&self, request: LiveTriggerRequest) -> bool {
        self.call_order.lock().unwrap().push("live_trigger");
        self.live_trigger_requests
            .lock()
            .unwrap()
            .push((request.module, request.function));
        self.live_trigger_armed
    }
}

fn candidate(address: usize) -> HookCandidate {
    HookCandidate {
        address,
        config: HookConfig {
            architecture: Architecture::X64,
            name: "test",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Rcx),
                encoding: SourceEncoding::Utf16,
                read: TextReadOptions::null_terminated(4096),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        },
    }
}

fn inputs() -> HijackInputs {
    HijackInputs::new(
        DetectionEvidence::new(Architecture::X64, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X64, [] as [ScanRange; 0]),
        ExportEvidence::new(Architecture::X64, [] as [crate::engine::ExportSymbol; 0]),
    )
}

struct FakeEngine {
    name: &'static str,
    matched: bool,
    candidates: Vec<usize>,
    certain: bool,
    detect_panics: bool,
    discover_panics: bool,
    pc_hook_requests: Vec<PcHookGroupRequest>,
    live_trigger_requests: Vec<LiveTriggerRequest>,
}

impl CatalogEngine for FakeEngine {
    fn name(&self) -> &'static str {
        self.name
    }
    fn detect(&self, _input: &dyn DetectionInput) -> DetectionResult {
        if self.detect_panics {
            panic!("detect boom");
        }
        if self.matched {
            DetectionResult::Match
        } else {
            DetectionResult::NoMatch
        }
    }
    fn discover(&self, _inputs: &HijackInputs) -> DiscoveryResult<HookCandidate> {
        if self.discover_panics {
            panic!("discover boom");
        }
        if self.candidates.is_empty() {
            DiscoveryResult::NoMatch
        } else {
            DiscoveryResult::Found(self.candidates.iter().map(|&a| candidate(a)).collect())
        }
    }
    fn is_engine_certain(&self) -> bool {
        self.certain
    }
    fn pc_hook_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        _discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<PcHookGroupRequest> {
        self.pc_hook_requests.clone()
    }
    fn live_trigger_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        _discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<LiveTriggerRequest> {
        self.live_trigger_requests.clone()
    }
}

fn fake(name: &'static str, matched: bool, certain: bool) -> Box<dyn CatalogEngine> {
    Box::new(FakeEngine {
        name,
        matched,
        candidates: Vec::new(),
        certain,
        detect_panics: false,
        discover_panics: false,
        pc_hook_requests: Vec::new(),
        live_trigger_requests: Vec::new(),
    })
}

fn with_pc_hook_request(
    name: &'static str,
    matched: bool,
    certain: bool,
    request: PcHookGroupRequest,
) -> Box<dyn CatalogEngine> {
    Box::new(FakeEngine {
        name,
        matched,
        candidates: Vec::new(),
        certain,
        detect_panics: false,
        discover_panics: false,
        pc_hook_requests: vec![request],
        live_trigger_requests: Vec::new(),
    })
}

fn with_candidates(
    name: &'static str,
    matched: bool,
    certain: bool,
    addresses: &[usize],
) -> Box<dyn CatalogEngine> {
    Box::new(FakeEngine {
        name,
        matched,
        candidates: addresses.to_vec(),
        certain,
        detect_panics: false,
        discover_panics: false,
        pc_hook_requests: Vec::new(),
        live_trigger_requests: Vec::new(),
    })
}

fn with_live_trigger_request(
    name: &'static str,
    matched: bool,
    certain: bool,
    pc_hook_request: PcHookGroupRequest,
    live_trigger_request: LiveTriggerRequest,
) -> Box<dyn CatalogEngine> {
    Box::new(FakeEngine {
        name,
        matched,
        candidates: Vec::new(),
        certain,
        detect_panics: false,
        discover_panics: false,
        pc_hook_requests: vec![pc_hook_request],
        live_trigger_requests: vec![live_trigger_request],
    })
}

#[test]
fn no_match_sweeps_the_whole_catalog() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![fake("a", false, true), fake("b", false, false)];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 2);
    assert!(report.matched.is_empty());
    assert_eq!(report.stop, None);
    assert!(!report.any_attached());
    assert!(attach.installed().is_empty());
}

#[test]
fn pc_hook_request_is_armed_and_counted_even_for_a_certain_engine() {
    let attach = RecordingAttach::with_pc_hook_installed(3);
    let request = PcHookGroupRequest::function(PcHookGroup::GdiGdiPlusD3dx, "GetGlyphOutlineW");
    let catalog = vec![with_pc_hook_request("cert", true, true, request)];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(attach.pc_hook_requests(), vec![request]);
    assert_eq!(report.pc_hook_groups_armed, 3);
}

#[test]
fn pc_hook_request_with_zero_installed_is_not_logged() {
    let attach = RecordingAttach::with_pc_hook_installed(0);
    let request = PcHookGroupRequest::group(PcHookGroup::Other);
    let catalog = vec![with_pc_hook_request("noop", true, false, request)];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(attach.pc_hook_requests(), vec![request]);
    assert_eq!(report.pc_hook_groups_armed, 0);
    assert!(!attach.logs().iter().any(|log| log.contains("armed")));
}

#[test]
fn engines_without_pc_hook_requests_never_call_arm_pc_hook_group() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![with_candidates("plain", true, false, &[0x4000])];
    hijack_with_catalog(&inputs(), &catalog, &attach);
    assert!(attach.pc_hook_requests().is_empty());
}

#[test]
fn engines_without_live_trigger_requests_never_call_arm_live_trigger() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![with_candidates("plain", true, false, &[0x4000])];
    hijack_with_catalog(&inputs(), &catalog, &attach);
    assert!(attach.live_trigger_requests().is_empty());
}

#[test]
fn live_trigger_request_is_armed_after_the_pc_hook_group_and_counted() {
    let attach = RecordingAttach::with_live_trigger_armed(true);
    let request = LiveTriggerRequest::new(
        "gdi32.dll",
        "GetGlyphOutlineA",
        crate::install::TriggerRearmPolicy::Never,
        |_context| crate::install::TriggerOutcome::Miss,
    );
    let catalog = vec![with_live_trigger_request(
        "live",
        true,
        false,
        PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx),
        request,
    )];

    let report = hijack_with_catalog(&inputs(), &catalog, &attach);

    assert_eq!(
        attach.live_trigger_requests(),
        vec![("gdi32.dll", "GetGlyphOutlineA")]
    );
    assert_eq!(report.live_triggers_armed, 1);
    assert_eq!(attach.call_order(), vec!["pc_hook_group", "live_trigger"]);
}

#[test]
fn live_trigger_request_with_failed_resolution_is_not_counted() {
    let attach = RecordingAttach::with_live_trigger_armed(false);
    let request = LiveTriggerRequest::new(
        "gdi32.dll",
        "GetGlyphOutlineA",
        crate::install::TriggerRearmPolicy::Never,
        |_context| crate::install::TriggerOutcome::Miss,
    );
    let catalog = vec![with_live_trigger_request(
        "live",
        true,
        false,
        PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx),
        request,
    )];

    let report = hijack_with_catalog(&inputs(), &catalog, &attach);

    assert_eq!(report.live_triggers_armed, 0);
    assert!(!attach.logs().iter().any(|log| log.contains("armed")));
}

#[test]
fn hybrid_catalog_declares_exports_in_injection_order() {
    let cmvs = catalog_x64()
        .into_iter()
        .find(|engine| engine.name() == "CMVS")
        .expect("CMVS is in the x64 catalog");
    assert_eq!(cmvs.name(), "CMVS");

    assert!(
        required_exports()
            .iter()
            .any(|&(module, symbol)| module.eq_ignore_ascii_case("gdi32.dll")
                && symbol == "GetGlyphOutlineA")
    );
}

#[test]
fn x86_catalog_installs_shinario_candidates_from_gdi_exports() {
    let attach = RecordingAttach::new(false);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["RIO.INI"])
            .with_resource_bytes(b"[ShinaRio v2.50]\r\n".to_vec()),
        ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]),
        ExportEvidence::new(
            Architecture::X86,
            [
                crate::engine::ExportSymbol::new(
                    crate::engine::shinario::GDI_MODULE,
                    crate::engine::shinario::EXTTEXT_SYMBOL,
                    0x1000,
                ),
                crate::engine::ExportSymbol::new(
                    crate::engine::shinario::GDI_MODULE,
                    crate::engine::shinario::GLYPH_SYMBOL,
                    0x2000,
                ),
            ],
        ),
    );

    let report = hijack(&inputs, &attach);
    assert_eq!(report.matched, vec!["ShinaRio"]);
    assert_eq!(report.attached, vec!["ShinaRio"]);
    assert_eq!(report.candidates_installed, 1);
    assert_eq!(attach.installed(), vec![0x1000]);

    crate::install::disarm_trigger(0x1000);
    crate::install::disarm_trigger(0x2000);
}

#[test]
fn certain_engine_stops_even_when_attach_fails() {
    let attach = RecordingAttach::new(true);
    let catalog = vec![
        with_candidates("certain", true, true, &[0x1000]),
        fake("later", true, false),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 1);
    assert_eq!(report.matched, vec!["certain"]);
    assert!(report.attached.is_empty());
    assert_eq!(
        report.stop,
        Some(StopReason::CertainEngine { attached: false })
    );
    assert_eq!(report.candidates_installed, 0);
}

#[test]
fn certain_engine_with_attach_stops_with_attached_true() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![
        with_candidates("certain", true, true, &[0x1000, 0x2000]),
        fake("later", true, false),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 1);
    assert_eq!(report.attached, vec!["certain"]);
    assert_eq!(report.candidates_installed, 2);
    assert_eq!(
        report.stop,
        Some(StopReason::CertainEngine { attached: true })
    );
    assert_eq!(attach.installed(), vec![0x1000, 0x2000]);
}

#[test]
fn uncertain_engine_continues_after_attach_failure() {
    let attach = RecordingAttach::new(true);
    let catalog = vec![
        with_candidates("uncertain", true, false, &[0x1000]),
        with_candidates("next", true, false, &[0x2000]),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 2);
    assert_eq!(report.matched, vec!["uncertain", "next"]);
    assert!(report.attached.is_empty());
    assert_eq!(report.stop, None);
}

#[test]
fn uncertain_engine_stops_when_it_attaches() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![
        with_candidates("uncertain", true, false, &[0x1000]),
        fake("later", true, false),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 1);
    assert_eq!(report.attached, vec!["uncertain"]);
    assert_eq!(report.stop, Some(StopReason::AttachedEngine));
    assert_eq!(attach.installed(), vec![0x1000]);
}

#[test]
fn matched_engine_with_no_candidates_continues() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![
        fake("matched_empty", true, false),
        with_candidates("real", true, false, &[0x3000]),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 2);
    assert_eq!(report.attached, vec!["real"]);
    assert_eq!(report.stop, Some(StopReason::AttachedEngine));
}

#[test]
fn detect_panic_is_treated_as_no_match() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![
        Box::new(FakeEngine {
            name: "boom",
            matched: true,
            candidates: vec![0x1000],
            certain: false,
            detect_panics: true,
            discover_panics: false,
            pc_hook_requests: Vec::new(),
            live_trigger_requests: Vec::new(),
        }),
        with_candidates("next", true, false, &[0x2000]),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.matched, vec!["next"]);
    assert_eq!(report.stop, Some(StopReason::AttachedEngine));
    assert_eq!(attach.installed(), vec![0x2000]);
    assert!(
        attach
            .logs()
            .iter()
            .any(|log| log.contains("detect panicked"))
    );
}

#[test]
fn discover_panic_is_treated_as_attach_failure() {
    let attach = RecordingAttach::new(false);
    let catalog = vec![
        Box::new(FakeEngine {
            name: "boom",
            matched: true,
            candidates: vec![0x1000],
            certain: false,
            detect_panics: false,
            discover_panics: true,
            pc_hook_requests: Vec::new(),
            live_trigger_requests: Vec::new(),
        }),
        with_candidates("next", true, false, &[0x2000]),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 2);
    assert_eq!(report.matched, vec!["boom", "next"]);
    assert_eq!(report.attached, vec!["next"]);
    assert_eq!(attach.installed(), vec![0x2000]);
    assert!(
        attach
            .logs()
            .iter()
            .any(|log| log.contains("discover panicked"))
    );
}

#[test]
fn attach_panic_is_contained_per_candidate() {
    let attach = RecordingAttach::panic_on_attach();
    let catalog = vec![
        with_candidates("boom", true, false, &[0x1000]),
        fake("later", true, false),
    ];
    let report = hijack_with_catalog(&inputs(), &catalog, &attach);
    assert_eq!(report.engines_checked, 2);
    assert!(!report.any_attached());
    assert_eq!(report.stop, None);
    assert!(
        attach
            .logs()
            .iter()
            .any(|log| log.contains("attach panicked"))
    );
}

#[test]
fn x86_input_runs_the_partial_catalog() {
    let attach = RecordingAttach::new(false);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let report = hijack(&inputs, &attach);

    assert!(!report.arch_skipped);
    assert_eq!(report.engines_checked, catalog_x86().len());
    assert!(report.matched.is_empty());
    assert!(!report.any_attached());
    assert!(
        attach
            .logs()
            .iter()
            .any(|log| log.contains("x86 engine catalog holds 267 adapters"))
    );
}

#[test]
fn retouch_catalog_uses_resident_tag_for_match_and_history_attach() {
    let mut bytes = vec![0xcc; 22];
    bytes[..14].copy_from_slice(&[
        0x8b, 0x44, 0x24, 0x04, 0x6a, 0x02, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x50, 0xe8,
    ]);
    let base = 0x500_000usize;
    let call = base + 13;
    let target = base + 0x100;
    let rel = (target as u32).wrapping_sub((call + 5) as u32) as i32;
    bytes[14..18].copy_from_slice(&rel.to_le_bytes());
    let range = ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module(crate::engine::retouch::RESIDENT_MODULE);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X86, [range]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let adapter = crate::engine::retouch::RetouchAdapter;
    assert_eq!(
        adapter.detect_with_inputs(&inputs),
        Some(DetectionResult::Match)
    );
    let attach = RecordingAttach::new(false);
    let catalog: Vec<Box<dyn CatalogEngine>> = vec![Box::new(adapter)];
    let report = hijack_with_catalog(&inputs, &catalog, &attach);
    assert_eq!(report.matched, vec!["Retouch"]);
    assert_eq!(attach.installed(), vec![target]);
    assert_eq!(
        report.stop,
        Some(StopReason::CertainEngine { attached: true })
    );
}

#[test]
#[rustfmt::skip]
fn x86_catalog_has_two_hundred_sixty_four_engines_in_collection_order() {
    let catalog = catalog_x86();
    assert_eq!(catalog.len(), 267);
    let names: Vec<&'static str> = catalog.iter().map(|e| e.name()).collect();
    assert_eq!(
        names,
        vec![
            "sakanagldll", "Patisserie", "BGI", "Bootup", "shyakunage", "Eushully", "Majiro", "Silkys", "SilkysOld", "CMVS", "Wolf",
            "Circus", "Cotopha", "Artemis", "CatSystem", "Atelier", "Atelier2", "Tenco", "QLIE",
            "Erogos", "Malie", "Nexton", "Lucifen", "tamasoft", "TamaSoft", "SystemAoi", "MBLMED",
            "Yuris", "Nitroplus", "Bruns", "Candy", "GameMaker", "DxLib", "_5pb_2", "Minori", "Debonosu",
            "WillPlus", "Mink", "Mink2", "Siglus", "CaramelBox", "CaramelBoxMilkAji", "Escude",
            "Alice", "AXL", "Tarte", "Bishop", "Bishop2", "Sprite", "FVP", "Purple", "Purple2",
            "OVERDRIVE", "HXP", "Nitroplusplus", "LucaSystem", "ScrPlayer", "GSX", "FrontWing",
            "Abel", "_5pb", "SRPGStudio", "Moonstone", "Mink3", "FrontWing2", "TYPEMOON",
            "ADVSystem", "AZScript", "AZSystem", "Abalone", "Anisetta", "Nijyuei", "jukujojidai",
            "Giga", "Interlude", "Jisatu101", "ANOS", "MBSTRUTH", "C4", "Ciel", "Xbangbang",
            "Tomato", "mirage", "akatombo", "Diskdream", "TSSystem", "Troy", "RRE", "A98SYS",
            "Interheart", "ACTGS", "Ruf", "Footy2", "littlecheese", "Suika2_msvcrt", "KISS", "DISCOVERY", "Winters",
            "GASTRO", "Sakuradog", "Stronger", "VALKYRIA", "VitaminSoft", "MarineHeart",
            "NekoPack", "Overflow", "ONScripterru", "ransel", "CisLugI", "Fizz", "FocasLens",
            "hibiki", "splushwave", "Ages3ResT", "Jellyfish", "NEXTON1", "Silkysveryveryold",
            "TriangleM", "Taskforce2", "AGS", "gazelle", "Tamamo", "TeethingRing", "oldSystem40ini", "AdvPlayerHD",
            "DPM", "Escude_ignore", "Chartreux", "AOS", "Elf", "Ohgetsu", "Leaf", "NeXAS", "GXP2",
            "HorkEye6", "Aksys", "BKEngine", "EntisGLS", "ivory", "MerRouge", "onscripter",
            "sakusesu", "Regista", "LunaSoft", "EmonEngine", "CodeX", "Nitroplus2", "Palette",
            "R11", "Milk", "PinkQuestion", "RPGMaker", "Sysd", "TerraLunar", "RpgmXP", "TAKUYO",
            "EAGLS", "UnisonShift", "UnisonShift2", "CoffeeMaker", "Unicorn", "Unicorn_Anesen",
            "AIL", "TinkerBell", "TinkerBellold", "AB2Try", "Ryokucha2", "Ryokuchaold",
            "Silkyssakura", "solfasys", "TamaokaSoft", "Pal", "NNNConfig", "XUSE", "RUNE",
            "ApRicoT", "ApRicoTOld", "Speed", "Triangle", "Triangle2", "Syuntada", "WillowSoft",
            "Tanuki", "Tanuki_last", "EXP", "Siglusold", "System4x", "RScript", "UnknownEngine",
            "Cage", "antique", "GJ", "MixwillSoft", "T2U", "Broccoli", "Furaiki", "e_Erekiteru",
            "Aromarie", "Live", "morning", "Nekotaro", "For", "Pinpai", "Hug", "BunBun", "DAC",
            "AniSeed", "TACTICS", "Sceplay", "AGE_System", "AdobeFlash10", "AksysGames",
            "ArcSystemWorks", "Azurite", "Arcturus", "Anex86", "Anim", "LizardFactory",
            "NUGSystem", "H_do_C", "Monochrome", "utawarerumono", "ZeroEscape", "Yatagarasu",
            "SideB", "Ryokucha", "ApRicoTlast", "ScenarioPlayer_last", "ElfFunClubFinal",
            "Willold", "Aisystem6", "WillPlusETERNAL", "CaramelBox2", "Reallive", "Reallive_old",
            "RealliveX", "avg3216d", "RPGMakerRGSS3", "RPGMakerRGSS300", "YukaSystem2",
            "PONScripter", "Rejet", "LovaGame", "cef", "Pensil", "IronGameSystem", "ShinyDaysGame",
            "InteractiveNovelEngine", "GROOVER", "SmartAdv", "PixelGameMakerMVplayer", "GLuer",
            "Seraphim", "Waffle", "AdobeAir", "RUGP", "ShinaRio", "VanillawareGC", "AbogadoPowers",
            "PiAS", "Retouch", "RibbonMagic", "TEANAM", "TERIOS", "GSS", "CODEPINK", "AdvSys3",
        ]
    );
    let certain: Vec<bool> = catalog.iter().map(|e| e.is_engine_certain()).collect();
    assert_eq!(
        certain,
        vec![false, true, true, false, false, true, true, true, true, true, false, true, true, true, false, true, true, true, false, false, true, false, true, true, true, true, true, false, true, false, false, false, false, false, false, true, true, true, false, false, false, false, true, true, false, false, false, false, false, false, true, true, false, false, false, false, false, true, true, false, false, true, true, false, true, false, true, false, false, false, false, true, true, true, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, true, false, true, false, false, false, false, false, false, false, false, false, false, false, false, true, true, true, false, false, true, false, true, true, true, true, true, true, true, false, false, false, true, true, false, false, false, false, true, false, false, false, true, true, false, false, false, true, true, true, false, false, true, false, true, true, false, true, true, true, true, true, false, false, true, false, false, true, false, true, true, false, false, false, true, true, false, true, true, true, false, true, true, true, true, true, false, false, true, false, true, true, true, false, true, true, false, true, false, false, false, true, true, true, true, true, false, false, true, false, false, true, false, false, true, false, false, true, true, true, false, true, true, true, true, false, true, false, true, true, true, false, true, true, true, true, false, false, true, true, true, true, false, false, true, true, true, true, true, true, false, true, true, true, true, false, true, true, false, true, false, true, false, false, false, true]
    );
}

#[test]
fn real_catalog_has_24_engines_in_collection_order() {
    let catalog = catalog_x64();
    assert_eq!(catalog.len(), 24);
    let names: Vec<&'static str> = catalog.iter().map(|e| e.name()).collect();

    assert_eq!(names[0], "RichTextLabel_add_text");
    assert_eq!(names[1], "V8");
    assert_eq!(names[2], "LiveCaptions");
    assert_eq!(names[3], "Suika2_msvcrt");
    assert_eq!(names[4], "LucaSystem");
    assert_eq!(names[5], "LightVN");
    assert_eq!(names[6], "Artemis");
    assert_eq!(names[7], "krkrz64");
    assert_eq!(names[8], "yox64");
    assert_eq!(names[9], "CMVS");
    assert_eq!(names[10], "Ages7_1");
    assert_eq!(names[11], "strncat");
    assert_eq!(names[12], "typemoon");
    assert_eq!(names[13], "smash");
    assert_eq!(names[14], "UnrealEngine");

    assert_eq!(names[19], "Chunsoft");
    assert_eq!(names[20], "sakanagldll");
    assert_eq!(names[21], "WillPlus_2.1.0");
    assert_eq!(names[22], "THLabyrinth3");
    assert_eq!(names[23], "CAPCOM");

    let certain: Vec<bool> = catalog.iter().map(|e| e.is_engine_certain()).collect();
    let uncertain = [
        "Suika2_msvcrt",
        "LucaSystem",
        "LightVN",
        "krkrz64",
        "yox64",
        "typemoon",
        "smash",
        "strncat",
        "UnrealEngine",
        "sakanagldll",
    ];
    for (index, engine) in catalog.iter().enumerate() {
        let expected = !uncertain.contains(&engine.name());
        assert_eq!(
            certain[index],
            expected,
            "{} certain must be {expected}",
            engine.name()
        );
    }
}

#[test]
fn catalog_module_gates_use_tagged_scan_ranges() {
    let catalog = catalog_x64();
    let game_maker = catalog
        .iter()
        .find(|engine| engine.name() == "GameMaker")
        .unwrap();
    let live_captions = catalog
        .iter()
        .find(|engine| engine.name() == "LiveCaptions")
        .unwrap();
    let sakanagl = catalog
        .iter()
        .find(|engine| engine.name() == "sakanagldll")
        .unwrap();
    let detection = DetectionEvidence::new(Architecture::X64, [] as [&str; 0]);

    let gm_inputs = HijackInputs::new(
        detection.clone(),
        ScanEvidence::new(
            Architecture::X64,
            [ScanRange::new(0x4000, [0x90], true)
                .unwrap()
                .with_module("GM_BENCH.DLL")],
        ),
        ExportEvidence::new(Architecture::X64, [] as [crate::engine::ExportSymbol; 0]),
    );
    assert_eq!(
        game_maker.detect_with_inputs(&gm_inputs),
        Some(DetectionResult::Match)
    );

    let live_inputs = HijackInputs::new(
        detection.clone(),
        ScanEvidence::new(
            Architecture::X64,
            [
                ScanRange::new(0x5000, [0x90], true)
                    .unwrap()
                    .with_module("vcruntime140_app.dll"),
                ScanRange::new(0x6000, [0x90], true)
                    .unwrap()
                    .with_module("MICROSOFT.COGNITIVESERVICES.SPEECH.EXTENSION.EMBEDDED.SR.DLL"),
            ],
        ),
        ExportEvidence::new(Architecture::X64, [] as [crate::engine::ExportSymbol; 0]),
    );
    assert_eq!(
        live_captions.detect_with_inputs(&live_inputs),
        Some(DetectionResult::Match)
    );

    let sakanagl_inputs = HijackInputs::new(
        detection,
        ScanEvidence::new(
            Architecture::X64,
            [ScanRange::new(0x7000, [0x90], true)
                .unwrap()
                .with_module("sakanagl.dll")],
        ),
        ExportEvidence::new(Architecture::X64, [] as [crate::engine::ExportSymbol; 0]),
    );
    assert_eq!(
        sakanagl.detect_with_inputs(&sakanagl_inputs),
        Some(DetectionResult::Match)
    );
}

#[test]
fn catalog_process_name_gates_use_basename_and_file_fallback() {
    let catalog = catalog_x86();
    let detection = DetectionEvidence::new(Architecture::X86, [] as [&str; 0]);
    let scan = ScanEvidence::new(
        Architecture::X86,
        [ScanRange::new(0x4000, [0x90], true).unwrap()],
    )
    .with_process_name(r"C:\sample\FanClub.exe");
    let inputs = HijackInputs::new(
        detection.clone(),
        scan,
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );

    for name in ["ElfFunClubFinal", "Anex86", "Bruns"] {
        let engine = catalog.iter().find(|engine| engine.name() == name).unwrap();
        let result = engine.detect_with_inputs(&inputs);
        if name == "ElfFunClubFinal" {
            assert_eq!(result, Some(DetectionResult::Match));
        } else {
            assert_eq!(result, None);
        }
    }

    let bruns_inputs = HijackInputs::new(
        detection.clone(),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(0x4000, [0x90], true).unwrap()],
        )
        .with_process_name(r"C:\sample\BrUnS-player.exe"),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let bruns = catalog
        .iter()
        .find(|engine| engine.name() == "Bruns")
        .unwrap();
    assert_eq!(
        bruns.detect_with_inputs(&bruns_inputs),
        Some(DetectionResult::Match)
    );

    let process_catalog = catalog_x86();
    let shinydays = process_catalog
        .iter()
        .find(|engine| engine.name() == "ShinyDaysGame")
        .unwrap();
    let taskforce2 = process_catalog
        .iter()
        .find(|engine| engine.name() == "Taskforce2")
        .unwrap();
    let rugp = process_catalog
        .iter()
        .find(|engine| engine.name() == "RUGP")
        .unwrap();
    for (engine, process) in [
        (shinydays, r"C:\sample\SHINYD~1.EXE"),
        (taskforce2, r"C:\sample\TaskForce2-player.exe"),
        (rugp, r"C:\sample\AGE_rUgP_player.exe"),
    ] {
        let process_inputs = HijackInputs::new(
            detection.clone(),
            ScanEvidence::new(
                Architecture::X86,
                [ScanRange::new(0x4000, [0x90], true).unwrap()],
            )
            .with_process_name(process),
            ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
        );
        assert_eq!(
            engine.detect_with_inputs(&process_inputs),
            Some(DetectionResult::Match)
        );
    }

    let directory_only = HijackInputs::new(
        detection.clone(),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(0x4000, [0x90], true).unwrap()],
        )
        .with_process_name(r"C:\shinydays\taskforce2_rugp\game.exe"),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    for engine in [shinydays, taskforce2, rugp] {
        assert_eq!(engine.detect_with_inputs(&directory_only), None);
    }

    let file_inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["ANEX86.EXE"]),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(0x4000, [0x90], true).unwrap()],
        )
        .with_process_name(r"C:\anex86\other.exe"),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let anex86 = catalog
        .iter()
        .find(|engine| engine.name() == "Anex86")
        .unwrap();
    assert_eq!(anex86.detect_with_inputs(&file_inputs), None);
    assert_eq!(
        anex86.detect(&file_inputs.detection),
        DetectionResult::Match
    );

    let file_fallback_inputs = HijackInputs::new(
        DetectionEvidence::new(
            Architecture::X86,
            ["ShinyDays.exe", "Taskforce2.exe", "rugp.exe"],
        ),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(0x4000, [0x90], true).unwrap()],
        )
        .with_process_name(r"C:\sample\other.exe"),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    for engine in [shinydays, taskforce2, rugp] {
        assert_eq!(engine.detect_with_inputs(&file_fallback_inputs), None);
        assert_eq!(
            engine.detect(&file_fallback_inputs.detection),
            DetectionResult::Match
        );
    }
}

#[test]
fn v8_engine_matches_only_through_resolved_v8_exports() {
    let attach = RecordingAttach::new(false);
    let strings = crate::engine::v8::X64_STRING_NAMES;
    let exports: Vec<_> = [
        strings.length,
        strings.write_utf8,
        strings.utf8_length,
        strings.write,
        strings.write_isolate,
    ]
    .iter()
    .enumerate()
    .map(|(index, symbol)| {
        crate::engine::ExportSymbol::new("node.dll", *symbol, 0x5000_0000 + index * 0x10)
    })
    .collect();
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X64, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X64, [] as [ScanRange; 0]),
        ExportEvidence::new(Architecture::X64, exports),
    );
    let report = hijack(&inputs, &attach);
    assert_eq!(report.matched, vec!["V8"]);
    assert_eq!(report.attached, vec!["V8"]);
    assert_eq!(report.candidates_installed, 3);
    assert_eq!(
        report.stop,
        Some(StopReason::CertainEngine { attached: true })
    );
    assert_eq!(
        attach.installed(),
        vec![0x5000_0000, 0x5000_0030, 0x5000_0040,]
    );
}

#[test]
fn v8_probe_requires_write_utf8_and_utf8_length_per_module() {
    let attach = RecordingAttach::new(false);
    let strings = crate::engine::v8::X64_STRING_NAMES;
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X64, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X64, [] as [ScanRange; 0]),
        ExportEvidence::new(
            Architecture::X64,
            [crate::engine::ExportSymbol::new(
                "nw.dll",
                strings.length,
                0x5000_0000,
            )],
        ),
    );
    let adapter = V8CatalogAdapter;
    assert_eq!(
        adapter.detect_with_inputs(&inputs),
        Some(DetectionResult::NoMatch)
    );
    assert_eq!(adapter.discover(&inputs), DiscoveryResult::NoMatch);
    assert!(adapter.is_engine_certain());

    let mut exports = vec![crate::engine::ExportSymbol::new(
        "ucrtbase.dll",
        "strncat",
        0x1000_1000,
    )];
    exports.push(crate::engine::ExportSymbol::new(
        "nw.dll",
        strings.length,
        0x5000_0000,
    ));
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X64, ["data\\game.cpk"]),
        ScanEvidence::new(Architecture::X64, [] as [ScanRange; 0]),
        ExportEvidence::new(Architecture::X64, exports),
    );
    let report = hijack(&inputs, &attach);
    assert!(!report.matched.contains(&"V8"));
    assert_eq!(report.matched.last(), Some(&"strncat"));
    assert_eq!(report.stop, Some(StopReason::AttachedEngine));
}

#[test]
fn v8_attach_failure_is_handled_like_safeattach_and_still_stops_the_scan() {
    let attach = RecordingAttach::new(true);
    let strings = crate::engine::v8::X64_STRING_NAMES;
    let exports: Vec<_> = [
        strings.length,
        strings.write_utf8,
        strings.utf8_length,
        strings.write,
        strings.write_isolate,
    ]
    .iter()
    .enumerate()
    .map(|(index, symbol)| {
        crate::engine::ExportSymbol::new("node.dll", *symbol, 0x5000_0000 + index * 0x10)
    })
    .collect();
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X64, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X64, [] as [ScanRange; 0]),
        ExportEvidence::new(Architecture::X64, exports),
    );
    let report = hijack(&inputs, &attach);
    assert_eq!(report.matched, vec!["V8"]);
    assert!(report.attached.is_empty());
    assert_eq!(report.candidates_installed, 0);
    assert_eq!(
        report.stop,
        Some(StopReason::CertainEngine { attached: false })
    );
}

#[test]
fn fivepb_engine_attaches_through_export_evidence() {
    let attach = RecordingAttach::new(false);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X64, ["data\\game.cpk"]),
        ScanEvidence::new(Architecture::X64, [] as [ScanRange; 0]),
        ExportEvidence::new(
            Architecture::X64,
            [crate::engine::ExportSymbol::new(
                "ucrtbase.dll",
                "strncat",
                0x1000_1000,
            )],
        ),
    );
    let report = hijack(&inputs, &attach);
    assert!(report.matched.contains(&"strncat"));
    assert!(report.attached.contains(&"strncat"));
    assert_eq!(report.candidates_installed, 1);
    assert_eq!(report.stop, Some(StopReason::AttachedEngine));
    assert_eq!(attach.installed(), vec![0x1000_1000]);
}

#[test]
fn required_exports_lists_every_export_adapter_need() {
    let exports = required_exports();
    assert!(exports.contains(&("msvcrt.dll", "_strdup")));
    assert!(exports.contains(&("ucrtbase.dll", "strncat")));
    assert!(exports.contains(&("x64-msvcrt-ruby310.dll", "onigenc_get_prev_char_head")));

    let strings = crate::engine::v8::X64_STRING_NAMES;
    for module in crate::engine::v8::V8_MODULE_CANDIDATES {
        assert!(exports.contains(&(module, strings.length)));
        assert!(exports.contains(&(module, strings.write_utf8)));
        assert!(exports.contains(&(module, strings.utf8_length)));
        assert!(exports.contains(&(module, strings.write)));
        assert!(exports.contains(&(module, strings.write_isolate)));
    }

    assert!(exports.contains(&("gdi32.dll", "TextOutA")));
    assert!(exports.contains(&("gdi32.dll", "GetCharWidth32W")));

    assert!(exports.contains(&("gdi32.dll", "TextOutW")));
    assert!(exports.contains(&("gdi32.dll", "GetCharABCWidthsW")));
    assert!(exports.contains(&("user32.dll", "lstrlenW")));
    assert!(exports.contains(&("gdi32.dll", "GetTextMetricsA")));

    assert!(exports.contains(&("gdi32.dll", "ExtTextOutA")));

    assert!(exports.contains(&("gdi32.dll", "GetTextExtentPoint32W")));
    assert!(exports.contains(&("kernel32.dll", "GetStringTypeExW")));

    assert!(exports.contains(&("OLEAUT32.dll", "SysAllocString")));

    assert!(exports.contains(&("gdi32.dll", "DrawTextA")));
}

#[test]
fn x86_catalog_attaches_majiro_through_gdi_textout() {
    let attach = RecordingAttach::new(false);
    let callsite = engine_caller_fixture(0x100000, 0x2000, 0x3000, 0x1f00, 0x83ec8b55, 0x7ff8_abc0);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["data.arc", "stream.arc"]),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(0x100000, callsite, true).unwrap()],
        ),
        ExportEvidence::new(
            Architecture::X86,
            [crate::engine::ExportSymbol::new(
                "gdi32.dll",
                "TextOutA",
                0x7ff8_abc0,
            )],
        ),
    );
    let report = hijack(&inputs, &attach);
    assert!(report.matched.contains(&"Majiro"));
    assert!(report.attached.contains(&"Majiro"));
    assert_eq!(report.candidates_installed, 1);
    assert_eq!(
        report.stop,
        Some(StopReason::CertainEngine { attached: true })
    );
    assert_eq!(attach.installed(), vec![0x101f00]);
}

fn engine_caller_fixture(
    base: usize,
    call_off: usize,
    slot_off: usize,
    sig_off: usize,
    sig: u32,
    fun: usize,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];
    bytes[call_off] = 0xFF;
    bytes[call_off + 1] = 0x15;
    bytes[call_off + 2..call_off + 6]
        .copy_from_slice(&(base as u32 + slot_off as u32).to_le_bytes());
    bytes[slot_off..slot_off + 4].copy_from_slice(&(fun as u32).to_le_bytes());
    bytes[sig_off..sig_off + 4].copy_from_slice(&sig.to_le_bytes());
    bytes
}

#[test]
fn x86_catalog_attaches_catsystem_with_cs2conf_through_gdi_textmetrics() {
    let attach = RecordingAttach::new(false);
    let callsite = engine_caller_fixture(0x100000, 0x2000, 0x3000, 0x1f00, 0xff6acccc, 0x7ff8_abc0);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["scenario.int", "cs2conf.dll"]),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(0x100000, callsite, true).unwrap()],
        ),
        ExportEvidence::new(
            Architecture::X86,
            [crate::engine::ExportSymbol::new(
                "gdi32.dll",
                "GetTextMetricsA",
                0x7ff8_abc0,
            )],
        ),
    );
    let report = hijack(&inputs, &attach);
    assert!(report.matched.contains(&"CatSystem"));
    assert!(report.attached.contains(&"CatSystem"));
    assert_eq!(report.candidates_installed, 1);
    assert_eq!(report.stop, Some(StopReason::AttachedEngine));

    assert_eq!(attach.installed(), vec![0x101f02]);
}

#[test]
fn x86_catalog_attaches_mblmed_through_the_ff25_dispatch_pair() {
    let attach = RecordingAttach::new(false);
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];

    bytes[0x2000] = 0xff;
    bytes[0x2001] = 0x25;
    bytes[0x2002..0x2006].copy_from_slice(&(base as u32 + 0x3000).to_le_bytes());
    bytes[0x3000..0x3004].copy_from_slice(&0x7ff8_abc0u32.to_le_bytes());

    bytes[0x2400] = 0xe8;
    bytes[0x2401..0x2405]
        .copy_from_slice(&(0x2000u32.wrapping_sub(0x2400).wrapping_sub(5)).to_le_bytes());
    bytes[0x22f0] = 0x55;
    bytes[0x22f1] = 0x8b;
    bytes[0x22f2] = 0xec;
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["voice.mbl"]),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(base, bytes, true).unwrap()],
        ),
        ExportEvidence::new(
            Architecture::X86,
            [crate::engine::ExportSymbol::new(
                "gdi32.dll",
                "ExtTextOutA",
                0x7ff8_abc0,
            )],
        ),
    );
    let report = hijack(&inputs, &attach);
    assert!(report.matched.contains(&"MBLMED"));
    assert!(report.attached.contains(&"MBLMED"));
    assert_eq!(report.candidates_installed, 1);

    assert_eq!(
        report.stop,
        Some(StopReason::CertainEngine { attached: true })
    );
    assert_eq!(attach.installed(), vec![base + 0x22f0]);
}

#[test]
fn x86_catalog_attaches_shyakunage_through_signature_scan() {
    let attach = RecordingAttach::new(false);
    let base = 0x0040_0000;
    let mut bytes = vec![0x41; 0x1000];
    bytes[0x3c..0x40].copy_from_slice(&[0xcc; 4]);
    bytes[0x50..0x58].copy_from_slice(&[0x25, 0xff, 0xff, 0x00, 0x00, 0xc1, 0xe8, 0x04]);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["image.dat"]),
        ScanEvidence::new(
            Architecture::X86,
            [ScanRange::new(base, bytes, true).unwrap()],
        ),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let report = hijack(&inputs, &attach);
    assert!(report.matched.contains(&"shyakunage"));
    assert!(report.attached.contains(&"shyakunage"));
    assert_eq!(report.candidates_installed, 1);
    assert_eq!(attach.installed(), vec![base + 0x40]);
}

#[test]
fn x86_catalog_attaches_erogos_through_textout_export() {
    let attach = RecordingAttach::new(false);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(
            Architecture::X86,
            [
                "ags.exe",
                "bg.dat",
                "bgm.dat",
                "mov.dat",
                "script.dat",
                "voice.dat",
            ],
        ),
        ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]),
        ExportEvidence::new(
            Architecture::X86,
            [crate::engine::ExportSymbol::new(
                "gdi32.dll",
                "TextOutA",
                0x77e0_1000,
            )],
        ),
    );
    let report = hijack(&inputs, &attach);
    assert!(report.matched.contains(&"Erogos"));
    assert!(report.attached.contains(&"Erogos"));
    assert_eq!(attach.installed(), vec![0x77e0_1000]);
}

#[test]
fn x86_catalog_attaches_srpgstudio_through_sysallocstring_export() {
    let attach = RecordingAttach::new(false);
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["runtime.rts"]),
        ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]),
        ExportEvidence::new(
            Architecture::X86,
            [crate::engine::ExportSymbol::new(
                "OLEAUT32.dll",
                "SysAllocString",
                0x7780_2000,
            )],
        ),
    );
    let report = hijack(&inputs, &attach);
    assert!(report.matched.contains(&"SRPGStudio"));
    assert!(report.attached.contains(&"SRPGStudio"));
    assert_eq!(attach.installed(), vec![0x7780_2000]);
}

#[test]
fn hook_param_to_raw_round_trip() {
    let param = HookParam {
        address: 0x1234,
        offset: -80,
        split: -32,
        index: 0x18,
        codepage: 932,
        padding: 2,
        length_offset: 3,
        flags: HookType::USING_STRING | HookType::CODEC_UTF16,
        ..HookParam::default()
    };
    let raw = crate::params::RawHookParam::from(&param);
    assert_eq!(raw.address, 0x1234);
    assert_eq!(raw.offset, -80);
    assert_eq!(raw.split, -32);
    assert_eq!(raw.index, 0x18);
    assert_eq!(raw.codepage, 932);
    assert_eq!(raw.padding, 2);
    assert_eq!(raw.length_offset, 3);
    assert_eq!(
        raw.hook_type,
        (HookType::USING_STRING | HookType::CODEC_UTF16).bits()
    );
}

fn named_candidate(name: &'static str, address: usize) -> HookCandidate {
    let mut c = candidate(address);
    c.config.name = name;
    c
}

#[test]
fn cotopha_pc_hook_requests_fallback_when_everything_fails() {
    use crate::engine::cotopha::CotophaAdapter;
    let discovered: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    let requests =
        CotophaAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert_eq!(
        requests,
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineW"
        )]
    );
}

#[test]
fn cotopha_pc_hook_requests_fallback_when_only_hook1_succeeds() {
    use crate::engine::cotopha::CotophaAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("Cotopha", 0x1000)]);
    let requests =
        CotophaAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert_eq!(
        requests,
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineW"
        )]
    );
}

#[test]
fn cotopha_pc_hook_requests_empty_when_a_primary_strategy_succeeds() {
    use crate::engine::cotopha::CotophaAdapter;
    let discovered = DiscoveryResult::Found(vec![
        named_candidate("Cotopha", 0x1000),
        named_candidate("Cotopha5", 0x2000),
    ]);
    let requests =
        CotophaAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert!(requests.is_empty());
}

#[test]
fn cotopha_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::cotopha::CotophaAdapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    let requests =
        CotophaAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert!(requests.is_empty());
}

#[test]
fn anim_pc_hook_requests_always_fires_regardless_of_discovery() {
    use crate::engine::anim::AnimAdapter;
    let expected = vec![PcHookGroupRequest::function(
        PcHookGroup::GdiGdiPlusD3dx,
        "GetGlyphOutlineA",
    )];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        AnimAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x1000)]);
    assert_eq!(
        AnimAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn atelier_pc_hook_requests_always_requests_the_other_group() {
    use crate::engine::atelier::AtelierAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::Other)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        AtelierAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x2000)]);
    assert_eq!(
        AtelierAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn caramelbox2_pc_hook_requests_always_requests_the_gdi_group() {
    use crate::engine::caramelbox2::CaramelBox2Adapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        CaramelBox2Adapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x3000)]);
    assert_eq!(
        CaramelBox2Adapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn codex_pc_hook_requests_always_fires_regardless_of_discovery() {
    use crate::engine::codex::CodeXAdapter;
    let expected = vec![PcHookGroupRequest::function(
        PcHookGroup::GdiGdiPlusD3dx,
        "GetGlyphOutlineA",
    )];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        CodeXAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x4000)]);
    assert_eq!(
        CodeXAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn eushully_pc_hook_requests_fallback_when_no_candidates_found() {
    use crate::engine::eushully::EushullyAdapter;
    let discovered: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    let requests =
        EushullyAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert_eq!(
        requests,
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetTextExtentPoint32A"
        )]
    );
}

#[test]
fn eushully_pc_hook_requests_fallback_when_only_gdi_fallback_candidates_exist() {
    use crate::engine::eushully::EushullyAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("eushully", 0x1000)]);
    let requests =
        EushullyAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert_eq!(
        requests,
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetTextExtentPoint32A"
        )]
    );
}

#[test]
fn eushully_pc_hook_requests_empty_when_arc_game_engine_succeeds() {
    use crate::engine::eushully::EushullyAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("ARCGameEngine", 0x1000)]);
    let requests =
        EushullyAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert!(requests.is_empty());
}

#[test]
fn eushully_pc_hook_requests_empty_when_tenmei_succeeds() {
    use crate::engine::eushully::EushullyAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("TENMEI", 0x1000)]);
    let requests =
        EushullyAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert!(requests.is_empty());
}

#[test]
fn eushully_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::eushully::EushullyAdapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    let requests =
        EushullyAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert!(requests.is_empty());
}

#[test]
fn irongamesystem_pc_hook_requests_always_requests_the_gdi_group() {
    use crate::engine::irongamesystem::IrongamesystemAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        IrongamesystemAdapter.pc_hook_requests(
            &inputs(),
            &inputs().resolve_exports(&[]),
            &no_match
        ),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x5000)]);
    assert_eq!(
        IrongamesystemAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn mink3_pc_hook_requests_only_when_pattern_matched() {
    use crate::engine::mink::Mink3Adapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert!(
        Mink3Adapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match)
            .is_empty()
    );

    let found = DiscoveryResult::Found(vec![candidate(0x6000)]);
    assert_eq!(
        Mink3Adapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "TextOutA"
        )]
    );
}

#[test]
fn nnnconfig_pc_hook_requests_only_when_signature_matched() {
    use crate::engine::nnnconfig::NnnConfigAdapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert!(
        NnnConfigAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match)
            .is_empty()
    );

    let found = DiscoveryResult::Found(vec![candidate(0x7000)]);
    assert_eq!(
        NnnConfigAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "TextOutA"
        )]
    );
    assert!(!NnnConfigAdapter.is_engine_certain());
}

#[test]
fn reallive_family_pc_hook_requests_always_fires_regardless_of_discovery() {
    use crate::engine::reallive::{
        Avg3216dAdapter, RealliveAdapter, RealliveOldAdapter, RealliveXAdapter,
    };
    let expected = vec![PcHookGroupRequest::function(
        PcHookGroup::GdiGdiPlusD3dx,
        "GetGlyphOutlineA",
    )];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    let found = DiscoveryResult::Found(vec![candidate(0x8000)]);

    for result in [&no_match, &found] {
        assert_eq!(
            RealliveAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), result),
            expected
        );
        assert_eq!(
            RealliveOldAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), result),
            expected
        );
        assert_eq!(
            RealliveXAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), result),
            expected
        );
    }

    assert!(
        Avg3216dAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match)
            .is_empty()
    );
}

#[test]
fn eme_pc_hook_requests_empty_when_egoto_candidate_present() {
    use crate::engine::eme::EmeAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("egoto", 0x1000)]);
    assert!(
        EmeAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn eme_pc_hook_requests_fires_get_glyph_outline_a_when_egoto_absent() {
    use crate::engine::eme::EmeAdapter;
    let expected = vec![PcHookGroupRequest::function(
        PcHookGroup::GdiGdiPlusD3dx,
        "GetGlyphOutlineA",
    )];

    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        EmeAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );

    let emeengine_found = DiscoveryResult::Found(vec![named_candidate("EmonEngine", 0x2000)]);
    assert_eq!(
        EmeAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &emeengine_found),
        expected
    );
}

#[test]
fn eme_live_trigger_requests_empty_when_egoto_candidate_present() {
    use crate::engine::eme::EmeAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("egoto", 0x1000)]);
    assert!(
        EmeAdapter
            .live_trigger_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn eme_live_trigger_requests_arms_takeout_when_egoto_absent() {
    use crate::engine::eme::EmeAdapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    let requests =
        EmeAdapter.live_trigger_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].module, "gdi32.dll");
    assert_eq!(requests[0].function, "GetGlyphOutlineA");
}

#[test]
fn eme_discover_resolved_prefers_egoto_over_emeengine_when_present() {
    use crate::engine::eme::EmeAdapter;
    let mut bytes = vec![0x90u8; 0x400];
    #[rustfmt::skip]
    let egoto_pattern: [u8; 56] = [
        0xa1, 0x00, 0x00, 0x00, 0x00,
        0x53,
        0x8b, 0x5c, 0x24, 0x0c,
        0x55,
        0x8b, 0xa8, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x90, 0x00, 0x00, 0x00, 0x00,
        0x56,
        0x8b, 0xb0, 0x00, 0x00, 0x00, 0x00,
        0x2b, 0xee,
        0x57,
        0x8d, 0x4c, 0x2b, 0x02,
        0x3b, 0xca,
        0x0f, 0x82, 0x00, 0x00, 0x00, 0x00,
        0x8b, 0x88, 0x00, 0x00, 0x00, 0x00,
        0x6a, 0x00,
        0x83, 0xc9, 0x08,
    ];
    bytes[0x10..0x10 + egoto_pattern.len()].copy_from_slice(&egoto_pattern);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let eme_inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X86, vec![range]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let discovered = EmeAdapter.discover_resolved(&eme_inputs, &eme_inputs.resolve_exports(&[]));
    match discovered {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, 0x10000 + 0x10);
            assert_eq!(candidates[0].config.name, "egoto");
        }
        other => panic!("expected Found egoto candidate, got {other:?}"),
    }
}

#[test]
fn eme_discover_resolved_is_no_match_without_egoto_or_dbcs_export() {
    use crate::engine::eme::EmeAdapter;
    let eme_inputs = inputs_x86_with_files(&[]);
    let discovered = EmeAdapter.discover_resolved(&eme_inputs, &eme_inputs.resolve_exports(&[]));
    assert_eq!(discovered, DiscoveryResult::NoMatch);
}

#[test]
fn gsx_pc_hook_requests_skips_when_gsx1_candidate_is_present() {
    use crate::engine::gsx::GsxAdapter;
    let discovered = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::gsx_char(),
    }]);
    let requests =
        GsxAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert!(requests.is_empty());
}

#[test]
fn gsx_pc_hook_requests_fires_both_functions_when_gsx1_is_absent() {
    use crate::engine::gsx::GsxAdapter;
    let expected = vec![
        PcHookGroupRequest::function(PcHookGroup::GdiGdiPlusD3dx, "GetTextExtentPoint32A"),
        PcHookGroupRequest::function(PcHookGroup::GdiGdiPlusD3dx, "TextOutA"),
    ];

    let gsx2_found = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x2000,
        config: HookConfig::gsx2(),
    }]);
    assert_eq!(
        GsxAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &gsx2_found),
        expected
    );

    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        GsxAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
}

#[test]
fn gsx_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::gsx::GsxAdapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    let requests =
        GsxAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert!(requests.is_empty());
}

fn inputs_x86_with_files(files: &[&str]) -> HijackInputs {
    HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, files.iter().copied()),
        ScanEvidence::new(Architecture::X86, [] as [ScanRange; 0]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    )
}

#[test]
fn bgi_pc_hook_requests_empty_when_bgi4_hook_succeeds() {
    use crate::engine::bgi_x86::Bgi32Adapter;
    let discovered = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::bgi4_2(),
    }]);
    assert!(
        Bgi32Adapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
    let bgi4_1 = DiscoveryResult::Found(vec![named_candidate("BGI4", 0x1100)]);
    assert!(
        Bgi32Adapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &bgi4_1)
            .is_empty()
    );
}

#[test]
fn bgi_pc_hook_requests_empty_when_bgi2_embed_hook_succeeds() {
    use crate::engine::bgi_x86::Bgi32Adapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("EmbedBGI", 0x2000)]);
    assert!(
        Bgi32Adapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn bgi_pc_hook_requests_empty_when_search1_finds_embed_bgi() {
    use crate::engine::bgi_x86::Bgi32Adapter;

    let base = 0x00400000usize;
    let mut bytes = vec![0x00; 0x2000];
    bytes[0x100..0x102].copy_from_slice(&[0x6a, 0xff]);
    bytes[0x110..0x112].copy_from_slice(&[0x81, 0xec]);
    let sig1 = [
        0x0f, 0xaf, 0xcb, 0xf7, 0xe9, 0xc1, 0xfa, 0x05, 0x8b, 0xc2, 0xc1, 0xe8, 0x1f, 0x03, 0xd0,
        0x8b, 0xfa, 0x85, 0xff,
    ];
    bytes[0x180..0x180 + sig1.len()].copy_from_slice(&sig1);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let scan = ScanEvidence::new(Architecture::X86, vec![range]);
    let discovered = Bgi32Adapter.discover(&scan);
    let candidates = discovered.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config, HookConfig::embed_bgi_type1());

    assert!(
        Bgi32Adapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn bgi_pc_hook_requests_fires_other_group_when_bgi4_and_bgi2_both_fail() {
    use crate::engine::bgi_x86::Bgi32Adapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::Other)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        Bgi32Adapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let bgi1_only = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x3000,
        config: HookConfig::bgi1(),
    }]);
    assert_eq!(
        Bgi32Adapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &bgi1_only),
        expected
    );
}

#[test]
fn bgi_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::bgi_x86::Bgi32Adapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    assert!(
        Bgi32Adapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn candy_pc_hook_requests_fires_other_group_when_candy_hook_found() {
    use crate::engine::candy::CandyAdapter;
    let found = DiscoveryResult::Found(vec![candidate(0x1000)]);
    assert_eq!(
        CandyAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        vec![PcHookGroupRequest::group(PcHookGroup::Other)]
    );
}

#[test]
fn candy_pc_hook_requests_fires_other_group_when_both_candy_and_willowsoft_fail() {
    use crate::engine::candy::CandyAdapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        CandyAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        vec![PcHookGroupRequest::group(PcHookGroup::Other)]
    );
}

#[test]
fn candy_pc_hook_requests_empty_when_only_willowsoft_succeeds() {
    use crate::engine::candy::CandyAdapter;
    let willowsoft_only = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::candy_willowsoft(),
    }]);
    assert!(
        CandyAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &willowsoft_only)
            .is_empty()
    );
}

#[test]
fn xuse_pc_hook_requests_empty_when_xuse1_candidate_is_present() {
    use crate::engine::xuse::XuseAdapter;
    let discovered = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::xuse1(),
    }]);
    assert!(
        XuseAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn xuse_pc_hook_requests_empty_when_xusex_candidate_is_present() {
    use crate::engine::xuse::XuseAdapter;
    let embed = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::xuse_embed(),
    }]);
    assert!(
        XuseAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &embed)
            .is_empty()
    );
    let fallback = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::xusex_fallback(),
    }]);
    assert!(
        XuseAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &fallback)
            .is_empty()
    );
}

#[test]
fn xuse_pc_hook_requests_fires_get_char_abc_widths_a_when_xusex_and_xuse1_both_fail() {
    use crate::engine::xuse::XuseAdapter;
    let expected = vec![PcHookGroupRequest::function(
        PcHookGroup::GdiGdiPlusD3dx,
        "GetCharABCWidthsA",
    )];

    let xuse2_found = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::xuse2(),
    }]);
    assert_eq!(
        XuseAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &xuse2_found),
        expected
    );

    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        XuseAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
}

#[test]
fn xuse_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::xuse::XuseAdapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    assert!(
        XuseAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

fn debonosu_name_sig_range(base: usize) -> ScanRange {
    let mut code = vec![0x90; 0x10];
    let sig = [
        0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x2C, 0x08, 0x00, 0x00, 0x8B, 0x45, 0x08, 0x53, 0x56, 0x8B,
        0xF1, 0x85, 0xC0, 0x8D, 0x4D, 0xF0, 0x0F, 0x45, 0xC8, 0x57,
    ];
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);
    ScanRange::new(base, code, true).expect("range")
}

#[test]
fn debonosu_pc_hook_requests_skips_discovery_and_fires_other_group_when_izumo4_exe_present() {
    use crate::engine::debonosu::DebonosuAdapter;
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["IZUMO4.EXE"]),
        ScanEvidence::new(Architecture::X86, vec![debonosu_name_sig_range(0x400000)]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let exports = inputs.resolve_exports(&[]);
    let discovered = DebonosuAdapter.discover_resolved(&inputs, &exports);
    assert_eq!(discovered, DiscoveryResult::NoMatch);
    assert_eq!(
        DebonosuAdapter.pc_hook_requests(&inputs, &exports, &discovered),
        vec![PcHookGroupRequest::group(PcHookGroup::Other)]
    );
}

#[test]
fn debonosu_pc_hook_requests_keeps_discovery_and_empty_without_izumo4_exe() {
    use crate::engine::debonosu::DebonosuAdapter;
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, ["other.exe"]),
        ScanEvidence::new(Architecture::X86, vec![debonosu_name_sig_range(0x400000)]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let exports = inputs.resolve_exports(&[]);
    let discovered = DebonosuAdapter.discover_resolved(&inputs, &exports);
    assert!(matches!(discovered, DiscoveryResult::Found(_)));
    assert!(
        DebonosuAdapter
            .pc_hook_requests(&inputs, &exports, &discovered)
            .is_empty()
    );
}

#[test]
fn lunasoft_princess_soft_files_present_skip_discovery_and_request_gdi_glyph() {
    use crate::engine::lunasoft::{LunaSoftAdapter, PRINCESS_SOFT_FILES};
    let inputs = inputs_x86_with_files(PRINCESS_SOFT_FILES);
    let exports = inputs.resolve_exports(&[]);
    let discovered = LunaSoftAdapter.discover_resolved(&inputs, &exports);
    assert_eq!(discovered, DiscoveryResult::NoMatch);
    assert_eq!(
        LunaSoftAdapter.pc_hook_requests(&inputs, &exports, &discovered),
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineA"
        )]
    );
}

#[test]
fn lunasoft_princess_soft_files_partial_keeps_normal_discovery_and_no_pc_hook_request() {
    use crate::engine::lunasoft::LunaSoftAdapter;
    let inputs = inputs_x86_with_files(&["pac/voice.hed", "pac/voice.pac"]);
    let exports = inputs.resolve_exports(&[]);
    let discovered = LunaSoftAdapter.discover_resolved(&inputs, &exports);
    assert!(
        LunaSoftAdapter
            .pc_hook_requests(&inputs, &exports, &discovered)
            .is_empty()
    );
}

#[test]
fn ryokucha_family_pc_hook_requests_always_requests_gdi_group() {
    use crate::engine::ryokucha::{RyokuchaAdapter, RyokuchaOldAdapter};
    let inputs = inputs_x86_with_files(&[]);
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    assert_eq!(
        RyokuchaAdapter.pc_hook_requests(&inputs, &inputs.resolve_exports(&[]), &no_match),
        expected
    );
    assert_eq!(
        RyokuchaOldAdapter.pc_hook_requests(&inputs, &inputs.resolve_exports(&[]), &no_match),
        expected
    );
}

#[test]
fn ryokucha_family_pc_hook_requests_adds_other_group_when_iar_and_sec5_present() {
    use crate::engine::ryokucha::{RyokuchaAdapter, RyokuchaOldAdapter};
    let inputs = inputs_x86_with_files(&["story.iar", "script.sec5"]);
    let found = DiscoveryResult::Found(vec![candidate(0x1000)]);
    let expected = vec![
        PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx),
        PcHookGroupRequest::group(PcHookGroup::Other),
    ];
    assert_eq!(
        RyokuchaAdapter.pc_hook_requests(&inputs, &inputs.resolve_exports(&[]), &found),
        expected
    );
    assert_eq!(
        RyokuchaOldAdapter.pc_hook_requests(&inputs, &inputs.resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn scenario_player_last_pc_hook_requests_always_requests_other_group() {
    use crate::engine::ryokucha::ScenarioPlayerLastAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::Other)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        ScenarioPlayerLastAdapter.pc_hook_requests(
            &inputs(),
            &inputs().resolve_exports(&[]),
            &no_match
        ),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x2000)]);
    assert_eq!(
        ScenarioPlayerLastAdapter.pc_hook_requests(
            &inputs(),
            &inputs().resolve_exports(&[]),
            &found
        ),
        expected
    );
}

#[test]
fn sceplay_pc_hook_requests_always_requests_gdi_group() {
    use crate::engine::sceplay::SceplayAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        SceplayAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x9100)]);
    assert_eq!(
        SceplayAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn sceplay_live_trigger_requests_targets_get_glyph_outline_a() {
    use crate::engine::sceplay::SceplayAdapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    let requests =
        SceplayAdapter.live_trigger_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].module, "gdi32.dll");
    assert_eq!(requests[0].function, "GetGlyphOutlineA");
}

#[test]
fn seraphim_pc_hook_requests_always_fires_regardless_of_discovery() {
    use crate::engine::seraphim::SeraphimAdapter;
    let expected = vec![PcHookGroupRequest::function(
        PcHookGroup::GdiGdiPlusD3dx,
        "GetGlyphOutlineW",
    )];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        SeraphimAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x9500)]);
    assert_eq!(
        SeraphimAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn shinario_pc_hook_requests_fires_legacy_gdi_when_version_is_unknown() {
    let adapter = ShinarioCatalogAdapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    let inputs = inputs_x86_with_files(&[]);
    let requests = adapter.pc_hook_requests(&inputs, &inputs.resolve_exports(&[]), &no_match);
    assert_eq!(
        requests,
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetTextExtentPoint32A"
        )]
    );
}

#[test]
fn systemaoi_pc_hook_requests_empty_when_static_candidate_found() {
    use crate::engine::systemaoi::SystemAoiAdapter;
    let w_found = DiscoveryResult::Found(vec![named_candidate("SystemAoiW", 0x1000)]);
    assert!(
        SystemAoiAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &w_found)
            .is_empty()
    );
    let a_found = DiscoveryResult::Found(vec![named_candidate("SystemAoiA", 0x2000)]);
    assert!(
        SystemAoiAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &a_found)
            .is_empty()
    );
}

#[test]
fn systemaoi_pc_hook_requests_fires_gdi_group_when_static_candidate_missing() {
    use crate::engine::systemaoi::SystemAoiAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        SystemAoiAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let ex_only = DiscoveryResult::Found(vec![named_candidate("SystemAoiExW", 0x3000)]);
    assert_eq!(
        SystemAoiAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &ex_only),
        expected
    );
}

#[test]
fn systemaoi_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::systemaoi::SystemAoiAdapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    assert!(
        SystemAoiAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn triangle_pc_hook_requests_always_requests_gdi_group() {
    use crate::engine::triangle::TriangleAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        TriangleAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x9600)]);
    assert_eq!(
        TriangleAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
    assert!(TriangleAdapter.is_engine_certain());
}

#[test]
fn valkyria_pc_hook_requests_only_when_candidate_found() {
    use crate::engine::valkyria::ValkyriaAdapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert!(
        ValkyriaAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match)
            .is_empty()
    );

    let found = DiscoveryResult::Found(vec![named_candidate("VALKYRIA", 0x9700)]);
    assert_eq!(
        ValkyriaAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetTextExtentPoint32W"
        )]
    );
}

#[test]
fn valkyria_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::valkyria::ValkyriaAdapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    assert!(
        ValkyriaAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn vitaminsoft_pc_hook_requests_always_requests_textouta() {
    use crate::engine::vitaminsoft::VitaminSoftAdapter;
    let expected = vec![PcHookGroupRequest::function(
        PcHookGroup::GdiGdiPlusD3dx,
        "TextOutA",
    )];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        VitaminSoftAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x9800)]);
    assert_eq!(
        VitaminSoftAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn waffle_pc_hook_requests_fallback_only_when_all_strategies_fail() {
    use crate::engine::waffle::WaffleAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        WaffleAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );

    let found = DiscoveryResult::Found(vec![candidate(0x9900)]);
    assert!(
        WaffleAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found)
            .is_empty()
    );
}

#[test]
fn waffle_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::waffle::WaffleAdapter;
    let discovered = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    assert!(
        WaffleAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn wolf_pc_hook_requests_always_requests_gdi_group() {
    use crate::engine::wolf::WolfAdapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        WolfAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x9a00)]);
    assert_eq!(
        WolfAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn rpgmaker_rgss300_pc_hook_requests_always_requests_gdi_group() {
    use crate::engine::rpgmaker_rgss3::RpgMakerRgss300Adapter;
    let expected = vec![PcHookGroupRequest::group(PcHookGroup::GdiGdiPlusD3dx)];
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        RpgMakerRgss300Adapter.pc_hook_requests(
            &inputs(),
            &inputs().resolve_exports(&[]),
            &no_match
        ),
        expected
    );
    let found = DiscoveryResult::Found(vec![candidate(0x9b00)]);
    assert_eq!(
        RpgMakerRgss300Adapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &found),
        expected
    );
}

#[test]
fn willplus_eternal_pc_hook_requests_only_when_glyph_outline_w_iat_found() {
    use crate::engine::willplus_eternal::WillPlusEternalAdapter;
    let base = 0x0040_0000usize;
    let glyph_w = 0x7788_0000usize;
    let (header_range, slot) =
        crate::engine::test_support::synthetic_iat_header(base - 0x1000, glyph_w);
    let mut bytes = vec![0x90u8; 0x40];
    bytes[0x10] = 0xff;
    bytes[0x11] = 0x15;
    bytes[0x12..0x16].copy_from_slice(&(slot as u32).to_le_bytes());
    let range = ScanRange::new(base, bytes, true).expect("range");
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X86, [header_range, range]),
        ExportEvidence::new(
            Architecture::X86,
            [crate::engine::ExportSymbol::new(
                "gdi32.dll",
                "GetGlyphOutlineW",
                glyph_w,
            )],
        ),
    );
    let exports = inputs.resolve_exports(&[("gdi32.dll", "GetGlyphOutlineW")]);
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        WillPlusEternalAdapter.pc_hook_requests(&inputs, &exports, &no_match),
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineW"
        )]
    );
}

#[test]
fn willplus_eternal_pc_hook_requests_empty_without_iat_reference() {
    use crate::engine::willplus_eternal::WillPlusEternalAdapter;
    let glyph_w = 0x7788_0000usize;
    let range = ScanRange::new(0x0040_0000, vec![0x90u8; 0x40], true).expect("range");
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X86, [range]),
        ExportEvidence::new(
            Architecture::X86,
            [crate::engine::ExportSymbol::new(
                "gdi32.dll",
                "GetGlyphOutlineW",
                glyph_w,
            )],
        ),
    );
    let exports = inputs.resolve_exports(&[("gdi32.dll", "GetGlyphOutlineW")]);
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert!(
        WillPlusEternalAdapter
            .pc_hook_requests(&inputs, &exports, &no_match)
            .is_empty()
    );
}

#[test]
fn willplus_eternal_pc_hook_requests_empty_without_export_address() {
    use crate::engine::willplus_eternal::WillPlusEternalAdapter;
    let mut bytes = vec![0x90u8; 0x40];
    bytes[0x10] = 0xff;
    bytes[0x11] = 0x15;
    bytes[0x12..0x16].copy_from_slice(&(0x7788_0000u32).to_le_bytes());
    let range = ScanRange::new(0x0040_0000, bytes, true).expect("range");
    let inputs = HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, [] as [&str; 0]),
        ScanEvidence::new(Architecture::X86, [range]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    );
    let exports = inputs.resolve_exports(&[("gdi32.dll", "GetGlyphOutlineW")]);
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert!(
        WillPlusEternalAdapter
            .pc_hook_requests(&inputs, &exports, &no_match)
            .is_empty()
    );
}

#[test]
fn tinkerbell_pc_hook_requests_fires_get_string_type_ex_w_when_tinkerbell2_candidate_present() {
    use crate::engine::tinkerbell::TinkerBellAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("TinkerBell2", 0x1000)]);
    let requests =
        TinkerBellAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert_eq!(
        requests,
        vec![PcHookGroupRequest::function(
            PcHookGroup::Other,
            "GetStringTypeExW"
        )]
    );
}

#[test]
fn tinkerbell_pc_hook_requests_empty_when_only_wendybell_candidate_present() {
    use crate::engine::tinkerbell::TinkerBellAdapter;
    let discovered = DiscoveryResult::Found(vec![named_candidate("WendyBell", 0x1000)]);
    assert!(
        TinkerBellAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

#[test]
fn tinkerbell_pc_hook_requests_fires_when_wendybell_and_tinkerbell2_candidates_both_present() {
    use crate::engine::tinkerbell::TinkerBellAdapter;
    let discovered = DiscoveryResult::Found(vec![
        named_candidate("WendyBell", 0x1000),
        named_candidate("TinkerBell2", 0x2000),
    ]);
    let requests =
        TinkerBellAdapter.pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered);
    assert_eq!(
        requests,
        vec![PcHookGroupRequest::function(
            PcHookGroup::Other,
            "GetStringTypeExW"
        )]
    );
}

#[test]
fn tinkerbell_pc_hook_requests_empty_when_earlier_strategy_candidate_present() {
    use crate::engine::tinkerbell::TinkerBellAdapter;
    let insert_tinkerbell_hook =
        DiscoveryResult::Found(vec![named_candidate("TinkerBell", 0x1000)]);
    assert!(
        TinkerBellAdapter
            .pc_hook_requests(
                &inputs(),
                &inputs().resolve_exports(&[]),
                &insert_tinkerbell_hook
            )
            .is_empty()
    );

    let tkbl = DiscoveryResult::Found(vec![named_candidate("tkbl", 0x2000)]);
    assert!(
        TinkerBellAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &tkbl)
            .is_empty()
    );
}

#[test]
fn tinkerbell_pc_hook_requests_empty_when_no_match() {
    use crate::engine::tinkerbell::TinkerBellAdapter;
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert!(
        TinkerBellAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &no_match)
            .is_empty()
    );
}

#[test]
fn tinkerbell_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::tinkerbell::TinkerBellAdapter;
    let discovered: DiscoveryResult<HookCandidate> = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    assert!(
        TinkerBellAdapter
            .pc_hook_requests(&inputs(), &inputs().resolve_exports(&[]), &discovered)
            .is_empty()
    );
}

const ELF2_SIG_BYTES: [u8; 39] = [
    0x66, 0x8b, 0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x8b, 0x96, 0x00, 0x00, 0x00, 0x00, 0x66, 0x01,
    0x8e, 0x00, 0x00, 0x00, 0x00, 0x66, 0x89, 0x96, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x06, 0x6a, 0x00,
    0x8b, 0xce, 0xff, 0x50, 0x08, 0x84, 0xc0,
];

fn elf_inputs_with_scan_bytes(files: &[&str], bytes: Vec<u8>) -> HijackInputs {
    let range = ScanRange::new(0x400000, bytes, true).expect("range");
    HijackInputs::new(
        DetectionEvidence::new(Architecture::X86, files.iter().copied()),
        ScanEvidence::new(Architecture::X86, vec![range]),
        ExportEvidence::new(Architecture::X86, [] as [crate::engine::ExportSymbol; 0]),
    )
}

#[test]
fn elf_discover_resolved_skips_ai5win_chain_when_files_absent() {
    use crate::engine::elf::ElfAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x20..0x20 + ELF2_SIG_BYTES.len()].copy_from_slice(&ELF2_SIG_BYTES);
    let inputs = elf_inputs_with_scan_bytes(&[], bytes);
    let exports = inputs.resolve_exports(&[]);
    let discovered = ElfAdapter.discover_resolved(&inputs, &exports);
    assert_eq!(discovered, DiscoveryResult::NoMatch);
}

#[test]
fn elf_discover_resolved_runs_ai5win_chain_when_files_present() {
    use crate::engine::elf::ElfAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x20..0x20 + ELF2_SIG_BYTES.len()].copy_from_slice(&ELF2_SIG_BYTES);
    let inputs = elf_inputs_with_scan_bytes(&["Ai5win.exe", "data.arc", "mes.arc"], bytes);
    let exports = inputs.resolve_exports(&[]);
    let discovered = ElfAdapter.discover_resolved(&inputs, &exports);
    match discovered {
        DiscoveryResult::Found(candidates) => {
            assert!(candidates.iter().any(|c| c.config == HookConfig::elf2()));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn elf_pc_hook_requests_empty_when_ai5win_absent() {
    use crate::engine::elf::ElfAdapter;
    let inputs = inputs_x86_with_files(&[]);
    let exports = inputs.resolve_exports(&[]);
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert!(
        ElfAdapter
            .pc_hook_requests(&inputs, &exports, &no_match)
            .is_empty()
    );
}

#[test]
fn elf_pc_hook_requests_fires_textout_when_ai5win_chain_fully_fails() {
    use crate::engine::elf::ElfAdapter;
    let inputs = inputs_x86_with_files(&["Ai5win.exe", "data.arc", "mes.arc"]);
    let exports = inputs.resolve_exports(&[]);
    let no_match: DiscoveryResult<HookCandidate> = DiscoveryResult::NoMatch;
    assert_eq!(
        ElfAdapter.pc_hook_requests(&inputs, &exports, &no_match),
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "TextOutA"
        )]
    );
}

#[test]
fn elf_pc_hook_requests_empty_when_ai5win_chain_candidate_present() {
    use crate::engine::elf::ElfAdapter;
    let inputs = inputs_x86_with_files(&["Ai5win.exe", "data.arc", "mes.arc"]);
    let exports = inputs.resolve_exports(&[]);
    let discovered = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::elf_koihime(),
    }]);
    assert!(
        ElfAdapter
            .pc_hook_requests(&inputs, &exports, &discovered)
            .is_empty()
    );
}

#[test]
fn elf_pc_hook_requests_fires_textout_when_only_type1_elf_candidate_present() {
    use crate::engine::elf::ElfAdapter;
    let inputs = inputs_x86_with_files(&["Ai5win.exe", "data.arc", "mes.arc"]);
    let exports = inputs.resolve_exports(&[]);
    let discovered = DiscoveryResult::Found(vec![HookCandidate {
        address: 0x1000,
        config: HookConfig::elf_special(),
    }]);
    assert_eq!(
        ElfAdapter.pc_hook_requests(&inputs, &exports, &discovered),
        vec![PcHookGroupRequest::function(
            PcHookGroup::GdiGdiPlusD3dx,
            "TextOutA"
        )]
    );
}

#[test]
fn elf_pc_hook_requests_empty_when_architecture_unsupported() {
    use crate::engine::elf::ElfAdapter;
    let inputs = inputs_x86_with_files(&["Ai5win.exe", "data.arc", "mes.arc"]);
    let exports = inputs.resolve_exports(&[]);
    let discovered: DiscoveryResult<HookCandidate> = DiscoveryResult::Unsupported {
        required: Architecture::X86,
        actual: Architecture::X64,
    };
    assert!(
        ElfAdapter
            .pc_hook_requests(&inputs, &exports, &discovered)
            .is_empty()
    );
}

const ELF4_SIG_BYTES: [u8; 39] = [
    0x72, 0x02, 0x8b, 0x36, 0x8a, 0x0e, 0x84, 0xc9, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x8d, 0x57,
    0x10, 0x8d, 0x5f, 0x20, 0x8b, 0xff, 0x80, 0xf9, 0x81, 0x72, 0x05, 0x80, 0xf9, 0x9f, 0x76, 0x07,
    0x8d, 0x41, 0x20, 0x3c, 0x0f, 0x77, 0x0a,
];

const AVKING_SIG_BYTES: [u8; 37] = [
    0x83, 0x3d, 0x10, 0x00, 0x00, 0x00, 0x01, 0x0f, 0x85, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x00, 0x00,
    0x00, 0x00, 0x8b, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x04, 0x88, 0x85, 0xc0, 0x74, 0x02, 0x50,
    0xe8, 0x00, 0x00, 0x00, 0x00,
];

const TYPE1_FILES: [&str; 3] = ["data.arc", "mes.arc", "effect.arc"];
const TYPE2_FILES: [&str; 4] = [
    "script.scx",
    "data/cg/cg.bin",
    "data/cg/cg.pak",
    "data/cg/hiz/a.hiz",
];

#[test]
fn elf_discover_resolved_finds_type1_chain_when_type1_files_present() {
    use crate::engine::elf::ElfAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + ELF4_SIG_BYTES.len()].copy_from_slice(&ELF4_SIG_BYTES);
    let inputs = elf_inputs_with_scan_bytes(&TYPE1_FILES, bytes);
    let exports = inputs.resolve_exports(&[]);
    let discovered = ElfAdapter.discover_resolved(&inputs, &exports);
    match discovered {
        DiscoveryResult::Found(candidates) => {
            assert!(candidates.iter().any(|c| c.config == HookConfig::elf4()));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn elf_discover_resolved_finds_avking_when_type2_files_present() {
    use crate::engine::elf::ElfAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x30..0x30 + AVKING_SIG_BYTES.len()].copy_from_slice(&AVKING_SIG_BYTES);
    let inputs = elf_inputs_with_scan_bytes(&TYPE2_FILES, bytes);
    let exports = inputs.resolve_exports(&[]);
    let discovered = ElfAdapter.discover_resolved(&inputs, &exports);
    match discovered {
        DiscoveryResult::Found(candidates) => {
            assert!(
                candidates
                    .iter()
                    .any(|c| c.config == HookConfig::elf_avking())
            );
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn elf_discover_resolved_ignores_avking_signature_when_type1_files_present() {
    use crate::engine::elf::ElfAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x30..0x30 + AVKING_SIG_BYTES.len()].copy_from_slice(&AVKING_SIG_BYTES);
    let inputs = elf_inputs_with_scan_bytes(&TYPE1_FILES, bytes);
    let exports = inputs.resolve_exports(&[]);
    let discovered = ElfAdapter.discover_resolved(&inputs, &exports);
    assert_eq!(discovered, DiscoveryResult::NoMatch);
}

#[test]
fn elf_discover_resolved_ignores_type1_signature_when_type2_files_present() {
    use crate::engine::elf::ElfAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + ELF4_SIG_BYTES.len()].copy_from_slice(&ELF4_SIG_BYTES);
    let inputs = elf_inputs_with_scan_bytes(&TYPE2_FILES, bytes);
    let exports = inputs.resolve_exports(&[]);
    let discovered = ElfAdapter.discover_resolved(&inputs, &exports);
    assert_eq!(discovered, DiscoveryResult::NoMatch);
}

#[test]
fn elf_discover_resolved_no_match_when_neither_type_nor_ai5win() {
    use crate::engine::elf::ElfAdapter;
    let mut bytes = vec![0x90u8; 0x100];
    bytes[0x40..0x40 + ELF4_SIG_BYTES.len()].copy_from_slice(&ELF4_SIG_BYTES);
    let inputs = elf_inputs_with_scan_bytes(&["unrelated.exe"], bytes);
    let exports = inputs.resolve_exports(&[]);
    let discovered = ElfAdapter.discover_resolved(&inputs, &exports);
    assert_eq!(discovered, DiscoveryResult::NoMatch);
}
