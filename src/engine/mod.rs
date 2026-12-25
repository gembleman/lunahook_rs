pub mod a98sys;
pub mod ab2try;
pub mod abalone;
pub mod abel;
pub mod abogadopowers;
pub mod actgs;
pub mod adobe_air;
pub mod adobe_flash10;
pub mod advsys3;
pub mod advsystem;
pub mod age_system;
pub mod ages3rest;
pub mod ages7;
pub mod ags;
pub mod ail;
pub mod aisystem6;
pub mod akatombo;
pub mod aksys;
pub mod aksys_games;
pub mod alice;
pub mod anex86;
pub mod anim;
pub mod aniseed;
pub mod anisetta;
pub mod anos;
pub mod antique;
pub mod aos;
pub mod apricot;
pub mod arc_system_works;
pub mod arcturus;
pub mod aromar;
pub mod artemis;
pub mod artemis_x86;
pub mod atelier;
pub mod axl;
pub mod azscript;
pub mod azsystem;
pub mod azurite;
pub mod bgi;
pub mod bgi_x86;
pub mod bishop;
pub mod bkengine;
pub mod bootup;
pub mod broccoli;
pub mod bruns;
pub mod bunbun;
pub mod c4;
pub mod cage;
pub mod candy;
pub mod capcom;
pub mod caramelbox;
pub mod caramelbox2;
pub mod catsystem;
pub mod cef;
pub mod check;
pub mod chunsoft;
pub mod ciel;
pub mod circus;
pub mod cislugi;
pub mod cmvs;
pub mod cmvs_x86;
pub mod codepink;
pub mod codex;
pub mod coffeemaker;
pub mod config;
pub mod cotopha;
pub mod dac;
pub mod debonosu;
pub mod discovery;
pub mod diskdream;
pub mod dxlib;
pub mod e_erekiteru;
pub mod eagls;
pub mod elf;
pub mod elf_fun_club;
pub(crate) mod embed_restore;
pub mod eme;
pub mod entisgls;
pub mod erogos;
pub mod escude;
pub mod eushully;
pub mod evidence;
pub mod evidence_snapshot;
pub mod exp;
pub mod fivepb;
pub mod fivepb_x86;
pub mod fizz;
pub mod focaslens;
pub mod footy2;
pub mod for_;
pub mod frontwing;
pub mod furaiki;
pub mod fvp;
pub mod gamemaker;
pub mod gamemaker_x86;
pub mod gastro;
pub mod gazelle;
pub mod giga;
pub mod gj;
pub mod gluer;
pub mod godot;
pub mod groover;
pub mod gss;
pub mod gsx;
pub mod gxp;
pub mod h_do_c;
pub mod hibiki;
pub mod hijack;
pub mod horkeye;
pub mod hug;
pub mod hxp;
pub mod interactive_novel_engine;
pub mod interheart;
pub mod interlude;
pub mod irongamesystem;
pub mod ivory;
pub mod jellyfish;
pub mod jisatu101;
pub mod jukujojidai;
pub mod kincaid;
pub mod kirikiri;
pub mod kirikiri32;
pub mod kiss;
pub mod leaf;
pub mod lightvn;
pub mod littlecheese;
pub mod live;
pub mod livecaptions;
pub mod lizardfactory;
pub mod lovagame;
pub mod lua51;
pub mod lucasystem;
pub mod lucasystem_x86;
pub mod lucifen;
pub mod lunasoft;
pub mod mages;
pub mod majiro;
pub mod malie;
pub mod marineheart;
pub mod mblmed;
pub mod mbstruth;
pub mod merrouge;
pub mod milk;
pub mod mink;
pub mod minori;
pub mod mirage;
pub mod mixwillsoft;
pub mod mkxpz;
pub mod mono;
pub mod monochrome;
pub mod moonstone;
pub mod morning;
pub mod nekopack;
pub mod nekotaro;
pub mod nexas;
pub mod nexton;
pub mod nexton1;
pub mod nijyuei;
pub mod nitroplus;
pub mod nitroplus2;
pub mod nnnconfig;
pub mod noengine;
pub mod nugsystem;
pub mod ohgetsu;
pub mod onscripter;
pub mod onscripterru;
pub mod overdrive;
pub mod overflow;
pub mod pal;
pub mod palette;
pub mod pensil;
pub mod pias;
pub mod pinkquestion;
pub mod pinpai;
pub mod pipeline;
pub mod pixelgamemakermv;
pub mod ponscripter;
pub mod probe;
pub mod purple;
pub mod python2;
pub mod python3;
pub mod qlie;
pub mod r11;
pub mod ransel;
pub mod reallive;
pub mod regista;
pub mod rejet;
pub mod renpy_host;
pub mod retouch;
pub mod ribbonmagic;
pub mod rpgmaker;
pub mod rpgmaker_rgss3;
pub mod rpgmxp;
pub mod rre;
pub mod rscript;
pub mod ruf;
pub mod rugp;
pub mod rune;
pub mod ryokucha;
pub(crate) mod safe_read;
pub(crate) mod safe_write;
pub mod sakanagl;
pub mod sakanagl_x86;
pub mod sakuradog;
pub mod sakusesu;
pub mod scan;
pub mod sceplay;
pub mod scrplayer;
#[cfg(target_arch = "x86")]
pub(crate) mod seh_chain;
pub mod seraphim;
pub mod shinario;
pub mod shinydays;
pub mod shyakunage;
pub mod sideb;
pub mod siglus;
pub mod siglusold;
pub mod silkys;
pub mod silkyssakura;
pub mod silkysveryveryold;
pub mod smartadv;
pub mod smash;
pub mod solfasys;
pub mod speed;
pub mod splushwave;
pub mod sprite;
pub mod srpgstudio;
pub mod stronger;
pub mod suika2;
pub mod suika2_x86;
pub mod sysd;
pub mod system4x;
pub mod systemaoi;
pub mod syuntada;
pub mod t2u;
pub mod tactics;
pub mod takuyo;
pub mod tamamo;
pub mod tamaokasoft;
pub mod tamasoft;
pub mod tamasoft_lostchild;
pub mod tanuki;
pub mod tarte;
pub mod taskforce2;
pub mod teanam;
pub mod teethingring;
pub mod tenco;
pub mod terios;
pub mod terralunar;
pub(crate) mod text_union;
pub mod thlabyrinth3;
pub mod tinkerbell;
pub mod tomato;
pub mod triangle;
pub mod trianglem;
pub mod troy;
pub mod tssystem;
pub mod typemoon;
pub mod typemoon32;
pub mod unicorn;
pub mod unisonshift;
pub mod unisonshift2;
pub mod unity_runtime;
pub mod unknownengine;
pub mod unrealengine;
pub mod utawarerumono;
pub mod v8;
pub mod valkyria;
pub mod vanillawaregc;
pub mod vitaminsoft;
pub mod waffle;
pub mod willold;
pub mod willowsoft;
pub mod willplus;
pub mod willplus_eternal;
pub mod willplus_x86;
pub mod winters;
pub mod wolf;
pub mod xbangbang;
pub mod xuse;
pub mod yatagarasu;
pub mod yox;
pub mod yuka_system2;
pub mod yuris;

pub fn process_basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}
pub mod zeroescape;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Architecture {
    X86,
    X64,
}

impl Architecture {
    pub const fn host() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            Self::X64
        }
        #[cfg(target_arch = "x86")]
        {
            Self::X86
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            Self::X64
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanRange {
    pub base: usize,
    pub bytes: std::sync::Arc<Vec<u8>>,
    pub executable: bool,

    pub module: Option<String>,

    pub module_base: Option<usize>,
}

impl ScanRange {
    pub fn new(base: usize, bytes: impl Into<Vec<u8>>, executable: bool) -> Option<Self> {
        let bytes = bytes.into();
        base.checked_add(bytes.len())?;
        if base == 0 || bytes.is_empty() {
            return None;
        }
        Some(Self {
            base,
            bytes: std::sync::Arc::new(bytes),
            executable,
            module: None,
            module_base: None,
        })
    }

    pub fn with_module(mut self, module: impl Into<String>) -> Self {
        self.module = Some(module.into());
        self
    }

    pub fn with_module_base(mut self, module: impl Into<String>, base: usize) -> Self {
        self.module = Some(module.into());
        self.module_base = Some(base);
        self
    }

    pub fn module(&self) -> Option<&str> {
        self.module.as_deref()
    }

    pub fn module_base(&self) -> Option<usize> {
        self.module_base
    }

    pub fn is_module(&self, expected: &str) -> bool {
        self.module.as_deref().is_some_and(|actual| {
            let name = actual.rsplit(['\\', '/']).next().unwrap_or(actual);
            name.eq_ignore_ascii_case(expected)
        })
    }
}

pub trait ScanInput {
    fn architecture(&self) -> Architecture;
    fn ranges(&self) -> &[ScanRange];

    fn readable_main_ranges(&self) -> &[ScanRange] {
        self.ranges()
    }

    fn has_module(&self, module: &str) -> bool {
        self.ranges().iter().any(|range| range.is_module(module))
    }

    fn process_name(&self) -> Option<&str> {
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportSymbol {
    pub module: String,
    pub symbol: String,
    pub address: usize,
}

impl ExportSymbol {
    pub fn new(module: impl Into<String>, symbol: impl Into<String>, address: usize) -> Self {
        Self {
            module: module.into(),
            symbol: symbol.into(),
            address,
        }
    }
}

pub trait ExportInput {
    fn architecture(&self) -> Architecture;
    fn exports(&self) -> &[ExportSymbol];
}

pub trait DetectionInput {
    fn architecture(&self) -> Architecture;
    fn files(&self) -> &[String];

    fn resource_bytes(&self) -> &[u8] {
        &[]
    }

    fn string_file_info(&self) -> &[String] {
        &[]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DetectionResult {
    Unsupported {
        required: Architecture,
        actual: Architecture,
    },
    NoMatch,
    Match,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DiscoveryResult<C> {
    Unsupported {
        required: Architecture,
        actual: Architecture,
    },
    NoMatch,
    Found(Vec<C>),
}

impl<C> DiscoveryResult<C> {
    pub fn candidates(&self) -> &[C] {
        match self {
            Self::Found(candidates) => candidates,
            Self::Unsupported { .. } | Self::NoMatch => &[],
        }
    }

    pub fn from_candidates(candidates: Vec<C>) -> Self {
        if candidates.is_empty() {
            Self::NoMatch
        } else {
            Self::Found(candidates)
        }
    }
}

pub trait EngineAdapter {
    type Candidate;

    fn name(&self) -> &'static str;
    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult;
    fn discover(&self, input: &dyn ScanInput) -> DiscoveryResult<Self::Candidate>;

    fn detect_with_scan(&self, _input: &dyn ScanInput) -> Option<DetectionResult> {
        None
    }

    fn is_engine_certain(&self) -> bool {
        true
    }
}

macro_rules! impl_engine_adapter {
    ($adapter:ty) => {
        impl super::EngineAdapter for $adapter {
            type Candidate = super::config::HookCandidate;

            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn super::DetectionInput) -> super::DetectionResult {
                (*self).detect(input)
            }

            fn discover(
                &self,
                input: &dyn super::ScanInput,
            ) -> super::DiscoveryResult<Self::Candidate> {
                (*self).discover(input)
            }
        }
    };
    ($adapter:ty, certain) => {
        impl super::EngineAdapter for $adapter {
            type Candidate = super::config::HookCandidate;

            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn super::DetectionInput) -> super::DetectionResult {
                (*self).detect(input)
            }

            fn discover(
                &self,
                input: &dyn super::ScanInput,
            ) -> super::DiscoveryResult<Self::Candidate> {
                (*self).discover(input)
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }
        }
    };
    ($adapter:ty, certain = $certain:literal) => {
        impl super::EngineAdapter for $adapter {
            type Candidate = super::config::HookCandidate;

            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn super::DetectionInput) -> super::DetectionResult {
                (*self).detect(input)
            }

            fn discover(
                &self,
                input: &dyn super::ScanInput,
            ) -> super::DiscoveryResult<Self::Candidate> {
                (*self).discover(input)
            }

            fn is_engine_certain(&self) -> bool {
                $certain
            }
        }
    };
    ($adapter:ty, scan) => {
        impl super::EngineAdapter for $adapter {
            type Candidate = super::config::HookCandidate;

            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn super::DetectionInput) -> super::DetectionResult {
                (*self).detect(input)
            }

            fn detect_with_scan(
                &self,
                input: &dyn super::ScanInput,
            ) -> Option<super::DetectionResult> {
                Some((*self).detect_with_scan(input))
            }

            fn discover(
                &self,
                input: &dyn super::ScanInput,
            ) -> super::DiscoveryResult<Self::Candidate> {
                (*self).discover(input)
            }
        }
    };
    ($adapter:ty, certain, scan) => {
        impl super::EngineAdapter for $adapter {
            type Candidate = super::config::HookCandidate;

            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn super::DetectionInput) -> super::DetectionResult {
                (*self).detect(input)
            }

            fn detect_with_scan(
                &self,
                input: &dyn super::ScanInput,
            ) -> Option<super::DetectionResult> {
                Some((*self).detect_with_scan(input))
            }

            fn discover(
                &self,
                input: &dyn super::ScanInput,
            ) -> super::DiscoveryResult<Self::Candidate> {
                (*self).discover(input)
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }
        }
    };
}
pub(crate) use impl_engine_adapter;

macro_rules! require_arch {
    ($input:expr, $arch:expr, $result:ident) => {
        if $input.architecture() != $arch {
            return $result::Unsupported {
                required: $arch,
                actual: $input.architecture(),
            };
        }
    };
    ($input:expr, $arch:expr, $result:ident, option) => {
        if $input.architecture() != $arch {
            return Some($result::Unsupported {
                required: $arch,
                actual: $input.architecture(),
            });
        }
    };
}
pub(crate) use require_arch;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectionEvidence {
    architecture: Architecture,
    files: Vec<String>,
    resource_bytes: Vec<u8>,
    string_file_info: Vec<String>,
}

impl DetectionEvidence {
    pub fn new(
        architecture: Architecture,
        files: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            architecture,
            files: files.into_iter().map(Into::into).collect(),
            resource_bytes: Vec::new(),
            string_file_info: Vec::new(),
        }
    }

    pub fn with_string_file_info(
        mut self,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.string_file_info = values.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_resource_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.resource_bytes = bytes.into();
        self
    }

    pub fn with_resource_strings(
        mut self,
        strings: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        for text in strings {
            for unit in text.as_ref().encode_utf16() {
                self.resource_bytes.extend_from_slice(&unit.to_le_bytes());
            }
            self.resource_bytes.extend_from_slice(&0u16.to_le_bytes());
        }
        self
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    pub fn files(&self) -> &[String] {
        &self.files
    }

    pub fn resource_bytes(&self) -> &[u8] {
        &self.resource_bytes
    }

    pub fn string_file_info(&self) -> &[String] {
        &self.string_file_info
    }
}

impl DetectionInput for DetectionEvidence {
    fn architecture(&self) -> Architecture {
        self.architecture()
    }

    fn files(&self) -> &[String] {
        self.files()
    }

    fn resource_bytes(&self) -> &[u8] {
        self.resource_bytes()
    }

    fn string_file_info(&self) -> &[String] {
        self.string_file_info()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanEvidence {
    architecture: Architecture,
    ranges: Vec<ScanRange>,
    readable_main_ranges: Option<Vec<ScanRange>>,
    loaded_modules: Vec<String>,
    process_name: Option<String>,
}

impl ScanEvidence {
    pub fn new(architecture: Architecture, ranges: impl IntoIterator<Item = ScanRange>) -> Self {
        Self {
            architecture,
            ranges: ranges.into_iter().collect(),
            readable_main_ranges: None,
            loaded_modules: Vec::new(),
            process_name: None,
        }
    }

    pub fn with_process_name(mut self, process_name: impl Into<String>) -> Self {
        self.process_name = Some(process_name.into());
        self
    }

    pub fn with_readable_main_ranges(
        mut self,
        ranges: impl IntoIterator<Item = ScanRange>,
    ) -> Self {
        self.readable_main_ranges = Some(ranges.into_iter().collect());
        self
    }

    pub fn with_loaded_modules(
        mut self,
        modules: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.loaded_modules = modules.into_iter().map(Into::into).collect();
        self
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    pub fn ranges(&self) -> &[ScanRange] {
        &self.ranges
    }

    pub fn readable_main_ranges(&self) -> &[ScanRange] {
        self.readable_main_ranges.as_deref().unwrap_or(&self.ranges)
    }

    pub fn has_module(&self, module: &str) -> bool {
        self.loaded_modules.iter().any(|name| {
            name.rsplit(['\\', '/'])
                .next()
                .unwrap_or(name)
                .eq_ignore_ascii_case(module)
        }) || self.ranges.iter().any(|range| range.is_module(module))
    }

    pub fn process_name(&self) -> Option<&str> {
        self.process_name.as_deref()
    }
}

impl ScanInput for ScanEvidence {
    fn architecture(&self) -> Architecture {
        self.architecture()
    }

    fn ranges(&self) -> &[ScanRange] {
        self.ranges()
    }

    fn readable_main_ranges(&self) -> &[ScanRange] {
        self.readable_main_ranges()
    }

    fn has_module(&self, module: &str) -> bool {
        self.has_module(module)
    }

    fn process_name(&self) -> Option<&str> {
        self.process_name()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportEvidence {
    architecture: Architecture,
    exports: Vec<ExportSymbol>,
}

impl ExportEvidence {
    pub fn new(
        architecture: Architecture,
        exports: impl IntoIterator<Item = ExportSymbol>,
    ) -> Self {
        Self {
            architecture,
            exports: exports.into_iter().collect(),
        }
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    pub fn exports(&self) -> &[ExportSymbol] {
        &self.exports
    }
}

impl ExportInput for ExportEvidence {
    fn architecture(&self) -> Architecture {
        self.architecture()
    }

    fn exports(&self) -> &[ExportSymbol] {
        self.exports()
    }
}
#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
#[path = "../../tests/unit/engine/mod.rs"]
mod tests;
