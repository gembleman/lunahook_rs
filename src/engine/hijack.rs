use super::config::{
    ExtractionSource, ExtractionSpec, HookCandidate, HookConfig, Indirection, Register,
    SourceEncoding, StackSlot, X86StackSlot,
};
pub use super::evidence_snapshot::{
    ExportRequirement, ProcessEvidenceSnapshot as HijackInputs, ResolvedExports,
};
use super::{Architecture, DetectionInput, DetectionResult, DiscoveryResult, EngineAdapter};
#[cfg(test)]
use super::{DetectionEvidence, ExportEvidence, ScanEvidence};
use crate::backend::HookResult;
use crate::filters::FilterBuffer;
use crate::install::LiveTriggerRequest;
use crate::params::{HookParam, HookType};
use crate::pchooks::PcHookGroupRequest;
use crate::registry::HookId;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopReason {
    CertainEngine { attached: bool },

    AttachedEngine,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HijackReport {
    pub engines_checked: usize,

    pub matched: Vec<&'static str>,

    pub attached: Vec<&'static str>,

    pub candidates_installed: usize,

    pub pc_hook_groups_armed: usize,

    pub live_triggers_armed: usize,

    pub stop: Option<StopReason>,

    pub arch_skipped: bool,
}

impl HijackReport {
    pub fn any_attached(&self) -> bool {
        self.candidates_installed > 0
    }
}

pub trait CatalogEngine: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult;
    fn discover(&self, inputs: &HijackInputs) -> DiscoveryResult<HookCandidate> {
        let exports = inputs.resolve_exports(required_exports());
        self.discover_resolved(inputs, &exports)
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        _exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        self.discover(inputs)
    }
    fn is_engine_certain(&self) -> bool;

    fn detect_snapshot(&self, inputs: &HijackInputs) -> DetectionResult {
        self.detect_with_inputs(inputs)
            .unwrap_or_else(|| self.detect(&inputs.detection))
    }

    fn detect_resolved(
        &self,
        inputs: &HijackInputs,
        _exports: &ResolvedExports,
    ) -> DetectionResult {
        self.detect_snapshot(inputs)
    }

    fn discover_snapshot(&self, inputs: &HijackInputs) -> DiscoveryResult<HookCandidate> {
        self.discover(inputs)
    }

    fn detect_with_inputs(&self, _inputs: &HijackInputs) -> Option<DetectionResult> {
        None
    }

    fn pc_hook_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        _discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<PcHookGroupRequest> {
        Vec::new()
    }

    fn live_trigger_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        _discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<LiveTriggerRequest> {
        Vec::new()
    }
}

impl<T> CatalogEngine for T
where
    T: EngineAdapter<Candidate = HookCandidate> + Send + Sync,
{
    fn name(&self) -> &'static str {
        EngineAdapter::name(self)
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        EngineAdapter::detect(self, input)
    }

    fn detect_with_inputs(&self, inputs: &HijackInputs) -> Option<DetectionResult> {
        EngineAdapter::detect_with_scan(self, &inputs.scan)
    }

    fn discover(&self, inputs: &HijackInputs) -> DiscoveryResult<HookCandidate> {
        EngineAdapter::discover(self, &inputs.scan)
    }

    fn is_engine_certain(&self) -> bool {
        EngineAdapter::is_engine_certain(self)
    }
}

macro_rules! export_input_catalog_engine {
    ($adapter:ty, $discover:ident, inherent) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn discover_resolved(
                &self,
                _inputs: &HijackInputs,
                exports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                (*self).$discover(exports)
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }
        }
    };
    ($adapter:ty, $discover:ident, always_true) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }
            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }
            fn discover_resolved(
                &self,
                _inputs: &HijackInputs,
                exports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                (*self).$discover(exports)
            }
            fn is_engine_certain(&self) -> bool {
                true
            }
        }
    };
}

export_input_catalog_engine!(super::suika2::Suika2Adapter, discover, inherent);
export_input_catalog_engine!(super::mkxpz::MkxpzAdapter, discover, always_true);

impl CatalogEngine for super::suika2_x86::Suika2X86Adapter {
    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        if input.architecture() != Architecture::X86 {
            return DetectionResult::Unsupported {
                required: Architecture::X86,
                actual: input.architecture(),
            };
        }
        DetectionResult::NoMatch
    }

    fn detect_with_inputs(&self, inputs: &HijackInputs) -> Option<DetectionResult> {
        Some((*self).detect(&inputs.scan))
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        let strdup = exports.address(
            super::suika2_x86::EXPORT_MODULE,
            super::suika2_x86::EXPORT_SYMBOL,
        );
        (*self).discover(&inputs.scan, strdup)
    }

    fn is_engine_certain(&self) -> bool {
        false
    }
}

macro_rules! export_catalog_engine {
    ($adapter:ty, $module:expr, $symbol:expr) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn discover_resolved(
                &self,
                inputs: &HijackInputs,
                exports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                let addr = exports.address($module, $symbol);
                (*self).discover_with_export(&inputs.scan, addr)
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }
        }
    };
    ($adapter:ty, |$self_:ident, $inputs:ident, $exports:ident| $discover:expr) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn discover_resolved(
                &self,
                $inputs: &HijackInputs,
                $exports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                let $self_ = *self;
                $discover
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }
        }
    };
    (
        $adapter:ty,
        |$self_:ident, $inputs:ident, $exports:ident| $discover:expr,
        detect_with_inputs: |$dself:ident, $dinputs:ident| $detect:expr
    ) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn detect_with_inputs(&self, $dinputs: &HijackInputs) -> Option<DetectionResult> {
                let $dself = *self;
                $detect
            }

            fn discover_resolved(
                &self,
                $inputs: &HijackInputs,
                $exports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                let $self_ = *self;
                $discover
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }
        }
    };
}

macro_rules! pc_hook_catalog_engine {
    ($adapter:ty, |$self_:ident, $inputs:ident, $exports:ident, $discovered:ident| $requests:expr) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn discover_resolved(
                &self,
                inputs: &HijackInputs,
                _exports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                (*self).discover(&inputs.scan)
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }

            fn pc_hook_requests(
                &self,
                $inputs: &HijackInputs,
                $exports: &ResolvedExports,
                $discovered: &DiscoveryResult<HookCandidate>,
            ) -> Vec<PcHookGroupRequest> {
                let $self_ = *self;
                $requests
            }
        }
    };
    (
        $adapter:ty,
        discover: |$dself:ident, $dinputs:ident, $dexports:ident| $discover:expr,
        pc_hook_requests: |$self_:ident, $inputs:ident, $exports:ident, $discovered:ident| $requests:expr
    ) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn discover_resolved(
                &self,
                $dinputs: &HijackInputs,
                $dexports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                let $dself = *self;
                $discover
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }

            fn pc_hook_requests(
                &self,
                $inputs: &HijackInputs,
                $exports: &ResolvedExports,
                $discovered: &DiscoveryResult<HookCandidate>,
            ) -> Vec<PcHookGroupRequest> {
                let $self_ = *self;
                $requests
            }
        }
    };
    ($adapter:ty, |$self_:ident, $inputs:ident, $exports:ident, $discovered:ident| $requests:expr, live_trigger_requests: |$lself:ident, $linputs:ident, $lexports:ident, $ldiscovered:ident| $triggers:expr) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn discover_resolved(
                &self,
                inputs: &HijackInputs,
                _exports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                (*self).discover(&inputs.scan)
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }

            fn pc_hook_requests(
                &self,
                $inputs: &HijackInputs,
                $exports: &ResolvedExports,
                $discovered: &DiscoveryResult<HookCandidate>,
            ) -> Vec<PcHookGroupRequest> {
                let $self_ = *self;
                $requests
            }

            fn live_trigger_requests(
                &self,
                $linputs: &HijackInputs,
                $lexports: &ResolvedExports,
                $ldiscovered: &DiscoveryResult<HookCandidate>,
            ) -> Vec<LiveTriggerRequest> {
                let $lself = *self;
                $triggers
            }
        }
    };
    (
        $adapter:ty,
        discover: |$dself:ident, $dinputs:ident, $dexports:ident| $discover:expr,
        pc_hook_requests: |$self_:ident, $inputs:ident, $exports:ident, $discovered:ident| $requests:expr,
        live_trigger_requests: |$lself:ident, $linputs:ident, $lexports:ident, $ldiscovered:ident| $triggers:expr
    ) => {
        impl CatalogEngine for $adapter {
            fn name(&self) -> &'static str {
                (*self).name()
            }

            fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
                (*self).detect(input)
            }

            fn discover_resolved(
                &self,
                $dinputs: &HijackInputs,
                $dexports: &ResolvedExports,
            ) -> DiscoveryResult<HookCandidate> {
                let $dself = *self;
                $discover
            }

            fn is_engine_certain(&self) -> bool {
                (*self).is_engine_certain()
            }

            fn pc_hook_requests(
                &self,
                $inputs: &HijackInputs,
                $exports: &ResolvedExports,
                $discovered: &DiscoveryResult<HookCandidate>,
            ) -> Vec<PcHookGroupRequest> {
                let $self_ = *self;
                $requests
            }

            fn live_trigger_requests(
                &self,
                $linputs: &HijackInputs,
                $lexports: &ResolvedExports,
                $ldiscovered: &DiscoveryResult<HookCandidate>,
            ) -> Vec<LiveTriggerRequest> {
                let $lself = *self;
                $triggers
            }
        }
    };
}

export_catalog_engine!(super::fivepb::FivePbAdapter, |self_, inputs, exports| self_
    .discover_full(&inputs.scan, exports));

export_catalog_engine!(super::cmvs::CmvsAdapter, |self_, inputs, exports| {
    let glyph = exports.address(super::cmvs::GLYPH_MODULE, super::cmvs::GLYPH_SYMBOL);
    self_.discover_full(&inputs.scan, glyph)
});

export_catalog_engine!(super::h_do_c::HDoCAdapter, |self_, inputs, exports| {
    let glyph = exports.address(super::h_do_c::GLYPH_MODULE, super::h_do_c::GLYPH_SYMBOL);
    self_.discover_with_export(&inputs.scan, glyph)
});

export_catalog_engine!(super::mblmed::MblmedAdapter, |self_, inputs, exports| {
    use super::check::FileEvidence;
    use super::mblmed::{MBL_GLOB, MED_GLOB};
    let has_mbl = FileEvidence::parse(MBL_GLOB).matches_any(&inputs.detection);
    let has_med = FileEvidence::parse(MED_GLOB).matches_any(&inputs.detection);
    self_.discover_full(
        &inputs.scan,
        has_mbl,
        has_med,
        exports.address(super::mblmed::GDI_MODULE, super::mblmed::EXTTEXTOUT_SYMBOL),
        exports.address(super::mblmed::GDI_MODULE, super::mblmed::GLYPH_SYMBOL),
    )
});

export_catalog_engine!(
    super::fivepb_x86::FivePb32Adapter,
    |self_, inputs, exports| {
        let ext_text = exports.address(
            super::fivepb_x86::GDI_MODULE,
            super::fivepb_x86::EXTTEXT_SYMBOL,
        );
        self_.discover_full(&inputs.scan, ext_text)
    }
);

export_catalog_engine!(
    super::monochrome::MonochromeAdapter,
    |self_, inputs, exports| {
        let ext_text = exports.address(
            super::monochrome::GDI_MODULE,
            super::monochrome::EXTTEXT_SYMBOL,
        );
        self_.discover_with_export(&inputs.scan, ext_text)
    }
);

fn is_eushully_primary_candidate(candidate: &HookCandidate) -> bool {
    matches!(
        candidate.config.name,
        "ARCGameEngine" | "ARCGameEngine_other" | "TENMEI"
    )
}

impl CatalogEngine for super::eushully::EushullyAdapter {
    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        let self_ = *self;
        self_.discover_full(
            &inputs.scan,
            exports.address(
                super::eushully::GDI_MODULE,
                super::eushully::EXTTEXT_A_SYMBOL,
            ),
            exports.address(super::eushully::GDI_MODULE, super::eushully::GLYPH_SYMBOL),
            exports.address(
                super::eushully::KERNEL_MODULE,
                super::eushully::STRINGTYPE_SYMBOL,
            ),
            exports.address(
                super::eushully::GDI_MODULE,
                super::eushully::EXTTEXT_W_SYMBOL,
            ),
        )
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }

    fn pc_hook_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<PcHookGroupRequest> {
        let primary_found = match discovered {
            DiscoveryResult::Found(candidates) => {
                candidates.iter().any(is_eushully_primary_candidate)
            }
            DiscoveryResult::NoMatch => false,
            DiscoveryResult::Unsupported { .. } => return Vec::new(),
        };
        if primary_found {
            Vec::new()
        } else {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "GetTextExtentPoint32A",
            )]
        }
    }
}

fn is_elf_ai5win_candidate(candidate: &HookCandidate) -> bool {
    candidate.config == HookConfig::elf_special2()
        || candidate.config == HookConfig::elf2()
        || candidate.config == HookConfig::elf_h1()
        || candidate.config == HookConfig::elf_h2()
        || candidate.config == HookConfig::elf_el()
        || candidate.config == HookConfig::elf_deja()
        || candidate.config == HookConfig::elf_koihime()
}

pc_hook_catalog_engine!(
    super::elf::ElfAdapter,
    discover: |self_, inputs, _exports| {
        let type_chain = match super::elf::elf_type(&inputs.detection) {
            1 => self_.discover(&inputs.scan),
            2 => super::elf::avking(&inputs.scan),
            _ => DiscoveryResult::NoMatch,
        };
        if super::elf::is_ai5win(&inputs.detection) {
            let ai5win_chain = super::elf::elf2_attach_functions(&inputs.scan);
            super::config::run_all_strategies(vec![
                Box::new(move || type_chain) as Box<dyn FnOnce() -> DiscoveryResult<HookCandidate>>,
                Box::new(move || ai5win_chain) as Box<dyn FnOnce() -> DiscoveryResult<HookCandidate>>,
            ])
        } else {
            type_chain
        }
    },
    pc_hook_requests: |_self_, inputs, _exports, discovered| {
        if !super::elf::is_ai5win(&inputs.detection) {
            return Vec::new();
        }
        let chain_found = match discovered {
            DiscoveryResult::Found(candidates) => candidates.iter().any(is_elf_ai5win_candidate),
            DiscoveryResult::NoMatch => false,
            DiscoveryResult::Unsupported { .. } => return Vec::new(),
        };
        if chain_found {
            Vec::new()
        } else {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "TextOutA",
            )]
        }
    }
);

export_catalog_engine!(super::hxp::HxpAdapter, |self_, inputs, exports| {
    let textout = exports.address(super::hxp::TEXTOUT_MODULE, super::hxp::TEXTOUT_SYMBOL);
    self_.discover_full(&inputs.scan, textout)
});

export_catalog_engine!(super::majiro::MajiroAdapter, |self_, inputs, exports| {
    let textout = exports.address(super::majiro::TEXTOUT_MODULE, super::majiro::TEXTOUT_SYMBOL);
    self_.discover_full(&inputs.scan, textout)
});

fn is_cotopha_hook1_candidate(candidate: &HookCandidate) -> bool {
    candidate.config.name == "Cotopha"
}

impl CatalogEngine for super::cotopha::CotophaAdapter {
    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        use super::cotopha::{
            ESL_HEAP_FREE_SYMBOL, ESL_HEAP_GET_LENGTH_SYMBOL, MAIN_MODULE, TEXTMETRICS_MODULE,
            TEXTMETRICS_SYMBOL, arm_cotopha_hook1_trigger,
        };
        let self_ = *self;
        let textmetrics = exports.address(TEXTMETRICS_MODULE, TEXTMETRICS_SYMBOL);
        let esl_heap_free = exports.address(MAIN_MODULE, ESL_HEAP_FREE_SYMBOL);
        let esl_heap_get_length = exports.address(MAIN_MODULE, ESL_HEAP_GET_LENGTH_SYMBOL);
        let result = self_.discover_full(
            &inputs.scan,
            textmetrics,
            esl_heap_free,
            esl_heap_get_length,
        );
        if let Some(hook1) = result
            .candidates()
            .iter()
            .find(|candidate| is_cotopha_hook1_candidate(candidate))
        {
            arm_cotopha_hook1_trigger(hook1.address);
        }
        result
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }

    fn pc_hook_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<PcHookGroupRequest> {
        let primary_found = match discovered {
            DiscoveryResult::Found(candidates) => candidates
                .iter()
                .any(|candidate| !is_cotopha_hook1_candidate(candidate)),
            DiscoveryResult::NoMatch => false,
            DiscoveryResult::Unsupported { .. } => return Vec::new(),
        };
        if primary_found {
            Vec::new()
        } else {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "GetGlyphOutlineW",
            )]
        }
    }
}

pc_hook_catalog_engine!(
    super::anim::AnimAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineA",
        )]
    }
);

pc_hook_catalog_engine!(
    super::atelier::AtelierAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::Other,
        )]
    }
);

pc_hook_catalog_engine!(
    super::caramelbox2::CaramelBox2Adapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        super::caramelbox2::caramel_box2_trigger_requests()
    }
);

pc_hook_catalog_engine!(
    super::codex::CodeXAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineA",
        )]
    }
);

pc_hook_catalog_engine!(
    super::triangle::TriangleAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::triangle::triangle_trigger_request()]
    }
);

fn is_gsx1_candidate(candidate: &HookCandidate) -> bool {
    candidate.config == HookConfig::gsx_char()
}

pc_hook_catalog_engine!(
    super::gsx::GsxAdapter,
    discover: |self_, inputs, exports| {
        let gcharwidth = exports.address(super::gsx::GCHARWIDTH_MODULE, super::gsx::GCHARWIDTH_SYMBOL);
        self_.discover_full(&inputs.scan, gcharwidth, None)
    },
    pc_hook_requests: |_self_, _inputs, _exports, discovered| {
        let gsx1_found = match discovered {
            DiscoveryResult::Found(candidates) => candidates.iter().any(is_gsx1_candidate),
            DiscoveryResult::NoMatch => false,
            DiscoveryResult::Unsupported { .. } => return Vec::new(),
        };
        if gsx1_found {
            Vec::new()
        } else {
            vec![
                PcHookGroupRequest::function(
                    crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                    "GetTextExtentPoint32A",
                ),
                PcHookGroupRequest::function(
                    crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                    "TextOutA",
                ),
            ]
        }
    }
);

pc_hook_catalog_engine!(
    super::irongamesystem::IrongamesystemAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::irongamesystem::irongamesystem_trigger_request()]
    }
);

pc_hook_catalog_engine!(
    super::mink::Mink3Adapter,
    |_self_, _inputs, _exports, discovered| match discovered {
        DiscoveryResult::Found(_) => vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "TextOutA",
        )],
        DiscoveryResult::NoMatch | DiscoveryResult::Unsupported { .. } => Vec::new(),
    }
);

pc_hook_catalog_engine!(
    super::nnnconfig::NnnConfigAdapter,
    |_self_, _inputs, _exports, discovered| match discovered {
        DiscoveryResult::Found(_) => vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "TextOutA",
        )],
        DiscoveryResult::NoMatch | DiscoveryResult::Unsupported { .. } => Vec::new(),
    }
);

pc_hook_catalog_engine!(
    super::reallive::RealliveAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineA",
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::reallive::reallive_dynamic_hook_trigger_request()]
    }
);
pc_hook_catalog_engine!(
    super::reallive::RealliveOldAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineA",
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::reallive::reallive_dynamic_hook_trigger_request()]
    }
);
pc_hook_catalog_engine!(
    super::reallive::RealliveXAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineA",
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::reallive::reallive_dynamic_hook_trigger_request()]
    }
);

fn is_bgi4_candidate(candidate: &HookCandidate) -> bool {
    candidate.config.name == "BGI4" || candidate.config == HookConfig::bgi4_2()
}

fn is_bgi_embed_candidate(candidate: &HookCandidate) -> bool {
    candidate.config.name == "EmbedBGI"
}

pc_hook_catalog_engine!(
    super::bgi_x86::Bgi32Adapter,
    discover: |self_, inputs, exports| {
        let glyph = exports.address(super::bgi_x86::GLYPH_MODULE, super::bgi_x86::GLYPH_SYMBOL);
        self_.discover_with_glyph_slot(&inputs.scan, glyph)
    },
    pc_hook_requests: |_self_, _inputs, _exports, discovered| {
        let early_success = match discovered {
            DiscoveryResult::Found(candidates) => candidates
                .iter()
                .any(|c| is_bgi4_candidate(c) || is_bgi_embed_candidate(c)),
            DiscoveryResult::NoMatch => false,
            DiscoveryResult::Unsupported { .. } => return Vec::new(),
        };
        if early_success {
            Vec::new()
        } else {
            vec![PcHookGroupRequest::group(
                crate::pchooks::PcHookGroup::Other,
            )]
        }
    }
);

fn is_candy_local_willowsoft_candidate(candidate: &HookCandidate) -> bool {
    candidate.config.name == "WillowSoft"
}

pc_hook_catalog_engine!(
    super::candy::CandyAdapter,
    |_self_, _inputs, _exports, discovered| match discovered {
        DiscoveryResult::Found(candidates)
            if candidates.iter().any(is_candy_local_willowsoft_candidate) =>
        {
            Vec::new()
        }
        DiscoveryResult::Found(_) | DiscoveryResult::NoMatch => vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::Other,
        )],
        DiscoveryResult::Unsupported { .. } => Vec::new(),
    }
);

fn is_xuse1_candidate(candidate: &HookCandidate) -> bool {
    candidate.config == HookConfig::xuse1()
}

fn is_xuse2_candidate(candidate: &HookCandidate) -> bool {
    candidate.config.name == "XUSE2"
}

pc_hook_catalog_engine!(
    super::xuse::XuseAdapter,
    discover: |self_, inputs, exports| {
        let is_dbcs_lead_ex = exports.address(
            super::xuse::IS_DBCS_LEAD_BYTE_EX_MODULE,
            super::xuse::IS_DBCS_LEAD_BYTE_EX_SYMBOL,
        );
        self_.discover_with_export(&inputs.scan, is_dbcs_lead_ex)
    },
    pc_hook_requests: |_self_, _inputs, _exports, discovered| {
        let reached_insert_xuse_hook2 = match discovered {
            DiscoveryResult::Found(candidates) => {
                !candidates.iter().any(is_xuse1_candidate)
                    && candidates.iter().any(is_xuse2_candidate)
            }
            DiscoveryResult::NoMatch => true,
            DiscoveryResult::Unsupported { .. } => return Vec::new(),
        };
        if reached_insert_xuse_hook2 {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "GetCharABCWidthsA",
            )]
        } else {
            Vec::new()
        }
    }
);

export_catalog_engine!(
    super::yuka_system2::YukaSystem2Adapter,
    super::xuse::IS_DBCS_LEAD_BYTE_EX_MODULE,
    super::xuse::IS_DBCS_LEAD_BYTE_EX_SYMBOL
);

fn debonosu_matches_izumo4(inputs: &HijackInputs) -> bool {
    inputs.detection.files().iter().any(|path| {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path.as_str());
        let lower = name.to_ascii_lowercase();
        lower.contains("izumo4") && lower.ends_with(".exe")
    })
}

pc_hook_catalog_engine!(
    super::debonosu::DebonosuAdapter,
    discover: |self_, inputs, _exports| {
        if debonosu_matches_izumo4(inputs) {
            DiscoveryResult::NoMatch
        } else {
            self_.discover(&inputs.scan)
        }
    },
    pc_hook_requests: |_self_, inputs, _exports, _discovered| {
        if debonosu_matches_izumo4(inputs) {
            vec![PcHookGroupRequest::group(
                crate::pchooks::PcHookGroup::Other,
            )]
        } else {
            Vec::new()
        }
    }
);

fn ryokucha_scenario_player_files(inputs: &HijackInputs) -> bool {
    use super::check::{CheckBy, check};
    check(&CheckBy::FileAll(&["*.iar", "*.sec5"]), &inputs.detection)
}

fn ryokucha_pc_hook_requests(inputs: &HijackInputs) -> Vec<PcHookGroupRequest> {
    let mut requests = vec![PcHookGroupRequest::group(
        crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
    )];
    if ryokucha_scenario_player_files(inputs) {
        requests.push(PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::Other,
        ));
    }
    requests
}

pc_hook_catalog_engine!(
    super::ryokucha::RyokuchaAdapter,
    |_self_, inputs, _exports, _discovered| ryokucha_pc_hook_requests(inputs),
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::ryokucha::ryokucha_dynamic_trigger_request()]
    }
);

pc_hook_catalog_engine!(
    super::ryokucha::RyokuchaOldAdapter,
    |_self_, inputs, _exports, _discovered| ryokucha_pc_hook_requests(inputs),
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::ryokucha::ryokucha_dynamic_trigger_request()]
    }
);

pc_hook_catalog_engine!(
    super::ryokucha::ScenarioPlayerLastAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::Other,
        )]
    }
);

impl CatalogEngine for super::sceplay::SceplayAdapter {
    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        (*self).detect(input)
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        _exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        (*self).discover(&inputs.scan)
    }

    fn is_engine_certain(&self) -> bool {
        (*self).is_engine_certain()
    }

    fn pc_hook_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        _discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<PcHookGroupRequest> {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
        )]
    }

    fn live_trigger_requests(
        &self,
        _inputs: &HijackInputs,
        _exports: &ResolvedExports,
        _discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<LiveTriggerRequest> {
        vec![super::sceplay::sceplay_trigger_request()]
    }
}

export_catalog_engine!(
    super::catsystem::CatSystemAdapter,
    |self_, inputs, exports| {
        use super::catsystem::CS2CONF;
        use super::check::FileEvidence;
        let textmetrics = exports.address(
            super::catsystem::TEXTMETRICS_MODULE,
            super::catsystem::TEXTMETRICS_SYMBOL,
        );
        let cs2conf = FileEvidence::parse(CS2CONF).matches_any(&inputs.detection);
        self_.discover_full(&inputs.scan, textmetrics, cs2conf)
    }
);

export_catalog_engine!(super::bootup::BootupAdapter, |self_, inputs, exports| {
    self_.discover_full(
        &inputs.scan,
        exports.address(
            super::bootup::TEXTOUT_MODULE,
            super::bootup::TEXTOUTW_SYMBOL,
        ),
        exports.address(
            super::bootup::TEXTOUT_MODULE,
            super::bootup::TEXTOUTA_SYMBOL,
        ),
        exports.address(
            super::bootup::GCHARABCWIDTHSW_MODULE,
            super::bootup::GCHARABCWIDTHSW_SYMBOL,
        ),
        exports.address(
            super::bootup::LSTRLENW_MODULE,
            super::bootup::LSTRLENW_SYMBOL,
        ),
    )
});

export_catalog_engine!(super::purple::PurpleAdapter, |self_, inputs, exports| self_
    .discover_full(&inputs.scan, exports));

export_catalog_engine!(super::purple::Purple2Adapter, |self_, inputs, exports| {
    self_.discover_full(&inputs.scan, exports)
});

pub trait HijackAttach: Send + Sync {
    fn log(&self, message: &str);
    fn attach(&self, candidate: &HookCandidate) -> HookResult<HookId>;

    fn arm_pc_hook_group(&self, _request: PcHookGroupRequest) -> usize {
        0
    }

    fn arm_live_trigger(&self, _request: LiveTriggerRequest) -> bool {
        false
    }
}

impl HookConfig {
    pub(crate) const fn v8_string_accessor(name: &'static str) -> Self {
        Self::v8_string_accessor_for(Architecture::X64, name)
    }

    pub(crate) const fn v8_string_accessor_for(
        architecture: Architecture,
        name: &'static str,
    ) -> Self {
        let source = match architecture {
            Architecture::X64 => ExtractionSource::Register(Register::Rcx),
            Architecture::X86 => ExtractionSource::Register(Register::Ecx),
        };
        Self {
            architecture,
            name,
            hook_type: HookType::USING_STRING.union(HookType::CODEC_UTF8),
            extraction: ExtractionSpec::new(source, SourceEncoding::Utf8, Indirection::Direct),
            split: None,
            filter: Some(v8_string_filter),
            text_fun: Some(super::v8::v8_string_text_fun),
            line_separator: &[],
        }
    }

    pub(crate) const fn v8_isolate_getter(architecture: Architecture) -> Self {
        let source = match architecture {
            Architecture::X64 => ExtractionSource::Register(Register::Rdx),
            Architecture::X86 => ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
        };
        Self {
            architecture,
            name: "isolategetter",
            hook_type: HookType::USING_CHAR,
            extraction: ExtractionSpec {
                source,
                encoding: SourceEncoding::Utf8,
                read: crate::text::TextReadOptions::null_terminated(1),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(super::v8::v8_isolate_getter_text_fun),
            line_separator: &[],
        }
    }

    pub(crate) const fn v8_clipboard(architecture: Architecture) -> Self {
        let source = match architecture {
            Architecture::X64 => ExtractionSource::Register(Register::Rdx),
            Architecture::X86 => ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
        };
        Self {
            architecture,
            name: "nwjs/electron rpgmakermv/tyranoscript",
            hook_type: HookType::USING_STRING
                .union(HookType::NO_CONTEXT)
                .union(HookType::CODEC_UTF16)
                .union(HookType::FULL_STRING)
                .union(HookType::EMBED_ABLE),
            extraction: ExtractionSpec {
                source,
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(1),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(super::v8::v8_clipboard_text_fun),
            line_separator: &[],
        }
    }

    pub(crate) const fn v8_content_bypass(architecture: Architecture) -> Self {
        let source = match architecture {
            Architecture::X64 => ExtractionSource::Register(Register::Rcx),
            Architecture::X86 => ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))),
        };
        Self {
            architecture,
            name: "nwjs/electron rpgmakermv/tyranoscript",
            hook_type: HookType::USING_STRING
                .union(HookType::NO_CONTEXT)
                .union(HookType::CODEC_UTF16)
                .union(HookType::FULL_STRING)
                .union(HookType::EMBED_ABLE),
            extraction: ExtractionSpec {
                source,
                encoding: SourceEncoding::Utf16,
                read: crate::text::TextReadOptions::null_terminated(1),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: Some(super::v8::v8_content_bypass_text_fun),
            line_separator: &[],
        }
    }
}

pub fn v8_string_filter(buffer: &mut FilterBuffer, _hp: &HookParam) {
    if super::v8::string_filter_should_drop(buffer.as_bytes()) {
        buffer.clear();
        return;
    }
    let stripped = super::v8::strip_span_markup(buffer.as_bytes());
    buffer.assign_vec(stripped);
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct V8CatalogAdapter;

impl V8CatalogAdapter {
    pub const fn name(self) -> &'static str {
        "V8"
    }

    fn probe(
        self,
        inputs: &HijackInputs,
        exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        if inputs.detection.architecture() != Architecture::X64 {
            return DiscoveryResult::Unsupported {
                required: Architecture::X64,
                actual: inputs.detection.architecture(),
            };
        }

        let strings = super::v8::X64_STRING_NAMES;
        for module in super::v8::V8_MODULE_CANDIDATES {
            if exports.address(module, strings.length).is_none() {
                continue;
            }

            if exports.address(module, strings.write_utf8).is_none()
                || exports.address(module, strings.utf8_length).is_none()
            {
                continue;
            }
            let mut candidates = Vec::new();
            for (name, symbol) in [
                ("v8::String::Length", strings.length),
                ("v8::String::Write", strings.write),
                ("v8::String::Write::isolate", strings.write_isolate),
            ] {
                if let Some(address) = exports.address(module, symbol) {
                    candidates.push(HookCandidate {
                        address,
                        config: HookConfig::v8_string_accessor(name),
                    });
                }
            }
            if !candidates.is_empty() {
                return DiscoveryResult::Found(candidates);
            }
        }
        DiscoveryResult::NoMatch
    }
}

impl CatalogEngine for V8CatalogAdapter {
    fn name(&self) -> &'static str {
        (*self).name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        if input.architecture() != Architecture::X64 {
            return DetectionResult::Unsupported {
                required: Architecture::X64,
                actual: input.architecture(),
            };
        }
        DetectionResult::NoMatch
    }

    fn detect_with_inputs(&self, inputs: &HijackInputs) -> Option<DetectionResult> {
        let exports = inputs.resolve_exports(required_exports());
        Some(self.detect_resolved(inputs, &exports))
    }

    fn detect_resolved(&self, inputs: &HijackInputs, exports: &ResolvedExports) -> DetectionResult {
        match (*self).probe(inputs, exports) {
            DiscoveryResult::Found(_) => DetectionResult::Match,
            DiscoveryResult::NoMatch => DetectionResult::NoMatch,
            DiscoveryResult::Unsupported { required, actual } => {
                DetectionResult::Unsupported { required, actual }
            }
        }
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        (*self).probe(inputs, exports)
    }

    fn is_engine_certain(&self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ShinarioCatalogAdapter;

impl CatalogEngine for ShinarioCatalogAdapter {
    fn name(&self) -> &'static str {
        super::shinario::ShinarioAdapter.name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        super::shinario::ShinarioAdapter.detect(input)
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        let ext_text =
            exports.address(super::shinario::GDI_MODULE, super::shinario::EXTTEXT_SYMBOL);
        let glyph = exports.address(super::shinario::GDI_MODULE, super::shinario::GLYPH_SYMBOL);
        let version = super::shinario::runtime_version(inputs.scan.process_name());
        let result = super::shinario::ShinarioAdapter.discover_with_exports_and_version(
            &inputs.scan,
            ext_text,
            glyph,
            version,
        );
        if !result.candidates().is_empty() {
            super::shinario::arm_runtime_triggers(ext_text, glyph, version);
        }
        result
    }

    fn is_engine_certain(&self) -> bool {
        super::shinario::ShinarioAdapter.is_engine_certain()
    }

    fn pc_hook_requests(
        &self,
        inputs: &HijackInputs,
        _exports: &ResolvedExports,
        _discovered: &DiscoveryResult<HookCandidate>,
    ) -> Vec<PcHookGroupRequest> {
        let version = super::shinario::runtime_version(inputs.scan.process_name());
        if super::shinario::wants_legacy_gdi_pc_hook(version) {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "GetTextExtentPoint32A",
            )]
        } else if super::shinario::wants_trigger_pc_hooks(version) {
            vec![
                PcHookGroupRequest::function(
                    crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                    "GetGlyphOutlineA",
                ),
                PcHookGroupRequest::function(
                    crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                    "GetTextExtentPoint32A",
                ),
            ]
        } else {
            Vec::new()
        }
    }
}

struct WillPlus32CatalogAdapter;

impl CatalogEngine for WillPlus32CatalogAdapter {
    fn name(&self) -> &'static str {
        super::willplus_x86::WillPlus32Adapter.name()
    }

    fn detect(&self, input: &dyn DetectionInput) -> DetectionResult {
        super::willplus_x86::WillPlus32Adapter.detect(input)
    }

    fn discover_resolved(
        &self,
        inputs: &HijackInputs,
        exports: &ResolvedExports,
    ) -> DiscoveryResult<HookCandidate> {
        super::willplus_x86::WillPlus32Adapter.discover_full(
            &inputs.scan,
            exports.address(
                super::willplus_x86::GLYPH_MODULE,
                super::willplus_x86::GLYPH_A_SYMBOL,
            ),
        )
    }

    fn is_engine_certain(&self) -> bool {
        true
    }
}

fn catalog_x64() -> Vec<Box<dyn CatalogEngine>> {
    use super::ages7::Ages7Adapter;
    use super::artemis::ArtemisAdapter;
    use super::bgi::BgiAdapter;
    use super::capcom::CapcomAdapter;
    use super::chunsoft::ChunsoftAdapter;
    use super::cmvs::CmvsAdapter;
    use super::fivepb::FivePbAdapter;
    use super::gamemaker::GameMakerAdapter;
    use super::godot::GodotAdapter;
    use super::kincaid::KincaidAdapter;
    use super::kirikiri::KirikiriAdapter;
    use super::lightvn::LightVnAdapter;
    use super::livecaptions::LivecaptionsAdapter;
    use super::lucasystem::LucasystemAdapter;
    use super::mkxpz::MkxpzAdapter;
    use super::sakanagl::SakanaglAdapter;
    use super::smash::SmashAdapter;
    use super::suika2::Suika2Adapter;
    use super::thlabyrinth3::ThLabyrinth3Adapter;
    use super::typemoon::TypemoonAdapter;
    use super::unrealengine::UnrealEngineAdapter;
    use super::willplus::WillPlusAdapter;
    use super::yox::YoxAdapter;
    vec![
        Box::new(GodotAdapter::new()),
        Box::new(V8CatalogAdapter),
        Box::new(LivecaptionsAdapter::new()),
        Box::new(Suika2Adapter::new()),
        Box::new(LucasystemAdapter::new()),
        Box::new(LightVnAdapter),
        Box::new(ArtemisAdapter::new()),
        Box::new(KirikiriAdapter::new()),
        Box::new(YoxAdapter::new()),
        Box::new(CmvsAdapter::new()),
        Box::new(Ages7Adapter::new()),
        Box::new(FivePbAdapter::new()),
        Box::new(TypemoonAdapter::new()),
        Box::new(SmashAdapter),
        Box::new(UnrealEngineAdapter::new()),
        Box::new(KincaidAdapter::new()),
        Box::new(MkxpzAdapter::new()),
        Box::new(BgiAdapter::new()),
        Box::new(GameMakerAdapter::new()),
        Box::new(ChunsoftAdapter::new()),
        Box::new(SakanaglAdapter::new()),
        Box::new(WillPlusAdapter::new()),
        Box::new(ThLabyrinth3Adapter::new()),
        Box::new(CapcomAdapter::new()),
    ]
}

export_catalog_engine!(super::tarte::TarteAdapter, |self_, inputs, exports| {
    let glyph = exports.address(super::cmvs::GLYPH_MODULE, super::cmvs::GLYPH_SYMBOL);
    self_.discover_with_iat(&inputs.scan, glyph)
});

export_catalog_engine!(super::atelier::Atelier2Adapter, |self_, inputs, exports| {
    self_.discover_with_iat(&inputs.scan, exports)
});

export_catalog_engine!(
    super::xbangbang::XbangbangAdapter,
    super::xbangbang::TEXT_EXTENT_MODULE,
    super::xbangbang::TEXT_EXTENT_SYMBOL
);
export_catalog_engine!(
    super::tomato::TomatoAdapter,
    super::tomato::TEXTOUT_MODULE,
    super::tomato::TEXTOUT_SYMBOL
);
export_catalog_engine!(
    super::aos::AosAdapter,
    super::aos::TEXTOUT_MODULE,
    super::aos::TEXTOUT_SYMBOL
);
export_catalog_engine!(
    super::mirage::MirageAdapter,
    super::mirage::TEXTOUT_MODULE,
    super::mirage::TEXTOUT_SYMBOL
);
export_catalog_engine!(
    super::tamaokasoft::TamaokaSoftAdapter,
    super::tamaokasoft::TEXT_OUT_MODULE,
    super::tamaokasoft::TEXT_OUT_SYMBOL
);
export_catalog_engine!(
    super::silkyssakura::SilkyssakuraAdapter,
    super::silkyssakura::GLYPH_W_MODULE,
    super::silkyssakura::GLYPH_W_SYMBOL
);
fn is_tinkerbell2_candidate(candidate: &HookCandidate) -> bool {
    candidate.config.name == "TinkerBell2"
}

pc_hook_catalog_engine!(
    super::tinkerbell::TinkerBellAdapter,
    |_self_, _inputs, _exports, discovered| match discovered {
        DiscoveryResult::Found(candidates) if candidates.iter().any(is_tinkerbell2_candidate) => {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::Other,
                "GetStringTypeExW",
            )]
        }
        DiscoveryResult::Found(_) | DiscoveryResult::NoMatch => Vec::new(),
        DiscoveryResult::Unsupported { .. } => Vec::new(),
    }
);

export_catalog_engine!(
    super::tinkerbell::TinkerBellOldAdapter,
    super::tinkerbell::EXT_TEXT_OUT_MODULE,
    super::tinkerbell::EXT_TEXT_OUT_SYMBOL
);
export_catalog_engine!(
    super::a98sys::A98SysAdapter,
    super::a98sys::EXT_TEXT_OUT_MODULE,
    super::a98sys::EXT_TEXT_OUT_SYMBOL
);
export_catalog_engine!(
    super::rre::RreAdapter,
    super::rre::IS_DBCS_LEAD_MODULE,
    super::rre::IS_DBCS_LEAD_SYMBOL
);
export_catalog_engine!(
    super::sakuradog::SakuradogAdapter,
    super::sakuradog::GLYPH_MODULE,
    super::sakuradog::GLYPH_SYMBOL
);
export_catalog_engine!(
    super::stronger::StrongerAdapter,
    super::stronger::GLYPH_MODULE,
    super::stronger::GLYPH_SYMBOL
);
pc_hook_catalog_engine!(
    super::valkyria::ValkyriaAdapter,
    discover: |self_, inputs, exports| {
        let text_extent = exports.address(
            super::valkyria::TEXT_EXTENT_MODULE,
            super::valkyria::TEXT_EXTENT_SYMBOL,
        );
        self_.discover_with_export(&inputs.scan, text_extent)
    },
    pc_hook_requests: |_self_, _inputs, _exports, discovered| match discovered {
        DiscoveryResult::Found(_) => vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "GetTextExtentPoint32W",
        )],
        DiscoveryResult::NoMatch | DiscoveryResult::Unsupported { .. } => Vec::new(),
    }
);

export_catalog_engine!(
    super::nexas::NeXASAdapter,
    super::nexas::GLYPH_A_MODULE,
    super::nexas::GLYPH_A_SYMBOL
);

export_catalog_engine!(
    super::merrouge::MerRougeAdapter,
    super::merrouge::TEXTOUT_MODULE,
    super::merrouge::TEXTOUT_SYMBOL
);

pc_hook_catalog_engine!(
    super::lunasoft::LunaSoftAdapter,
    discover: |self_, inputs, exports| {
        if super::lunasoft::is_princess_soft(&inputs.detection) {
            DiscoveryResult::NoMatch
        } else {
            let addr = exports.address(
                super::lunasoft::WSPRINTF_MODULE,
                super::lunasoft::WSPRINTF_SYMBOL,
            );
            self_.discover_with_export(&inputs.scan, addr)
        }
    },
    pc_hook_requests: |_self_, inputs, _exports, _discovered| {
        if super::lunasoft::is_princess_soft(&inputs.detection) {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "GetGlyphOutlineA",
            )]
        } else {
            Vec::new()
        }
    }
);

pc_hook_catalog_engine!(
    super::eme::EmeAdapter,
    discover: |self_, inputs, exports| {
        let egoto = self_.egoto(&inputs.scan);
        if !egoto.candidates().is_empty() {
            egoto
        } else {
            let is_dbcs = exports.address(super::eme::DBCS_MODULE, super::eme::DBCS_SYMBOL);
            self_.discover_with_export(&inputs.scan, is_dbcs)
        }
    },
    pc_hook_requests: |_self_, _inputs, _exports, discovered| {
        if super::eme::egoto_present(discovered) {
            Vec::new()
        } else {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "GetGlyphOutlineA",
            )]
        }
    },
    live_trigger_requests: |_self_, _inputs, _exports, discovered| {
        if super::eme::egoto_present(discovered) {
            Vec::new()
        } else {
            vec![super::eme::takeout_trigger_request()]
        }
    }
);

export_catalog_engine!(
    super::rpgmxp::RpgmXpAdapter,
    super::rpgmxp::GLYPH_W_MODULE,
    super::rpgmxp::GLYPH_W_SYMBOL
);

export_catalog_engine!(
    super::rpgmaker_rgss3::RpgMakerRgss3Adapter,
    super::rpgmaker_rgss3::GLYPH_W_MODULE,
    super::rpgmaker_rgss3::GLYPH_W_SYMBOL
);

export_catalog_engine!(
    super::eagls::EaglsAdapter,
    super::eagls::GLYPH_A_MODULE,
    super::eagls::GLYPH_A_SYMBOL
);

export_catalog_engine!(
    super::speed::SpeedAdapter,
    super::speed::DRAWTEXTA_MODULE,
    super::speed::DRAWTEXTA_SYMBOL
);

export_catalog_engine!(
    super::aniseed::AniSeedAdapter,
    super::aniseed::TEXTOUT_MODULE,
    super::aniseed::TEXTOUT_SYMBOL
);

export_catalog_engine!(
    super::elf_fun_club::ElfFunClubFinalAdapter,
    |self_, inputs, exports| {
        let addr = exports.address(
            super::elf_fun_club::TEXTOUT_MODULE,
            super::elf_fun_club::TEXTOUT_SYMBOL,
        );
        self_.discover_with_export(&inputs.scan, addr)
    },
    detect_with_inputs: |self_, inputs| Some(self_.detect_with_scan(&inputs.scan))
);

export_catalog_engine!(
    super::willold::WilloldAdapter,
    super::willold::TEXTOUT_MODULE,
    super::willold::TEXTOUT_SYMBOL
);

export_catalog_engine!(
    super::age_system::AgeSystemAdapter,
    super::age_system::GLYPH_MODULE,
    super::age_system::GLYPH_SYMBOL
);

pc_hook_catalog_engine!(
    super::seraphim::SeraphimAdapter,
    discover: |self_, inputs, exports| {
        let glyph = exports.address(super::seraphim::GLYPH_MODULE, super::seraphim::GLYPH_SYMBOL);
        self_.discover_with_export(&inputs.scan, glyph)
    },
    pc_hook_requests: |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "GetGlyphOutlineW",
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::seraphim::seraphim_trigger_request()]
    }
);

export_catalog_engine!(super::groover::GrooverAdapter, |self_, inputs, exports| {
    let snr = exports.address(super::groover::SNR_MODULE, super::groover::SNR_SYMBOL);
    self_.discover_full(&inputs.scan, snr)
});

export_catalog_engine!(
    super::smartadv::SmartadvAdapter,
    |self_, inputs, exports| {
        let create_font =
            exports.address(super::smartadv::FONT_MODULE, super::smartadv::FONT_SYMBOL);
        self_.discover_full(&inputs.scan, create_font)
    },
    detect_with_inputs: |self_, inputs| Some(self_.detect_with_scan(&inputs.scan))
);

export_catalog_engine!(
    super::pixelgamemakermv::PixelGameMakerMvAdapter,
    |self_, _inputs, exports| self_.discover(exports)
);

export_catalog_engine!(
    super::azurite::AzuriteAdapter,
    super::azurite::TEXTOUT_MODULE,
    super::azurite::TEXTOUT_SYMBOL
);

export_catalog_engine!(
    super::t2u::T2UAdapter,
    super::t2u::TEXT_OUT_MODULE,
    super::t2u::TEXT_OUT_SYMBOL
);

export_catalog_engine!(
    super::adobe_air::AdobeAirAdapter,
    |self_, inputs, exports| {
        let fre = exports.address(super::adobe_air::FRE_MODULE, super::adobe_air::FRE_SYMBOL);
        self_.discover_full(&inputs.scan, fre)
    }
);

export_catalog_engine!(
    super::rugp::RugpAdapter,
    |self_, inputs, exports| {
        let font = exports.address(
            super::rugp::UNIVUI_MODULE,
            super::rugp::GET_CACHED_FONT_SYMBOL,
        );
        let glyph = exports.address(super::rugp::GLYPH_MODULE, super::rugp::GLYPH_SYMBOL);
        self_.discover_full_with_glyph(&inputs.scan, font, glyph)
    },
    detect_with_inputs: |_self_, inputs| {
        if inputs.scan.architecture() == Architecture::X86
            && inputs.scan.process_name().is_some_and(|name| {
                super::process_basename(name)
                    .to_ascii_lowercase()
                    .contains("rugp")
            })
        {
            Some(DetectionResult::Match)
        } else {
            None
        }
    }
);

export_catalog_engine!(super::rejet::RejetAdapter, |self_, inputs, exports| {
    if super::rejet::is_tokyo(&inputs.detection) {
        let glyph = exports.address(super::rejet::GDI_MODULE, super::rejet::EXTTEXT_SYMBOL);
        self_.discover_tokyo(&inputs.scan, glyph)
    } else {
        self_.discover(&inputs.scan)
    }
});

export_catalog_engine!(
    super::retouch::RetouchAdapter,
    |self_, inputs, exports| {
        let print_sub_1 = exports.address(
            super::retouch::RESIDENT_MODULE,
            super::retouch::PRINT_SUB_1_SYMBOL,
        );
        let print_sub_2 = exports.address(
            super::retouch::RESIDENT_MODULE,
            super::retouch::PRINT_SUB_2_SYMBOL,
        );
        let fc_message = exports.address(
            super::retouch::RESIDENT_MODULE,
            super::retouch::FC_MESSAGE_SYMBOL,
        );
        let fc_name = exports.address(
            super::retouch::RESIDENT_MODULE,
            super::retouch::FC_NAME_SYMBOL,
        );
        self_.discover_with_scan(&inputs.scan, print_sub_1, print_sub_2, fc_message, fc_name)
    },
    detect_with_inputs: |_self_, inputs| {
        let architecture = inputs.scan.architecture();
        if architecture != Architecture::X86 {
            return Some(DetectionResult::Unsupported {
                required: Architecture::X86,
                actual: architecture,
            });
        }
        Some(
            if inputs
                .scan
                .ranges()
                .iter()
                .any(|range| range.is_module(super::retouch::RESIDENT_MODULE))
            {
                DetectionResult::Match
            } else {
                DetectionResult::NoMatch
            },
        )
    }
);

pc_hook_catalog_engine!(
    super::vitaminsoft::VitaminSoftAdapter,
    discover: |self_, inputs, exports| {
        let textout = exports.address(
            super::vitaminsoft::GDI_MODULE,
            super::vitaminsoft::TEXTOUT_SYMBOL,
        );
        let ext_text_out = exports.address(
            super::vitaminsoft::GDI_MODULE,
            super::vitaminsoft::EXT_TEXT_OUT_SYMBOL,
        );
        self_.discover_with_exports(&inputs.scan, textout, ext_text_out)
    },
    pc_hook_requests: |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::function(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            "TextOutA",
        )]
    }
);

pc_hook_catalog_engine!(
    super::waffle::WaffleAdapter,
    |_self_, _inputs, _exports, discovered| match discovered {
        DiscoveryResult::NoMatch => vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
        )],
        DiscoveryResult::Found(_) | DiscoveryResult::Unsupported { .. } => Vec::new(),
    },
    live_trigger_requests: |_self_, _inputs, _exports, discovered| match discovered {
        DiscoveryResult::NoMatch => vec![super::waffle::waffle_dynamic_trigger_request()],
        DiscoveryResult::Found(_) | DiscoveryResult::Unsupported { .. } => Vec::new(),
    }
);

pc_hook_catalog_engine!(
    super::wolf::WolfAdapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::wolf::wolf_glyph_trigger_request()]
    }
);

fn willplus_eternal_glyph_outline_w_iat(inputs: &HijackInputs, exports: &ResolvedExports) -> bool {
    let Some(target) = exports.address(
        super::willplus_eternal::GLYPH_W_MODULE,
        super::willplus_eternal::GLYPH_W_SYMBOL,
    ) else {
        return false;
    };
    let main_ranges = inputs.scan.readable_main_ranges();
    let Some(module_base) = super::scan::main_module_base(main_ranges) else {
        return false;
    };
    let Some(target) = super::scan::find_import_entry(main_ranges, module_base, target) else {
        return false;
    };
    inputs
        .scan
        .ranges()
        .iter()
        .filter(|range| range.executable)
        .any(|range| super::scan::find_iat_call_or_mov(range, target, None).is_some())
}

pc_hook_catalog_engine!(
    super::willplus_eternal::WillPlusEternalAdapter,
    discover: |self_, inputs, _exports| self_.discover(&inputs.scan),
    pc_hook_requests: |_self_, inputs, exports, _discovered| {
        if willplus_eternal_glyph_outline_w_iat(inputs, exports) {
            vec![PcHookGroupRequest::function(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
                "GetGlyphOutlineW",
            )]
        } else {
            Vec::new()
        }
    }
);

pc_hook_catalog_engine!(
    super::rpgmaker_rgss3::RpgMakerRgss300Adapter,
    |_self_, _inputs, _exports, _discovered| {
        vec![PcHookGroupRequest::group(
            crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
        )]
    },
    live_trigger_requests: |_self_, _inputs, _exports, _discovered| {
        vec![super::rpgmaker_rgss3::rgss300_trigger_request()]
    }
);

export_catalog_engine!(super::cmvs_x86::CmvsX86Adapter, |self_, inputs, exports| {
    let glyph = exports.address(super::cmvs::GLYPH_MODULE, super::cmvs::GLYPH_SYMBOL);
    self_.discover(&inputs.scan, glyph)
});

export_catalog_engine!(super::silkys::SilkysOldAdapter, |self_, inputs, exports| {
    self_.discover_with_export(&inputs.scan, exports)
});

export_input_catalog_engine!(super::erogos::ErogosAdapter, discover, inherent);
export_input_catalog_engine!(super::tamasoft::TamasoftAdapter, discover, inherent);
export_input_catalog_engine!(super::srpgstudio::SrpgStudioAdapter, discover, inherent);

fn is_systemaoi_static_candidate(candidate: &HookCandidate) -> bool {
    matches!(candidate.config.name, "SystemAoiW" | "SystemAoiA")
}

fn systemaoi_static_found(discovered: &DiscoveryResult<HookCandidate>) -> Option<bool> {
    match discovered {
        DiscoveryResult::Found(candidates) => {
            Some(candidates.iter().any(is_systemaoi_static_candidate))
        }
        DiscoveryResult::NoMatch => Some(false),
        DiscoveryResult::Unsupported { .. } => None,
    }
}

fn systemaoi_version(inputs: &HijackInputs) -> u32 {
    use super::check::FileEvidence;
    if FileEvidence::parse("Aoi4.dll").matches_any(&inputs.detection) {
        4
    } else if FileEvidence::parse("Aoi5.dll").matches_any(&inputs.detection) {
        5
    } else if FileEvidence::parse("Aoi6.dll").matches_any(&inputs.detection) {
        6
    } else if FileEvidence::parse("Aoi7.dll").matches_any(&inputs.detection) {
        7
    } else {
        3
    }
}

pc_hook_catalog_engine!(
    super::systemaoi::SystemAoiAdapter,
    discover: |self_, inputs, exports| self_.discover_full(&inputs.scan, Some(exports)),
    pc_hook_requests: |_self_, _inputs, _exports, discovered| {
        let Some(static_found) = systemaoi_static_found(discovered) else {
            return Vec::new();
        };
        if static_found {
            Vec::new()
        } else {
            vec![PcHookGroupRequest::group(
                crate::pchooks::PcHookGroup::GdiGdiPlusD3dx,
            )]
        }
    },
    live_trigger_requests: |_self_, inputs, _exports, discovered| {
        let Some(false) = systemaoi_static_found(discovered) else {
            return Vec::new();
        };
        super::systemaoi::systemaoi_trigger_requests(systemaoi_version(inputs))
    }
);

export_catalog_engine!(super::yuris::YurisAdapter, |self_, inputs, exports| self_
    .discover_full(&inputs.scan, Some(exports)));

export_catalog_engine!(super::lucifen::LucifenAdapter, |self_, inputs, exports| {
    self_.discover_full(&inputs.scan, Some(exports))
});

export_catalog_engine!(
    super::bruns::BrunsAdapter,
    |self_, inputs, exports| self_.discover_full(&inputs.scan, Some(exports)),
    detect_with_inputs: |_self_, inputs| {
        if inputs.scan.architecture() != Architecture::X86 {
            return Some(DetectionResult::Unsupported {
                required: Architecture::X86,
                actual: inputs.scan.architecture(),
            });
        }
        let process = inputs.scan.process_name()?;
        if super::process_basename(process)
            .to_ascii_lowercase()
            .contains("bruns")
        {
            Some(DetectionResult::Match)
        } else {
            None
        }
    }
);

fn catalog_x86() -> Vec<Box<dyn CatalogEngine>> {
    use super::a98sys::A98SysAdapter;
    use super::ab2try::Ab2TryAdapter;
    use super::abalone::AbaloneAdapter;
    use super::abel::AbelAdapter;
    use super::abogadopowers::AbogadoPowersAdapter;
    use super::actgs::ActgsAdapter;
    use super::adobe_air::AdobeAirAdapter;
    use super::adobe_flash10::AdobeFlash10Adapter;
    use super::advsys3::AdvSys3Adapter;
    use super::advsystem::AdvSystemAdapter;
    use super::age_system::AgeSystemAdapter;
    use super::ages3rest::Ages3ResTAdapter;
    use super::ags::AgsAdapter;
    use super::ail::AilAdapter;
    use super::aisystem6::Aisystem6Adapter;
    use super::akatombo::AkatomboAdapter;
    use super::aksys::AksysAdapter;
    use super::aksys_games::AksysGamesAdapter;
    use super::alice::AliceAdapter;
    use super::anex86::Anex86Adapter;
    use super::anim::AnimAdapter;
    use super::aniseed::AniSeedAdapter;
    use super::anisetta::AnisettaAdapter;
    use super::anos::AnosAdapter;
    use super::antique::AntiqueAdapter;
    use super::aos::AosAdapter;
    use super::apricot::{ApricotAdapter, ApricotLastAdapter, ApricotOldAdapter};
    use super::arc_system_works::ArcSystemWorksAdapter;
    use super::arcturus::ArcturusAdapter;
    use super::aromar::AromarieAdapter;
    use super::artemis_x86::Artemis32Adapter;
    use super::atelier::{Atelier2Adapter, AtelierAdapter};
    use super::axl::AxlAdapter;
    use super::azscript::AzScriptAdapter;
    use super::azsystem::AzSystemAdapter;
    use super::azurite::AzuriteAdapter;
    use super::bgi_x86::Bgi32Adapter;
    use super::bishop::{Bishop2Adapter, BishopAdapter};
    use super::bkengine::BkEngineAdapter;
    use super::bootup::BootupAdapter;
    use super::broccoli::BroccoliAdapter;
    use super::bruns::BrunsAdapter;
    use super::bunbun::BunBunAdapter;
    use super::c4::C4Adapter;
    use super::cage::CageAdapter;
    use super::candy::CandyAdapter;
    use super::caramelbox::{CaramelBoxAdapter, CaramelBoxMilkAjiAdapter};
    use super::caramelbox2::CaramelBox2Adapter;
    use super::catsystem::CatSystemAdapter;
    use super::cef::CefAdapter;
    use super::ciel::CielAdapter;
    use super::circus::CircusAdapter;
    use super::cislugi::CisLugIAdapter;
    use super::cmvs_x86::CmvsX86Adapter;
    use super::codepink::CodepinkAdapter;
    use super::codex::CodeXAdapter;
    use super::coffeemaker::CoffeeMakerAdapter;
    use super::cotopha::CotophaAdapter;
    use super::dac::DacAdapter;
    use super::debonosu::DebonosuAdapter;
    use super::discovery::DiscoveryAdapter;
    use super::diskdream::DiskdreamAdapter;
    use super::dxlib::DxLibAdapter;
    use super::e_erekiteru::ErekiteruAdapter;
    use super::eagls::EaglsAdapter;
    use super::elf::ElfAdapter;
    use super::elf_fun_club::ElfFunClubFinalAdapter;
    use super::eme::EmeAdapter;
    use super::entisgls::EntisGlsAdapter;
    use super::erogos::ErogosAdapter;
    use super::escude::EscudeAdapter;
    use super::eushully::EushullyAdapter;
    use super::exp::ExpAdapter;
    use super::fivepb_x86::{FivePb2Adapter, FivePb32Adapter};
    use super::fizz::FizzAdapter;
    use super::focaslens::FocasLensAdapter;
    use super::footy2::Footy2Adapter;
    use super::for_::ForAdapter;
    use super::frontwing::{FrontWing2Adapter, FrontWingAdapter};
    use super::furaiki::FuraikiAdapter;
    use super::fvp::FvpAdapter;
    use super::gamemaker_x86::GameMakerX86Adapter;
    use super::gastro::GastroAdapter;
    use super::gazelle::GazelleAdapter;
    use super::giga::GigaAdapter;
    use super::gj::GjAdapter;
    use super::gluer::GluerAdapter;
    use super::groover::GrooverAdapter;
    use super::gss::GssAdapter;
    use super::gsx::GsxAdapter;
    use super::gxp::GxpAdapter;
    use super::h_do_c::HDoCAdapter;
    use super::hibiki::HibikiAdapter;
    use super::horkeye::HorkEyeAdapter;
    use super::hug::HugAdapter;
    use super::hxp::HxpAdapter;
    use super::interactive_novel_engine::InteractiveNovelEngineAdapter;
    use super::interheart::InterheartAdapter;
    use super::interlude::InterludeAdapter;
    use super::irongamesystem::IrongamesystemAdapter;
    use super::ivory::IvoryAdapter;
    use super::jellyfish::JellyfishAdapter;
    use super::jisatu101::Jisatu101Adapter;
    use super::jukujojidai::JukujojidaiAdapter;
    use super::kiss::KissAdapter;
    use super::leaf::LeafAdapter;
    use super::littlecheese::LittlecheeseAdapter;
    use super::live::LiveAdapter;
    use super::lizardfactory::LizardFactoryAdapter;
    use super::lovagame::LovagameAdapter;
    use super::lucasystem_x86::LucaSystem32Adapter;
    use super::lucifen::LucifenAdapter;
    use super::lunasoft::LunaSoftAdapter;
    use super::majiro::MajiroAdapter;
    use super::malie::MalieAdapter;
    use super::marineheart::MarineHeartAdapter;
    use super::mblmed::MblmedAdapter;
    use super::mbstruth::MbstruthAdapter;
    use super::merrouge::MerRougeAdapter;
    use super::milk::MilkAdapter;
    use super::mink::{Mink2Adapter, Mink3Adapter, MinkAdapter};
    use super::minori::MinoriAdapter;
    use super::mirage::MirageAdapter;
    use super::mixwillsoft::MixwillSoftAdapter;
    use super::monochrome::MonochromeAdapter;
    use super::moonstone::MoonstoneAdapter;
    use super::morning::MorningAdapter;
    use super::nekopack::NekopackAdapter;
    use super::nekotaro::NekotaroAdapter;
    use super::nexas::NeXASAdapter;
    use super::nexton::NextonAdapter;
    use super::nexton1::Nexton1Adapter;
    use super::nijyuei::NijyueiAdapter;
    use super::nitroplus::{NitroplusAdapter, NitroplusplusAdapter};
    use super::nitroplus2::Nitroplus2Adapter;
    use super::nnnconfig::NnnConfigAdapter;
    use super::noengine::{
        AdvPlayerHDAdapter, ChartreuxAdapter, DpmAdapter, EscudeIgnoreAdapter,
        OldSystem40IniAdapter, PatisserieAdapter,
    };
    use super::nugsystem::NUGSystemAdapter;
    use super::ohgetsu::OhgetsuAdapter;
    use super::onscripter::OnscripterAdapter;
    use super::onscripterru::ONScripterruAdapter;
    use super::overdrive::OverdriveAdapter;
    use super::overflow::OverflowAdapter;
    use super::pal::PalAdapter;
    use super::palette::PaletteAdapter;
    use super::pensil::PensilAdapter;
    use super::pias::PiasAdapter;
    use super::pinkquestion::PinkQuestionAdapter;
    use super::pinpai::PinpaiAdapter;
    use super::pixelgamemakermv::PixelGameMakerMvAdapter;
    use super::ponscripter::PonscripterAdapter;
    use super::purple::{Purple2Adapter, PurpleAdapter};
    use super::qlie::QlieAdapter;
    use super::r11::R11Adapter;
    use super::ransel::RanselAdapter;
    use super::reallive::{Avg3216dAdapter, RealliveAdapter, RealliveOldAdapter, RealliveXAdapter};
    use super::regista::RegistaAdapter;
    use super::rejet::RejetAdapter;
    use super::retouch::RetouchAdapter;
    use super::ribbonmagic::RibbonMagicAdapter;
    use super::rpgmaker::RpgMakerAdapter;
    use super::rpgmaker_rgss3::{RpgMakerRgss3Adapter, RpgMakerRgss300Adapter};
    use super::rpgmxp::RpgmXpAdapter;
    use super::rre::RreAdapter;
    use super::rscript::RScriptAdapter;
    use super::ruf::RufAdapter;
    use super::rugp::RugpAdapter;
    use super::rune::RuneAdapter;
    use super::ryokucha::{
        Ryokucha2Adapter, RyokuchaAdapter, RyokuchaOldAdapter, ScenarioPlayerLastAdapter,
    };
    use super::sakanagl_x86::SakanaglX86Adapter;
    use super::sakuradog::SakuradogAdapter;
    use super::sakusesu::SakusesuAdapter;
    use super::sceplay::SceplayAdapter;
    use super::scrplayer::ScrPlayerAdapter;
    use super::seraphim::SeraphimAdapter;
    use super::shinydays::ShinydaysAdapter;
    use super::shyakunage::ShyakunageAdapter;
    use super::sideb::SideBAdapter;
    use super::siglus::SiglusAdapter;
    use super::siglusold::SiglusOldAdapter;
    use super::silkys::{SilkysAdapter, SilkysOldAdapter};
    use super::silkyssakura::SilkyssakuraAdapter;
    use super::silkysveryveryold::SilkysVeryVeryOldAdapter;
    use super::smartadv::SmartadvAdapter;
    use super::solfasys::SolfasysAdapter;
    use super::speed::SpeedAdapter;
    use super::splushwave::SplushwaveAdapter;
    use super::sprite::SpriteAdapter;
    use super::srpgstudio::SrpgStudioAdapter;
    use super::stronger::StrongerAdapter;
    use super::suika2_x86::Suika2X86Adapter;
    use super::sysd::SysdAdapter;
    use super::system4x::System4xAdapter;
    use super::systemaoi::SystemAoiAdapter;
    use super::syuntada::SyuntadaAdapter;
    use super::t2u::T2UAdapter;
    use super::tactics::TacticsAdapter;
    use super::takuyo::TakuyoAdapter;
    use super::tamamo::TamamoAdapter;
    use super::tamaokasoft::TamaokaSoftAdapter;
    use super::tamasoft::TamasoftAdapter;
    use super::tamasoft_lostchild::TamaSoftLostchildAdapter;
    use super::tanuki::{TanukiAdapter, TanukiLastAdapter};
    use super::tarte::TarteAdapter;
    use super::taskforce2::Taskforce2Adapter;
    use super::teanam::TeanamAdapter;
    use super::teethingring::TeethingRingAdapter;
    use super::tenco::TencoAdapter;
    use super::terios::TeriosAdapter;
    use super::terralunar::TerraLunarAdapter;
    use super::tinkerbell::{TinkerBellAdapter, TinkerBellOldAdapter};
    use super::tomato::TomatoAdapter;
    use super::triangle::{Triangle2Adapter, TriangleAdapter};
    use super::trianglem::TriangleMAdapter;
    use super::troy::TroyAdapter;
    use super::tssystem::TsSystemAdapter;
    use super::typemoon32::Typemoon32Adapter;
    use super::unicorn::{UnicornAdapter, UnicornAnesenAdapter};
    use super::unisonshift::UnisonShiftAdapter;
    use super::unisonshift2::UnisonShift2Adapter;
    use super::unknownengine::UnknownEngineAdapter;
    use super::utawarerumono::UtawarerumonoAdapter;
    use super::valkyria::ValkyriaAdapter;
    use super::vanillawaregc::VanillawareGcAdapter;
    use super::vitaminsoft::VitaminSoftAdapter;
    use super::waffle::WaffleAdapter;
    use super::willold::WilloldAdapter;
    use super::willowsoft::WillowSoftAdapter;
    use super::willplus_eternal::WillPlusEternalAdapter;
    use super::winters::WintersAdapter;
    use super::wolf::WolfAdapter;
    use super::xbangbang::XbangbangAdapter;
    use super::xuse::XuseAdapter;
    use super::yatagarasu::YatagarasuAdapter;
    use super::yuka_system2::YukaSystem2Adapter;
    use super::yuris::YurisAdapter;
    use super::zeroescape::ZeroEscapeAdapter;
    vec![
        Box::new(SakanaglX86Adapter),
        Box::new(PatisserieAdapter),
        Box::new(Bgi32Adapter),
        Box::new(BootupAdapter),
        Box::new(ShyakunageAdapter),
        Box::new(EushullyAdapter),
        Box::new(MajiroAdapter),
        Box::new(SilkysAdapter),
        Box::new(SilkysOldAdapter),
        Box::new(CmvsX86Adapter),
        Box::new(WolfAdapter),
        Box::new(CircusAdapter),
        Box::new(CotophaAdapter),
        Box::new(Artemis32Adapter),
        Box::new(CatSystemAdapter),
        Box::new(AtelierAdapter),
        Box::new(Atelier2Adapter),
        Box::new(TencoAdapter),
        Box::new(QlieAdapter),
        Box::new(ErogosAdapter),
        Box::new(MalieAdapter),
        Box::new(NextonAdapter),
        Box::new(LucifenAdapter),
        Box::new(TamasoftAdapter),
        Box::new(TamaSoftLostchildAdapter),
        Box::new(SystemAoiAdapter),
        Box::new(MblmedAdapter),
        Box::new(YurisAdapter),
        Box::new(NitroplusAdapter),
        Box::new(BrunsAdapter),
        Box::new(CandyAdapter),
        Box::new(GameMakerX86Adapter),
        Box::new(DxLibAdapter),
        Box::new(FivePb2Adapter),
        Box::new(MinoriAdapter),
        Box::new(DebonosuAdapter),
        Box::new(WillPlus32CatalogAdapter),
        Box::new(MinkAdapter),
        Box::new(Mink2Adapter),
        Box::new(SiglusAdapter),
        Box::new(CaramelBoxAdapter),
        Box::new(CaramelBoxMilkAjiAdapter),
        Box::new(EscudeAdapter),
        Box::new(AliceAdapter),
        Box::new(AxlAdapter),
        Box::new(TarteAdapter),
        Box::new(BishopAdapter),
        Box::new(Bishop2Adapter),
        Box::new(SpriteAdapter),
        Box::new(FvpAdapter),
        Box::new(PurpleAdapter),
        Box::new(Purple2Adapter),
        Box::new(OverdriveAdapter),
        Box::new(HxpAdapter),
        Box::new(NitroplusplusAdapter),
        Box::new(LucaSystem32Adapter),
        Box::new(ScrPlayerAdapter),
        Box::new(GsxAdapter),
        Box::new(FrontWingAdapter),
        Box::new(AbelAdapter),
        Box::new(FivePb32Adapter),
        Box::new(SrpgStudioAdapter),
        Box::new(MoonstoneAdapter),
        Box::new(Mink3Adapter),
        Box::new(FrontWing2Adapter),
        Box::new(Typemoon32Adapter),
        Box::new(AdvSystemAdapter),
        Box::new(AzScriptAdapter),
        Box::new(AzSystemAdapter),
        Box::new(AbaloneAdapter),
        Box::new(AnisettaAdapter),
        Box::new(NijyueiAdapter),
        Box::new(JukujojidaiAdapter),
        Box::new(GigaAdapter),
        Box::new(InterludeAdapter),
        Box::new(Jisatu101Adapter),
        Box::new(AnosAdapter),
        Box::new(MbstruthAdapter),
        Box::new(C4Adapter),
        Box::new(CielAdapter),
        Box::new(XbangbangAdapter),
        Box::new(TomatoAdapter),
        Box::new(MirageAdapter),
        Box::new(AkatomboAdapter),
        Box::new(DiskdreamAdapter),
        Box::new(TsSystemAdapter),
        Box::new(TroyAdapter),
        Box::new(RreAdapter),
        Box::new(A98SysAdapter),
        Box::new(InterheartAdapter),
        Box::new(ActgsAdapter),
        Box::new(RufAdapter),
        Box::new(Footy2Adapter),
        Box::new(LittlecheeseAdapter),
        Box::new(Suika2X86Adapter),
        Box::new(KissAdapter),
        Box::new(DiscoveryAdapter),
        Box::new(WintersAdapter),
        Box::new(GastroAdapter),
        Box::new(SakuradogAdapter),
        Box::new(StrongerAdapter),
        Box::new(ValkyriaAdapter),
        Box::new(VitaminSoftAdapter),
        Box::new(MarineHeartAdapter),
        Box::new(NekopackAdapter),
        Box::new(OverflowAdapter),
        Box::new(ONScripterruAdapter),
        Box::new(RanselAdapter),
        Box::new(CisLugIAdapter),
        Box::new(FizzAdapter),
        Box::new(FocasLensAdapter),
        Box::new(HibikiAdapter),
        Box::new(SplushwaveAdapter),
        Box::new(Ages3ResTAdapter),
        Box::new(JellyfishAdapter),
        Box::new(Nexton1Adapter),
        Box::new(SilkysVeryVeryOldAdapter),
        Box::new(TriangleMAdapter),
        Box::new(Taskforce2Adapter),
        Box::new(AgsAdapter),
        Box::new(GazelleAdapter),
        Box::new(TamamoAdapter),
        Box::new(TeethingRingAdapter),
        Box::new(OldSystem40IniAdapter),
        Box::new(AdvPlayerHDAdapter),
        Box::new(DpmAdapter),
        Box::new(EscudeIgnoreAdapter),
        Box::new(ChartreuxAdapter),
        Box::new(AosAdapter),
        Box::new(ElfAdapter),
        Box::new(OhgetsuAdapter),
        Box::new(LeafAdapter),
        Box::new(NeXASAdapter),
        Box::new(GxpAdapter),
        Box::new(HorkEyeAdapter),
        Box::new(AksysAdapter),
        Box::new(BkEngineAdapter),
        Box::new(EntisGlsAdapter),
        Box::new(IvoryAdapter),
        Box::new(MerRougeAdapter),
        Box::new(OnscripterAdapter),
        Box::new(SakusesuAdapter),
        Box::new(RegistaAdapter),
        Box::new(LunaSoftAdapter),
        Box::new(EmeAdapter),
        Box::new(CodeXAdapter),
        Box::new(Nitroplus2Adapter),
        Box::new(PaletteAdapter),
        Box::new(R11Adapter),
        Box::new(MilkAdapter),
        Box::new(PinkQuestionAdapter),
        Box::new(RpgMakerAdapter),
        Box::new(SysdAdapter),
        Box::new(TerraLunarAdapter),
        Box::new(RpgmXpAdapter),
        Box::new(TakuyoAdapter),
        Box::new(EaglsAdapter),
        Box::new(UnisonShiftAdapter),
        Box::new(UnisonShift2Adapter),
        Box::new(CoffeeMakerAdapter),
        Box::new(UnicornAdapter),
        Box::new(UnicornAnesenAdapter),
        Box::new(AilAdapter),
        Box::new(TinkerBellAdapter),
        Box::new(TinkerBellOldAdapter),
        Box::new(Ab2TryAdapter),
        Box::new(Ryokucha2Adapter),
        Box::new(RyokuchaOldAdapter),
        Box::new(SilkyssakuraAdapter),
        Box::new(SolfasysAdapter),
        Box::new(TamaokaSoftAdapter),
        Box::new(PalAdapter),
        Box::new(NnnConfigAdapter),
        Box::new(XuseAdapter),
        Box::new(RuneAdapter),
        Box::new(ApricotAdapter),
        Box::new(ApricotOldAdapter),
        Box::new(SpeedAdapter),
        Box::new(TriangleAdapter),
        Box::new(Triangle2Adapter),
        Box::new(SyuntadaAdapter),
        Box::new(WillowSoftAdapter),
        Box::new(TanukiAdapter),
        Box::new(TanukiLastAdapter),
        Box::new(ExpAdapter),
        Box::new(SiglusOldAdapter),
        Box::new(System4xAdapter),
        Box::new(RScriptAdapter),
        Box::new(UnknownEngineAdapter),
        Box::new(CageAdapter),
        Box::new(AntiqueAdapter),
        Box::new(GjAdapter),
        Box::new(MixwillSoftAdapter),
        Box::new(T2UAdapter),
        Box::new(BroccoliAdapter),
        Box::new(FuraikiAdapter),
        Box::new(ErekiteruAdapter),
        Box::new(AromarieAdapter),
        Box::new(LiveAdapter),
        Box::new(MorningAdapter),
        Box::new(NekotaroAdapter),
        Box::new(ForAdapter),
        Box::new(PinpaiAdapter),
        Box::new(HugAdapter),
        Box::new(BunBunAdapter),
        Box::new(DacAdapter),
        Box::new(AniSeedAdapter),
        Box::new(TacticsAdapter),
        Box::new(SceplayAdapter),
        Box::new(AgeSystemAdapter),
        Box::new(AdobeFlash10Adapter),
        Box::new(AksysGamesAdapter),
        Box::new(ArcSystemWorksAdapter),
        Box::new(AzuriteAdapter),
        Box::new(ArcturusAdapter),
        Box::new(Anex86Adapter),
        Box::new(AnimAdapter),
        Box::new(LizardFactoryAdapter),
        Box::new(NUGSystemAdapter),
        Box::new(HDoCAdapter),
        Box::new(MonochromeAdapter),
        Box::new(UtawarerumonoAdapter),
        Box::new(ZeroEscapeAdapter),
        Box::new(YatagarasuAdapter),
        Box::new(SideBAdapter),
        Box::new(RyokuchaAdapter),
        Box::new(ApricotLastAdapter),
        Box::new(ScenarioPlayerLastAdapter),
        Box::new(ElfFunClubFinalAdapter),
        Box::new(WilloldAdapter),
        Box::new(Aisystem6Adapter),
        Box::new(WillPlusEternalAdapter),
        Box::new(CaramelBox2Adapter),
        Box::new(RealliveAdapter),
        Box::new(RealliveOldAdapter),
        Box::new(RealliveXAdapter),
        Box::new(Avg3216dAdapter),
        Box::new(RpgMakerRgss3Adapter),
        Box::new(RpgMakerRgss300Adapter),
        Box::new(YukaSystem2Adapter),
        Box::new(PonscripterAdapter),
        Box::new(RejetAdapter),
        Box::new(LovagameAdapter),
        Box::new(CefAdapter),
        Box::new(PensilAdapter),
        Box::new(IrongamesystemAdapter),
        Box::new(ShinydaysAdapter),
        Box::new(InteractiveNovelEngineAdapter),
        Box::new(GrooverAdapter),
        Box::new(SmartadvAdapter),
        Box::new(PixelGameMakerMvAdapter),
        Box::new(GluerAdapter),
        Box::new(SeraphimAdapter),
        Box::new(WaffleAdapter),
        Box::new(AdobeAirAdapter),
        Box::new(RugpAdapter),
        Box::new(ShinarioCatalogAdapter),
        Box::new(VanillawareGcAdapter),
        Box::new(AbogadoPowersAdapter),
        Box::new(PiasAdapter),
        Box::new(RetouchAdapter),
        Box::new(RibbonMagicAdapter),
        Box::new(TeanamAdapter),
        Box::new(TeriosAdapter),
        Box::new(GssAdapter),
        Box::new(CodepinkAdapter),
        Box::new(AdvSys3Adapter),
    ]
}

pub fn required_exports() -> &'static [(&'static str, &'static str)] {
    &[
        (super::cmvs::GLYPH_MODULE, super::cmvs::GLYPH_SYMBOL),
        (
            super::v8::V8_MODULE_CANDIDATES[0],
            super::v8::X64_STRING_NAMES.length,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[0],
            super::v8::X64_STRING_NAMES.write_utf8,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[0],
            super::v8::X64_STRING_NAMES.utf8_length,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[0],
            super::v8::X64_STRING_NAMES.write,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[0],
            super::v8::X64_STRING_NAMES.write_isolate,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[1],
            super::v8::X64_STRING_NAMES.length,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[1],
            super::v8::X64_STRING_NAMES.write_utf8,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[1],
            super::v8::X64_STRING_NAMES.utf8_length,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[1],
            super::v8::X64_STRING_NAMES.write,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[1],
            super::v8::X64_STRING_NAMES.write_isolate,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[2],
            super::v8::X64_STRING_NAMES.length,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[2],
            super::v8::X64_STRING_NAMES.write_utf8,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[2],
            super::v8::X64_STRING_NAMES.utf8_length,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[2],
            super::v8::X64_STRING_NAMES.write,
        ),
        (
            super::v8::V8_MODULE_CANDIDATES[2],
            super::v8::X64_STRING_NAMES.write_isolate,
        ),
        (
            super::kirikiri32::GLYPH_W_MODULE,
            super::kirikiri32::GLYPH_W_SYMBOL,
        ),
        (
            super::kirikiri32::EXTENT_MODULE,
            super::kirikiri32::EXTENT_SYMBOL,
        ),
        ("msvcrt.dll", "_strdup"),
        (
            "x64-msvcrt-ruby310.dll",
            "onigenc_get_right_adjust_char_head_with_prev",
        ),
        ("x64-msvcrt-ruby310.dll", "onigenc_get_prev_char_head"),
        ("ucrtbase.dll", "strncat"),
        (super::hxp::TEXTOUT_MODULE, super::hxp::TEXTOUT_SYMBOL),
        (super::gsx::GCHARWIDTH_MODULE, super::gsx::GCHARWIDTH_SYMBOL),
        (
            super::catsystem::TEXTMETRICS_MODULE,
            super::catsystem::TEXTMETRICS_SYMBOL,
        ),
        (
            super::cotopha::TEXTMETRICS_MODULE,
            super::cotopha::TEXTMETRICS_SYMBOL,
        ),
        (
            super::cotopha::MAIN_MODULE,
            super::cotopha::ESL_HEAP_FREE_SYMBOL,
        ),
        (
            super::cotopha::MAIN_MODULE,
            super::cotopha::ESL_HEAP_GET_LENGTH_SYMBOL,
        ),
        (super::mblmed::GDI_MODULE, super::mblmed::EXTTEXTOUT_SYMBOL),
        (
            super::fivepb_x86::GDI_MODULE,
            super::fivepb_x86::EXTTEXT_SYMBOL,
        ),
        (
            super::eushully::GDI_MODULE,
            super::eushully::EXTTEXT_W_SYMBOL,
        ),
        (
            super::eushully::KERNEL_MODULE,
            super::eushully::STRINGTYPE_SYMBOL,
        ),
        (
            super::bootup::TEXTOUT_MODULE,
            super::bootup::TEXTOUTW_SYMBOL,
        ),
        (
            super::bootup::TEXTOUT_MODULE,
            super::bootup::TEXTOUTA_SYMBOL,
        ),
        (
            super::bootup::GCHARABCWIDTHSW_MODULE,
            super::bootup::GCHARABCWIDTHSW_SYMBOL,
        ),
        (
            super::bootup::LSTRLENW_MODULE,
            super::bootup::LSTRLENW_SYMBOL,
        ),
        (super::srpgstudio::MODULE, super::srpgstudio::SYMBOL),
        (
            super::retouch::RESIDENT_MODULE,
            super::retouch::PRINT_SUB_1_SYMBOL,
        ),
        (
            super::retouch::RESIDENT_MODULE,
            super::retouch::PRINT_SUB_2_SYMBOL,
        ),
        (
            super::retouch::RESIDENT_MODULE,
            super::retouch::FC_MESSAGE_SYMBOL,
        ),
        (
            super::retouch::RESIDENT_MODULE,
            super::retouch::FC_NAME_SYMBOL,
        ),
        ("Ags.dll", "_AgsSpriteCreateText@4"),
        ("Ags4.dll", "_AgsSpriteCreateText@4"),
        ("Ags5.dll", "_AgsSpriteCreateText@4"),
        ("Ags.dll", "_AgsSpriteCreateTextEx@4"),
        ("Ags4.dll", "_AgsSpriteCreateTextEx@4"),
        ("Ags5.dll", "_AgsSpriteCreateTextEx@4"),
        (super::bruns::MSVCP_MODULE, super::bruns::PUSH_BACK_SYMBOL),
        (
            super::xbangbang::TEXT_EXTENT_MODULE,
            super::xbangbang::TEXT_EXTENT_SYMBOL,
        ),
        (super::tomato::TEXTOUT_MODULE, super::tomato::TEXTOUT_SYMBOL),
        (super::mirage::TEXTOUT_MODULE, super::mirage::TEXTOUT_SYMBOL),
        (
            super::a98sys::EXT_TEXT_OUT_MODULE,
            super::a98sys::EXT_TEXT_OUT_SYMBOL,
        ),
        (
            super::rre::IS_DBCS_LEAD_MODULE,
            super::rre::IS_DBCS_LEAD_SYMBOL,
        ),
        (
            super::lunasoft::WSPRINTF_MODULE,
            super::lunasoft::WSPRINTF_SYMBOL,
        ),
        (super::rpgmxp::GLYPH_W_MODULE, super::rpgmxp::GLYPH_W_SYMBOL),
        (
            super::speed::DRAWTEXTA_MODULE,
            super::speed::DRAWTEXTA_SYMBOL,
        ),
        (
            super::aniseed::TEXTOUT_MODULE,
            super::aniseed::TEXTOUT_SYMBOL,
        ),
        (super::smartadv::FONT_MODULE, super::smartadv::FONT_SYMBOL),
        (super::groover::SNR_MODULE, super::groover::SNR_SYMBOL),
        (super::adobe_air::FRE_MODULE, super::adobe_air::FRE_SYMBOL),
        (
            super::rugp::UNIVUI_MODULE,
            super::rugp::GET_CACHED_FONT_SYMBOL,
        ),
        (super::rugp::GLYPH_MODULE, super::rugp::GLYPH_SYMBOL),
        (super::shinario::GDI_MODULE, super::shinario::EXTTEXT_SYMBOL),
        (super::shinario::GDI_MODULE, super::shinario::GLYPH_SYMBOL),
        (
            super::xuse::IS_DBCS_LEAD_BYTE_EX_MODULE,
            super::xuse::IS_DBCS_LEAD_BYTE_EX_SYMBOL,
        ),
    ]
}

pub fn hijack(inputs: &HijackInputs, attach: &dyn HijackAttach) -> HijackReport {
    match inputs.detection.architecture() {
        Architecture::X64 => hijack_with_catalog(inputs, &catalog_x64(), attach),
        Architecture::X86 => {
            attach.log(
                "HIJACK: the x86 engine32 catalog is partially ported \
                 (259 of 269 registered; the subset spans BGI through \
                 Chartreux, with onscripter-family and the re-selected batch \
                 plus the parent-header siblings, the Reallive/RGSS3 \
                 families, the single-header portable signatures, and the \
                 remaining-catalog sweep appended at the tail); \
                 15 of 269 engines remain \
                 unported",
            );
            hijack_with_catalog(inputs, &catalog_x86(), attach)
        }
    }
}

pub fn hijack_with_catalog(
    inputs: &HijackInputs,
    catalog: &[Box<dyn CatalogEngine>],
    attach: &dyn HijackAttach,
) -> HijackReport {
    let mut report = HijackReport::default();

    let resolved_exports = inputs.resolve_exports(required_exports());
    for engine in catalog {
        report.engines_checked += 1;
        let matched = catch_unwind(AssertUnwindSafe(|| {
            engine.detect_resolved(inputs, &resolved_exports)
        }))
        .unwrap_or_else(|_| {
            attach.log(&format!(
                "engine {}: detect panicked; treated as no match",
                engine.name()
            ));
            DetectionResult::NoMatch
        });
        if matched != DetectionResult::Match {
            continue;
        }
        attach.log(&format!("matched engine: {}", engine.name()));
        report.matched.push(engine.name());

        let discovered = catch_unwind(AssertUnwindSafe(|| {
            engine.discover_resolved(inputs, &resolved_exports)
        }))
        .unwrap_or_else(|_| {
            attach.log(&format!(
                "engine {}: discover panicked; treated as attach failure",
                engine.name()
            ));
            DiscoveryResult::NoMatch
        });
        let mut attached_any = false;
        for candidate in discovered.candidates() {
            match catch_unwind(AssertUnwindSafe(|| attach.attach(candidate))) {
                Ok(Ok(_id)) => {
                    attached_any = true;
                    report.candidates_installed += 1;
                }
                Ok(Err(error)) => {
                    if engine.name() == "ShinaRio"
                        && matches!(candidate.config.name, "EmbedShinario" | "ShinaRio trigger")
                    {
                        super::shinario::disarm_runtime_trigger(candidate.address);
                    }
                    attach.log(&format!(
                        "engine {}: attach failed at {:#x}: {error}",
                        engine.name(),
                        candidate.address
                    ));
                }
                Err(_) => {
                    if engine.name() == "ShinaRio"
                        && matches!(candidate.config.name, "EmbedShinario" | "ShinaRio trigger")
                    {
                        super::shinario::disarm_runtime_trigger(candidate.address);
                    }
                    attach.log(&format!(
                        "engine {}: attach panicked at {:#x}",
                        engine.name(),
                        candidate.address
                    ));
                }
            }
        }

        for request in engine.pc_hook_requests(inputs, &resolved_exports, &discovered) {
            let armed = catch_unwind(AssertUnwindSafe(|| attach.arm_pc_hook_group(request)))
                .unwrap_or_else(|_| {
                    attach.log(&format!(
                        "engine {}: PC hook group arm panicked (group={:?}, only={:?})",
                        engine.name(),
                        request.group,
                        request.only_function
                    ));
                    0
                });
            if armed > 0 {
                attach.log(&format!(
                    "engine {}: PC hook group armed (group={:?}, only={:?}, installed={armed})",
                    engine.name(),
                    request.group,
                    request.only_function
                ));
                report.pc_hook_groups_armed += armed;
            }
        }

        for request in engine.live_trigger_requests(inputs, &resolved_exports, &discovered) {
            let module = request.module;
            let function = request.function;
            let armed = catch_unwind(AssertUnwindSafe(|| attach.arm_live_trigger(request)))
                .unwrap_or_else(|_| {
                    attach.log(&format!(
                        "engine {}: live trigger arm panicked ({module}!{function})",
                        engine.name()
                    ));
                    false
                });
            if armed {
                attach.log(&format!(
                    "engine {}: live trigger armed ({module}!{function})",
                    engine.name()
                ));
                report.live_triggers_armed += 1;
            }
        }

        if attached_any {
            attach.log(&format!("attach success: {}", engine.name()));
            report.attached.push(engine.name());
        }
        if engine.is_engine_certain() {
            attach.log(&format!("certain engine {}: scan stopped", engine.name()));
            report.stop = Some(StopReason::CertainEngine {
                attached: attached_any,
            });
            return report;
        }
        if attached_any {
            attach.log(&format!("engine {} attached: scan stopped", engine.name()));
            report.stop = Some(StopReason::AttachedEngine);
            return report;
        }
    }
    report
}
#[cfg(test)]
#[path = "../../tests/unit/engine/hijack.rs"]
mod tests;
