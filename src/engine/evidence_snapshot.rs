use super::{
    Architecture, DetectionEvidence, ExportEvidence, ExportInput, ExportSymbol, ScanEvidence,
};

pub type ExportRequirement = (&'static str, &'static str);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedExports {
    architecture: Architecture,
    requirements: Vec<ExportRequirement>,
    addresses: Vec<Option<usize>>,
    symbols: Vec<ExportSymbol>,
}

impl ResolvedExports {
    pub(crate) fn new(
        architecture: Architecture,
        requirements: Vec<ExportRequirement>,
        addresses: Vec<Option<usize>>,
        symbols: Vec<ExportSymbol>,
    ) -> Self {
        Self {
            architecture,
            requirements,
            addresses,
            symbols,
        }
    }

    pub fn get(&self, index: usize) -> Option<usize> {
        self.addresses.get(index).copied().flatten()
    }

    pub fn address(&self, module: &str, symbol: &str) -> Option<usize> {
        self.requirements
            .iter()
            .position(|&(required_module, required_symbol)| {
                required_symbol == symbol && required_module.eq_ignore_ascii_case(module)
            })
            .and_then(|index| self.get(index))
    }

    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }

    pub fn as_slice(&self) -> &[Option<usize>] {
        &self.addresses
    }
}

impl ExportInput for ResolvedExports {
    fn architecture(&self) -> Architecture {
        self.architecture
    }

    fn exports(&self) -> &[ExportSymbol] {
        &self.symbols
    }
}

pub const LIVE_HELPER_MODULES: &[&str] = &[
    "rvmm.dll",
    "vm60.dll",
    "Adobe AIR.dll",
    "resident.dll",
    "gm_bench.dll",
    "vcruntime140_app.dll",
    "Microsoft.CognitiveServices.Speech.extension.embedded.sr.dll",
    "sakanagl.dll",
    "mscorwks.dll",
    "smartadv.dll",
    "video.dll",
    "NSL.dll",
];

pub const LIVE_HELPER_MODULE_GLOBS: &[(&str, &str)] = &[("RGSS3", ".dll")];

#[derive(Clone, Debug)]
pub struct ProcessEvidenceSnapshot {
    pub detection: DetectionEvidence,
    pub scan: ScanEvidence,
    pub exports: ExportEvidence,
}

impl ProcessEvidenceSnapshot {
    pub fn new(detection: DetectionEvidence, scan: ScanEvidence, exports: ExportEvidence) -> Self {
        debug_assert_eq!(detection.architecture(), scan.architecture());
        debug_assert_eq!(detection.architecture(), exports.architecture());
        Self {
            detection,
            scan,
            exports,
        }
    }

    pub fn architecture(&self) -> Architecture {
        self.detection.architecture()
    }

    pub fn export_address(&self, module: &str, symbol: &str) -> Option<usize> {
        self.exports
            .exports()
            .iter()
            .find(|entry| entry.symbol == symbol && entry.module.eq_ignore_ascii_case(module))
            .map(|entry| entry.address)
    }

    pub fn resolve_exports(&self, requirements: &[ExportRequirement]) -> ResolvedExports {
        ResolvedExports::new(
            self.architecture(),
            requirements.to_vec(),
            requirements
                .iter()
                .map(|&(module, symbol)| self.export_address(module, symbol))
                .collect(),
            self.exports.exports().to_vec(),
        )
    }

    pub fn export_symbols(&self) -> &[ExportSymbol] {
        self.exports.exports()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/evidence_snapshot.rs"]
mod tests;
