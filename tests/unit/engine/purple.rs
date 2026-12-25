use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence, ExportSymbol, ScanEvidence, ScanRange};

#[test]
fn detect_matches_purple_and_purple2() {
    let adapter1 = PurpleAdapter;
    let input_p1 =
        DetectionEvidence::new(Architecture::X86, vec!["WAIT.TAM", "data.hed", "data.dat"]);
    assert_eq!(adapter1.detect(&input_p1), DetectionResult::Match);

    let adapter2 = Purple2Adapter;
    let input_p2 = DetectionEvidence::new(Architecture::X86, vec!["misc/00.pk", "music/00.px"]);
    assert_eq!(adapter2.detect(&input_p2), DetectionResult::Match);
}

#[test]
fn discover_full_finds_purple_caller() {
    let adapter = PurpleAdapter;
    let base = 0x00400000usize;
    let target_fn = 0x77051000usize;

    let mut bytes = vec![0x90; 0x1000];

    bytes[0x100..0x103].copy_from_slice(&[0x55, 0x8B, 0xEC]);

    bytes[0x120] = 0xFF;
    bytes[0x121] = 0x15;
    bytes[0x122..0x126].copy_from_slice(&(base as u32 + 0x500u32).to_le_bytes());

    bytes[0x500..0x504].copy_from_slice(&(target_fn as u32).to_le_bytes());

    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let exports = ExportEvidence::new(
        Architecture::X86,
        vec![ExportSymbol {
            module: GDI32_MODULE.to_string(),
            symbol: GET_GLYPH_OUTLINE_A_SYMBOL.to_string(),
            address: target_fn,
        }],
    );

    let res = adapter.discover_full(&input, &exports);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "Purple");
    assert_eq!(candidates[0].address, base + 0x100);
}
