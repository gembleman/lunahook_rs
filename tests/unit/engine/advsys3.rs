use super::*;
use crate::engine::config::{ExtractionSource, Register};
use crate::engine::test_support::assert_wrong_arch;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn sig_bytes() -> Vec<u8> {
    let pat = BytePattern::must_parse(SIG);
    (0..pat.len())
        .map(|i| {
            if pat.mask()[i] == u8::MAX {
                pat.bytes()[i]
            } else {
                0x99
            }
        })
        .collect()
}

fn discover(ranges: Vec<ScanRange>) -> DiscoveryResult {
    AdvSys3Adapter.discover(&ScanEvidence::new(Architecture::X86, ranges))
}

fn found_address(result: DiscoveryResult) -> usize {
    match result {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            let config = candidates[0].config;
            assert_eq!(config.name, "AdvSys3Text");
            assert_eq!(
                config.hook_type,
                HookType::USING_STRING | HookType::NO_CONTEXT | HookType::FULL_STRING
            );
            assert_eq!(
                config.extraction.source,
                ExtractionSource::Register(Register::Ecx)
            );
            assert!(config.filter.is_some());
            assert!(config.text_fun.is_some());
            candidates[0].address
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn detect_requires_file_and_string_file_info() {
    let adapter = AdvSys3Adapter;
    let both = DetectionEvidence::new(Architecture::X86, ["ARC.DAT"])
        .with_string_file_info(["MINS ADVSYS3 engine"]);
    assert_eq!(adapter.detect(&both), DetectionResult::Match);
    let file_only = DetectionEvidence::new(Architecture::X86, ["arc.dat"]);
    assert_eq!(adapter.detect(&file_only), DetectionResult::NoMatch);
    let info_only =
        DetectionEvidence::new(Architecture::X86, ["game.exe"]).with_string_file_info(["ADVSYS3"]);
    assert_eq!(adapter.detect(&info_only), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
    let wrong =
        DetectionEvidence::new(Architecture::X64, ["arc.dat"]).with_string_file_info(["ADVSYS3"]);
    assert_wrong_arch(adapter.detect(&wrong), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_prefers_the_signature_match() {
    assert_eq!(BytePattern::must_parse(SIG).bytes().len(), 34);
    let mut bytes = vec![0x41; 0x400];
    let sig = sig_bytes();
    bytes[0x120..0x120 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x419000, bytes, true).unwrap();
    assert_eq!(found_address(discover(vec![range])), 0x419120);
}

#[test]
fn discover_falls_back_to_fixed_address_only_inside_the_main_module() {
    let inside = ScanRange::new(0x401000, vec![0x41; 0x20000], true).unwrap();
    assert_eq!(found_address(discover(vec![inside])), FIXED_ADDRESS);
    let below = ScanRange::new(0x10000, vec![0x41; 0x400], true).unwrap();
    assert_eq!(discover(vec![below]), DiscoveryResult::NoMatch);
    let at_end = ScanRange::new(0x400000, vec![0x41; 0x19370], true).unwrap();
    assert_eq!(discover(vec![at_end]), DiscoveryResult::NoMatch);
    let wrong = ScanEvidence::new(Architecture::X64, vec![]);
    assert_eq!(
        AdvSys3Adapter.discover(&wrong),
        DiscoveryResult::Unsupported {
            required: Architecture::X86,
            actual: Architecture::X64
        }
    );
}

fn set_cell(cells: &mut [u8], rows: usize, row: usize, col: usize, state: u32, text: &[u8]) {
    let at = (col * rows + row) * CELL;
    cells[at..at + 4].copy_from_slice(&state.to_le_bytes());
    cells[at + 4..at + 4 + text.len()].copy_from_slice(text);
}

#[test]
fn grid_text_reads_column_major_cells_and_joins_rows() {
    let (rows, cols) = (3, 4);
    let mut cells = vec![0u8; rows * cols * CELL];
    set_cell(&mut cells, rows, 0, 0, 1, b"\x82\xa0");
    set_cell(&mut cells, rows, 0, 2, 1, b"A");
    set_cell(&mut cells, rows, 0, 1, 0, b"X");
    set_cell(&mut cells, rows, 2, 3, 1, b"\x82\xa2");
    assert_eq!(grid_text(&cells, rows, cols), b"\x82\xa0A\n\x82\xa2");
    assert!(grid_text(&vec![0u8; rows * cols * CELL], rows, cols).is_empty());
}

#[cfg(target_arch = "x86")]
#[test]
fn read_grid_rebuilds_text_from_a_fake_layer_and_validates_the_structure() {
    let (rows, cols) = (2u32, 3u32);
    let mut cells = vec![0u8; (rows * cols) as usize * CELL];
    set_cell(&mut cells, rows as usize, 0, 0, 1, b"\x82\xa0");
    set_cell(&mut cells, rows as usize, 1, 1, 1, b"B");
    let dims = [rows, cols];
    let mut layer = vec![0u8; 0x100];
    let put = |layer: &mut Vec<u8>, off: usize, v: u32| {
        layer[off..off + 4].copy_from_slice(&v.to_le_bytes());
    };
    put(&mut layer, GRID_DATA, cells.as_ptr() as u32);
    put(&mut layer, GRID_BYTES, cells.len() as u32);
    put(&mut layer, GRID_NDIMS, 2);
    put(&mut layer, GRID_DIMS, dims.as_ptr() as u32);
    let addr = layer.as_ptr() as usize;
    assert_eq!(read_grid(addr).unwrap(), b"\x82\xa0\nB");
    put(&mut layer, GRID_BYTES, cells.len() as u32 + 1);
    assert!(read_grid(addr).is_none());
    put(&mut layer, GRID_BYTES, cells.len() as u32);
    put(&mut layer, GRID_NDIMS, 3);
    assert!(read_grid(addr).is_none());
    assert!(read_grid(0x100).is_none());
}

#[test]
fn stable_state_emits_once_after_400ms_without_change() {
    let mut s = StableState::new();
    assert_eq!(s.step(b"a".to_vec(), 1000), None);
    assert_eq!(s.step(b"ab".to_vec(), 1100), None);
    assert_eq!(s.step(b"ab".to_vec(), 1499), None);
    assert_eq!(s.step(b"ab".to_vec(), 1500), Some(b"ab".to_vec()));
    assert_eq!(s.step(b"ab".to_vec(), 2000), None);
    assert_eq!(s.step(b"c".to_vec(), 2100), None);
    assert_eq!(s.step(b"ab".to_vec(), 2200), None);
    assert_eq!(s.step(b"ab".to_vec(), 2600), None);
}

#[test]
fn stable_state_handles_tick_wraparound() {
    let mut s = StableState::new();
    assert_eq!(s.step(b"a".to_vec(), u32::MAX - 100), None);
    assert_eq!(s.step(b"a".to_vec(), 100), None);
    assert_eq!(s.step(b"a".to_vec(), 400), Some(b"a".to_vec()));
}

#[test]
fn filter_strips_previous_prefix_and_newlines() {
    let mut last = Vec::new();
    let mut buf = FilterBuffer::from_bytes(b"ab\ncd");
    advsys3_filter_with(&mut last, &mut buf);
    assert_eq!(buf.as_bytes(), b"abcd");
    assert_eq!(last, b"ab\ncd");
    let mut buf = FilterBuffer::from_bytes(b"ab\ncd\nef");
    advsys3_filter_with(&mut last, &mut buf);
    assert_eq!(buf.as_bytes(), b"ef");
    assert_eq!(last, b"ab\ncd\nef");
    let mut buf = FilterBuffer::from_bytes(b"x\ny");
    advsys3_filter_with(&mut last, &mut buf);
    assert_eq!(buf.as_bytes(), b"x\ny");
    assert_eq!(last, b"x\ny");
}
