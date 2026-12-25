use super::*;
use crate::engine::test_support::executable;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_is_documented_no_match() {
    let input = DetectionEvidence::new(Architecture::X64, ["Game.exe"]);
    assert_eq!(
        GameMakerAdapter::new().detect(&input),
        DetectionResult::NoMatch
    );
}

#[test]
fn scan_detect_requires_gm_bench_module() {
    let tagged = ScanRange::new(0x4000, [0x90], true)
        .unwrap()
        .with_module("C:\\sample\\GM_BENCH.DLL");
    let input = ScanEvidence::new(Architecture::X64, [tagged]);
    assert_eq!(
        GameMakerAdapter::new().detect_with_scan(&input),
        DetectionResult::Match
    );
    let unrelated = ScanEvidence::new(
        Architecture::X64,
        [ScanRange::new(0x5000, [0x90], true)
            .unwrap()
            .with_module("other.dll")],
    );
    assert_eq!(
        GameMakerAdapter::new().detect_with_scan(&unrelated),
        DetectionResult::NoMatch
    );
    let loaded_only = ScanEvidence::new(Architecture::X64, [])
        .with_loaded_modules([GameMakerAdapter::GM_BENCH_MODULE]);
    assert_eq!(
        GameMakerAdapter::new().detect_with_scan(&loaded_only),
        DetectionResult::Match
    );
}

#[test]
fn main_ranges_are_sorted_and_merged_at_boundaries() {
    let left = ScanRange::new(0x7000, b"string_char_".to_vec(), false).unwrap();
    let right = ScanRange::new(0x7000 + left.bytes.len(), b"at\0".to_vec(), false).unwrap();
    let input = ScanEvidence::new(Architecture::X64, []).with_readable_main_ranges([right, left]);
    let merged = merged_ranges(&input, false);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].bytes.as_slice(), STRING_CHAR_AT);
}

#[test]
fn discover_ignores_tagged_gm_bench_ranges() {
    let range = ScanRange::new(0x6000, STRING_CHAR_AT.to_vec(), true)
        .unwrap()
        .with_module(GameMakerAdapter::GM_BENCH_MODULE);
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        GameMakerAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_follows_the_four_stage_chain() {
    let mut bytes = vec![0x41u8; 0x400];

    let string_addr = 0x1010;
    bytes[string_addr - 0x1000..string_addr - 0x1000 + STRING_CHAR_AT.len()]
        .copy_from_slice(STRING_CHAR_AT);

    let push_addr = 0x1037;
    let function_addr = 0x1100usize;
    let disp = function_addr.wrapping_sub(push_addr) as i32;
    bytes[0x30..0x33].copy_from_slice(&LEA_RDX_PREFIX);
    bytes[0x33..0x37].copy_from_slice(&disp.to_le_bytes());
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    bytes[0x37..0x37 + 5].copy_from_slice(&push);

    let epilogue_off = 0x120;
    bytes[epilogue_off..epilogue_off + EPILOGUE.len()].copy_from_slice(&EPILOGUE);

    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = GameMakerAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1120);
    assert_eq!(candidates[0].config.name, "GameMaker");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING
            .union(HookType::CODEC_UTF8)
            .union(HookType::NO_CONTEXT)
    );
}

#[test]
fn discover_stage1_searches_the_rdata_string_across_all_ranges() {
    let mut data = vec![0x41u8; 0x100];
    let string_addr = 0x3000_0010usize;
    data[0x10..0x10 + STRING_CHAR_AT.len()].copy_from_slice(STRING_CHAR_AT);
    let data_range = ScanRange::new(0x3000_0000, data, false).unwrap();

    let mut code = vec![0x41u8; 0x400];
    let push_addr = 0x2000_0037usize;
    let function_addr = 0x2000_0100usize;
    let disp = function_addr.wrapping_sub(push_addr) as i32;
    code[0x30..0x33].copy_from_slice(&LEA_RDX_PREFIX);
    code[0x33..0x37].copy_from_slice(&disp.to_le_bytes());
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    code[0x37..0x37 + 5].copy_from_slice(&push);
    code[0x120..0x120 + EPILOGUE.len()].copy_from_slice(&EPILOGUE);
    let code_range = ScanRange::new(0x2000_0000, code, true).unwrap();

    let input =
        ScanEvidence::new(Architecture::X64, [code_range]).with_readable_main_ranges([data_range]);
    let candidates = GameMakerAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, function_addr + 0x20);
    assert_eq!(candidates[0].config.name, "GameMaker");
}

#[test]
fn discover_fails_when_lea_prefix_is_missing() {
    let mut bytes = vec![0x41u8; 0x200];
    let string_addr = 0x1010;
    bytes[0x10..0x10 + STRING_CHAR_AT.len()].copy_from_slice(STRING_CHAR_AT);
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    bytes[0x30..0x35].copy_from_slice(&push);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    assert_eq!(
        GameMakerAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_fails_when_epilogue_is_outside_function_window() {
    let mut bytes = vec![0x41u8; 0x300];
    let string_addr = 0x1010;
    bytes[0x10..0x10 + STRING_CHAR_AT.len()].copy_from_slice(STRING_CHAR_AT);
    let push_addr = 0x1037;
    let function_addr = 0x1100usize;
    let disp = function_addr.wrapping_sub(push_addr) as i32;
    bytes[0x30..0x33].copy_from_slice(&LEA_RDX_PREFIX);
    bytes[0x33..0x37].copy_from_slice(&disp.to_le_bytes());
    let mut push = vec![0x68];
    push.extend_from_slice(&(string_addr as u32).to_le_bytes());
    bytes[0x37..0x37 + 5].copy_from_slice(&push);

    let epilogue_off = 0x210;
    bytes[epilogue_off..epilogue_off + EPILOGUE.len()].copy_from_slice(&EPILOGUE);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    assert_eq!(
        GameMakerAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn filter_drops_dollar() {
    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"$hello$world$");
    game_maker_filter(&mut buffer, &hp);
    assert_eq!(buffer.as_bytes(), b"helloworld");
}
