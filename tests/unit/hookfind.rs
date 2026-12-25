use super::*;
use crate::params::HookType;
use crate::protocol::PATTERN_SIZE;

#[test]
fn plan_uses_defaults_when_length_is_zero() {
    let sp = SearchParam::default();
    let defaults = DefaultScan {
        min_address: 0x1000,
        max_address: 0x9000,
        pattern: {
            let mut p = [0u8; PATTERN_SIZE];
            p[..4].copy_from_slice(&[1, 2, 3, 4]);
            p
        },
        length: 4,
        offset: 2,
        search_time_ms: 30_000,
        max_records: 100_000,
        padding: 0,
    };
    let plan = plan_search(&sp, &defaults, None);
    assert_eq!(plan.min_address, 0x1000);
    assert_eq!(plan.max_address, 0x9000);
    assert_eq!(plan.pattern[..4], [1, 2, 3, 4]);
    assert_eq!(plan.length, 4);
    assert_eq!(plan.offset, 2);
    assert_eq!(plan.boundary_span, None);
}

#[test]
fn plan_uses_user_values_and_clamps_to_module() {
    let mut sp = SearchParam {
        length: 3,
        min_address: 0x2000,
        max_address: 0x8000,
        offset: 1,
        ..SearchParam::default()
    };
    sp.pattern[..3].copy_from_slice(&[0xaa, 0xbb, 0xcc]);

    let plan = plan_search(&sp, &DefaultScan::x64(), Some((0x3000, 0x7000)));
    assert_eq!(plan.min_address, 0x3000);
    assert_eq!(plan.max_address, 0x7000);
    assert_eq!(plan.length, 3);

    sp.address_method = 1;
    let plan = plan_search(&sp, &DefaultScan::x64(), Some((0x3000, 0x7000)));
    assert_eq!(plan.min_address, 0x3000 + 0x2000);
    assert_eq!(plan.max_address, 0x3000 + 0x4000);
    assert_eq!(plan.offset, 1);
}

#[test]
fn plan_without_a_module_span_leaves_the_whole_address_space_open() {
    let mut sp = SearchParam {
        length: 3,
        min_address: 0x1_0000,
        max_address: u64::MAX,
        ..SearchParam::default()
    };
    sp.pattern[..3].copy_from_slice(&[0x55, 0x8b, 0xec]);

    let wide = plan_search(&sp, &DefaultScan::x86(), None);
    assert_eq!(wide.min_address, 0x1_0000);
    assert_eq!(wide.max_address, u64::MAX as usize);
    assert_eq!(wide.boundary_span, None);

    let clamped = plan_search(&sp, &DefaultScan::x86(), Some((0x40_0000, 0x76_0000)));
    assert_eq!(clamped.min_address, 0x40_0000);
    assert_eq!(clamped.max_address, 0x76_0000);
    assert_eq!(clamped.boundary_span, Some((0x40_0000, 0x76_0000)));
}

#[test]
fn scan_with_pattern_finds_and_shifts() {
    let data = [0x00u8, 1, 2, 3, 4, 1, 2, 3, 9, 8];

    let found = scan_with_pattern(&data, 0x1000, &[1, 2, 3], 2);
    assert_eq!(found, vec![0x1000 + 1 + 2, 0x1000 + 5 + 2]);
}

#[test]
fn scan_with_pattern_negative_offset_wraps_like_pointer_math() {
    let data = [0x00u8, 1, 2, 3, 4, 1, 2, 3, 9, 8];

    let found = scan_with_pattern(&data, 0x1000, &[1, 2, 3], -1);
    assert_eq!(found, vec![0x1000, 0x1004]);

    assert_eq!(
        scan_with_pattern(&[7u8, 7], 0x10, &[7, 7], -0x20),
        vec![0x10usize.wrapping_sub(0x20)]
    );
}

#[test]
fn scan_with_pattern_honors_the_0x11_wildcard() {
    let data = [0xAAu8, 0x12, 0x34, 0xBB];
    assert_eq!(
        scan_with_pattern(&data, 0x2000, &[0xAA, 0x11, 0x34], 0),
        vec![0x2000]
    );

    let data = [9u8, 1, 2, 5, 1, 2];
    assert_eq!(
        scan_with_pattern(&data, 0x3000, &[0x11, 1, 2], 0),
        vec![0x3000, 0x3003]
    );

    assert_eq!(
        scan_with_pattern(&[7u8, 8, 9], 0, &[0x11, 0x11], 0),
        vec![0, 1]
    );

    assert_eq!(
        scan_with_pattern(&[7u8, 3], 0x4000, &[0x11, 3], 0),
        vec![0x4000]
    );
    assert!(scan_with_pattern(&[7u8, 4], 0x4000, &[0x11, 3], 0).is_empty());
}

#[test]
fn user_pattern_mask_marks_0x11_as_wildcard() {
    assert_eq!(user_pattern_mask(&[0x48, 0x11, 0x89]), vec![0xff, 0, 0xff]);
}

#[test]
fn negative_offset_then_range_filter_mirrors_hookfinder_cc() {
    let mut data = vec![0u8; 0x4010];
    data[0x0010..0x0012].copy_from_slice(&[0xDE, 0xAD]);
    data[0x4000..0x4002].copy_from_slice(&[0xDE, 0xAD]);
    let base = 0x2000;
    let found = scan_with_pattern(&data, base, &[0xDE, 0xAD], -0x10);
    assert_eq!(found, vec![base + 0x10 - 0x10, base + 0x4000 - 0x10]);
    let plan = SearchPlan {
        min_address: 0x1000,
        max_address: 0x2000,
        pattern: [0; PATTERN_SIZE],
        length: 2,
        offset: (-0x10i32) as usize,
        boundary_span: None,
    };

    assert_eq!(filter_addresses(found, None, &plan), vec![0x2000]);

    let sp = SearchParam {
        length: 2,
        offset: -16,
        ..SearchParam::default()
    };
    let plan = plan_search(&sp, &DefaultScan::x64(), None);
    assert_eq!(plan.signed_offset(), -16);
    assert_eq!(plan.offset, (-16i32) as usize);
}

#[test]
fn prologue_boundary_kinds() {
    assert!(is_prologue_boundary(0xcccc_cccc));
    assert!(is_prologue_boundary(0x9090_9090));
    assert!(is_prologue_boundary(0xcccc_ccc3));
    assert!(is_prologue_boundary(0x9090_90c3));
    assert!(is_prologue_boundary(0xcc00_00c2));
    assert!(is_prologue_boundary(0x9000_00c2));

    assert!(is_prologue_boundary(0xcccc_c300));
    assert!(is_prologue_boundary(0x9090_c3ff));
    assert!(!is_prologue_boundary(0x1122_3344));
    assert!(!is_prologue_boundary(0xc3));
}

fn mapped_pe_export_fixture(pe64: bool) -> Vec<u8> {
    let mut image = vec![0u8; 0x2000];
    image[0..2].copy_from_slice(b"MZ");
    image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    image[0x80..0x84].copy_from_slice(b"PE\0\0");

    let coff = 0x84;
    let (machine, optional_size, optional_magic, directory_offset, directory_count_offset) = if pe64
    {
        (0x8664u16, 0xf0usize, 0x20bu16, 112usize, 108usize)
    } else {
        (0x014cu16, 0xe0usize, 0x10bu16, 96usize, 92usize)
    };
    image[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    image[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    image[coff + 16..coff + 18].copy_from_slice(&(optional_size as u16).to_le_bytes());

    let optional = 0x98;
    image[optional..optional + 2].copy_from_slice(&optional_magic.to_le_bytes());
    image[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    image[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    image[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    image[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    image[optional + directory_count_offset..optional + directory_count_offset + 4]
        .copy_from_slice(&16u32.to_le_bytes());
    image[optional + directory_offset..optional + directory_offset + 4]
        .copy_from_slice(&0x1100u32.to_le_bytes());
    image[optional + directory_offset + 4..optional + directory_offset + 8]
        .copy_from_slice(&0x100u32.to_le_bytes());

    let section = optional + optional_size;
    image[section..section + 8].copy_from_slice(b".rdata\0\0");
    image[section + 8..section + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    image[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    image[section + 16..section + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    image[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());

    let export = 0x1100;
    image[export + 12..export + 16].copy_from_slice(&0x1170u32.to_le_bytes());
    image[export + 16..export + 20].copy_from_slice(&1u32.to_le_bytes());
    image[export + 20..export + 24].copy_from_slice(&2u32.to_le_bytes());
    image[export + 24..export + 28].copy_from_slice(&2u32.to_le_bytes());
    image[export + 28..export + 32].copy_from_slice(&0x1140u32.to_le_bytes());
    image[export + 32..export + 36].copy_from_slice(&0x1150u32.to_le_bytes());
    image[export + 36..export + 40].copy_from_slice(&0x1160u32.to_le_bytes());
    image[0x1140..0x1148]
        .copy_from_slice(&[0x1700u32.to_le_bytes(), 0x1720u32.to_le_bytes()].concat());
    image[0x1150..0x1158]
        .copy_from_slice(&[0x1180u32.to_le_bytes(), 0x1186u32.to_le_bytes()].concat());
    image[0x1160..0x1164].copy_from_slice(&[1u16.to_le_bytes(), 0u16.to_le_bytes()].concat());
    image[0x1170..0x117b].copy_from_slice(b"fixture.dll");
    image[0x1180..0x1186].copy_from_slice(b"Alpha\0");
    image[0x1186..0x118b].copy_from_slice(b"Beta\0");
    image
}

#[test]
fn pe_exports_reads_pe32_and_pe32_plus_export_directories() {
    let expected = vec![0x2720, 0x2700];
    assert_eq!(
        pe_exports(&mapped_pe_export_fixture(false), 0x1000),
        expected
    );
    assert_eq!(
        pe_exports(&mapped_pe_export_fixture(true), 0x1000),
        expected
    );
}

#[test]
fn pe_exports_matches_raw_and_mapped_images() {
    for pe64 in [false, true] {
        let image = mapped_pe_export_fixture(pe64);
        let view = pelite::PeView::from_bytes(&image).expect("pelite mapped image");
        let raw_image = match view {
            pelite::Wrap::T32(view) => view.to_file(),
            pelite::Wrap::T64(view) => view.to_file(),
        };
        let raw_file = pelite::PeFile::from_bytes(&raw_image).expect("pelite raw image");
        let raw_exports = raw_file.exports().expect("pelite raw export directory");
        let raw_functions = raw_exports.functions().expect("pelite raw functions");
        let raw_indices = raw_exports.name_indices().expect("pelite raw name indices");
        let raw_addresses = raw_indices
            .iter()
            .map(|&index| 0x1000 + raw_functions[index as usize] as usize)
            .collect::<Vec<_>>();

        assert_eq!(pe_exports(&image, 0x1000), raw_addresses);
        assert_eq!(raw_addresses, vec![0x2720, 0x2700]);
    }
}

#[test]
fn pe_exports_rejects_non_images() {
    assert!(pe_exports(b"not a pe", 0).is_empty());
    assert!(pe_exports(&[], 0).is_empty());
    assert!(pelite::pe64::PeView::from_bytes(b"not a pe").is_err());
    assert!(pelite::pe64::PeView::from_bytes(&[]).is_err());
}

#[test]
fn pe_exports_rejects_invalid_tables_without_panicking() {
    let mut missing_directory = mapped_pe_export_fixture(true);
    missing_directory[0x98 + 112..0x98 + 120].fill(0);
    assert!(pe_exports(&missing_directory, 0x1000).is_empty());

    let mut truncated_ordinals = mapped_pe_export_fixture(true);
    truncated_ordinals[0x1100 + 36..0x1100 + 40].copy_from_slice(&0x1fffu32.to_le_bytes());
    assert!(pe_exports(&truncated_ordinals, 0x1000).is_empty());

    let mut invalid_ordinal = mapped_pe_export_fixture(true);
    invalid_ordinal[0x1160..0x1162].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(pe_exports(&invalid_ordinal, 0x1000), vec![0x2700]);
}

#[test]
fn pe_exports_keeps_forwarded_export_rvas_like_the_original() {
    let mut image = mapped_pe_export_fixture(true);
    image[0x1144..0x1148].copy_from_slice(&0x1190u32.to_le_bytes());
    image[0x1190..0x11a1].copy_from_slice(b"other.TargetName\0");
    assert_eq!(pe_exports(&image, 0x1000), vec![0x2190, 0x2700]);
}

#[test]
fn pe_exports_uses_only_named_ordinals_like_the_original() {
    let mut image = mapped_pe_export_fixture(true);
    image[0x1100 + 20..0x1100 + 24].copy_from_slice(&3u32.to_le_bytes());
    image[0x1148..0x114c].copy_from_slice(&0x1740u32.to_le_bytes());
    image[0x1100 + 32..0x1100 + 36].copy_from_slice(&0x1fffu32.to_le_bytes());

    assert_eq!(pe_exports(&image, 0x1000), vec![0x2720, 0x2700]);
}

#[test]
fn analyze_slot_filters_and_dedups() {
    let state = CaptureState::new();

    let short = "こんにちは"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect::<Vec<_>>();
    assert_eq!(
        analyze_slot(&short, 1, 0x1000, &state),
        Err(CaptureKind::NotPlausible)
    );

    let long: Vec<u8> = "A"
        .repeat(60)
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let first = analyze_slot(&long, 1, 0x1000, &state).unwrap();
    assert_eq!(first.index, 1);
    assert_eq!(first.address, 0x1000);
    assert_eq!(first.text().len(), 120);

    assert_eq!(
        analyze_slot(&long, 1, 0x1000, &state),
        Err(CaptureKind::Duplicate)
    );

    let state = CaptureState::new();
    let unit = 0x3042u16;
    let run: Vec<u8> = unit.to_le_bytes().into_iter().cycle().take(60).collect();
    let mut repetitive = 0;
    for i in 0..30 {
        match analyze_slot(&run, 2, 0x2000 + i, &state) {
            Err(CaptureKind::Repetitive) => {
                repetitive += 1;
                break;
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    assert_eq!(repetitive, 1, "the 26th+ sum must be dropped");
}

#[test]
fn page_cache_reuses_good_and_bad_results() {
    let state = CaptureState::new();
    let calls = std::cell::Cell::new(0);

    assert!(state.page_is_readable(0x1234_5000, || {
        calls.set(calls.get() + 1);
        true
    }));
    assert!(state.page_is_readable(0x1234_5008, || {
        calls.set(calls.get() + 1);
        false
    }));
    assert!(!state.page_is_readable(0x2234_5000, || {
        calls.set(calls.get() + 1);
        false
    }));
    assert!(!state.page_is_readable(0x2234_5008, || {
        calls.set(calls.get() + 1);
        true
    }));
    assert_eq!(calls.get(), 2);
}

#[test]
fn aliased_page_cache_can_report_readability_without_checking() {
    let state = CaptureState::new();
    let base_page = 0x1234usize;
    let colliding_page = base_page + CACHE_SIZE_HINT;
    assert!(state.page_is_readable(base_page << 12, || true));

    let checked = std::cell::Cell::new(false);
    assert!(state.page_is_readable(colliding_page << 12, || {
        checked.set(true);
        false
    }));
    assert!(
        !checked.get(),
        "colliding page must hit the cached MAX entry"
    );
}

#[test]
fn capture_cache_reset_keeps_page_cache() {
    let state = CaptureState::new();
    let calls = std::cell::Cell::new(0);
    assert!(state.page_is_readable(0x1234_5000, || {
        calls.set(calls.get() + 1);
        true
    }));

    let text: Vec<u8> = "A"
        .repeat(60)
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    assert!(analyze_slot(&text, 1, 0x1000, &state).is_ok());
    assert_eq!(
        analyze_slot(&text, 1, 0x1000, &state),
        Err(CaptureKind::Duplicate)
    );

    state.reset_capture_caches();
    assert!(analyze_slot(&text, 1, 0x1000, &state).is_ok());
    assert!(state.page_is_readable(0x1234_5008, || {
        calls.set(calls.get() + 1);
        false
    }));
    assert_eq!(calls.get(), 1);
}

#[test]
fn pc_capture_param_shape() {
    let capture = Capture::new(2, 0x1234, &[1, 2]);
    let hp = pc_capture_param(&capture);
    assert_eq!(hp.address, 0x1234);
    assert_eq!(
        hp.hook_type,
        (crate::params::HookType::CODEC_UTF16 | crate::params::HookType::USING_STRING).bits()
    );
    assert_eq!(hp.offset, 2 * std::mem::size_of::<usize>() as i32);
}

#[test]
fn filter_drops_own_span_and_out_of_scan_addresses() {
    let plan = SearchPlan {
        min_address: 0x1000,
        max_address: 0x5000,
        pattern: [0; 30],
        length: 4,
        offset: 0,
        boundary_span: None,
    };
    let addresses = vec![0x500, 0x1500, 0x2500, 0x3500, 0x6000];

    let filtered = filter_addresses(addresses, Some((0x2000, 0x3000)), &plan);
    assert_eq!(filtered, vec![0x1500, 0x3500]);

    let filtered = filter_addresses(
        vec![0x1000, 0x5000, 0x2000, 0x3000],
        Some((0x2000, 0x3000)),
        &plan,
    );
    assert_eq!(filtered, vec![0x1000, 0x5000, 0x2000, 0x3000]);
}

#[test]
fn resolve_runtime_picks_defaults_when_length_is_zero() {
    let defaults = DefaultScan {
        min_address: 0x1000,
        max_address: 0x9000,
        pattern: [0; PATTERN_SIZE],
        length: 4,
        offset: 2,
        search_time_ms: 30_000,
        max_records: 100_000,
        padding: 9,
    };

    let runtime = resolve_runtime(&SearchParam::default(), &defaults, None);
    assert_eq!(runtime.search_time_ms, 30_000);
    assert_eq!(runtime.max_records, 100_000);
    assert_eq!(runtime.padding, 9);

    let sp = SearchParam {
        codepage: 65001,
        ..SearchParam::default()
    };
    let runtime = resolve_runtime(&sp, &defaults, None);
    assert_eq!(runtime.codepage, 65001);

    let sp = SearchParam {
        length: 3,
        search_time_ms: -5,
        max_records: 7,
        padding: 3,
        codepage: 932,
        ..SearchParam::default()
    };
    let runtime = resolve_runtime(&sp, &defaults, None);
    assert_eq!(runtime.search_time_ms, 0);
    assert_eq!(runtime.max_records, 7);
    assert_eq!(runtime.padding, 3);
    assert_eq!(runtime.codepage, 932);
}

#[test]
fn record_store_claim_mirrors_interlocked_arithmetic() {
    let store = RecordStore::new(3);
    assert_eq!(store.available(), 3);
    assert_eq!(store.claim(), 1);
    assert_eq!(store.claim(), 2);
    assert_eq!(store.claim(), 3, "== len: out of records");
    assert_eq!(store.claim(), 4, "> len: raced past the marker");
    assert_eq!(store.available(), -1);
}

#[test]
fn fill_record_stores_pc_shape_and_reports_out_of_records() {
    let store = RecordStore::new(2);
    let capture = Capture::new(5, 0x1234, &[0x41, 0x00]);
    assert_eq!(
        fill_record(&store, capture.clone(), 7, RecordTarget::Pc),
        RecordFill::Stored(1)
    );
    let record = store.get(1);
    assert_eq!(record.address, 0x1234);
    assert_eq!(record.offset, 5 * std::mem::size_of::<usize>() as i32);
    assert_eq!(record.padding, 7);
    assert_eq!(record.text(), &[0x41, 0x00]);
    assert_eq!(record.jittype, JitType::PC);
    assert!(!record.csstring);
    assert_eq!(record.em_addr, 0);

    assert_eq!(
        fill_record(&store, capture, 0, RecordTarget::Pc),
        RecordFill::OutOfRecords
    );
}

#[test]
fn fill_record_targets_select_the_csstring_and_jit_shapes() {
    let store = RecordStore::new(4);
    let capture = Capture::new(6, 0x7777, &[0x41, 0x00]);
    assert_eq!(
        fill_record(
            &store,
            capture.clone(),
            3,
            RecordTarget::CsString {
                jittype: JitType::UNITY
            }
        ),
        RecordFill::Stored(1)
    );
    let record = store.get(1);
    assert_eq!(record.address, 0x7777);
    assert_eq!(record.offset, 6, "csstring offset is the slot index");
    assert_eq!(record.jittype, JitType::UNITY);
    assert!(record.csstring);
    assert_eq!(record.em_addr, 0);
    assert_eq!(record.padding, 3);

    assert_eq!(
        fill_record(
            &store,
            capture,
            0,
            RecordTarget::Jit {
                jittype: JitType::RPCS3,
                em_addr: 0xABAD1
            }
        ),
        RecordFill::Stored(2)
    );
    let record = store.get(2);
    assert_eq!(
        record.address, 0,
        "JIT records never store the host address"
    );
    assert_eq!(record.em_addr, 0xABAD1);
    assert_eq!(record.offset, 6);
    assert_eq!(record.jittype, JitType::RPCS3);
    assert!(!record.csstring);
}

#[test]
fn report_pc_records_skips_empty_slots_and_sets_wire_shape() {
    let store = RecordStore::new(2);
    fill_record(
        &store,
        Capture::new(-2, 0x4000, &[1, 2]),
        0,
        RecordTarget::Pc,
    );

    let reported = report_pc_records(&store, 932);
    assert_eq!(reported.len(), 1);
    let (hp, text) = &reported[0];
    assert_eq!(hp.address, 0x4000);
    assert_eq!(hp.offset, -2 * std::mem::size_of::<usize>() as i32);
    assert_eq!(hp.codepage, 932);
    assert_eq!(
        hp.hook_type,
        (crate::params::HookType::CODEC_UTF16 | crate::params::HookType::USING_STRING).bits()
    );
    assert_eq!(text, &vec![1, 2, 0, 0]);
}

#[test]
fn report_records_covers_csstring_and_jit_wire_branches() {
    let store = RecordStore::new(4);

    fill_record(
        &store,
        Capture::new(4, 0x1111, &[1]),
        2,
        RecordTarget::CsString {
            jittype: JitType::UNITY,
        },
    );

    fill_record(
        &store,
        Capture::new(7, 0x2222, &[2, 2]),
        0,
        RecordTarget::Jit {
            jittype: JitType::RPCS3,
            em_addr: 0x55_aa,
        },
    );

    fill_record(&store, Capture::new(1, 0x3333, &[3]), 0, RecordTarget::Pc);
    let remap = HashMap::from([(0x1111usize, b"Update()".to_vec())]);
    let found = report_records(&store, 932, &remap);
    assert_eq!(found.len(), 3);

    let (hp, _) = &found[0];
    assert_eq!(hp.address, 0x1111);
    assert_eq!(hp.codepage, 932);
    assert_eq!(hp.jittype, JitType::UNITY);
    assert_eq!(hp.padding, 2);
    assert_eq!(hp.offset, 4);
    assert_eq!(hp.function[..8], *b"Update()");
    assert_eq!(hp.function[8], 0, "remaining bytes stay zero");
    assert_eq!(
        HookType::from_bits_truncate(hp.hook_type),
        HookType::CODEC_UTF16 | HookType::USING_STRING | HookType::CSHARP_STRING
    );

    let (hp, _) = &found[1];
    assert_eq!(hp.address, 0);
    assert_eq!(hp.emu_addr, 0x55_aa);
    assert_eq!(hp.offset, 7);
    assert_eq!(hp.jittype, JitType::RPCS3);
    assert_eq!(
        HookType::from_bits_truncate(hp.hook_type),
        HookType::CODEC_UTF16
            | HookType::USING_STRING
            | HookType::BREAK_POINT
            | HookType::NO_CONTEXT
    );

    let (hp, _) = &found[2];
    assert_eq!(hp.address, 0x3333);
    assert_eq!(
        HookType::from_bits_truncate(hp.hook_type),
        HookType::CODEC_UTF16 | HookType::USING_STRING
    );
}

#[test]
fn report_records_remap_miss_writes_an_empty_function() {
    let store = RecordStore::new(2);
    fill_record(
        &store,
        Capture::new(0, 0x9999, &[0]),
        0,
        RecordTarget::CsString {
            jittype: JitType::UNITY,
        },
    );
    let found = report_records(&store, 932, &HashMap::new());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0.function, [0u8; 120]);

    let store = RecordStore::new(2);
    fill_record(
        &store,
        Capture::new(0, 0, &[0]),
        0,
        RecordTarget::CsString {
            jittype: JitType::PC,
        },
    );
    assert!(report_records(&store, 932, &HashMap::new()).is_empty());
}

#[test]
fn send_csharp_string_iterates_the_ten_argument_slots() {
    let mut slots = Vec::new();

    let solve = |i: i32| (i % 3 == 0).then(|| format!("s{i}").into_bytes());
    send_csharp_string(solve, |i, bytes| slots.push((i, bytes.to_vec())));
    assert_eq!(
        slots,
        vec![
            (0, b"s0".to_vec()),
            (3, b"s3".to_vec()),
            (6, b"s6".to_vec()),
            (9, b"s9".to_vec()),
        ]
    );
}

#[test]
fn safe_send_jit_veh_gates_jittypes_and_reprobes_padding() {
    let mut calls = 0;
    for wrong in [JitType::PC, JitType::UNITY] {
        assert!(!safe_send_jit_veh(
            wrong,
            |_| Some(vec![1]),
            8,
            |_, _, _| { calls += 1 }
        ));
    }
    assert_eq!(calls, 0);

    let mut traced = Vec::new();
    let solved = safe_send_jit_veh(
        JitType::PPSSPP,
        |i| (i < 3).then(|| vec![i as u8]),
        8,
        |i, bytes, pad| traced.push((i, bytes.to_vec(), pad)),
    );
    assert!(solved);
    assert_eq!(
        traced,
        vec![
            (0, vec![0], 0),
            (0, vec![0], 8),
            (1, vec![1], 0),
            (1, vec![1], 8),
            (2, vec![2], 0),
            (2, vec![2], 8),
        ]
    );

    let mut once = Vec::new();
    safe_send_jit_veh(
        JitType::YUZU,
        |i| Some(vec![i as u8]),
        0,
        |i, _, _| once.push(i),
    );
    assert_eq!(once.len(), JIT_SLOTS as usize);
}

#[test]
fn jit_probe_limiter_throttles_per_address() {
    let mut limiter = JitProbeLimiter::new();

    assert!(limiter.probe_allowed(0x1000, 1000));

    assert!(!limiter.probe_allowed(0x1000, 1099));

    assert!(limiter.probe_allowed(0x1000, 1100));

    assert!(limiter.probe_allowed(0x2000, 200));
    assert_eq!(limiter.tracked(), 2);

    limiter.set_safe_leave(true);
    assert!(limiter.safe_leave());
    assert!(!limiter.probe_allowed(0x2000, 9_999_999));

    limiter.set_safe_leave(false);
    let mut wrapped = JitProbeLimiter::new();
    assert!(wrapped.probe_allowed(0x1, u64::MAX - 10));
    assert!(!wrapped.probe_allowed(0x1, 0), "11 ms after the wrap");
    assert!(wrapped.probe_allowed(0x1, 100), "111 ms after the wrap");
}

#[test]
fn jit_address_map_records_both_directions_and_clears() {
    let mut map = JitAddressMap::new();
    assert!(map.is_empty());
    map.insert(0x1000, 0x7ff60000, JitType::YUZU);
    map.insert(0x2000, 0x7ff70000, JitType::PPSSPP);

    map.insert(0x1000, 0x7ff80000, JitType::YUZU);
    assert_eq!(map.len(), 3);
    assert_eq!(map.lookup(0x7ff60000), Some(&(JitType::YUZU, 0x1000)));
    assert_eq!(map.lookup(0x7ff90000), None);
    let snapshot = map.snapshot();

    assert_eq!(
        snapshot.iter().map(|e| e.jit_addr).collect::<Vec<_>>(),
        vec![0x7ff60000, 0x7ff70000, 0x7ff80000]
    );
    map.clear();
    assert!(map.is_empty());
    assert_eq!(map.lookup(0x7ff60000), None);
}

#[test]
fn plan_unity_search_dumps_or_picks_the_variant() {
    let il2cpp = JitMethodSet::Il2Cpp(vec![(1, 0x5000), (3, 0x6000)]);
    let mono = JitMethodSet::Mono(vec![(0x5000, "Asm:Ns:K:M:1".into())]);

    match plan_unity_search(0, 0x10000, &il2cpp) {
        UnitySearchPlan::Dump(lines) => assert_eq!(lines, vec!["5000 1", "6000 3"]),
        other => panic!("{other:?}"),
    }
    match plan_unity_search(5000, 0, &mono) {
        UnitySearchPlan::Dump(lines) => {
            assert_eq!(lines, vec!["5000 Asm:Ns:K:M:1"])
        }
        other => panic!("{other:?}"),
    }

    assert_eq!(
        plan_unity_search(5000, 0x10000, &il2cpp),
        UnitySearchPlan::Il2CppInline(vec![0x5000, 0x6000])
    );
    assert_eq!(
        plan_unity_search(5000, 0x10000, &mono),
        UnitySearchPlan::MonoInline(vec![(0x5000, "Asm:Ns:K:M:1".into())])
    );
}

#[test]
fn plan_emulator_search_filters_ranges_and_dumps() {
    let map = vec![
        JitAddressEntry {
            jit_addr: 0xa000,
            em_addr: 0x1000,
            jittype: JitType::YUZU,
        },
        JitAddressEntry {
            jit_addr: 0xb000,
            em_addr: 0x5000,
            jittype: JitType::YUZU,
        },
        JitAddressEntry {
            jit_addr: 0xc000,
            em_addr: 0x9000,
            jittype: JitType::YUZU,
        },
    ];

    match plan_emulator_search(JitType::RPCS3, 0, 0, 0, &map, vec!["rpcs3".into()]) {
        EmulatorSearchPlan::Dump(lines) => assert_eq!(lines, vec!["rpcs3"]),
        other => panic!("{other:?}"),
    }

    match plan_emulator_search(JitType::YUZU, 0, 0, 0, &map, vec![]) {
        EmulatorSearchPlan::Dump(lines) => {
            assert_eq!(lines.len(), 3);
            assert!(lines[0].starts_with("1000 => 0xa000"));
        }
        other => panic!("{other:?}"),
    }

    match plan_emulator_search(JitType::YUZU, 4000, 0x2000, 0x8000, &map, vec![]) {
        EmulatorSearchPlan::Veh(entries) => {
            assert_eq!(
                entries.iter().map(|e| e.em_addr).collect::<Vec<_>>(),
                vec![0x5000]
            );
            assert_eq!(entries[0].jit_addr, 0xb000);
        }
        other => panic!("{other:?}"),
    }

    assert_eq!(
        plan_emulator_search(JitType::YUZU, 4000, 0xf000, 0xffff, &map, vec![]),
        EmulatorSearchPlan::Empty(3)
    );
}

#[test]
fn plan_emulator_search_compares_full_width_ranges() {
    let map = vec![
        JitAddressEntry {
            jit_addr: 0xa000,
            em_addr: u32::MAX - 1,
            jittype: JitType::YUZU,
        },
        JitAddressEntry {
            jit_addr: 0xb000,
            em_addr: u32::MAX,
            jittype: JitType::YUZU,
        },
        JitAddressEntry {
            jit_addr: 0xc000,
            em_addr: 0x10,
            jittype: JitType::YUZU,
        },
    ];

    assert_eq!(
        plan_emulator_search(JitType::YUZU, 4000, 0x1_0000_0000, u64::MAX, &map, vec![]),
        EmulatorSearchPlan::Empty(3)
    );

    assert_eq!(
        plan_emulator_search(JitType::YUZU, 4000, 0, 0x1_0000_0000, &map, vec![]),
        EmulatorSearchPlan::Veh(map.clone())
    );
}

#[test]
fn parse_shared_memory_list_filters_and_splits_lines() {
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let mut text = Vec::new();
    text.extend(w("1400\n"));
    text.extend(w("1401:game.dll\n"));
    text.extend(w("1402:kernel32.dll:GetTickCount\n"));
    text.extend(w("// a comment\n"));
    text.extend(w("a\tb\t1403\tc\n"));
    text.extend(w("a\tb\t1404\n"));
    text.extend(w("\n"));
    text.extend(w("GGGG\n"));
    text.extend(w("10000000000000000\n"));
    text.push(0);
    let entries = parse_shared_memory_list(&text);

    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries[0],
        SharedMemAddress {
            address: 0x1400,
            module: None,
            function: None,
        }
    );
    assert_eq!(
        entries[1],
        SharedMemAddress {
            address: 0x1401,
            module: Some(w("game.dll")),
            function: None,
        }
    );
    assert_eq!(
        entries[2],
        SharedMemAddress {
            address: 0x1402,
            module: Some(w("kernel32.dll")),
            function: Some(b"GetTickCount".to_vec()),
        }
    );
    assert_eq!(
        entries[3],
        SharedMemAddress {
            address: 0x1403,
            module: None,
            function: None,
        }
    );
}

#[test]
fn shared_mem_address_to_param_sets_flags_and_names() {
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let mut hp = RawHookParam::default();
    shared_mem_address_to_param(
        &mut hp,
        &SharedMemAddress {
            address: 0x1402,
            module: Some(w("kernel32.dll")),
            function: Some(b"GetTickCount".to_vec()),
        },
    );
    assert_eq!(hp.address, 0x1402);
    let flags = HookType::from_bits_truncate(hp.hook_type);
    assert!(flags.contains(HookType::MODULE_OFFSET | HookType::FUNCTION_OFFSET));
    let mod_units = &hp.module[..12];
    assert_eq!(mod_units, &w("kernel32.dll")[..]);
    assert_eq!(&hp.function[..12], b"GetTickCount");
    assert_eq!(hp.function[13], 0, "remaining stays zero");

    let mut hp = RawHookParam::default();
    shared_mem_address_to_param(
        &mut hp,
        &SharedMemAddress {
            address: 0x1400,
            module: None,
            function: None,
        },
    );
    assert_eq!(hp.address, 0x1400);
    assert_eq!(hp.hook_type, 0);
}

#[test]
fn record_store_rejects_pointers_inside_its_own_buffer() {
    let store = RecordStore::new(4);
    let start = store.as_slice().as_ptr() as usize;
    let end = start + 4 * std::mem::size_of::<HookRecord>();
    assert!(!store.contains(start), "exclusive lower bound");
    assert!(!store.contains(end), "exclusive upper bound");
    assert!(store.contains(start + 8));
    assert!(!store.contains(start.wrapping_sub(1)));
}

#[test]
fn analyze_slot_negative_caption_sum_masks_the_index() {
    let mut bytes = vec![0x30, 0x00, 0x81, 0x90];
    bytes.extend(std::iter::repeat_n(0x41u8, 60));
    let state = CaptureState::new();
    assert!(analyze_slot(&bytes, 1, 0x1000, &state).is_ok());
    assert_eq!(
        analyze_slot(&bytes, 2, 0x1000, &state),
        Err(CaptureKind::Duplicate),
        "negative caption sum collides across indices"
    );

    let mut ascii = vec![0x30, 0x00, 0x41, 0x42];
    ascii.extend(std::iter::repeat_n(0x41u8, 60));
    let state = CaptureState::new();
    assert!(analyze_slot(&ascii, 1, 0x1000, &state).is_ok());
    assert!(analyze_slot(&ascii, 2, 0x1000, &state).is_ok());
}

#[test]
fn prologue_walker_skips_ahead_on_bad_windows() {
    let bad = |addr: usize| (0x1020..0x1130).contains(&addr);
    let found =
        prologue_scan_candidates(0x1000, 0x1100, |addr| !bad(addr), |_| Some(0xcccc_ccc3u32));

    assert_eq!(found, vec![0x1000, 0x1010, 0x1020]);
}

#[test]
fn prologue_walker_resumes_at_bad_plus_0x100() {
    let readable = |window: usize| window != 0x1000;
    let found = prologue_scan_candidates(0x1000, 0x1400, readable, |_| Some(0xcccc_ccc3u32));
    assert_eq!(found[0], 0x1000);

    let expected: Vec<usize> = [0x1000]
        .into_iter()
        .chain((0x1110..0x1400).step_by(0x10))
        .collect();
    assert_eq!(found, expected);
    assert!(!found.contains(&0x1100));
}

fn place_call(code: &mut [u8], site: usize, target: usize) {
    code[site] = 0xe8;
    let rel = target as i32 - (site + 5) as i32;
    code[site + 1..site + 5].copy_from_slice(&rel.to_le_bytes());
}

#[test]
fn e8_scan_reports_each_called_function_once() {
    let mut code = vec![0u8; 0x100];
    code[0x1f] = 0xcc;
    code[0x42..0x45].copy_from_slice(&[0xc2, 0x08, 0x00]);
    code[0x90] = 0xc3;
    place_call(&mut code, 0x50, 0x20);
    place_call(&mut code, 0x60, 0x20);
    place_call(&mut code, 0x70, 0x45);
    place_call(&mut code, 0x80, 0x91);
    assert_eq!(
        e8_scan_candidates(&code, 0x1000, 0x1000, 0x1100),
        vec![0x1020, 0x1045, 0x1091]
    );
    assert_eq!(
        e8_scan_candidates(&code, 0x1000, 0x1040, 0x1091),
        vec![0x1045]
    );
}

#[test]
fn e8_scan_skips_targets_outside_the_code_or_inside_a_function() {
    let mut code = vec![0u8; 0x40];
    place_call(&mut code, 0x10, 0x30);
    code[0x20..0x25].copy_from_slice(&[0xe8, 0x00, 0x00, 0x00, 0x7f]);
    code[0x28..0x2d].copy_from_slice(&[0xe8, 0x00, 0x00, 0x00, 0x80]);
    assert!(e8_scan_candidates(&code, 0x1000, 0, usize::MAX).is_empty());
    assert!(e8_scan_candidates(&code[..4], 0x1000, 0, usize::MAX).is_empty());
}

#[test]
fn merge_into_dedups_preserving_order() {
    let mut target = vec![1usize, 2];
    merge_into(&mut target, &[2, 3, 1, 3]);
    assert_eq!(target, vec![1, 2, 3]);
}

#[test]
fn text_search_plan_encodes_all_three_patterns() {
    let text: Vec<u16> = "日本語".encode_utf16().collect();
    let plan = plan_text_search(&text, None);
    assert_eq!(plan.utf8, "日本語".as_bytes());
    assert_eq!(plan.codepage_bytes, None);
    let wide: Vec<u8> = text.iter().flat_map(|&u| u.to_le_bytes()).collect();
    assert_eq!(plan.wide, wide);
    assert!(plan.enough);

    let plan = plan_text_search(&text, Some(&[0x93, 0xfa, 0x96, 0x7b]));
    assert_eq!(plan.codepage_bytes, Some(vec![0x93, 0xfa, 0x96, 0x7b]));
    assert!(plan.enough);
}

#[test]
fn text_search_plan_gates_on_length() {
    let plan = plan_text_search(&[0x61, 0x62, 0], None);
    assert!(!plan.enough);

    let plan = plan_text_search(&[0x61, 0x62, 0x63, 0], None);
    assert!(!plan.enough);

    let plan = plan_text_search(&[0x3042, 0x3042, 0], Some(&[0x82, 0xa0]));
    assert!(!plan.enough);

    let text: Vec<u16> = "あああ".encode_utf16().collect();
    assert!(plan_text_search(&text, None).enough);
}

#[test]
fn text_search_plan_cuts_at_the_nul_and_handles_unpaired_surrogates() {
    let mut text = vec![0x3042u16];
    text.extend(std::iter::repeat_n(0, 29));
    let plan = plan_text_search(&text, None);
    assert_eq!(plan.utf8, "あ".as_bytes());

    let plan = plan_text_search(&[0xd800, 0x41], None);
    assert!(!plan.enough);
}

#[test]
fn far_from_stack_keeps_only_distant_matches() {
    let probe = 0x1_0000usize;
    assert!(!far_from_stack(probe, probe));
    assert!(!far_from_stack(probe + 19_999, probe));
    assert!(far_from_stack(probe + 20_000, probe));
    assert!(far_from_stack(0x7fff_0000, probe));
}
