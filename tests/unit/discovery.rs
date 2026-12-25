use super::*;

#[cfg(windows)]
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_GUARD,
    PAGE_NOCACHE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};

#[test]
fn parses_wildcards_and_scans_overlaps() {
    let pattern = BytePattern::parse("AA AA").unwrap();

    assert_eq!(pattern.scan(&[0xaa, 0xaa, 0xaa, 0xaa]), vec![0, 1, 2]);
}

#[test]
fn mask_and_boundary_are_exact() {
    let pattern = BytePattern::from_bytes_mask(&[0xf0, 0x01], &[0xf0, 0xff]).unwrap();

    assert_eq!(pattern.scan(&[0xf1, 1, 0xf0, 1, 0]), vec![0, 2]);
    assert!(pattern.scan(&[0xf0]).is_empty());
}

#[test]
fn invalid_patterns_are_rejected() {
    assert!(matches!(BytePattern::parse(""), Err(PatternError::Empty)));
    assert!(BytePattern::parse("0").is_err());
    assert!(BytePattern::parse("gg").is_err());
    assert!(BytePattern::from_bytes_mask(&[1], &[]).is_err());
}

#[test]
fn ranges_reject_empty_and_overflow() {
    assert!(matches!(
        MemoryRange::new(0, 1, false),
        Err(RangeError::Empty)
    ));
    assert!(matches!(
        MemoryRange::new(usize::MAX, 2, false),
        Err(RangeError::AddressOverflow)
    ));
}

#[test]
fn find_returns_lowest_offset_and_rfind_returns_highest() {
    let pattern = BytePattern::parse("AA").unwrap();
    let data = [0xaa, 0xaa, 0x00, 0xaa];
    assert_eq!(pattern.scan(&data), vec![0, 1, 3]);
    assert_eq!(pattern.find(&data), Some(0));
    assert_eq!(pattern.rfind(&data), Some(3));
}

#[test]
fn find_and_rfind_reject_empty_and_oversized_needles() {
    let pattern = BytePattern::parse("AA BB").unwrap();

    assert_eq!(pattern.find(&[0xaa]), None);
    assert_eq!(pattern.rfind(&[0xaa]), None);

    assert_eq!(pattern.find(&[0x11, 0x22, 0x33]), None);
    assert_eq!(pattern.rfind(&[0x11, 0x22, 0x33]), None);
}

#[test]
fn find_and_rfind_agree_with_scan_on_a_single_match() {
    let pattern = BytePattern::parse("DE AD BE EF").unwrap();
    let data = [0x00, 0xde, 0xad, 0xbe, 0xef, 0x00];
    assert_eq!(pattern.scan(&data), vec![1]);
    assert_eq!(pattern.find(&data), Some(1));
    assert_eq!(pattern.rfind(&data), Some(1));
}

#[test]
fn protected_range_rejects_null_base_empty_and_overflow() {
    assert!(ProtectedRange::new(0, vec![1], PageProtection::Execute).is_none());
    assert!(ProtectedRange::new(0x1000, Vec::<u8>::new(), PageProtection::Execute).is_none());
    assert!(ProtectedRange::new(usize::MAX, vec![1, 2], PageProtection::Execute).is_none());
    assert!(ProtectedRange::new(0x1000, vec![1, 2, 3], PageProtection::Execute).is_some());
}

#[test]
fn search_protected_ranges_filters_by_minimum_protection() {
    let pattern = BytePattern::parse("CA FE").unwrap();

    let ranges = vec![
        ProtectedRange::new(0x1000, vec![0xca, 0xfe, 0x00], PageProtection::ReadOnly).unwrap(),
        ProtectedRange::new(0x2000, vec![0xca, 0xfe, 0x00], PageProtection::Execute).unwrap(),
        ProtectedRange::new(0x3000, vec![0xca, 0xfe, 0x00], PageProtection::ExecuteRead).unwrap(),
    ];

    let matches = search_protected_ranges(&ranges, &pattern, PageProtection::Execute);
    assert_eq!(matches, vec![0x2000, 0x3000]);

    assert!(
        search_protected_ranges(&ranges, &pattern, PageProtection::ExecuteReadWrite).is_empty()
    );

    assert_eq!(
        search_protected_ranges(&ranges, &pattern, PageProtection::NoAccess),
        vec![0x1000, 0x2000, 0x3000]
    );
}

#[test]
fn search_protected_ranges_finds_overlapping_matches_within_one_range() {
    let pattern = BytePattern::parse("AA AA").unwrap();

    let ranges = vec![
        ProtectedRange::new(
            0x1000,
            vec![0xaa, 0xaa, 0xaa, 0xaa],
            PageProtection::Execute,
        )
        .unwrap(),
    ];
    assert_eq!(
        search_protected_ranges(&ranges, &pattern, PageProtection::Execute),
        vec![0x1000, 0x1001, 0x1002]
    );
}

#[test]
fn search_protected_ranges_never_bridges_a_range_boundary() {
    let pattern = BytePattern::parse("DE AD BE EF").unwrap();
    let split_ranges = vec![
        ProtectedRange::new(0x1000, vec![0xde, 0xad], PageProtection::Execute).unwrap(),
        ProtectedRange::new(0x1002, vec![0xbe, 0xef], PageProtection::Execute).unwrap(),
    ];
    assert!(search_protected_ranges(&split_ranges, &pattern, PageProtection::Execute).is_empty());

    let merged_range = vec![
        ProtectedRange::new(
            0x1000,
            vec![0xde, 0xad, 0xbe, 0xef, 0x00],
            PageProtection::Execute,
        )
        .unwrap(),
    ];
    assert_eq!(
        search_protected_ranges(&merged_range, &pattern, PageProtection::Execute),
        vec![0x1000]
    );
}

#[test]
fn search_protected_ranges_rejects_empty_and_oversized_needles() {
    let pattern = BytePattern::parse("AA BB CC").unwrap();
    let ranges = vec![ProtectedRange::new(0x1000, vec![0xaa], PageProtection::Execute).unwrap()];

    assert!(search_protected_ranges(&ranges, &pattern, PageProtection::NoAccess).is_empty());
}

#[test]
fn find_import_entry_walks_the_pe32_iat_directory() {
    let base = 0x0040_0000usize;
    let fun = 0x7ff8_abc0u32;
    let mut bytes = vec![0u8; 0x4000];
    bytes[0x00] = b'M';
    bytes[0x01] = b'Z';
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(&0x0000_4550u32.to_le_bytes());
    let optional = 0x80 + 0x18;
    bytes[optional..optional + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    let iat_dir = optional + 0x60 + 12 * 8;
    bytes[iat_dir..iat_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[iat_dir + 4..iat_dir + 8].copy_from_slice(&0x10u32.to_le_bytes());
    bytes[0x2008..0x200c].copy_from_slice(&fun.to_le_bytes());
    assert_eq!(
        find_import_entry(&bytes, base, fun as usize),
        Some(base + 0x2008)
    );

    assert_eq!(find_import_entry(&bytes, base, 0x1234_5678), None);

    assert_eq!(find_import_entry(&[0x41; 0x200], base, fun as usize), None);
}

#[test]
fn find_import_entry_pe32plus_uses_the_64_bit_directory_offset() {
    let base = 0x7ff8_0000usize;
    let fun = 0x7ff8_abc0u32;
    let mut bytes = vec![0u8; 0x4000];
    bytes[0x00] = b'M';
    bytes[0x01] = b'Z';
    bytes[0x3c..0x40].copy_from_slice(&0x100u32.to_le_bytes());
    bytes[0x100..0x104].copy_from_slice(&0x0000_4550u32.to_le_bytes());
    let optional = 0x100 + 0x18;
    bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    let iat_dir = optional + 0x70 + 12 * 8;
    bytes[iat_dir..iat_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[iat_dir + 4..iat_dir + 8].copy_from_slice(&0x8u32.to_le_bytes());
    bytes[0x2000..0x2004].copy_from_slice(&fun.to_le_bytes());
    assert_eq!(
        find_import_entry(&bytes, base, fun as usize),
        Some(base + 0x2000)
    );
}

#[test]
fn rfind_is_tail_inclusive_like_reversefindbytes() {
    let pattern = BytePattern::parse("BB AA").unwrap();
    assert_eq!(pattern.rfind(&[0xbb, 0xaa]), Some(0));
}

#[cfg(windows)]
#[test]
fn search_memory_reports_matches_that_start_before_stop_and_extend_past_it() {
    const REGION: usize = 0x10000;
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            REGION,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0x11, REGION);
        std::ptr::copy_nonoverlapping(
            [0xdeu8, 0xad, 0xbe, 0xef].as_ptr(),
            (page + REGION - 10) as *mut u8,
            4,
        );
    }
    let pattern = BytePattern::parse("DE AD BE EF").unwrap();

    assert_eq!(
        search_memory(
            &pattern,
            PageProtection::ReadWrite,
            page + REGION - 20,
            page + REGION - 8,
        )
        .unwrap(),
        vec![page + REGION - 10]
    );

    assert!(
        search_memory(
            &pattern,
            PageProtection::ReadWrite,
            page + REGION - 20,
            page + REGION - 10,
        )
        .unwrap()
        .is_empty()
    );
    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[cfg(windows)]
#[test]
fn qualifying_protected_range_compares_raw_protection_values() {
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);

    let nocache = MEMORY_BASIC_INFORMATION {
        BaseAddress: page as *mut _,
        RegionSize: 0x1000,
        State: MEM_COMMIT,
        Protect: PAGE_READWRITE | PAGE_NOCACHE,
        ..unsafe { std::mem::zeroed() }
    };
    assert!(
        qualifying_protected_range(&nocache, page, page + 0x1000, PageProtection::Execute)
            .is_some()
    );
    let plain = MEMORY_BASIC_INFORMATION {
        BaseAddress: page as *mut _,
        RegionSize: 0x1000,
        State: MEM_COMMIT,
        Protect: PAGE_READWRITE,
        ..unsafe { std::mem::zeroed() }
    };
    assert!(
        qualifying_protected_range(&plain, page, page + 0x1000, PageProtection::Execute).is_none()
    );

    let guarded = MEMORY_BASIC_INFORMATION {
        BaseAddress: page as *mut _,
        RegionSize: 0x1000,
        State: MEM_COMMIT,
        Protect: PAGE_EXECUTE | PAGE_GUARD,
        ..unsafe { std::mem::zeroed() }
    };
    assert!(
        qualifying_protected_range(&guarded, page, page + 0x1000, PageProtection::NoAccess)
            .is_none()
    );
    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn scan_and_find_include_a_match_at_the_very_end() {
    for spec in ["aa bb", "?? bb"] {
        let pattern = BytePattern::must_parse(spec);
        assert_eq!(pattern.scan(&[0, 0xaa, 0xbb]), vec![1]);
        assert_eq!(pattern.find(&[0, 0xaa, 0xbb]), Some(1));
        assert_eq!(pattern.scan(&[0xaa, 0xbb]), vec![0]);
    }
}
