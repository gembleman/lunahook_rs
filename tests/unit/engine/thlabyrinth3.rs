use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_requires_all_three_dxa_files() {
    let adapter = ThLabyrinth3Adapter::new();
    let all = DetectionEvidence::new(
        Architecture::X64,
        ["Content/bgm1.dxa", "Content/img1.dxa", "Content/se1.dxa"],
    );
    assert_eq!(adapter.detect(&all), DetectionResult::Match);
    let two = DetectionEvidence::new(Architecture::X64, ["Content/bgm1.dxa", "Content/img1.dxa"]);
    assert_eq!(adapter.detect(&two), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn discover_hooks_fixed_offset_when_inside_range() {
    let base = 0x4000_0000usize;
    let bytes = vec![0x41u8; 0x3000000];
    let range = crate::engine::ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X64, [range]);

    let candidates = ThLabyrinth3Adapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + THLABYRINTH3_OFFSET);
    assert_eq!(candidates[0].config.name, "THLabyrinth3");
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::USING_STRING
            .union(HookType::CODEC_UTF16)
            .union(HookType::USING_SPLIT)
    );

    assert_eq!(
        candidates[0].config.split,
        Some(SplitSpec {
            source: ExtractionSource::Register(Register::Rdx),
            indirect: None,
        })
    );
}

#[test]
fn discover_reports_no_match_when_offset_outside_all_ranges() {
    let base = 0x4000_0000usize;
    let bytes = vec![0x41u8; 0x10000];
    let range = crate::engine::ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        ThLabyrinth3Adapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn lru_set_touch_promotes_and_evicts() {
    let mut cache = LruSet {
        capacity: 2,
        entries: VecDeque::new(),
    };
    assert!(!cache.touch(&[1]));
    assert!(!cache.touch(&[2]));
    assert!(cache.touch(&[1]));
    assert!(!cache.touch(&[3]));
    assert!(!cache.touch(&[2]));
    assert!(cache.touch(&[3]));
    assert_eq!(cache.entries.len(), 2);
}

#[test]
fn filter_drops_ascii_and_repeats_keeps_fresh_lines() {
    let hp = HookParam::new(0);

    let mut ascii = FilterBuffer::from_utf16(&"hello".encode_utf16().collect::<Vec<_>>());
    thlabyrinth3_filter(&mut ascii, &hp);
    assert!(ascii.is_empty());

    let mut first = FilterBuffer::from_utf16(&"セリフ１".encode_utf16().collect::<Vec<_>>());
    thlabyrinth3_filter(&mut first, &hp);
    assert_eq!(String::from_utf16_lossy(&first.as_utf16()), "セリフ１");

    let mut repeat = FilterBuffer::from_utf16(&"セリフ１".encode_utf16().collect::<Vec<_>>());
    thlabyrinth3_filter(&mut repeat, &hp);
    assert!(repeat.is_empty());

    let mut second = FilterBuffer::from_utf16(&"セリフ２".encode_utf16().collect::<Vec<_>>());
    thlabyrinth3_filter(&mut second, &hp);
    assert_eq!(String::from_utf16_lossy(&second.as_utf16()), "セリフ２");
}
