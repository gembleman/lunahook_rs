use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn flag_serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn executable(bytes: Vec<u8>, base: usize) -> ScanRange {
    ScanRange::new(base, bytes, true).expect("range")
}

#[test]
fn detect_requires_all_eight_archive_names() {
    let adapter = GluerAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, FILE_EVIDENCE.iter().copied());
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, ["bg", "bgm", "ev", "obj"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(!adapter.is_engine_certain());
}

#[test]
fn both_signatures_yield_two_in_place_candidates() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x1000];
    let name_sig = crate::discovery::BytePattern::must_parse(SIG_NAME);
    let scenario_sig = crate::discovery::BytePattern::must_parse(SIG_SCENARIO);
    let name_bytes = name_sig.bytes();
    let scenario_bytes = scenario_sig.bytes();
    bytes[0x100..0x100 + name_bytes.len()].copy_from_slice(name_bytes);
    bytes[0x400..0x400 + scenario_bytes.len()].copy_from_slice(scenario_bytes);
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = GluerAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "GLuer");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::BaseOffset(0xc)
    );
    assert_eq!(candidates[1].address, base + 0x400);
    assert!(candidates[1].config.text_fun.is_some());
}

#[test]
fn name_hit_alone_still_yields_the_name_hook() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x1000];
    let name_sig = crate::discovery::BytePattern::must_parse(SIG_NAME);
    let name_bytes = name_sig.bytes();
    bytes[0x100..0x100 + name_bytes.len()].copy_from_slice(name_bytes);
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    let res = GluerAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::BaseOffset(0xc)
    );
}

#[test]
fn scenario_signature_without_name_is_no_match() {
    let base = 0x0040_0000usize;
    let mut bytes = vec![0x90u8; 0x1000];
    let scenario_sig = crate::discovery::BytePattern::must_parse(SIG_SCENARIO);
    let scenario_bytes = scenario_sig.bytes();
    bytes[0x400..0x400 + scenario_bytes.len()].copy_from_slice(scenario_bytes);
    let input = ScanEvidence::new(Architecture::X86, vec![executable(bytes, base)]);
    assert_eq!(GluerAdapter.discover(&input), DiscoveryResult::NoMatch);
}

#[test]
fn name_filter_passes_only_when_flag_raised() {
    let _guard = flag_serial();

    NAME_FLAG.store(false, Ordering::Relaxed);
    let mut buf = FilterBuffer::from_bytes(b"long line");
    gluer_name_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"");

    NAME_FLAG.store(true, Ordering::Relaxed);
    let mut buf = FilterBuffer::from_bytes(b"ab");
    gluer_name_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"");

    NAME_FLAG.store(true, Ordering::Relaxed);
    let mut buf = FilterBuffer::from_bytes(b"long line");
    gluer_name_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"long line");
    assert!(!NAME_FLAG.load(Ordering::Relaxed));
}

#[test]
fn scenario_filter_dedups_and_strips_newline_space_runs() {
    let _guard = flag_serial();
    NAME_FLAG.store(false, Ordering::Relaxed);
    let raw: &[u8] = b"a\n\x81\x40\x81\x40b\nc";
    let mut buf = FilterBuffer::from_bytes(raw);
    gluer_scenario_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"abc");
    assert!(NAME_FLAG.load(Ordering::Relaxed));

    let mut buf = FilterBuffer::from_bytes(raw);
    gluer_scenario_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"");
}
