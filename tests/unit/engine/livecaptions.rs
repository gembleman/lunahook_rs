use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence};

#[test]
fn detect_is_documented_no_match() {
    let input = DetectionEvidence::new(Architecture::X64, ["Game.exe"]);
    assert_eq!(
        LivecaptionsAdapter::new().detect(&input),
        DetectionResult::NoMatch
    );
}

#[test]
fn scan_detect_requires_both_live_captions_modules() {
    let ranges = [
        ScanRange::new(0x4000, [0x90], true)
            .unwrap()
            .with_module("VCRUNTIME140_APP.DLL"),
        ScanRange::new(0x5000, [0x90], true)
            .unwrap()
            .with_module("Microsoft.CognitiveServices.Speech.extension.embedded.sr.dll"),
    ];
    let input = ScanEvidence::new(Architecture::X64, ranges);
    assert_eq!(
        LivecaptionsAdapter::new().detect_with_scan(&input),
        DetectionResult::Match
    );
    let missing = ScanEvidence::new(
        Architecture::X64,
        [ScanRange::new(0x6000, [0x90], true)
            .unwrap()
            .with_module(LivecaptionsAdapter::SPEECH_MODULE)],
    );
    assert_eq!(
        LivecaptionsAdapter::new().detect_with_scan(&missing),
        DetectionResult::NoMatch
    );
    let loaded_only = ScanEvidence::new(Architecture::X64, []).with_loaded_modules([
        LivecaptionsAdapter::RUNTIME_MODULE,
        LivecaptionsAdapter::SPEECH_MODULE,
    ]);
    assert_eq!(
        LivecaptionsAdapter::new().detect_with_scan(&loaded_only),
        DetectionResult::Match
    );
}

#[test]
fn module_ranges_are_sorted_and_merged() {
    let left = ScanRange::new(0x7000, [0x90], true)
        .unwrap()
        .with_module(LivecaptionsAdapter::SPEECH_MODULE);
    let right = ScanRange::new(0x7001, [0x91], true)
        .unwrap()
        .with_module(LivecaptionsAdapter::SPEECH_MODULE);
    let input = ScanEvidence::new(Architecture::X64, [right, left]);
    let merged = module_ranges(&input);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].bytes.as_slice(), [0x90, 0x91]);
}

#[test]
fn module_ranges_stop_at_first_non_executable_or_gap() {
    let first = ScanRange::new(0x2000, [0x90], true)
        .unwrap()
        .with_module_base(LivecaptionsAdapter::SPEECH_MODULE, 0x1000);
    let non_exec = ScanRange::new(0x2001, [0x91], false)
        .unwrap()
        .with_module_base(LivecaptionsAdapter::SPEECH_MODULE, 0x1000);
    let later = ScanRange::new(0x2002, [0x92], true)
        .unwrap()
        .with_module_base(LivecaptionsAdapter::SPEECH_MODULE, 0x1000);
    let input = ScanEvidence::new(Architecture::X64, [later, non_exec, first.clone()]);
    let merged = module_ranges(&input);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].bytes.as_slice(), [0x90]);

    let gap = ScanRange::new(0x2003, [0x93], true)
        .unwrap()
        .with_module_base(LivecaptionsAdapter::SPEECH_MODULE, 0x1000);
    let input = ScanEvidence::new(Architecture::X64, [gap, first.clone()]);
    let merged = module_ranges(&input);
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].bytes.as_slice(), [0x90]);
}

#[test]
fn discover_ignores_signature_outside_speech_module() {
    let mut bytes = vec![0x41u8; 0x200];
    bytes[0x20..0x20 + LIVECAPTIONS_SIGNATURE.len()].copy_from_slice(&LIVECAPTIONS_SIGNATURE);
    let rel = (0x1100i64 - (0x1020 + 14)) as i32;
    bytes[0x20 + 10..0x20 + 14].copy_from_slice(&rel.to_le_bytes());
    bytes[0x100..0x102].copy_from_slice(&[0xff, 0x25]);
    let range = ScanRange::new(0x1000, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        LivecaptionsAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_skips_module_header_page() {
    let range = ScanRange::new(0x1100, LIVECAPTIONS_SIGNATURE.to_vec(), true)
        .unwrap()
        .with_module_base(LivecaptionsAdapter::SPEECH_MODULE, 0x1000);
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        LivecaptionsAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn discover_ignores_non_executable_speech_range() {
    let range = ScanRange::new(0x2000, LIVECAPTIONS_SIGNATURE.to_vec(), false)
        .unwrap()
        .with_module(LivecaptionsAdapter::SPEECH_MODULE);
    let input = ScanEvidence::new(Architecture::X64, [range]);
    assert_eq!(
        LivecaptionsAdapter::new().discover(&input),
        DiscoveryResult::NoMatch
    );
}

fn executable(base: usize, bytes: Vec<u8>) -> ScanRange {
    ScanRange::new(base, bytes, true)
        .unwrap()
        .with_module(LivecaptionsAdapter::SPEECH_MODULE)
}

#[test]
fn discover_hooks_every_validated_wrapper() {
    let mut bytes = vec![0x41u8; 0x200];

    bytes[0x20..0x20 + LIVECAPTIONS_SIGNATURE.len()].copy_from_slice(&LIVECAPTIONS_SIGNATURE);
    let rel1 = (0x1100i64 - (0x1020 + 14)) as i32;
    bytes[0x20 + 10..0x20 + 14].copy_from_slice(&rel1.to_le_bytes());
    bytes[0x100..0x102].copy_from_slice(&[0xff, 0x25]);

    bytes[0x60..0x60 + LIVECAPTIONS_SIGNATURE.len()].copy_from_slice(&LIVECAPTIONS_SIGNATURE);
    let rel2 = (0x1120i64 - (0x1060 + 14)) as i32;
    bytes[0x60 + 10..0x60 + 14].copy_from_slice(&rel2.to_le_bytes());
    bytes[0x120..0x122].copy_from_slice(&[0xff, 0x25]);

    bytes[0xa0..0xa0 + LIVECAPTIONS_SIGNATURE.len()].copy_from_slice(&LIVECAPTIONS_SIGNATURE);
    let rel3 = (0x1140i64 - (0x10a0 + 14)) as i32;
    bytes[0xa0 + 10..0xa0 + 14].copy_from_slice(&rel3.to_le_bytes());
    bytes[0x140..0x142].copy_from_slice(&[0x48, 0x89]);
    let input = ScanEvidence::new(Architecture::X64, [executable(0x1000, bytes)]);

    let candidates = LivecaptionsAdapter::new()
        .discover(&input)
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, 0x1020);
    assert_eq!(candidates[1].address, 0x1060);
    for candidate in &candidates {
        assert_eq!(candidate.config.name, "LiveCaptions");
        assert_eq!(
            candidate.config.hook_type,
            HookType::USING_STRING
                .union(HookType::CODEC_UTF8)
                .union(HookType::FULL_STRING)
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn text_fun_emits_rdx_with_explicit_r8_length() {
    use crate::context::X64HookContext;

    let text: &[u8] = b"live caption bytes";
    let mut context: X64HookContext = unsafe { std::mem::zeroed() };
    context.rdx = text.as_ptr() as usize;
    context.r8 = 5;

    let hp = HookParam::new(0);
    let mut buffer = FilterBuffer::from_bytes(b"stale");
    livecaptions_text_fun(&context, &hp, &mut buffer, &mut None);

    assert_eq!(buffer.as_bytes(), b"live ");
}
