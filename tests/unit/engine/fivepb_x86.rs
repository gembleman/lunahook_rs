use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::{detection, evidence, executable};

#[test]
fn detect_uses_the_two_distinct_file_evidence_sets() {
    let fiveb = FivePb32Adapter;

    assert_eq!(
        fiveb.detect(&detection(&["DATA/SCENE.CPK"])),
        DetectionResult::Match
    );
    assert_eq!(
        fiveb.detect(&detection(&["USRDIR/voice.mpk"])),
        DetectionResult::Match
    );
    assert_eq!(
        fiveb.detect(&detection(&["windata/script_body.bin"])),
        DetectionResult::NoMatch
    );
    let fiveb2 = FivePb2Adapter;

    assert_eq!(
        fiveb2.detect(&detection(&["windata/script_body.bin"])),
        DetectionResult::Match
    );
    assert_eq!(
        fiveb2.detect(&detection(&["data/scene.cpk"])),
        DetectionResult::NoMatch
    );

    let x64 = DetectionEvidence::new(Architecture::X64, ["data/scene.cpk"]);
    assert!(matches!(
        fiveb.detect(&x64),
        DetectionResult::Unsupported { .. }
    ));
    assert!(matches!(
        fiveb2.detect(&x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn fivepb2_discover_prefers_kaleido_and_short_circuits() {
    let adapter = FivePb2Adapter;
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];
    let sig = crate::discovery::BytePattern::must_parse(KALEIDO_SIG);
    let at = 0x1000;
    bytes[at..at + sig.len()].copy_from_slice(sig.bytes());
    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + at + KALEIDO_OFFSET);
    assert_eq!(candidates[0].config.name, "Kaleido");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Esi)
    );
}

#[test]
fn fivepb2_discover_runs_fivebp1_and_fivebp2_when_kaleido_misses() {
    let adapter = FivePb2Adapter;
    let base = 0x200000usize;
    let mut bytes = vec![0x41; 0x20000];

    let bp1 = crate::discovery::BytePattern::must_parse(FIVEBP1_SIG);
    bytes[0x1100..0x1100 + bp1.len()].copy_from_slice(bp1.bytes());
    bytes[0x10fc..0x1100].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

    let bp2 = crate::discovery::BytePattern::must_parse(FIVEBP2_SIG);
    bytes[0x1200..0x1200 + bp2.len()].copy_from_slice(bp2.bytes());
    bytes[0x11fc..0x1200].copy_from_slice(&[0xc3, 0xcc, 0xcc, 0xcc]);

    let candidates = adapter
        .discover(&evidence(vec![executable(base, bytes)]))
        .candidates()
        .to_vec();
    assert_eq!(candidates.len(), 2);

    assert_eq!(candidates[0].address, base + 0x1100);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    assert_eq!(candidates[1].address, base + 0x1200);
    assert_eq!(
        candidates[1].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    assert_eq!(
        candidates[1].config.split,
        Some(crate::engine::config::SplitSpec {
            source: ExtractionSource::Stack(StackSlot::X86(X86StackSlot(2))),
            indirect: None,
        })
    );
}

#[test]
fn fivepb_scan_counts_sigmamirrors_across_functions() {
    let base = 0x300000usize;
    let mut bytes = vec![0x41; 0x4000];
    let s1 = crate::discovery::BytePattern::must_parse(FIVEBP_SIGS[0]);
    let s2 = crate::discovery::BytePattern::must_parse(FIVEBP_SIGS[1]);
    let s3 = crate::discovery::BytePattern::must_parse(FIVEBP_SIGS[2]);

    bytes[0x1000..0x1000 + s1.len()].copy_from_slice(s1.bytes());
    bytes[0x1040..0x1040 + s2.len()].copy_from_slice(s2.bytes());
    bytes[0x0ffc..0x1000].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);

    bytes[0x2000..0x2000 + s3.len()].copy_from_slice(s3.bytes());
    bytes[0x1ffc..0x2000].copy_from_slice(&[0x90, 0x90, 0x90, 0xc3]);

    let input = evidence(vec![executable(base, bytes)]);
    let candidate = fivebp_scan(&input).unwrap();
    assert_eq!(candidate.address, base + 0x1000);
    assert_eq!(candidate.config.name, "5bp");
}

#[test]
fn fivepb32_discover_runs_all_four_attach_strategies() {
    let adapter = FivePb32Adapter;
    let base = 0x400000usize;
    let mut bytes = vec![0x41; 0x4000];

    let h1 = crate::discovery::BytePattern::must_parse(HOOK1_SIG);
    bytes[0x1000..0x1000 + h1.len()].copy_from_slice(h1.bytes());
    let h2 = crate::discovery::BytePattern::must_parse(HOOK2_SIG);
    bytes[0x1100..0x1100 + h2.len()].copy_from_slice(h2.bytes());
    let h3 = crate::discovery::BytePattern::must_parse(HOOK3_SIG);
    bytes[0x1200..0x1200 + h3.len()].copy_from_slice(h3.bytes());
    let n4 = crate::discovery::BytePattern::must_parse(HOOK4_NAME_SIG);
    bytes[0x1300..0x1300 + n4.len()].copy_from_slice(n4.bytes());
    let t4 = crate::discovery::BytePattern::must_parse(HOOK4_TEXT_SIG);
    bytes[0x1400..0x1400 + t4.len()].copy_from_slice(t4.bytes());
    let ex = crate::discovery::BytePattern::must_parse(HOOKEX_SIG);
    bytes[0x1500..0x1500 + ex.len()].copy_from_slice(ex.bytes());

    let start = crate::discovery::BytePattern::must_parse(HOOKEX_START);
    bytes[0x14c0..0x14c0 + start.len()].copy_from_slice(start.bytes());

    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter
        .discover_full(&input, Some(0x7ffe_4000))
        .candidates()
        .to_vec();

    assert!(candidates.len() >= 7, "len = {}", candidates.len());
    let names: Vec<&str> = candidates.iter().map(|c| c.config.name).collect();
    assert!(names.contains(&"5pb1"));
    assert!(names.contains(&"5pb2"));
    assert!(names.contains(&"5pb3"));
    assert_eq!(names.iter().filter(|n| **n == "5pb4").count(), 2);
    assert!(names.contains(&"5pb"));
    assert_eq!(
        names.iter().filter(|n| **n == "StuffScriptEngine").count(),
        1
    );
}

#[test]
fn fivepb32_appends_the_mages_candidates() {
    let _guard = crate::engine::mages::GLOBALS_LOCK.lock().unwrap();
    let adapter = FivePb32Adapter;
    let base = 0x400000usize;
    let mut bytes = vec![0xCC; 0x400];

    let sig = crate::discovery::BytePattern::must_parse(crate::engine::mages::X86_DIALOG_SIG1);
    let start = bytes.len();
    bytes.extend_from_slice(sig.bytes());
    let pos = start + crate::engine::mages::X86_DIALOG_SIG1_OFFSET;
    bytes[pos + 1] = 0x20;
    let landing = pos + 0x20 + 2;
    while bytes.len() < landing + 2 {
        bytes.push(0xCC);
    }
    bytes[landing] = 0x8A;
    bytes[landing + 1] = 0x03;

    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover_full(&input, None).candidates().to_vec();
    let mages: Vec<&str> = candidates
        .iter()
        .map(|c| c.config.name)
        .filter(|n| *n == "MAGES_text")
        .collect();
    assert_eq!(mages.len(), 2);
}

#[test]
fn stuff_script_attach_short_circuits_after_stuff_script4() {
    let base = 0x600000usize;
    let mut bytes = vec![0x41; 0x4000];

    bytes[0x3000..0x3007].copy_from_slice(b"%s%s%s\0");

    for site in [0x1000usize, 0x1020, 0x1030] {
        bytes[site] = 0x4c;
        bytes[site + 1] = 0x8d;
        bytes[site + 2] = 0x24;
        let target = base + 0x3000;
        let abs_site = base + site;
        let disp = target.wrapping_sub(abs_site).wrapping_sub(7) as u32;
        bytes[site + 3..site + 7].copy_from_slice(&disp.to_le_bytes());
    }

    let s4 = crate::discovery::BytePattern::must_parse(STUFF4_SIG);
    let at = 0x0d00;
    bytes[at..at + s4.len()].copy_from_slice(s4.bytes());

    let entry = at - 0x10;
    bytes[entry - 4..entry].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xc3]);

    let input = evidence(vec![executable(base, bytes)]);
    let candidates = stuff_script_attach(&input, Some(0x7ffe_5000));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "StuffScript4");
    assert_eq!(candidates[0].address, base + entry);
}

#[test]
fn stuff_script_attach_falls_back_to_the_export_without_stuff_script4() {
    let base = 0x600000usize;
    let input = evidence(vec![executable(base, vec![0x41; 0x4000])]);

    let candidates = stuff_script_attach(&input, Some(0x7ffe_5000));
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].config.name, "StuffScriptEngine");
    assert_eq!(candidates[0].address, 0x7ffe_5000);

    let none = stuff_script_attach(&input, None);
    assert!(none.is_empty());
}

#[test]
fn stuff_script2_lands_on_the_8a_10_anchor() {
    let base = 0x500000usize;
    let sig = crate::discovery::BytePattern::must_parse(STUFF2_SIG);
    let mut bytes = vec![0x41; 0x4000];
    bytes[0x1000..0x1000 + sig.len()].copy_from_slice(sig.bytes());
    let input = evidence(vec![executable(base, bytes)]);
    let candidate = insert_stuff_script2(&input).unwrap();
    assert_eq!(sig.bytes()[STUFF2_OFFSET], 0x8a);
    assert_eq!(candidate.address, base + 0x1000 + STUFF2_OFFSET);
    assert_eq!(candidate.config.name, "StuffScript2");
}

#[test]
fn stuff_script_filter_transforms_match_the_source() {
    let mut b = FilterBuffer::from_bytes(b"-A-/-B-\n_r \x5c\x6e _n");
    let hp = HookConfig::stuff_script2().hook_param(0x1000).unwrap();
    stuff_script2_filter(&mut b, &hp);

    assert!(!b.as_bytes().contains(&b'_'));

    let mut b =
        FilterBuffer::from_bytes(b"x/\x81\x79 secret \x81\x7a y [garbage] <thisshouldnotappear> z");
    stuff_script3_filter(&mut b, &hp);
    let s = b.as_bytes();
    assert!(!s.contains(&b'['));
    assert!(!s.contains(&b'<'));
}

#[test]
fn kaleido_filter_unwraps_colour_spans_via_regex() {
    let raw = b"a \\n #00ffc0;red%r b %t12; c \xef\xbc\x9f";
    let mut b = FilterBuffer::from_bytes(raw);
    let hp = HookConfig::kaleido().hook_param(0x1000).unwrap();
    kaleido_filter(&mut b, &hp);

    assert_eq!(b.as_bytes(), &b"ared b  c ?"[..]);
}

#[test]
fn fivebp_lune_filter_unwraps_nickname_and_ruby_spans() {
    use crate::filters::FilterBuffer;
    let wide: Vec<u16> = "[hinai,1]text \\x%lword;#00ffc040;word%l;#;end"
        .encode_utf16()
        .collect();
    let mut b = FilterBuffer::from_utf16(&wide);
    let hp = HookConfig::fivebp_2().hook_param(0x1000).unwrap();
    fivebp_lune_filter(&mut b, &hp);
    let out: String = String::from_utf16(&b.as_utf16()).unwrap();
    assert_eq!(out, "hinaitext wordend");
}

#[test]
fn fivepb2_garbage_ch_matches_the_original_precedence() {
    assert!(fivepb2_garbage_ch(b'%'));
    assert!(fivepb2_garbage_ch(b'@'));
    assert!(fivepb2_garbage_ch(b'A'));
    assert!(fivepb2_garbage_ch(b'z'));
    assert!(fivepb2_garbage_ch(b'^'));
    assert!(!fivepb2_garbage_ch(b' '));
    assert!(!fivepb2_garbage_ch(b'0'));
    assert!(!fivepb2_garbage_ch(b'{'));
}

#[test]
fn configs_preserve_flags() {
    let p = HookConfig::fivepb4_name().hook_param(0x1000).unwrap();
    assert_eq!(p.offset, 12);
    assert!(p.flags.contains(HookType::CODEC_UTF8));

    let p = HookConfig::fivepb_ex().hook_param(0x1000).unwrap();
    assert_eq!(p.offset, Register::Ecx.reg_offset());
    assert!(p.flags.contains(HookType::CODEC_UTF16));
    assert!(!p.flags.contains(HookType::USING_STRING));

    let p = HookConfig::stuff_script_engine()
        .hook_param(0x1000)
        .unwrap();
    assert_eq!(p.split, Register::Esp.reg_offset());
    assert!(p.flags.contains(HookType::USING_SPLIT));

    let p = HookConfig::kaleido().hook_param(0x1000).unwrap();
    assert_eq!(p.split, 12);
    assert!(p.filter_fun.is_some());
}
