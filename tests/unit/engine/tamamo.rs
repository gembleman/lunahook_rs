use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_requires_all_three_pck_files() {
    let adapter = TamamoAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec!["data.pck", "image.pck", "script.pck"],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let missing = DetectionEvidence::new(Architecture::X86, vec!["data.pck", "image.pck"]);
    assert_eq!(adapter.detect(&missing), DetectionResult::NoMatch);
}

#[test]
fn discover_new_signature_offsets_onto_e8() {
    let adapter = TamamoAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let sig_new = [
        0x8B, 0xD6, 0x85, 0xFF, 0x74, 0x0E, 0x57, 0x8D, 0x04, 0x0B, 0x50, 0x52, 0xE8,
    ];
    bytes[0x100..0x100 + sig_new.len()].copy_from_slice(&sig_new);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x10c);
    assert_eq!(candidates[0].config.name, "Tamamo");
    assert!(candidates[0].config.text_fun.is_some());
    assert!(candidates[0].config.filter.is_some());
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::USING_SPLIT)
    );
}

#[test]
fn discover_falls_back_to_old_signature() {
    let adapter = TamamoAdapter;
    let base = 0x00400000usize;
    let mut bytes = vec![0x41; 0x400];
    let sig_old = [0x72, 0x11, 0x56, 0xFF, 0x75, 0x10, 0xFF, 0x75, 0x08, 0xE8];
    bytes[0x200..0x200 + sig_old.len()].copy_from_slice(&sig_old);
    let range = ScanRange::new(base, bytes, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x208);
}

#[test]
fn filter_strips_control_spans() {
    let mut b = FilterBuffer::from_bytes(b"a<e>b\r\n\x81\x40x<tag>y{zz}w");
    tamamo_filter(&mut b, &HookParam::default());

    assert_eq!(b.as_bytes(), b"abxyw".to_vec());

    let mut c = FilterBuffer::from_bytes(b"x<e>y");
    tamamo_filter(&mut c, &HookParam::default());
    assert_eq!(c.as_bytes(), b"xy".to_vec());
}

#[test]
fn tamamo3_hooks_the_push_offset_referencers() {
    let adapter = TamamoAdapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x1000];

    let marker_off = 0x200;
    code[marker_off..marker_off + TAMAMO_FACE_MARKER.len()].copy_from_slice(TAMAMO_FACE_MARKER);
    let marker_addr = base + marker_off;

    code[0x2bc..0x2c0].copy_from_slice(&[0xcc; 4]);
    let probe = push_imm32_pattern(marker_addr);
    let push_off = 0x310;
    code[push_off..push_off + 5].copy_from_slice(probe.bytes());

    let range = ScanRange::new(base, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let candidates = adapter.discover(&input).candidates().to_vec();

    let text: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "tamamo_text")
        .collect();
    let name: Vec<_> = candidates
        .iter()
        .filter(|c| c.config.name == "tamamo_name")
        .collect();
    assert_eq!(text.len(), 1);
    assert_eq!(text[0].address, base + 0x2c0);
    let hp = text[0].config.hook_param(text[0].address).unwrap();
    assert_eq!(hp.offset, 4);
    assert!(hp.filter_fun.is_some());
    assert_eq!(name.len(), 1);
    assert_eq!(name[0].address, base + 0x2c5);
    let hp = name[0].config.hook_param(name[0].address).unwrap();
    assert_eq!(hp.offset, 12);
}

#[test]
fn gettext_and_getname_follow_the_regex_semantics() {
    let hp = HookParam::default();

    let line = b"{#x}<tag>\x81u\x82\xa0\x82\xa2\x81v\x82\xa9\x82\xe7";
    let mut buf = FilterBuffer::from_bytes(line);
    tamamo_gettext_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), &b"\x81u\x82\xa0\x82\xa2\x81v"[..]);

    let mut name = FilterBuffer::from_bytes(line);
    tamamo_getname_filter(&mut name, &hp);
    assert_eq!(name.as_bytes(), &b"{#x}<tag>"[..]);

    let mut none = FilterBuffer::from_bytes(b"plain text");
    tamamo_getname_filter(&mut none, &hp);
    assert!(none.as_bytes().is_empty());

    let mut paren = FilterBuffer::from_bytes(b"\x81i\x82\xa0\x81j\x82\xa2");
    tamamo_getname_filter(&mut paren, &hp);
    assert!(paren.as_bytes().is_empty());
}
