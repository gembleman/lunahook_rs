use super::*;
use crate::engine::ScanEvidence;

const BASE: usize = 0x400000;
const CODE: usize = BASE + 0x1000;
const GLYPH: usize = 0x7700_1000;
const SLOT: usize = BASE + 0x3000;
const SCENARIO: usize = 0x100;
const HISTORY: usize = 0x200;
const H2: usize = 0x300;
const CALLER: usize = 0x1000;

fn put(bytes: &mut [u8], at: usize, signature: &str) {
    for (index, part) in signature.split_whitespace().enumerate() {
        bytes[at + index] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
}

fn function(bytes: &mut [u8], at: usize, body: &str) {
    bytes[at - 4..at].fill(0xcc);
    put(bytes, at + 0x10, body);
}

fn code(entry: &str) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x1800];
    function(&mut bytes, SCENARIO, SCENARIO_SIGNATURES[0]);
    function(&mut bytes, HISTORY, HISTORY_SIGNATURE);
    function(&mut bytes, H2, H2_SIGNATURE);
    put(&mut bytes, H2 + 0x40, H2_CHECK);
    bytes[CALLER - 4..CALLER].fill(0xcc);
    put(&mut bytes, CALLER, entry);
    put(&mut bytes, CALLER + 0x20, "ff 15");
    bytes[CALLER + 0x22..CALLER + 0x26].copy_from_slice(&(SLOT as u32).to_le_bytes());
    bytes
}

fn data(arch: Architecture, bytes: Vec<u8>) -> ScanEvidence {
    let code = ScanRange::new(CODE, bytes, true).unwrap();
    let slot = ScanRange::new(SLOT, (GLYPH as u32).to_le_bytes().to_vec(), false).unwrap();
    let mut header = vec![0u8; 0x200];
    header[..2].copy_from_slice(b"MZ");
    header[0x3c] = 0x40;
    header[0x40..0x42].copy_from_slice(b"PE");
    header[0x58..0x5a].copy_from_slice(&0x10bu16.to_le_bytes());
    header[0x118..0x11c].copy_from_slice(&0x3000u32.to_le_bytes());
    header[0x11c] = 4;
    let header = ScanRange::new(BASE, header, false).unwrap();
    ScanEvidence::new(arch, [code.clone()]).with_readable_main_ranges([header, code, slot])
}

fn found(bytes: Vec<u8>, glyph: Option<usize>) -> Vec<HookCandidate> {
    match CmvsX86Adapter.discover(&data(Architecture::X86, bytes), glyph) {
        DiscoveryResult::Found(found) => found,
        other => panic!("{other:?}"),
    }
}

fn names(candidates: &[HookCandidate]) -> Vec<(&'static str, usize)> {
    candidates
        .iter()
        .map(|c| (c.config.name, c.address - CODE))
        .collect()
}

#[test]
fn finds_every_hook() {
    let hooks = found(code("55 8b ec"), Some(GLYPH));
    assert_eq!(
        names(&hooks),
        [
            ("EmbedCMVS", SCENARIO),
            ("EmbedCMVS", HISTORY),
            ("EmbedCMVS_2", H2),
            ("CMVS", CALLER),
        ]
    );
    for hook in &hooks[..3] {
        assert_eq!(hook.config.extraction.source, stack(1));
        assert_eq!(
            hook.config.embed_hook_font(),
            crate::embed::HookFontType::F_GET_GLYPH_OUTLINE_A
        );
    }
    assert_eq!(hooks[3].config.extraction.source, stack(2));
}

#[test]
fn skips_history_without_scenario_and_h2_without_check() {
    let mut bytes = code("55 8b ec");
    bytes[SCENARIO + 0x10] = 0;
    bytes[H2 + 0x40] = 0;
    assert_eq!(names(&found(bytes, Some(GLYPH))), [("CMVS", CALLER)]);
}

#[test]
fn moves_back_to_the_full_prologue() {
    let hooks = found(code("55 8b ec 83 ec 10"), Some(GLYPH));
    assert_eq!(hooks[3].address, CODE + CALLER);
    assert_eq!(hooks[3].config.extraction.source, stack(2));
}

#[test]
fn falls_back_to_the_import_reference_and_uses_slot_three() {
    let hooks = found(code("8b 44 24 04"), Some(GLYPH));
    assert_eq!(hooks[3].address, CODE + CALLER);
    assert_eq!(hooks[3].config.extraction.source, stack(3));
}

#[test]
fn rejects_x64() {
    assert!(matches!(
        CmvsX86Adapter.discover(&data(Architecture::X64, code("55 8b ec")), Some(GLYPH)),
        DiscoveryResult::Unsupported { .. }
    ));
}

fn filtered(text: &[u8]) -> Vec<u8> {
    let mut buffer = FilterBuffer::from_bytes(text);
    cmvs_x86_filter(&mut buffer, &HookParam::default());
    buffer.as_bytes().to_vec()
}

#[test]
fn filter_strips_ruby_and_commands() {
    assert_eq!(filtered(b"a{bc/de}f{g/h}\\wc\\ws"), b"abcfg");
    assert_eq!(filtered(b"{ab"), b"{ab");
    assert_eq!(filtered(b"{ab}"), b"{ab}");
    assert_eq!(filtered(b"{ab}{c/d}"), b"{ab}c");
    assert_eq!(filtered(b"{ab\nc/d}"), b"{ab\nc/d}");
    assert_eq!(filtered(b""), b"");
}

#[test]
fn filter_keeps_shift_jis_trail_bytes() {
    assert_eq!(filtered(b"\x95\x5cwc"), b"\x95\x5cwc");
    assert_eq!(filtered(b"\x83\x7ba/b}"), b"\x83\x7ba/b}");
    assert_eq!(filtered(b"{\x83\x7d/x}"), b"\x83\x7d");
    assert_eq!(filtered(b"x\x95"), b"x\x95");
}
