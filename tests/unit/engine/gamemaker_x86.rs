use super::*;
use crate::engine::{ScanEvidence, ScanRange};

fn data(bytes: Vec<u8>) -> ScanEvidence {
    let range = ScanRange::new(0x40000, bytes, true).unwrap();
    ScanEvidence::new(Architecture::X86, [range])
}

#[test]
fn hooks_the_push_of_esi() {
    let bytes = vec![
        0x90, 0x85, 0xf6, 0x74, 5, 0x85, 0xc0, 0x74, 1, 0x50, 0x56, 0x90,
    ];
    match GameMakerX86Adapter.discover(&data(bytes.clone())) {
        DiscoveryResult::Found(c) => assert_eq!(c[0].address, 0x40000 + 10),
        other => panic!("{other:?}"),
    }
    let mut miss = bytes;
    miss[9] = 0x51;
    assert_eq!(
        GameMakerX86Adapter.discover(&data(miss)),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn filter_drops_script_commands_and_hash() {
    let mut buffer = FilterBuffer::from_bytes(b"hi [SHAKE:1] there");
    game_maker_x86_filter(&mut buffer, &HookParam::default());
    assert!(buffer.as_bytes().is_empty());
    let mut buffer = FilterBuffer::from_bytes(b"a#b [x:1]");
    game_maker_x86_filter(&mut buffer, &HookParam::default());
    assert_eq!(buffer.as_bytes(), b"ab [x:1]");
}

#[cfg(windows)]
#[test]
fn filter_keeps_non_utf8_text_as_utf8() {
    let mut buffer = FilterBuffer::from_bytes(b"caf\xe9");
    game_maker_x86_filter(&mut buffer, &HookParam::default());
    assert!(std::str::from_utf8(buffer.as_bytes()).is_ok());
    assert!(buffer.as_bytes().starts_with(b"caf"));
}
