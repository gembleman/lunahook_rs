use super::*;
use crate::engine::{ExportEvidence, ExportSymbol};

#[test]
fn discover_resolves_agtk_and_cocos_exports() {
    let exports = [
        ExportSymbol::new("game.exe", AGTK_SYMBOLS[0], 0x401000),
        ExportSymbol::new("game.exe", AGTK_SYMBOLS[3], 0x402000),
        ExportSymbol::new(COCOS2D_MODULE, COCOS2D_SYMBOL, 0x601000),
    ];
    let input = ExportEvidence::new(Architecture::X86, exports);
    let res = PixelGameMakerMvAdapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[0].address, 0x401000);
    assert_eq!(candidates[0].config.name, "updateText");
    assert_eq!(candidates[1].address, 0x402000);
    assert_eq!(candidates[1].config.name, "updateTextRender");
    assert_eq!(candidates[2].address, 0x601000);
    assert_eq!(candidates[2].config.name, "getCString");
    let hp = candidates[2]
        .config
        .hook_param(candidates[2].address)
        .unwrap();
    assert!(hp.flags.contains(HookType::FULL_STRING));
}

#[test]
fn cstring_filter_drops_ascii_and_path_lines() {
    let hp = HookParam::default();
    let mut buf = FilterBuffer::from_bytes("テキスト".as_bytes());
    get_c_string_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), "テキスト".as_bytes());

    let mut buf = FilterBuffer::from_bytes("data:text/plain".as_bytes());
    get_c_string_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"");

    let mut buf = FilterBuffer::from_bytes(b"plain");
    get_c_string_filter(&mut buf, &hp);
    assert_eq!(buf.as_bytes(), b"");
}
