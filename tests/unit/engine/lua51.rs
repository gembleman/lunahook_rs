use super::*;
use crate::engine::{DetectionEvidence, ExportEvidence};

#[test]
fn detect_accepts_both_architectures_with_dll_evidence() {
    let adapter = Lua51Adapter;
    let x86 = DetectionEvidence::new(Architecture::X86, ["lua5.1.dll"]);
    assert_eq!(adapter.detect(&x86), DetectionResult::Match);
    let x64 = DetectionEvidence::new(Architecture::X64, ["lua51.dll"]);
    assert_eq!(adapter.detect(&x64), DetectionResult::Match);
    let unrelated = DetectionEvidence::new(Architecture::X86, ["runtime.rts"]);
    assert_eq!(adapter.detect(&unrelated), DetectionResult::NoMatch);
    let none = DetectionEvidence::new(Architecture::X64, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
}

#[test]
fn discover_resolves_lua_pushstring_from_either_module() {
    let adapter = Lua51Adapter;
    let via_51 = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("lua5.1.dll", "lua_pushstring", 0x1000)],
    );
    let candidates = adapter.discover(&via_51).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x1000);
    assert_eq!(candidates[0].config.architecture, Architecture::X64);

    let via_short = ExportEvidence::new(
        Architecture::X86,
        [ExportSymbol::new("LUA51.DLL", "lua_pushstring", 0x2000)],
    );
    let candidates = adapter.discover(&via_short).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x2000);
    assert_eq!(candidates[0].config.architecture, Architecture::X86);
}

#[test]
fn discover_is_no_match_for_other_symbols_or_modules() {
    let adapter = Lua51Adapter;
    let wrong_symbol = ExportEvidence::new(
        Architecture::X64,
        [
            ExportSymbol::new("lua5.1.dll", "lua_pushcclosure", 0x1000),
            ExportSymbol::new("lua51.dll", "lua_tolstring", 0x2000),
        ],
    );
    assert_eq!(adapter.discover(&wrong_symbol), DiscoveryResult::NoMatch);
    let wrong_module = ExportEvidence::new(
        Architecture::X64,
        [ExportSymbol::new("kernel32.dll", "lua_pushstring", 0x1000)],
    );
    assert_eq!(adapter.discover(&wrong_module), DiscoveryResult::NoMatch);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn text_fun_emits_argof_two_bytes_and_split() {
    let mut stack = vec![0usize; 64];
    let bytes = b"script string\0";
    let ptr = bytes.as_ptr() as usize;
    stack[2] = ptr;
    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.rdx = ptr;
    context.stack = stack.as_mut_ptr();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    lua51_text_fun(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"script string");
    assert_eq!(split, Some(1));

    let jp = "日本語\0".as_bytes();
    let ptr = jp.as_ptr() as usize;
    context.rdx = ptr;
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    lua51_text_fun(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), "日本語".as_bytes());
    assert_eq!(split, None);

    context.rdx = 0;
    let mut buffer = FilterBuffer::new();
    let mut split = Some(0);
    lua51_text_fun(&context, &HookParam::new(0), &mut buffer, &mut split);
    assert!(buffer.as_bytes().is_empty());
    assert_eq!(split, Some(1), "an empty string read stays vacuum-ASCII");
}
