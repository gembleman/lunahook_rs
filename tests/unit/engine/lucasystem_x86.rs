use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_script_dll_and_iga() {
    let adapter = LucaSystem32Adapter;
    let input_match = DetectionEvidence::new(Architecture::X86, vec!["Script.dll", "data.iga"]);
    assert_eq!(adapter.detect(&input_match), DetectionResult::Match);

    let input_missing = DetectionEvidence::new(Architecture::X86, vec!["Script.dll"]);
    assert_eq!(adapter.detect(&input_missing), DetectionResult::NoMatch);
}

#[test]
fn discover_matches_lucasystem2_signature() {
    let adapter = LucaSystem32Adapter;
    let mut code = vec![0x90; 0x10];

    let sig = [0xCC, 0x83, 0xEC, 0x0C, 0x53, 0x55, 0x56];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "LucaSystem");
    assert_eq!(candidates[0].address, 0x00400000 + off + 1);
}

#[test]
fn igscript1_runs_first_and_emits_the_chs_twin_on_the_funcstart_probe() {
    let adapter = LucaSystem32Adapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x400];

    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    code[0x100..0x105].copy_from_slice(FUNCSTART);

    let sig = [
        0x81, 0xF9, 0x00, 0x01, 0x00, 0x00, 0x72, 0x10, 0x83, 0x3D, 0x30, 0x40, 0x50, 0x60, 0x00,
        0x74, 0x08, 0x57, 0x56, 0x83, 0xE7, 0x0F, 0x83, 0xE6, 0x0F, 0x3B, 0xFE,
    ];
    code[0x120..0x120 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();

    assert_eq!(candidates.len(), 2);

    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[0].config.name, "LucaSystem");
    assert!(
        candidates[0]
            .config
            .hook_type
            .contains(HookType::NO_CONTEXT)
    );
    assert!(candidates[0].config.text_fun.is_some());

    assert_eq!(candidates[1].address, base + 0x105);
    assert_eq!(candidates[1].config.name, "LucaSystem_chs");
    assert!(candidates[1].config.text_fun.is_some());
}

#[test]
fn igscript1_without_the_funcstart_probe_emits_one_hook() {
    let adapter = LucaSystem32Adapter;
    let base = 0x00400000usize;
    let mut code = vec![0x41; 0x400];
    code[0xfc..0x100].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc]);
    code[0x100] = 0x53;
    let sig = [
        0x81, 0xF9, 0x00, 0x01, 0x00, 0x00, 0x72, 0x10, 0x83, 0x3D, 0x30, 0x40, 0x50, 0x60, 0x00,
        0x74, 0x08, 0x57, 0x56, 0x83, 0xE7, 0x0F, 0x83, 0xE6, 0x0F, 0x3B, 0xFE,
    ];
    code[0x120..0x120 + sig.len()].copy_from_slice(&sig);

    let range = ScanRange::new(base, code, true).expect("range");
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let candidates = out.candidates();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x100);
}

#[test]
fn special_hook_igi_gates_the_size_window() {
    let text = b"abcde\0";
    let text_addr = text.as_ptr() as usize;
    let slots = [0usize, 0usize, text_addr, 6usize];
    let stack = slots.as_ptr() as *mut usize;

    let ctx = make_ctx(stack);
    let mut split = None;
    let mut buf = FilterBuffer::from_bytes(b"");
    special_hook_igi_2(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"abcde");

    let slots_small = [0usize, 0usize, text_addr, 5usize];
    let ctx = make_ctx(slots_small.as_ptr() as *mut usize);
    let mut split = None;
    let mut buf = FilterBuffer::from_bytes(b"");
    special_hook_igi_2(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"");

    let slots_wide = [0usize, 0usize, text_addr, 12usize];
    let ctx = make_ctx(slots_wide.as_ptr() as *mut usize);
    let mut buf = FilterBuffer::from_bytes(b"");
    special_hook_igi_2(&ctx, &HookParam::default(), &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), b"");
}

fn make_ctx(stack: *mut usize) -> HookContext {
    let mut ctx: HookContext = unsafe { std::mem::zeroed() };
    ctx.stack = stack;
    ctx
}

#[test]
fn filter_removes_fullwidth_and_remaps_punctuation() {
    let mut buf = FilterBuffer::from_bytes(b"a\x81\x43b\x81\x44c\xa2d  e");
    luca_system_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"ab c<d e");
}

#[test]
fn filter_remaps_neighbouring_letters_without_touching_kana() {
    let mut buf = FilterBuffer::from_bytes(b"\xa7\xa8\x82\xa5");
    buf.set_shiftjis(true);
    luca_system_filter(&mut buf, &HookParam::default());
    assert_eq!(buf.as_bytes(), b"\xe0\xe8\x82\xa5");
}
