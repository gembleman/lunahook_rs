use super::*;
use crate::context::HookContext;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn context_with_stack(stack: *mut usize) -> HookContext {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

#[test]
fn detect_requires_all_eight_usi_files() {
    let adapter = GjAdapter;
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec![
                "back.usi",
                "battle.usi",
                "bgm.usi",
                "intermission.usi",
                "scenario.usi",
                "status.usi",
                "system.usi",
                "title.usi",
            ]
        )),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&DetectionEvidence::new(
            Architecture::X86,
            vec!["scenario.usi"]
        )),
        DetectionResult::NoMatch
    );
}

#[test]
fn signature_resolves_to_funcstart() {
    let adapter = GjAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x200..0x200 + sig.len()].copy_from_slice(&sig);

    bytes[0x1c0] = 0x55;
    bytes[0x1c1] = 0x8b;
    bytes[0x1c2] = 0xec;
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x1c0);
            assert_eq!(candidates[0].config.name, "GJ");
            assert!(candidates[0].config.text_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn text_fun_filters_commands_and_splits() {
    let script = b"name \x82\xe5\x82\xad@n\0tail";
    let mut stack = vec![0usize; 8];
    stack[3] = script.as_ptr() as usize;
    let ctx = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    gj_text_fun(&ctx, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), b"\x82\xe5\x82\xad");
    assert_eq!(split, Some(b'n' as usize));
}

#[test]
fn text_fun_drops_other_commands() {
    let script = b"voice \xE3\x82\x86\xE3\x81\x8D\0";
    let mut stack = vec![0usize; 8];
    stack[3] = script.as_ptr() as usize;
    let ctx = context_with_stack(stack.as_mut_ptr());
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    gj_text_fun(&ctx, &HookParam::default(), &mut buffer, &mut split);
    assert!(buffer.is_empty());
    assert!(split.is_none());
}
