use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn ctx_with_stack(s: *mut usize) -> HookContext {
    #[cfg(target_arch = "x86_64")]
    {
        HookContext {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rdi: 0,
            rsi: 0,
            rbp: 0,
            rsp: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            eflags: 0,
            stack: s,
            xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 16],
        }
    }
    #[cfg(target_arch = "x86")]
    {
        HookContext {
            eflags: 0,
            edi: 0,
            esi: 0,
            ebp: 0,
            esp: 0,
            ebx: 0,
            edx: 0,
            ecx: 0,
            eax: 0,
            stack: s,
            xmm: [crate::context::XmmRegister { lo: 0, hi: 0 }; 8],
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        HookContext {
            instruction_pointer: 0,
            stack: s,
        }
    }
}

#[test]
fn detect_requires_all_three_arc_files() {
    let adapter = ArcSystemWorksAdapter;
    let full = DetectionEvidence::new(
        Architecture::X86,
        vec![
            "DATA/text/0.lst",
            "DATA/STORY/SCRIPT/a.PAC",
            "DATA/STORY/image/b.HIP",
        ],
    );
    assert_eq!(adapter.detect(&full), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["DATA/text/0.lst"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn discover_hooks_the_last_signature_byte() {
    let adapter = ArcSystemWorksAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG);
    let sig_off = 0x100;
    for (i, b) in sig.bytes().iter().enumerate() {
        bytes[sig_off + i] = *b;
    }

    assert_eq!(sig.bytes().last(), Some(&0xe8));
    let expected = 0x10000 + sig_off + sig.bytes().len() - 1;

    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].address, expected);
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::CODEC_UTF16));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.flags.contains(HookType::FULL_STRING));
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[test]
fn text_fun_repaints_stack_slot_one_as_wide_string() {
    let hp = HookParam::default();
    let text: Vec<u16> = "テキスト".encode_utf16().collect();
    let mut wide = text.clone();
    wide.push(0);
    let mut stack = [0usize, wide.as_ptr() as usize];
    let ctx = ctx_with_stack(stack.as_mut_ptr());
    let mut buf = FilterBuffer::from_bytes(b"old");
    arc_system_works_text_fun(&ctx, &hp, &mut buf, &mut None);
    assert_eq!(buf.as_utf16(), text);
}

#[test]
fn filter_collapses_ruby_to_the_inner_reading() {
    let hp = HookParam::default();
    let ruby: Vec<u16> = "<ruby>漢<rt>かん</rt></ruby>".encode_utf16().collect();
    let mut buf = FilterBuffer::from_utf16(&ruby);
    arc_system_works_filter(&mut buf, &hp);

    let expected: Vec<u16> = "漢".encode_utf16().collect();
    assert_eq!(buf.as_utf16(), expected);
}
