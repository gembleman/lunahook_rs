use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

#[test]
fn detect_matches_rio_arc_and_chip_arc() {
    let adapter = WillPlus32Adapter;
    let input_match = DetectionEvidence::new(Architecture::X86, vec!["Rio.arc", "Chip00.arc"]);
    assert_eq!(adapter.detect(&input_match), DetectionResult::Match);

    let input_rio_only = DetectionEvidence::new(Architecture::X86, vec!["Rio.arc"]);
    assert_eq!(adapter.detect(&input_rio_only), DetectionResult::NoMatch);

    let input_x64 = DetectionEvidence::new(Architecture::X64, vec!["Rio.arc", "Chip00.arc"]);
    assert!(matches!(
        adapter.detect(&input_x64),
        DetectionResult::Unsupported { .. }
    ));
}

#[test]
fn discover_matches_willplus1_signature() {
    let adapter = WillPlus32Adapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x81, 0xEC, 0xB4, 0x00, 0x00, 0x00, 0x8B, 0x84, 0x24, 0xC4, 0x00, 0x00, 0x00, 0x53,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "WillPlus");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}

fn pattern_bytes(spec: &str) -> Vec<u8> {
    spec.split_whitespace()
        .map(|token| {
            if token == "??" {
                0
            } else {
                u8::from_str_radix(token, 16).expect("16진수 패턴")
            }
        })
        .collect()
}

fn discovered_names(spec: &str, suffix: &[u8]) -> Vec<&'static str> {
    let mut code = vec![0xcc; 16];
    code.extend_from_slice(&pattern_bytes(spec));
    code.extend_from_slice(suffix);
    code.resize(code.len() + 32, 0x90);
    let range = ScanRange::new(0x00400000, code, true).expect("검색 범위");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    WillPlus32Adapter
        .discover(&input)
        .candidates()
        .iter()
        .map(|candidate| candidate.config.name)
        .collect()
}

#[test]
fn original_direct_patterns_are_discovered() {
    let cases = [
        (MEMCPY_SIG, "WillPlus3_memcpy"),
        (ANSI_SCENARIO_SIG, "EmbedWillplusA"),
        (WIDE_SCENARIO_1_SIG, "EmbedWillplusW1"),
        (WIDE_SCENARIO_2_SIG, "EmbedWillplusW2"),
        (WIDE_NAME_SIG, "EmbedWillplusW3"),
        (WIDE_OTHER_SIG, "EmbedWillplusW4"),
        (EXTRA_2_SIG, "WillPlus_extra2"),
        (WILLPLUS_6_SIG, "WillPlus6"),
        (WILL_X_SIG, "willAN"),
        (WILLPLUS_5_SIG, "WillPlus5"),
        (WILLPLUS_7_SIG_1, "WillPlus7"),
        (WILLPLUS_7_SIG_2, "WillPlus7"),
    ];
    for (pattern, expected) in cases {
        let names = discovered_names(pattern, &[]);
        assert!(
            names.contains(&expected),
            "{expected} 패턴을 찾지 못함: {names:?}"
        );
    }
}

#[test]
fn utf16_candidates_send_the_utf16_wire_flag() {
    let cases = [
        (MEMCPY_SIG, "WillPlus3_memcpy"),
        (WIDE_SCENARIO_1_SIG, "EmbedWillplusW1"),
        (WIDE_SCENARIO_2_SIG, "EmbedWillplusW2"),
        (WIDE_NAME_SIG, "EmbedWillplusW3"),
        (WIDE_OTHER_SIG, "EmbedWillplusW4"),
        (WILLPLUS_6_SIG, "WillPlus6"),
        (WILLPLUS_5_SIG, "WillPlus5"),
    ];
    for (pattern, expected) in cases {
        let mut code = vec![0xcc; 16];
        code.extend_from_slice(&pattern_bytes(pattern));
        code.resize(code.len() + 32, 0x90);
        let range = ScanRange::new(0x00400000, code, true).expect("검색 범위");
        let input = ScanEvidence::new(Architecture::X86, vec![range]);
        let candidate = WillPlus32Adapter
            .discover(&input)
            .candidates()
            .iter()
            .find(|candidate| candidate.config.name == expected)
            .copied()
            .expect("UTF-16 후보");

        assert_eq!(candidate.config.extraction.encoding, SourceEncoding::Utf16);
        assert!(
            candidate.config.hook_type.contains(HookType::CODEC_UTF16),
            "{expected}에 UTF-16 wire 플래그가 없음"
        );
    }
}

#[test]
fn original_dynamic_register_pattern_checks_tail() {
    let names = discovered_names("81 F9 00 30 00 00", &[0, 0, 0, 0, 0, 0x85, 0xc9]);
    assert!(names.contains(&"WillPlus3"));
}

#[test]
fn willplus7_uses_utf16_character_mode() {
    let mut code = vec![0xcc; 16];
    code.extend_from_slice(&pattern_bytes(WILLPLUS_7_SIG_1));
    code.resize(code.len() + 32, 0x90);
    let range = ScanRange::new(0x00400000, code, true).expect("검색 범위");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let candidate = WillPlus32Adapter
        .discover(&input)
        .candidates()
        .iter()
        .find(|candidate| candidate.config.name == "WillPlus7")
        .copied()
        .expect("WillPlus7 후보");

    assert!(candidate.config.hook_type.contains(HookType::USING_CHAR));
}

#[test]
fn second_wide_scenario_reads_edi() {
    let text = [0x3042_u16, 0x3044, 0];
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.edi = text.as_ptr() as usize;
        context.ecx = 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdi = text.as_ptr() as usize;
        context.rcx = 0;
    }

    let mut buffer = FilterBuffer::new();
    let mut split = None;
    wide_scenario_from_edi(&context, &HookParam::default(), &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), &[0x42, 0x30, 0x44, 0x30]);
    assert_eq!(split, Some(FIXED_SPLIT_VALUE));
}

#[test]
fn extra_filter_removes_original_control_codes() {
    let units: Vec<u16> = "%XS12\\n　앞{원문:읽기}%P뒤{원문;읽기}"
        .encode_utf16()
        .collect();
    let mut buffer = FilterBuffer::from_utf16(&units);

    extra_filter(&mut buffer, &HookParam::default());

    let output: Vec<u16> = buffer
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    assert_eq!(String::from_utf16_lossy(&output), "앞원문뒤원문");
}

#[test]
fn ansi_scenario_adds_glyph_caller_hook() {
    let base = 0x0010_0000usize;
    let glyph = 0x7584_d690usize;
    let mut code = vec![0x41; 0x4000];
    code[0x1000..0x1006].copy_from_slice(&[0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x55]);
    code[0x1200..0x1202].copy_from_slice(&[0xff, 0x15]);
    code[0x1202..0x1206].copy_from_slice(&((base + 0x3000) as u32).to_le_bytes());
    code[0x3000..0x3004].copy_from_slice(&(glyph as u32).to_le_bytes());
    let ansi = pattern_bytes(ANSI_SCENARIO_SIG);
    code[0x500..0x500 + ansi.len()].copy_from_slice(&ansi);
    let range = ScanRange::new(base, code, true).expect("검색 범위");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);

    let candidates = WillPlus32Adapter
        .discover_full(&input, Some(glyph))
        .candidates()
        .to_vec();

    assert!(
        candidates.iter().any(|candidate| {
            candidate.config.name == "EmbedWillplus_other" && candidate.address == base + 0x1005
        }),
        "후보: {:?}",
        candidates
            .iter()
            .map(|candidate| (candidate.config.name, candidate.address))
            .collect::<Vec<_>>()
    );

    let other = candidates
        .iter()
        .find(|candidate| candidate.config.name == "EmbedWillplus_other")
        .expect("EmbedWillplus_other 후보가 있어야 한다");
    assert_eq!(
        other.config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(8)))
    );
}

#[test]
fn original_enclosing_function_patterns_are_discovered() {
    for (pattern, expected) in [
        (WILLPLUS_19915_SIG, "WillPlus_1.9.9.15"),
        (WILLPLUS_1610_SIG, "WillPlus.1.6.1.0"),
    ] {
        let names = discovered_names(pattern, &[]);
        assert!(
            names.contains(&expected),
            "{expected} 패턴을 찾지 못함: {names:?}"
        );
    }
}

#[test]
fn control_trim_keeps_plain_uppercase_suffixes() {
    assert_eq!(trim_ascii(b"%LFhello%L%P%W"), b"hello");
    assert_eq!(trim_ascii(b"HELLO"), b"HELLO");

    let decorated: Vec<u16> = "%LFhello%L%P%W".encode_utf16().collect();
    let plain: Vec<u16> = "hello".encode_utf16().collect();
    assert_eq!(trim_utf16(&decorated), plain);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn utf16_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn utf16_units_null_terminated(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus_w1_embed_writes_ecx_and_trims_control_tokens() {
    let origin = utf16_units_null_terminated("%LFhello%L%P%W");
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = origin.as_ptr() as usize;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = origin.as_ptr() as usize;
    }

    let translated = utf16_bytes("world");
    let write = willplus_w1_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
        .expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Ecx,
            buffer: utf16_bytes("%LFworld%L%P%W"),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus_w1_embed_skips_when_translation_matches_trimmed_original() {
    let origin = utf16_units_null_terminated("%LFhello%L%P%W");
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = origin.as_ptr() as usize;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = origin.as_ptr() as usize;
    }

    let translated = utf16_bytes("hello");
    assert!(
        willplus_w1_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
            .is_none()
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus_w2_embed_writes_edi() {
    let origin = utf16_units_null_terminated("plain");
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.edi = origin.as_ptr() as usize;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdi = origin.as_ptr() as usize;
    }

    let translated = utf16_bytes("changed");
    let write = willplus_w2_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
        .expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Edi,
            buffer: utf16_bytes("changed"),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus_w3_embed_writes_ecx() {
    let origin = utf16_units_null_terminated("name");
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = origin.as_ptr() as usize;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = origin.as_ptr() as usize;
    }

    let translated = utf16_bytes("이름");
    let write = willplus_w3_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
        .expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Ecx,
            buffer: utf16_bytes("이름"),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus_w4_embed_writes_edx() {
    let origin = utf16_units_null_terminated("edx text");
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.edx = origin.as_ptr() as usize;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdx = origin.as_ptr() as usize;
    }

    let translated = utf16_bytes("edx changed");
    let write = willplus_w4_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
        .expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Edx,
            buffer: utf16_bytes("edx changed"),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus3_embed_writes_stack_slot_seven_with_prefixappendfix() {
    let origin = utf16_units_null_terminated("%N%Whello%P");
    let mut slots = [0usize; 8];
    slots[7] = origin.as_ptr() as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    let translated = utf16_bytes("world");
    let write = willplus3_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
        .expect("embed result");
    let expected_slot = slots.as_mut_ptr() as usize + 7 * std::mem::size_of::<usize>();

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: utf16_bytes("%N%Wworld%P"),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus_19915_embed_writes_eax_with_prefixappendfix() {
    let origin = utf16_units_null_terminated("%N%Whello%P");
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.eax = origin.as_ptr() as usize;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rax = origin.as_ptr() as usize;
    }

    let translated = utf16_bytes("world");
    let write =
        willplus_19915_embed_callback(&HookConfig::willplus_x86_19915(), &context, &translated)
            .expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Eax,
            buffer: utf16_bytes("%N%Wworld%P"),
        }]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus_1610_embed_writes_edx_with_prefixappendfix() {
    let origin = utf16_units_null_terminated("%N%Whello%P");
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.edx = origin.as_ptr() as usize;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rdx = origin.as_ptr() as usize;
    }

    let translated = utf16_bytes("world");
    let write =
        willplus_1610_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
            .expect("embed result");

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToRegister {
            register: Register::Edx,
            buffer: utf16_bytes("%N%Wworld%P"),
        }]
    );
}

#[test]
fn newly_ported_names_have_engine_embed_callbacks() {
    let embed_willplus3 = string_config(
        "EmbedWillplus3",
        HookType::EMBED_ABLE,
        stack(7),
        SourceEncoding::Utf16,
    );
    assert!(embed_willplus3.embed_fun().is_some());

    let willplus_1610 = string_config(
        "WillPlus.1.6.1.0",
        HookType::NO_CONTEXT | HookType::EMBED_ABLE,
        ExtractionSource::Register(Register::Edx),
        SourceEncoding::Utf16,
    );
    assert!(willplus_1610.embed_fun().is_some());

    assert!(HookConfig::willplus_x86_19915().embed_fun().is_some());

    for name in [
        "EmbedWillplusW1",
        "EmbedWillplusW2",
        "EmbedWillplusW3",
        "EmbedWillplusW4",
    ] {
        let cfg = string_config(
            name,
            HookType::NO_CONTEXT | HookType::EMBED_ABLE,
            ExtractionSource::Register(Register::Ecx),
            SourceEncoding::Utf16,
        );
        assert!(
            cfg.embed_fun().is_some(),
            "{name}에 embed_fun이 연결되어야 한다"
        );
        assert!(HookConfig::EMBED_FUN_NAMES.contains(&name));
    }
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"EmbedWillplus3"));
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"WillPlus_1.9.9.15"));
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"WillPlus.1.6.1.0"));
}

#[test]
fn willplus_a_rebuild_appends_suffix_and_drops_prefix() {
    let bytes = willplus_a_rebuild(b"translated\0", b"%L%P", 100);
    assert_eq!(bytes, b"translated%L%P\0");
}

#[test]
fn willplus_a_rebuild_truncates_to_capacity() {
    let bytes = willplus_a_rebuild(b"abcdef\0", b"", 3);
    assert_eq!(bytes, b"abc\0");
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus5_embed_rewrites_the_ecx_object_in_place() {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = 0x1000;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = 0x1000;
    }

    let translated = utf16_bytes("hi");
    let write = willplus5_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
        .expect("write");
    let mut expected_inline: Vec<u8> = "hi".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    expected_inline.extend_from_slice(&[0, 0]);
    assert_eq!(
        write.ops,
        vec![
            EmbedOp::InPlace {
                address: 0x1000,
                bytes: expected_inline,
            },
            EmbedOp::InPlace {
                address: 0x1000 + 0x10,
                bytes: {
                    let mut bytes = 2usize.to_ne_bytes().to_vec();
                    bytes.extend_from_slice(&2usize.to_ne_bytes());
                    bytes
                },
            },
        ]
    );
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn willplus5_embed_swaps_the_pointer_for_long_text() {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.ecx = 0x2000;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = 0x2000;
    }

    let translated = utf16_bytes("0123456789");
    let write = willplus5_embed_callback(&HookConfig::willplus_x86_main(), &context, &translated)
        .expect("write");
    assert!(matches!(
        write.ops[0],
        EmbedOp::PointerToMemory {
            slot_address: 0x2000,
            ..
        }
    ));
}

#[test]
fn willplus5_is_registered_for_embed_write_back() {
    assert!(HookConfig::EMBED_FUN_NAMES.contains(&"WillPlus5"));
}
