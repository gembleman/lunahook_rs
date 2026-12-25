use super::*;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
use crate::params::HookParam;

#[test]
fn detect_matches_on_npa_file() {
    let input = DetectionEvidence::new(Architecture::X86, ["data.npa"]);
    assert_eq!(NitroplusAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn detect_nitroplusplus_matches_on_system_dll() {
    let input = DetectionEvidence::new(Architecture::X86, ["system.dll"]);
    assert_eq!(NitroplusplusAdapter.detect(&input), DetectionResult::Match);
}

#[test]
fn discover_nitroplus_strategy1_locates_sub_esp_and_mbsinc() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x2000];

    bytes[0x100..0x103].copy_from_slice(&[0x83, 0xec, 0x20]);

    bytes[0x150..0x154].copy_from_slice(&[0xb0, 0x74, 0x53, 0x02]);

    let mbsinc_bytes = [
        0x8b, 0x0b, 0x51, 0xe8, 0x11, 0x22, 0x33, 0x44, 0x83, 0xc4, 0x04, 0x89, 0x03, 0x80, 0x38,
        0x00, 0x75, 0x01, 0x80, 0xbc, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x74, 0x02, 0x8b, 0x44,
        0x24, 0x04, 0x33, 0xf6, 0x3b, 0xc6, 0x74, 0x01, 0x68, 0x00, 0x02, 0x00, 0x00, 0x8d, 0x94,
        0x24, 0x11, 0x22, 0x33, 0x44, 0x56, 0x52, 0x89, 0x03, 0xe8, 0x55, 0x66, 0x77, 0x88,
    ];
    bytes[0x300..0x300 + mbsinc_bytes.len()].copy_from_slice(&mbsinc_bytes);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NitroplusAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].address, base + 0x100);
    assert_eq!(candidates[1].address, base + 0x302);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, -0x14 + (2 << 2));
    assert_eq!(hp.flags, HookType::CODEC_ANSI_BE);
}

#[test]
fn discover_nitroplus_strategy2_locates_call() {
    let base = 0x00400000;
    let mut bytes = vec![0x00; 0x1000];

    let sig2_bytes = [
        0x8d, 0xb4, 0x29, 0x11, 0x22, 0x33, 0x44, 0x74, 0x20, 0x8d, 0xbc, 0xbd, 0x55, 0x66, 0x77,
        0x88, 0x8b, 0x56, 0xb0, 0xe8, 0xaa, 0xbb, 0xcc, 0xdd,
    ];
    bytes[0x200..0x200 + sig2_bytes.len()].copy_from_slice(&sig2_bytes);

    let range = ScanRange::new(base, bytes, true).unwrap();
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = NitroplusAdapter.discover(&input);
    let candidates = res.candidates();

    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x200 + 14);

    let hp = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(hp.offset, Register::Edx.reg_offset());
    assert_eq!(hp.flags, HookType::CODEC_ANSI_BE);
}

#[test]
fn totono_text_fun_extracts_characters() {
    let dummy_hp = HookParam::default();
    let mut split = None;

    let mut context: HookContext = unsafe { std::mem::zeroed() };

    #[cfg(target_arch = "x86")]
    {
        context.ecx = 0x82a0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = 0x82a0;
    }
    let mut buf = FilterBuffer::new();
    totono_text_fun(&context, &dummy_hp, &mut buf, &mut split);
    assert_eq!(buf.as_bytes(), &[0x82, 0xa0]);

    #[cfg(target_arch = "x86")]
    {
        context.ecx = 0x41;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = 0x41;
    }
    let mut buf_ascii = FilterBuffer::new();
    totono_text_fun(&context, &dummy_hp, &mut buf_ascii, &mut split);
    assert_eq!(buf_ascii.as_bytes(), &[0x41]);
}

#[test]
fn nitroplus_sys_filter_strips_tags_and_whitespace() {
    let dummy_hp = HookParam::default();

    let mut buf = FilterBuffer::from_bytes(b"   <color=#ff0000>\x81@Hello\r\nWorld</color>   ");
    nitroplus_sys_filter(&mut buf, &dummy_hp);
    assert_eq!(buf.as_bytes(), b"Hello \nWorld   ");
}
