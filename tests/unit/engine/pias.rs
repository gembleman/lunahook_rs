use super::*;
use crate::engine::ScanEvidence;
use crate::engine::test_support::{assert_discover_wrong_arch, detection};

struct FakeAcp936;
impl CodepageConverter for FakeAcp936 {
    fn to_wide(&self, codepage: u32, bytes: &[u8]) -> Option<Vec<u16>> {
        match codepage {
            936 => Some(
                bytes
                    .chunks(2)
                    .map(|p| {
                        if p.len() == 2 {
                            u16::from_le_bytes([p[1], p[0]])
                        } else {
                            p[0] as u16
                        }
                    })
                    .collect(),
            ),
            _ => Some(bytes.iter().map(|&b| b as u16).collect()),
        }
    }
    fn from_wide(&self, _codepage: u32, text: &[u16]) -> Vec<u8> {
        text.iter().flat_map(|u| u.to_be_bytes()).collect()
    }
    fn get_acp(&self) -> u32 {
        936
    }
}

#[test]
fn detect_matches_either_file_arm() {
    let adapter = PiasAdapter;
    assert_eq!(
        adapter.detect(&detection(ARM1_FILES)),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(ARM2_FILES)),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["graph.dat"])),
        DetectionResult::NoMatch
    );
    assert!(!adapter.is_engine_certain());
}

#[test]
fn charset_table_decodes_the_embedded_resource_once() {
    clear_charset();
    let table = ensure_charset(&FakeAcp936);
    assert!(!table.is_empty());

    let again = ensure_charset(&FakeAcp936);
    assert!(Arc::ptr_eq(&table, &again));

    assert_eq!(
        charset_table(&FakeAcp936).len(),
        CHARSET_RESOURCE.len().div_ceil(2)
    );
}

#[test]
fn discover_prefers_h1_and_falls_back_to_h2() {
    let adapter = PiasAdapter;

    let mut code = vec![0x90u8; 0x80];
    let h2_sig = [
        0x8bu8, 0x44, 0x24, 0x0c, 0x83, 0xec, 0x10, 0x85, 0xc0, 0x11, 0x11, 0x11, 0x11, 0x75, 0x20,
        0xb8, 0xff, 0x0f, 0x00, 0x00, 0x22, 0x22, 0x22, 0x22, 0x83, 0xc4, 0x08, 0xc3, 0x8b, 0x7c,
        0x24, 0x30, 0x8b, 0x4c, 0x24, 0x34, 0x8b, 0xc7, 0x81, 0xe1, 0xff, 0xff, 0x00, 0x00, 0x0f,
        0xaf, 0xc7, 0x0f, 0xaf, 0xc1, 0x99, 0x83, 0xe2, 0x07, 0x03, 0xc2, 0x8b, 0xe8, 0xc1, 0xfd,
        0x03, 0x83, 0xff, 0x18, 0x74, 0x40, 0x83, 0xff, 0x08, 0x75, 0x50,
    ];
    code[0x20..0x20 + h2_sig.len()].copy_from_slice(&h2_sig);
    let range = ScanRange::new(0x401000, code, true).unwrap();
    let result = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    let DiscoveryResult::Found(candidates) = result else {
        panic!("expected h2 candidates");
    };
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, 0x401000 + 0x20);
    assert_eq!(
        candidates[0].config.hook_type,
        HookType::CODEC_UTF16 | HookType::USING_CHAR
    );
}

#[test]
fn no_signature_is_no_match_and_x64_is_unsupported() {
    let adapter = PiasAdapter;
    let empty = ScanRange::new(0x1000000, vec![0x90; 0x100], true).unwrap();
    assert_eq!(
        adapter.discover(&ScanEvidence::new(Architecture::X86, vec![empty])),
        DiscoveryResult::NoMatch
    );
    assert_discover_wrong_arch(
        adapter.discover(&ScanEvidence::new(Architecture::X64, Vec::new())),
        Architecture::X86,
        Architecture::X64,
    );
}
