use super::*;
use crate::engine::config::EmbedOp;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};

fn context_with_stack(stack: *mut usize) -> crate::context::HookContext {
    let mut context: crate::context::HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack;
    context
}

static BISHOP_PREFIX_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn detect_matches_bishop_and_bishop2() {
    let adapter1 = BishopAdapter;
    let input_pk = DetectionEvidence::new(Architecture::X86, vec!["GRAPHICS/PACK.PK"]);
    assert_eq!(adapter1.detect(&input_pk), DetectionResult::Match);

    let adapter2 = Bishop2Adapter;
    let input_bsa = DetectionEvidence::new(Architecture::X86, vec!["data.bsa"]);
    assert_eq!(adapter2.detect(&input_bsa), DetectionResult::Match);
}

#[test]
fn discover_matches_bishop1_signature() {
    let adapter = BishopAdapter;
    let mut code = vec![0x90; 0x10];

    let sig = [
        0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x08, 0x81, 0x3D, 0x11, 0x22, 0x33, 0x44, 0xA4, 0x03, 0x00,
        0x00, 0x74, 0x10, 0xA9, 0x00, 0x00, 0xFF, 0xFF,
    ];
    let off = code.len();
    code.extend_from_slice(&sig);
    code.extend_from_slice(&[0x90; 0x20]);

    let range = ScanRange::new(0x00400000, code, true).expect("range");
    let input = ScanEvidence::new(Architecture::X86, vec![range]);
    let res = adapter.discover(&input);
    let candidates = res.candidates();
    assert_eq!(candidates.len(), 1);

    assert_eq!(candidates[0].config.name, "bishop");
    assert_eq!(candidates[0].address, 0x00400000 + off);
}

#[test]
fn bishop_filter_stores_backslash_prefix_and_strips_literal_newline() {
    let _guard = BISHOP_PREFIX_TEST_LOCK.lock().unwrap();

    let mut units: Vec<u16> = vec![b'\\' as u16, b'1' as u16];
    units.extend("こんにちは".encode_utf16());
    units.push(b'\\' as u16);
    units.push(b'n' as u16);
    units.push(0x3000);
    units.push(0x3000);
    let mut buffer = FilterBuffer::from_utf16(&units);

    bishop_filter(&mut buffer, &HookParam::default());

    assert_eq!(
        &*BISHOP_ESCAPE_PREFIX.lock().unwrap(),
        &vec![b'\\' as u16, b'1' as u16]
    );
    assert_eq!(String::from_utf16_lossy(&buffer.as_utf16()), "こんにちは");
}

#[test]
fn bishop_filter_clears_prefix_without_backslash_prefix() {
    let _guard = BISHOP_PREFIX_TEST_LOCK.lock().unwrap();
    *BISHOP_ESCAPE_PREFIX.lock().unwrap() = vec![b'\\' as u16, b'1' as u16];

    let mut buffer = FilterBuffer::from_utf16(&"plain\\n　".encode_utf16().collect::<Vec<u16>>());
    bishop_filter(&mut buffer, &HookParam::default());

    assert!(BISHOP_ESCAPE_PREFIX.lock().unwrap().is_empty());
    assert_eq!(String::from_utf16_lossy(&buffer.as_utf16()), "plain");
}

#[test]
fn bishop_embed_callback_writes_prefix_plus_translated_to_stack_slot_two() {
    let _guard = BISHOP_PREFIX_TEST_LOCK.lock().unwrap();
    *BISHOP_ESCAPE_PREFIX.lock().unwrap() = vec![b'\\' as u16, b'1' as u16];

    let mut slots = [0usize; 3];
    let context = context_with_stack(slots.as_mut_ptr());
    let translated: Vec<u8> = "OK".encode_utf16().flat_map(u16::to_le_bytes).collect();

    let write = bishop_embed_callback(&HookConfig::bishop2_embed(), &context, &translated)
        .expect("embed result");

    let expected_slot = slots.as_ptr() as usize + 2 * std::mem::size_of::<usize>();
    let expected_units: Vec<u16> = "\\1OK".encode_utf16().collect();
    let mut expected_bytes: Vec<u8> = expected_units
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    expected_bytes.extend_from_slice(&[0, 0]);

    assert_eq!(
        write.ops,
        vec![EmbedOp::PointerToMemory {
            slot_address: expected_slot,
            buffer: expected_bytes,
        }]
    );
}

#[test]
fn bishop1_config_is_unaffected_by_embed_wiring() {
    let config = HookConfig::bishop1();
    assert!(config.filter.is_none());
    assert!(config.text_fun.is_none());
    assert!(!config.hook_type.contains(HookType::EMBED_ABLE));
}
