use super::*;

#[test]
fn hook_param_defaults_to_ascii() {
    let mut hp = HookParam::new(0x1234);
    assert_eq!(hp.address, 0x1234);
    assert!(hp.is_ascii());
    hp.flags.insert(HookType::CODEC_UTF16);
    assert!(!hp.is_ascii());
}
