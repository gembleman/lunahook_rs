use super::HookContext;

#[test]
fn stack_slot_address_rejects_integer_overflow() {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = usize::MAX as *mut usize;
    assert_eq!(context.stack_slot_address(0), Some(usize::MAX));
    assert_eq!(context.stack_slot_address(1), None);
    assert_eq!(context.stack_slot_ptr(1), None);
}
