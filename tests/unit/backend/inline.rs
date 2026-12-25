use super::*;
#[test]
fn code_protection_allowlist_rejects_non_executable_pages() {
    assert!(is_allowed_code_protection(PAGE_EXECUTE));
    assert!(is_allowed_code_protection(PAGE_EXECUTE_READ));
    assert!(is_allowed_code_protection(PAGE_EXECUTE_READWRITE));
    assert!(is_allowed_code_protection(PAGE_EXECUTE_WRITECOPY));
    assert!(!is_allowed_code_protection(PAGE_NOACCESS));
    assert!(!is_allowed_code_protection(0x04));
    assert!(!is_allowed_code_protection(PAGE_EXECUTE_READ | PAGE_GUARD));
}

#[test]
fn dispatch_drain_timeout_keeps_admission_closed_until_retry() {
    const TARGET: usize = usize::MAX - 14;
    register_dispatch_counter(TARGET, 0);
    let guard = begin_dispatch(TARGET).expect("counter is registered");
    let counter = close_dispatch_counter(TARGET).expect("counter is present");

    assert!(!wait_for_dispatch(&counter, Instant::now()));
    reopen_dispatch_counter(&counter);
    drop(guard);

    assert!(wait_for_dispatch(&counter, Instant::now()));
    assert!(take_dispatch_counter(TARGET).is_some());
}

#[test]
fn closing_dispatch_stops_new_callback_admission() {
    const TARGET: usize = usize::MAX - 13;
    register_dispatch_counter(TARGET, 0);
    let guard = begin_dispatch(TARGET).expect("counter is registered");
    let counter = close_dispatch_counter(TARGET).expect("counter is present");

    drop(guard);
    assert!(begin_dispatch(TARGET).is_none());
    assert!(wait_for_dispatch(&counter, Instant::now()));
    assert!(take_dispatch_counter(TARGET).is_some());
}

#[test]
fn dispatch_refuses_reentry_on_the_same_thread() {
    const OUTER: usize = usize::MAX - 12;
    const INNER: usize = usize::MAX - 11;
    register_dispatch_counter(OUTER, 0);
    register_dispatch_counter(INNER, 0);

    let outer = begin_dispatch(OUTER).expect("counter is registered");
    assert!(
        begin_dispatch(INNER).is_none(),
        "대상이 달라도 같은 스레드의 두 겹째는 막는다"
    );

    let other = std::thread::spawn(|| begin_dispatch(INNER).is_some());
    assert!(other.join().expect("thread joined"));

    drop(outer);
    let inner = begin_dispatch(INNER).expect("바깥이 끝나면 다시 받는다");
    drop(inner);

    assert!(take_dispatch_counter(OUTER).is_some());
    assert!(take_dispatch_counter(INNER).is_some());
}

#[test]
fn original_entry_reports_the_trampoline_while_the_hook_is_installed() {
    const TARGET: usize = usize::MAX - 10;
    const TRAMPOLINE: usize = 0xdead_beef;

    assert_eq!(original_entry(TARGET), None);
    register_dispatch_counter(TARGET, TRAMPOLINE);
    assert_eq!(original_entry(TARGET), Some(TRAMPOLINE));
    assert!(take_dispatch_counter(TARGET).is_some());

    register_dispatch_counter(TARGET, 0);
    assert_eq!(original_entry(TARGET), None);

    assert!(take_dispatch_counter(TARGET).is_some());
    assert_eq!(original_entry(TARGET), None);
}

#[test]
fn removal_blocked_by_a_running_callback_keeps_the_hook_and_can_be_retried() {
    let page = executable_page(&[0x90; 32]);
    let mut hook = unsafe { InlineHook::install(page, page + 0x100) }.expect("install");
    let guard = begin_dispatch(page).expect("hook accepts callbacks");
    let error = unsafe { hook.remove() }.expect_err("running callback must block removal");
    assert!(matches!(hook.warning(), Some(saved) if saved.to_string() == error.to_string()));
    assert!(hook.is_active() && !hook.is_disabled());
    assert_ne!(unsafe { *(page as *const u8) }, 0x90, "patch stays");
    drop(guard);
    assert!(begin_dispatch(page).is_some(), "admission is open again");
    unsafe { hook.remove() }.expect("second removal");
    assert_eq!(unsafe { *(page as *const u8) }, 0x90);
    assert!(begin_dispatch(page).is_none());
}

#[test]
fn two_removers_keep_admission_closed_until_both_finish() {
    const TARGET: usize = usize::MAX - 9;
    register_dispatch_counter(TARGET, 0);
    let first = close_dispatch_counter(TARGET).expect("counter");
    let second = close_dispatch_counter(TARGET).expect("counter");
    reopen_dispatch_counter(&first);
    assert!(begin_dispatch(TARGET).is_none());
    reopen_dispatch_counter(&second);
    assert!(begin_dispatch(TARGET).is_some());
    assert!(take_dispatch_counter(TARGET).is_some());
}

fn executable_page(code: &[u8]) -> usize {
    let page = unsafe {
        VirtualAlloc(
            ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        ptr::write_bytes(page as *mut u8, 0xc3, 0x1000);
        ptr::copy_nonoverlapping(code.as_ptr(), page as *mut u8, code.len());
    }
    page
}

#[cfg(test)]
fn decode_native(bytes: &[u8], ip: usize) -> Instruction {
    Decoder::with_ip(usize::BITS, bytes, ip as u64, DecoderOptions::NONE).decode()
}

fn decode_one(bytes: &[u8], ip: usize) -> Instruction {
    Decoder::with_ip(32, bytes, ip as u64, DecoderOptions::NONE).decode()
}

#[test]
fn code_padding_accepts_only_a_single_repeated_filler_byte() {
    assert!(is_code_padding(&[]));
    assert!(is_code_padding(&[0xcc, 0xcc]));
    assert!(is_code_padding(&[0x90, 0x90, 0x90]));
    assert!(is_code_padding(&[0x00]));
    assert!(!is_code_padding(&[0x55]));
    assert!(!is_code_padding(&[0xcc, 0x90]));
}

#[test]
fn stolen_flow_marks_ret_and_outward_jmp_as_function_end() {
    const TARGET: usize = 0x40_0000;

    const RET: &[u8] = &[0xc3];
    const JMP_OUT_OF_PATCH: &[u8] = &[0xeb, 0x20];
    const PUSH_EBP: &[u8] = &[0x55];
    assert!(matches!(
        classify_stolen(&decode_one(RET, TARGET), TARGET, 5),
        StolenFlow::Terminates
    ));
    assert!(matches!(
        classify_stolen(&decode_one(JMP_OUT_OF_PATCH, TARGET), TARGET, 5),
        StolenFlow::Terminates
    ));
    assert!(matches!(
        classify_stolen(&decode_one(PUSH_EBP, TARGET), TARGET, 5),
        StolenFlow::Continue
    ));
}

#[test]
fn stolen_flow_reports_a_branch_back_into_the_patch_area() {
    const TARGET: usize = 0x40_0000;
    const JMP_BACK_TO_TARGET: &[u8] = &[0xeb, 0xfb];
    let instruction = decode_one(JMP_BACK_TO_TARGET, TARGET + 3);
    let StolenFlow::Internal(dest) = classify_stolen(&instruction, TARGET, 5) else {
        panic!("패치 영역 안으로 되돌아오는 분기여야 한다");
    };
    assert_eq!(dest, TARGET);
}

#[test]
fn stolen_flow_rejects_a_loop_leaving_the_patch_area() {
    const TARGET: usize = 0x40_0000;
    const LOOP_OUT_OF_PATCH: &[u8] = &[0xe2, 0x20];
    const JECXZ_OUT_OF_PATCH: &[u8] = &[0xe3, 0x20];
    assert!(matches!(
        classify_stolen(&decode_one(LOOP_OUT_OF_PATCH, TARGET), TARGET, 5),
        StolenFlow::Unsupported
    ));
    assert!(matches!(
        classify_stolen(&decode_one(JECXZ_OUT_OF_PATCH, TARGET), TARGET, 5),
        StolenFlow::Unsupported
    ));
}

#[test]
fn relocation_shift_is_only_a_problem_before_the_branch_target() {
    const TARGET: usize = 0x40_0000;
    let instructions = [
        decode_one(&[0x55], TARGET),
        decode_one(&[0x8b, 0xec], TARGET + 1),
    ];
    assert!(!relocation_shifts_a_branch_target(
        &instructions,
        &[0, 1],
        3,
        TARGET + 3
    ));
    assert!(relocation_shifts_a_branch_target(
        &instructions,
        &[0, 2],
        4,
        TARGET + 3
    ));
    assert!(!relocation_shifts_a_branch_target(
        &instructions,
        &[0, 2],
        4,
        TARGET
    ));
}

#[test]
fn executable_pool_packs_many_slots_into_few_reservations() {
    const TARGET: usize = 0x40_0000;
    let slots: Vec<*mut u8> = (0..256)
        .map(|_| unsafe { allocate_executable_near(TARGET, TRAMPOLINE_SIZE) })
        .collect();
    assert!(slots.iter().all(|slot| !slot.is_null()));

    let mut sorted: Vec<usize> = slots.iter().map(|&slot| slot as usize).collect();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), slots.len(), "슬롯이 겹쳤다");

    let reservations = distinct_reservations(&sorted);
    assert!(
        reservations <= 8,
        "슬롯 256개가 예약 {reservations}개를 만들었다"
    );

    for slot in slots {
        release_executable(slot, TRAMPOLINE_SIZE);
    }
}

#[test]
fn released_slots_are_handed_out_again() {
    const TARGET: usize = 0x40_0000;
    let first = unsafe { allocate_executable_near(TARGET, CONTEXT_STUB_SIZE) };
    assert!(!first.is_null());
    release_executable(first, CONTEXT_STUB_SIZE);
    let second = unsafe { allocate_executable_near(TARGET, CONTEXT_STUB_SIZE) };
    assert_eq!(first, second, "돌려준 조각을 다시 내줘야 한다");
    release_executable(second, CONTEXT_STUB_SIZE);
}

#[cfg(test)]
fn distinct_reservations(addresses: &[usize]) -> usize {
    let mut bases = std::collections::HashSet::new();
    for &address in addresses {
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let read = unsafe {
            VirtualQuery(
                address as *const _,
                &raw mut info,
                std::mem::size_of_val(&info),
            )
        };
        assert_ne!(read, 0, "예약을 조회하지 못했다");
        bases.insert(info.AllocationBase as usize);
    }
    bases.len()
}

#[test]
fn relocation_reports_the_offset_of_a_rewritten_branch() {
    const TARGET: usize = 0x10_0000;
    const NEAR_TRAMPOLINE: u64 = 0x20_0000;
    let push = decode_native(&[0x55], TARGET);
    let short_je_out = decode_native(&[0x74, 0x40], TARGET + 1);
    let nop = decode_native(&[0x90], TARGET + 3);

    let (code, offsets) = relocate(&[push, short_je_out, nop], NEAR_TRAMPOLINE).unwrap();

    assert_eq!(offsets, [0, 1, 7]);
    assert_eq!(code[1..3], [0x0f, 0x84]);
    assert_eq!(code[7], 0x90);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn relocation_reports_the_offset_of_a_branch_that_left_the_rel32_range() {
    const TARGET: usize = 0x10_0000;
    const FAR_TRAMPOLINE: u64 = 0x7000_0000_0000;
    let push = decode_native(&[0x55], TARGET);
    let call_out = decode_native(&[0xe8, 0, 1, 0, 0], TARGET + 1);
    let nop = decode_native(&[0x90], TARGET + 6);

    let (code, offsets) = relocate(&[push, call_out, nop], FAR_TRAMPOLINE).unwrap();

    assert_eq!(offsets, [0, 1, 7]);
    assert_eq!(code[1..3], [0xff, 0x15]);
    assert_eq!(code[7], 0x90);
}

#[test]
fn a_terminated_thread_has_no_context_to_move() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};
    let thread = std::thread::spawn(|| {});
    let handle = thread.as_raw_handle();
    assert_eq!(
        unsafe { WaitForSingleObject(handle, 10_000) },
        WAIT_OBJECT_0
    );
    assert!(read_control_context(handle).unwrap().is_none());
}
