#![cfg(windows)]

#[cfg(target_arch = "x86_64")]
use lunahook_rs::XmmRegister;
use lunahook_rs::{
    BytePattern, HookContext,
    backend::{
        inline::{InlineHook, begin_dispatch},
        veh::BreakpointCallback,
    },
    current_module, readable_range, scan_memory,
};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{cell::Cell, thread};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_READONLY,
    PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
};

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .expect("test lock")
}

#[test]
fn discovery_scans_current_module_and_rejects_invalid_ranges() {
    let _guard = serial();
    let module = current_module().expect("current module PE image");
    assert!(module.base() != 0 && module.size() > 0);
    assert!(module.contains(module.base()));

    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0, 0x1000);
        std::ptr::copy_nonoverlapping(
            [0x90u8, 0x90, 0xcc, 0x90].as_ptr(),
            (page + 0x40) as *mut u8,
            4,
        );
    }
    let pattern = BytePattern::parse("90 ?? cc").unwrap();
    assert_eq!(
        scan_memory(page, 0x1000, &pattern, false).unwrap(),
        vec![page + 0x40]
    );
    assert!(readable_range(1, 1).is_err());

    let mut old = 0;
    assert_ne!(
        unsafe { VirtualProtect(page as _, 0x1000, PAGE_READWRITE | PAGE_GUARD, &raw mut old) },
        0
    );
    assert!(readable_range(page, 1).is_err());
    assert!(scan_memory(page, 1, &pattern, false).is_err());
    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[test]
fn discovery_scans_across_adjacent_readable_regions_without_bridging_gaps() {
    let _guard = serial();
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x2000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0, 0x2000);
        std::ptr::copy_nonoverlapping([0xaau8, 0xbb, 0xcc].as_ptr(), (page + 0xffe) as *mut u8, 3);
    }
    let mut old = 0;
    assert_ne!(
        unsafe { VirtualProtect((page + 0x1000) as _, 0x1000, PAGE_READONLY, &raw mut old) },
        0
    );
    let pattern = BytePattern::parse("aa bb cc").unwrap();
    assert_eq!(
        scan_memory(page, 0x2000, &pattern, false).unwrap(),
        vec![page + 0xffe]
    );
    assert_ne!(unsafe { VirtualFree(page as _, 0, MEM_RELEASE) }, 0);
}

#[inline(never)]
extern "system" fn inline_target(mut value: i32) -> i32 {
    value = value.wrapping_mul(3);
    value.wrapping_add(7)
}

#[inline(never)]
extern "system" fn inline_detour(value: i32) -> i32 {
    value.wrapping_add(1000)
}

#[test]
fn inline_install_detour_trampoline_and_remove() {
    let _guard = serial();
    let target = inline_target as *const () as usize;
    let detour = inline_detour as *const () as usize;
    let call: extern "system" fn(i32) -> i32 = std::hint::black_box(inline_target);
    let before = call(2);
    let mut hook = unsafe { InlineHook::install(target, detour) }.expect("inline install");
    assert_eq!(call(2), 1002);
    let trampoline: extern "system" fn(i32) -> i32 =
        unsafe { std::mem::transmute(hook.trampoline()) };
    assert_eq!(trampoline(2), before);
    unsafe { hook.remove() }.expect("inline remove");
    assert_eq!(call(2), before);
}

#[inline(never)]
extern "system" fn context_target(mut value: i32) -> i32 {
    value = value.wrapping_mul(3);
    value.wrapping_add(7)
}

static CONTEXT_HITS: AtomicUsize = AtomicUsize::new(0);
static ARG_CAPTURE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn context_callback(context: *mut HookContext) {
    let context = unsafe { &mut *context };
    #[cfg(target_arch = "x86_64")]
    {
        ARG_CAPTURE.store(context.rcx, Ordering::SeqCst);
        context.rcx = 3;
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        *context.stack.add(1) = 3;
    }
    CONTEXT_HITS.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn inline_context_shim_preserves_xmm_and_stack_in_optimized_code() {
    let _guard = serial();
    CONTEXT_HITS.store(0, Ordering::SeqCst);
    ARG_CAPTURE.store(0, Ordering::SeqCst);
    let call: extern "system" fn(i32) -> i32 = std::hint::black_box(context_target);
    let expected = call(3);
    let mut hook = unsafe {
        InlineHook::install_with_context(context_target as *const () as usize, context_callback)
    }
    .expect("context install");
    assert_eq!(call(3), expected);
    assert_eq!(CONTEXT_HITS.load(Ordering::SeqCst), 1);
    #[cfg(target_arch = "x86_64")]
    assert_eq!(ARG_CAPTURE.load(Ordering::SeqCst), 3);
    unsafe { hook.remove() }.expect("context remove");
    assert_eq!(call(3), expected);
}

#[inline(never)]
extern "system" fn context_mutation_target(value: i32) -> i32 {
    value + 1
}

unsafe extern "C" fn context_mutation_callback(context: *mut HookContext) {
    let context = unsafe { &mut *context };
    context.eflags ^= 1;
    #[cfg(target_arch = "x86_64")]
    {
        context.rcx = 41;
        context.xmm[0] = XmmRegister {
            lo: 0x1122_3344_5566_7788,
            hi: 0x99aa_bbcc_ddee_ff00,
        };
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        *context.stack.add(1) = 41;
    }
}

#[test]
fn inline_context_callback_mutates_registers_and_flags_in_optimized_code() {
    let _guard = serial();
    let call: extern "system" fn(i32) -> i32 = std::hint::black_box(context_mutation_target);
    let mut hook = unsafe {
        InlineHook::install_with_context(
            context_mutation_target as *const () as usize,
            context_mutation_callback,
        )
    }
    .expect("context mutation install");
    assert_eq!(call(3), 42);
    unsafe { hook.remove() }.expect("context mutation remove");
    assert_eq!(call(3), 4);
}

#[inline(never)]
extern "system" fn batch_target_a(value: i32) -> i32 {
    value + 10
}

#[inline(never)]
extern "system" fn batch_target_b(value: i32) -> i32 {
    value + 20
}

static BATCH_HITS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn batch_callback(_context: *mut HookContext) {
    BATCH_HITS.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn inline_context_batch_changes_all_targets_in_one_apply_step() {
    let _guard = serial();
    BATCH_HITS.store(0, Ordering::SeqCst);
    let call_a: extern "system" fn(i32) -> i32 = std::hint::black_box(batch_target_a);
    let call_b: extern "system" fn(i32) -> i32 = std::hint::black_box(batch_target_b);

    let mut hooks = vec![
        unsafe {
            InlineHook::prepare_with_context(batch_target_a as *const () as usize, batch_callback)
        }
        .expect("batch prepare a"),
        unsafe {
            InlineHook::prepare_with_context(batch_target_b as *const () as usize, batch_callback)
        }
        .expect("batch prepare b"),
    ];

    assert_eq!(call_a(1), 11);
    assert_eq!(call_b(1), 21);
    assert_eq!(BATCH_HITS.load(Ordering::SeqCst), 0);

    unsafe { InlineHook::enable_batch(&mut hooks) }.expect("batch enable");
    assert_eq!(call_a(1), 11);
    assert_eq!(call_b(1), 21);
    assert_eq!(BATCH_HITS.load(Ordering::SeqCst), 2);

    unsafe { InlineHook::disable_batch(&mut hooks) }.expect("batch disable");
    assert_eq!(call_a(1), 11);
    assert_eq!(call_b(1), 21);
    assert_eq!(BATCH_HITS.load(Ordering::SeqCst), 2);
}

#[inline(never)]
extern "system" fn direct_batch_target(value: i32) -> i32 {
    value + 30
}

#[inline(never)]
extern "system" fn direct_batch_detour(value: i32) -> i32 {
    value + 300
}

#[test]
fn inline_direct_batch_disables_before_remove() {
    let _guard = serial();
    let call: extern "system" fn(i32) -> i32 = std::hint::black_box(direct_batch_target);
    let mut hooks = vec![
        unsafe {
            InlineHook::prepare(
                direct_batch_target as *const () as usize,
                direct_batch_detour as *const () as usize,
            )
        }
        .expect("direct batch prepare"),
    ];

    assert_eq!(call(1), 31);
    unsafe { InlineHook::enable_batch(&mut hooks) }.expect("direct batch enable");
    assert_eq!(call(1), 301);
    unsafe { InlineHook::disable_batch(&mut hooks) }.expect("direct batch disable");
    assert_eq!(call(1), 31);
    unsafe { hooks[0].remove() }.expect("disabled hook remove");
    assert_eq!(call(1), 31);
}

fn nop_function(len: usize) -> usize {
    let page = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            0x1000,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        )
    } as usize;
    assert_ne!(page, 0);
    unsafe {
        std::ptr::write_bytes(page as *mut u8, 0xc3, 0x1000);
        std::ptr::write_bytes(page as *mut u8, 0x90, len);
    }
    page
}

fn as_function(address: usize) -> extern "system" fn() {
    unsafe { std::mem::transmute::<usize, extern "system" fn()>(address) }
}

static LAYER_A_HITS: AtomicUsize = AtomicUsize::new(0);
static LAYER_B_HITS: AtomicUsize = AtomicUsize::new(0);
static LOWER_ENTRY: AtomicUsize = AtomicUsize::new(0);
static LOWER_HITS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn layer_a(_context: *mut HookContext) {
    LAYER_A_HITS.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn layer_b(_context: *mut HookContext) {
    LAYER_B_HITS.fetch_add(1, Ordering::SeqCst);
}

extern "system" fn lower_detour() {
    LOWER_HITS.fetch_add(1, Ordering::SeqCst);
    as_function(LOWER_ENTRY.load(Ordering::SeqCst))();
}

#[test]
fn single_install_and_remove_are_safe_while_other_threads_run_the_target() {
    let _guard = serial();
    let target = nop_function(20);
    let stop = AtomicBool::new(false);
    let calls = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    as_function(target)();
                    calls.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        for _ in 0..300 {
            let mut hook =
                unsafe { InlineHook::install_with_context(target, layer_a) }.expect("install");
            thread::yield_now();
            unsafe { hook.remove() }.expect("remove");
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert!(calls.load(Ordering::Relaxed) > 0);
    let bytes = unsafe { std::slice::from_raw_parts(target as *const u8, 20) };
    assert_eq!(bytes, [0x90; 20]);
}

#[test]
fn overlapping_targets_are_never_enabled_together() {
    let _guard = serial();
    let target = nop_function(64);
    let mut hooks = [0, 3, 32]
        .map(|offset| unsafe { InlineHook::prepare_with_context(target + offset, layer_a) })
        .map(|hook| hook.expect("prepare"));
    unsafe { InlineHook::enable_batch(&mut hooks) }.expect_err("overlap is reported");
    assert_eq!(
        hooks.each_ref().map(InlineHook::is_active),
        [true, false, true]
    );
    LAYER_A_HITS.store(0, Ordering::SeqCst);
    as_function(target)();
    assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 2);
    assert!(unsafe { InlineHook::install_with_context(target + 3, layer_a) }.is_err());
    unsafe { InlineHook::disable_batch(&mut hooks) }.expect("disable");
    drop(hooks);
    let bytes = unsafe { std::slice::from_raw_parts(target as *const u8, 64) };
    assert_eq!(bytes, [0x90; 64]);
}

#[test]
fn removing_one_of_two_hooks_at_the_same_address_keeps_the_other() {
    let _guard = serial();
    for remove_first_layer in [true, false] {
        let target = nop_function(32);
        let mut a = unsafe { InlineHook::install_with_context(target, layer_a) }.expect("a");
        let mut b = unsafe { InlineHook::install_with_context(target, layer_b) }.expect("b");
        LAYER_A_HITS.store(0, Ordering::SeqCst);
        LAYER_B_HITS.store(0, Ordering::SeqCst);
        as_function(target)();
        assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 1);
        assert_eq!(LAYER_B_HITS.load(Ordering::SeqCst), 1);
        let (gone, kept) = if remove_first_layer {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        unsafe { gone.remove() }.expect("remove one layer");
        assert!(
            begin_dispatch(target).is_some(),
            "the other hook still runs"
        );
        as_function(target)();
        let hits = [&LAYER_A_HITS, &LAYER_B_HITS].map(|hits| hits.load(Ordering::SeqCst));
        assert_eq!(hits, if remove_first_layer { [1, 2] } else { [2, 1] });
        unsafe { kept.remove() }.expect("remove last layer");
        assert!(begin_dispatch(target).is_none());
        assert_eq!(unsafe { *(target as *const u8) }, 0x90);
    }
}

#[test]
fn context_hook_stays_above_a_direct_detour_in_either_install_order() {
    let _guard = serial();
    for direct_first in [true, false] {
        let target = nop_function(32);
        let detour = lower_detour as *const () as usize;
        let mut context = None;
        if !direct_first {
            context = Some(unsafe { InlineHook::install_with_context(target, layer_a) });
        }
        let mut direct = unsafe { InlineHook::prepare(target, detour) }.expect("prepare");
        LOWER_ENTRY.store(direct.trampoline(), Ordering::SeqCst);
        unsafe { direct.enable() }.expect("enable direct");
        let mut context = context
            .unwrap_or_else(|| unsafe { InlineHook::install_with_context(target, layer_a) })
            .expect("context install");
        LAYER_A_HITS.store(0, Ordering::SeqCst);
        LOWER_HITS.store(0, Ordering::SeqCst);
        as_function(target)();
        assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 1);
        assert_eq!(LOWER_HITS.load(Ordering::SeqCst), 1);
        unsafe { direct.remove() }.expect("remove direct");
        as_function(target)();
        assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 2);
        assert_eq!(LOWER_HITS.load(Ordering::SeqCst), 1);
        unsafe { context.remove() }.expect("remove context");
        assert_eq!(unsafe { *(target as *const u8) }, 0x90);
    }
}

#[test]
fn removal_does_not_overwrite_code_changed_by_someone_else() {
    let _guard = serial();
    let target = nop_function(32);
    let first_byte = target as *mut u8;
    let mut hook = unsafe { InlineHook::install_with_context(target, layer_a) }.expect("install");
    let patched = unsafe { first_byte.read() };
    unsafe { first_byte.write(0xc3) };
    unsafe { hook.remove() }.expect_err("foreign code must be reported");
    assert!(hook.is_active() && !hook.is_disabled());
    assert_eq!(unsafe { first_byte.read() }, 0xc3);
    unsafe { first_byte.write(patched) };
    unsafe { hook.remove() }.expect("remove after the patch is back");
    assert_eq!(unsafe { first_byte.read() }, 0x90);
}

#[test]
fn a_hook_that_could_not_be_removed_is_kept_and_removed_later() {
    let _guard = serial();
    let target = nop_function(32);
    let first_byte = target as *mut u8;
    let hook = unsafe { InlineHook::install_with_context(target, layer_a) }.expect("install");
    let patched = unsafe { first_byte.read() };
    unsafe { first_byte.write(0xc3) };
    InlineHook::release_batch(vec![hook]).expect_err("foreign code must be reported");
    InlineHook::release_stranded().expect_err("the code is still foreign");
    unsafe { first_byte.write(patched) };
    LAYER_A_HITS.store(0, Ordering::SeqCst);
    as_function(target)();
    assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 1);
    InlineHook::release_stranded().expect("the patch is back");
    assert_eq!(unsafe { first_byte.read() }, 0x90);
    as_function(target)();
    assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 1);
}

static CALLEE_ENTERED: AtomicBool = AtomicBool::new(false);
static CALLEE_RELEASED: AtomicBool = AtomicBool::new(false);

extern "system" fn waiting_callee() {
    CALLEE_ENTERED.store(true, Ordering::SeqCst);
    while !CALLEE_RELEASED.load(Ordering::SeqCst) {
        thread::yield_now();
    }
}

fn caller_of(callee: extern "system" fn()) -> usize {
    const STUB_OFFSET: usize = 0x100;
    let page = nop_function(32);
    let callee = callee as *const () as usize;
    let write = |offset: usize, code: &[u8]| unsafe {
        std::ptr::copy_nonoverlapping(code.as_ptr(), (page + offset) as *mut u8, code.len());
    };
    let call: &[u8] = if cfg!(target_arch = "x86_64") {
        &[0xff, 0xd1]
    } else {
        &[0xff, 0x54, 0x24, 0x04]
    };
    write(0, call);
    if cfg!(target_arch = "x86_64") {
        let mut stub = vec![0x48, 0x83, 0xec, 0x20, 0x48, 0xb8];
        stub.extend_from_slice(&callee.to_le_bytes());
        stub.extend_from_slice(&[0xff, 0xd0, 0x48, 0x83, 0xc4, 0x20, 0xc3]);
        write(STUB_OFFSET, &stub);
    } else {
        let mut stub = vec![0xb8];
        stub.extend_from_slice(&callee.to_le_bytes());
        stub.extend_from_slice(&[0xff, 0xd0, 0xc3]);
        write(STUB_OFFSET, &stub);
    }
    page
}

#[test]
fn a_call_that_was_running_when_the_hook_came_returns_past_the_patch() {
    let _guard = serial();
    CALLEE_ENTERED.store(false, Ordering::SeqCst);
    CALLEE_RELEASED.store(false, Ordering::SeqCst);
    let target = caller_of(waiting_callee);
    let call = unsafe { std::mem::transmute::<usize, extern "C" fn(usize)>(target) };
    let running = thread::spawn(move || call(target + 0x100));
    while !CALLEE_ENTERED.load(Ordering::SeqCst) {
        thread::yield_now();
    }
    let mut hook = unsafe { InlineHook::install_with_context(target, layer_a) }.expect("install");
    CALLEE_RELEASED.store(true, Ordering::SeqCst);
    running.join().expect("the call returned into the patch");
    LAYER_A_HITS.store(0, Ordering::SeqCst);
    call(target + 0x100);
    assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 1);
    unsafe { hook.remove() }.expect("remove");
    call(target + 0x100);
    assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 1);
}

#[cfg(target_arch = "x86_64")]
static MISALIGNED_CALLBACKS: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn aligned_callback(_context: *mut HookContext) {
    #[repr(align(16))]
    struct Aligned([u8; 16]);
    let local = Aligned([0; 16]);
    let address = std::hint::black_box(std::ptr::from_ref(&local.0)) as usize;
    if std::hint::black_box(address) & 15 != 0 {
        MISALIGNED_CALLBACKS.fetch_add(1, Ordering::SeqCst);
    }
    LAYER_A_HITS.fetch_add(1, Ordering::SeqCst);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_hook_inside_a_function_gets_an_aligned_stack() {
    let _guard = serial();
    LAYER_A_HITS.store(0, Ordering::SeqCst);
    MISALIGNED_CALLBACKS.store(0, Ordering::SeqCst);
    let page = nop_function(40);
    unsafe {
        (page as *mut u8).write(0x50);
        ((page + 39) as *mut u8).write(0x59);
    }
    let mut hooks: Vec<_> = [page, page + 18]
        .into_iter()
        .map(|target| {
            unsafe { InlineHook::install_with_context(target, aligned_callback) }.expect("install")
        })
        .collect();
    as_function(page)();
    assert_eq!(LAYER_A_HITS.load(Ordering::SeqCst), 2);
    assert_eq!(MISALIGNED_CALLBACKS.load(Ordering::SeqCst), 0);
    for hook in &mut hooks {
        unsafe { hook.remove() }.expect("remove");
    }
}

unsafe extern "C" fn callback_using_a_watched_function(context: *mut HookContext) {
    let _dispatch = begin_dispatch(unsafe { (*context).callback_target() }).expect("dispatch");
    assert_eq!(std::hint::black_box(veh_target)(4), 10);
}

#[test]
fn a_function_used_by_a_callback_does_not_report_itself() {
    let _guard = serial();
    let hits = Arc::new(AtomicUsize::new(0));
    let callback: BreakpointCallback = {
        let hits = Arc::clone(&hits);
        Arc::new(move |_| {
            hits.fetch_add(1, Ordering::SeqCst);
        })
    };
    let mut watched = lunahook_rs::backend::veh::BreakpointHook::install(
        veh_target as *const () as usize,
        callback,
    )
    .expect("veh install");
    let target = nop_function(32);
    let mut hook =
        unsafe { InlineHook::install_with_context(target, callback_using_a_watched_function) }
            .expect("install");
    as_function(target)();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(std::hint::black_box(veh_target)(4), 10);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    unsafe { hook.remove() }.expect("remove");
    watched.remove().expect("veh remove");
}

#[inline(never)]
extern "system" fn veh_target(mut value: usize) -> usize {
    value = value.wrapping_add(1);
    value.wrapping_mul(2)
}

#[test]
fn veh_callback_single_step_and_remove() {
    let _guard = serial();
    let hits = Arc::new(AtomicUsize::new(0));
    let callback: BreakpointCallback = {
        let hits = Arc::clone(&hits);
        Arc::new(move |context| {
            hits.fetch_add(1, Ordering::SeqCst);
            std::hint::black_box(context.instruction_pointer());
        })
    };
    let mut hook = lunahook_rs::backend::veh::BreakpointHook::install(
        veh_target as *const () as usize,
        callback,
    )
    .expect("veh install");
    assert_eq!(veh_target(4), 10);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    hook.remove().expect("veh remove");
    assert_eq!(veh_target(4), 10);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn veh_concurrent_hits_reentrancy_and_remove_quiescence() {
    let _guard = serial();
    let hits = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(AtomicUsize::new(0));
    let remove_started = Arc::new(AtomicUsize::new(0));
    let callback: BreakpointCallback = {
        let hits = Arc::clone(&hits);
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        Arc::new(move |_context| {
            hits.fetch_add(1, Ordering::Relaxed);
            thread_local! { static REENTERED: Cell<bool> = const { Cell::new(false) }; }
            REENTERED.with(|active| {
                if !active.replace(true) {
                    let _ = veh_target(0);
                    active.set(false);
                }
            });
            if entered.fetch_add(1, Ordering::SeqCst) == 0 {
                while release.load(Ordering::Acquire) == 0 {
                    std::hint::spin_loop();
                }
            }
        })
    };
    let mut hook = lunahook_rs::backend::veh::BreakpointHook::install(
        veh_target as *const () as usize,
        callback,
    )
    .expect("veh stress install");
    let workers: Vec<_> = (0..4)
        .map(|_| thread::spawn(|| (0..256).map(|_| veh_target(3)).sum::<usize>()))
        .collect();
    while entered.load(Ordering::Acquire) == 0 {
        thread::yield_now();
    }

    let remove_started_for_thread = Arc::clone(&remove_started);
    let remover = thread::spawn(move || {
        remove_started_for_thread.store(1, Ordering::Release);
        hook.remove()
    });
    while remove_started.load(Ordering::Acquire) == 0 {
        thread::yield_now();
    }
    release.store(1, Ordering::Release);
    remover
        .join()
        .expect("remove thread")
        .expect("veh stress remove");
    for worker in workers {
        worker.join().expect("worker");
    }
    assert!(hits.load(Ordering::Relaxed) >= 4);
    assert_eq!(veh_target(3), 8);
}
