use super::*;
use crate::engine::Architecture;
#[cfg(target_arch = "x86_64")]
use crate::engine::config::X64StackSlot;
use crate::engine::config::{
    ExtractionSource, ExtractionSpec, Indirection, Register, SourceEncoding,
};
use crate::engine::pipeline::ExtractOutput;
use crate::text::{ChannelTextSink, HookIdentity, TextReadOptions};
use std::sync::atomic::{AtomicUsize, Ordering};

fn test_candidate(address: usize) -> HookCandidate {
    HookCandidate {
        address,
        config: HookConfig {
            architecture: Architecture::host(),
            name: "live-test",
            hook_type: HookType::USING_STRING,
            extraction: ExtractionSpec {
                source: ExtractionSource::Register(Register::Rax),
                encoding: SourceEncoding::Utf8,
                read: TextReadOptions::null_terminated(32),
                indirect: Indirection::Direct,
                length_offset: None,
                padding: 0,
            },
            split: None,
            filter: None,
            text_fun: None,
            line_separator: &[],
        },
    }
}

fn empty_context() -> HookContext {
    unsafe { std::mem::zeroed() }
}

fn wait_until(mut predicate: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if predicate() {
            return;
        }
        std::thread::yield_now();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(predicate(), "timed out waiting for dynamic trigger worker");
}

#[cfg(target_arch = "x86_64")]
fn embed_state(source: ExtractionSource, flags: HookType, padding: u64) -> InstalledState {
    let config = HookConfig {
        architecture: Architecture::host(),
        name: "embed-test",
        hook_type: flags,
        extraction: ExtractionSpec {
            source,
            encoding: SourceEncoding::Utf8,
            read: TextReadOptions::null_terminated(64),
            indirect: if flags.contains(HookType::DATA_INDIRECT) {
                Indirection::Indirect {
                    index: std::mem::size_of::<usize>() as i32,
                }
            } else {
                Indirection::Direct
            },
            length_offset: None,
            padding,
        },
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    };
    let param = HookParam {
        address: 1,
        flags,
        ..HookParam::default()
    };
    let (sink, _) = ChannelTextSink::bounded(1);
    InstalledState {
        identity: HookIdentity::new(1, 1),
        config,
        param,
        emitter: TextEmitter::new(Arc::new(sink)),
        line_separator: Arc::from([]),
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn embed_after_new_retargets_register_and_indirect_slot() {
    let flags = HookType::USING_STRING | HookType::EMBED_ABLE | HookType::EMBED_AFTER_NEW;
    let state = embed_state(ExtractionSource::Register(Register::Rax), flags, 0);
    let origin = b"old\0";
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.rax = origin.as_ptr() as usize;
    apply_embed_response(&state, &mut context, &origin[..3], b"translated");
    assert_ne!(context.rax, origin.as_ptr() as usize);
    assert_eq!(
        unsafe { std::slice::from_raw_parts(context.rax as *const u8, 11) },
        b"translated\0"
    );

    let mut slots = [0usize; 2];
    slots[1] = origin.as_ptr() as usize;
    let state = embed_state(
        ExtractionSource::Register(Register::Rax),
        flags | HookType::DATA_INDIRECT,
        0,
    );
    context.rax = slots.as_mut_ptr() as usize;
    apply_embed_response(&state, &mut context, &origin[..3], b"translated");
    assert_ne!(slots[1], origin.as_ptr() as usize);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn embed_after_new_retargets_stack_slot() {
    let flags = HookType::USING_STRING | HookType::EMBED_ABLE | HookType::EMBED_AFTER_NEW;
    let state = embed_state(
        ExtractionSource::Stack(crate::engine::config::StackSlot::X64(X64StackSlot(1))),
        flags,
        0,
    );
    let origin = b"old\0";
    let mut slots = [0usize; 2];
    slots[1] = origin.as_ptr() as usize;
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();
    apply_embed_response(&state, &mut context, &origin[..3], b"new");
    assert_ne!(slots[1], origin.as_ptr() as usize);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn embed_after_overwrite_is_bounded_and_uses_padding() {
    let flags = HookType::USING_STRING | HookType::EMBED_ABLE | HookType::EMBED_AFTER_OVERWRITE;
    let state = embed_state(ExtractionSource::Register(Register::Rax), flags, 1);
    let mut data = [b' '; 8];
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.rax = data.as_mut_ptr() as usize - 1;
    apply_embed_response(&state, &mut context, b"old data", b"translated text");
    assert_eq!(&data, b"transla\0");
}

#[cfg(target_arch = "x86")]
#[test]
fn embed_qlie_pointer_to_register_at_writes_length_prefixed_buffer() {
    let _guard = crate::engine::qlie::QLIE_EMBED_STATE_TEST_LOCK
        .lock()
        .unwrap();

    let config = HookConfig::embed_qlie();
    let param = config.hook_param(1).expect("EmbedQLIE parameter");
    let (sink, _) = ChannelTextSink::bounded(1);
    let state = InstalledState {
        identity: HookIdentity::new(1, 1),
        config,
        param,
        emitter: TextEmitter::new(Arc::new(sink)),
        line_separator: Arc::from([]),
    };

    let text: &[u8] = &[0x82, 0xa0, 0x82, 0xa2, 0x82, 0xa4];
    let mut arg = Vec::new();
    arg.extend_from_slice(&(text.len() as u32).to_le_bytes());
    arg.extend_from_slice(text);
    arg.push(0);
    let edx = arg.as_ptr() as usize + 4;

    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.edx = edx;

    let mut buffer = crate::filters::FilterBuffer::default();
    let mut split = None;
    crate::engine::qlie::qlie_embed_text_fun(
        &context,
        &crate::params::HookParam::default(),
        &mut buffer,
        &mut split,
    );
    assert_eq!(buffer.as_bytes(), text);

    apply_embed_response(&state, &mut context, text, b"HELLO\0");

    assert_ne!(context.edx, edx);
    let len = unsafe { *(context.edx as *const u32).sub(1) };
    assert_eq!(len, 5);
    let written = unsafe { std::slice::from_raw_parts(context.edx as *const u8, 5) };
    assert_eq!(written, b"HELLO");
    let nul = unsafe { *(context.edx as *const u8).add(5) };
    assert_eq!(nul, 0);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn text_fun_embed_callback_retargets_the_text_union_argument() {
    let config = HookConfig::minori_embed();
    let param = config.hook_param(1).expect("Minori parameter");
    let (sink, _) = ChannelTextSink::bounded(1);
    let state = InstalledState {
        identity: HookIdentity::new(1, 1),
        config,
        param,
        emitter: TextEmitter::new(Arc::new(sink)),
        line_separator: Arc::from([]),
    };

    let mut object = [0u8; 32];
    object[..6].copy_from_slice(b"source");
    object[16..24].copy_from_slice(&6usize.to_ne_bytes());
    object[24..32].copy_from_slice(&6usize.to_ne_bytes());
    let mut slots = [object.as_mut_ptr() as usize];
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = slots.as_mut_ptr();

    apply_embed_response(&state, &mut context, b"source", b"translated");

    assert_ne!(slots[0], object.as_mut_ptr() as usize);
    let size = unsafe { (slots[0] as *const usize).add(2).read() };
    assert_eq!(size, 10);
    let text = unsafe { std::slice::from_raw_parts(slots[0] as *const u8, size) };
    assert_eq!(text, b"translated");
}

#[test]
fn live_trigger_rearms_on_miss_and_stops_after_match() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1001;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    arm_trigger(ADDRESS, TriggerRearmPolicy::OnMiss, move |context| {
        let call = seen.fetch_add(1, Ordering::SeqCst);
        if call == 0 {
            TriggerOutcome::Miss
        } else {
            context.install(test_candidate(0x7fff_2001));
            TriggerOutcome::Matched
        }
    });

    let mut hook = empty_context();
    run_live_trigger(ADDRESS, &mut hook, |_| DynamicInstallReport::default());
    run_live_trigger(ADDRESS, &mut hook, |candidates| DynamicInstallReport {
        requested: candidates.len(),
        installed: candidates.len(),
        ..Default::default()
    });
    run_live_trigger(ADDRESS, &mut hook, |_| DynamicInstallReport::default());

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(!disarm_trigger(ADDRESS));
}

#[test]
fn live_trigger_rearms_after_install_failure() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1002;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    arm_trigger(
        ADDRESS,
        TriggerRearmPolicy::OnInstallFailure,
        move |context| {
            seen.fetch_add(1, Ordering::SeqCst);
            context.install(test_candidate(0x7fff_2002));
            TriggerOutcome::Matched
        },
    );

    let mut hook = empty_context();
    run_live_trigger(ADDRESS, &mut hook, |candidates| DynamicInstallReport {
        requested: candidates.len(),
        failed: candidates.len(),
        ..Default::default()
    });
    wait_until(|| trigger_is_armed(ADDRESS));
    run_live_trigger(ADDRESS, &mut hook, |candidates| DynamicInstallReport {
        requested: candidates.len(),
        installed: candidates.len(),
        ..Default::default()
    });

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(!disarm_trigger(ADDRESS));
}

#[test]
fn rearm_does_not_replace_a_new_trigger() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1003;
    let marker = Arc::new(AtomicUsize::new(0));
    let first_marker = Arc::clone(&marker);
    arm_trigger(ADDRESS, TriggerRearmPolicy::Always, move |_| {
        first_marker.fetch_add(1, Ordering::SeqCst);
        let next_marker = Arc::clone(&first_marker);
        arm_trigger(ADDRESS, TriggerRearmPolicy::Never, move |_| {
            next_marker.fetch_add(10, Ordering::SeqCst);
            TriggerOutcome::Matched
        });
        TriggerOutcome::Matched
    });

    let mut hook = empty_context();
    run_live_trigger(ADDRESS, &mut hook, |_| DynamicInstallReport::default());
    run_live_trigger(ADDRESS, &mut hook, |_| DynamicInstallReport::default());
    run_live_trigger(ADDRESS, &mut hook, |_| DynamicInstallReport::default());

    assert_eq!(marker.load(Ordering::SeqCst), 11);
    assert!(!disarm_trigger(ADDRESS));
}

#[test]
fn live_trigger_blocks_reentry() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1004;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    arm_trigger(ADDRESS, TriggerRearmPolicy::Never, move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        let mut nested = empty_context();
        run_live_trigger(ADDRESS, &mut nested, |_| DynamicInstallReport::default());
        TriggerOutcome::Matched
    });

    let mut hook = empty_context();
    run_live_trigger(ADDRESS, &mut hook, |_| DynamicInstallReport::default());

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!disarm_trigger(ADDRESS));
}

#[test]
fn install_success_completion_can_disarm_sibling_without_rearming() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1005;
    const SIBLING: usize = 0x7fff_1006;
    arm_trigger(SIBLING, TriggerRearmPolicy::Never, |_| TriggerOutcome::Miss);
    arm_trigger(
        ADDRESS,
        TriggerRearmPolicy::OnMissOrInstallFailure,
        move |context| {
            context.on_install_success(move |report| {
                assert_eq!(report.installed, 1);
                disarm_trigger(SIBLING);
            });
            context.install(test_candidate(0x7fff_2005));
            TriggerOutcome::Matched
        },
    );

    let mut hook = empty_context();
    run_live_trigger(ADDRESS, &mut hook, |candidates| DynamicInstallReport {
        requested: candidates.len(),
        installed: candidates.len(),
        ..Default::default()
    });

    wait_until(|| !trigger_is_armed(SIBLING));
    assert!(!disarm_trigger(ADDRESS));
    assert!(!disarm_trigger(SIBLING));
}

#[test]
fn dynamic_candidates_have_a_hard_batch_cap() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1007;
    arm_trigger(ADDRESS, TriggerRearmPolicy::Never, |context| {
        for index in 0..150 {
            context.install(test_candidate(0x7fff_3000 + index));
        }
        TriggerOutcome::Matched
    });

    let mut hook = empty_context();
    let requested = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requested);
    run_live_trigger(ADDRESS, &mut hook, move |candidates| {
        seen.store(candidates.len(), Ordering::SeqCst);
        DynamicInstallReport::default()
    });

    wait_until(|| requested.load(Ordering::SeqCst) == 100);
    assert!(!disarm_trigger(ADDRESS));
}

#[test]
fn dynamic_installer_runs_on_the_worker_thread() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1008;
    let caller = std::thread::current().id();
    let (thread_tx, thread_rx) = std::sync::mpsc::sync_channel(1);
    arm_trigger(ADDRESS, TriggerRearmPolicy::Never, |context| {
        context.install(test_candidate(0x7fff_3008));
        TriggerOutcome::Matched
    });

    let mut hook = empty_context();
    run_live_trigger(ADDRESS, &mut hook, move |_| {
        thread_tx.send(std::thread::current().id()).unwrap();
        DynamicInstallReport {
            requested: 1,
            installed: 1,
            ..Default::default()
        }
    });

    let worker = thread_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("dynamic installer worker did not run");
    assert_ne!(worker, caller);
    assert!(!disarm_trigger(ADDRESS));
}

#[test]
fn stale_generation_drops_queued_install_and_completion_before_reconnect() {
    let _serial = run_serial();
    const BLOCKER: usize = 0x7fff_1009;
    const ADDRESS: usize = 0x7fff_100a;
    let generation = current_trigger_generation();
    let (blocker_started_tx, blocker_started_rx) = std::sync::mpsc::sync_channel(1);
    let (blocker_release_tx, blocker_release_rx) = std::sync::mpsc::sync_channel(1);
    let (invalidated_tx, invalidated_rx) = std::sync::mpsc::sync_channel(1);
    let old_install = Arc::new(AtomicUsize::new(0));
    let old_complete = Arc::new(AtomicUsize::new(0));

    arm_trigger(BLOCKER, TriggerRearmPolicy::Never, |context| {
        context.install(test_candidate(0x7fff_3009));
        TriggerOutcome::Matched
    });
    let mut hook = empty_context();
    run_live_trigger(BLOCKER, &mut hook, move |_| {
        blocker_started_tx.send(()).unwrap();
        blocker_release_rx.recv().unwrap();
        advance_trigger_generation();
        invalidated_tx.send(()).unwrap();
        DynamicInstallReport {
            requested: 1,
            installed: 1,
            ..Default::default()
        }
    });

    blocker_started_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("generation blocker did not start");

    let old_install_seen = Arc::clone(&old_install);
    let old_complete_seen = Arc::clone(&old_complete);
    arm_trigger(
        ADDRESS,
        TriggerRearmPolicy::OnInstallFailure,
        move |context| {
            let completion_seen = Arc::clone(&old_complete_seen);
            context.on_install_success(move |_| {
                completion_seen.fetch_add(1, Ordering::SeqCst);
            });
            context.install(test_candidate(0x7fff_300a));
            TriggerOutcome::Matched
        },
    );
    run_live_trigger(ADDRESS, &mut hook, move |_| {
        old_install_seen.fetch_add(1, Ordering::SeqCst);
        DynamicInstallReport {
            requested: 1,
            installed: 1,
            ..Default::default()
        }
    });

    blocker_release_tx.send(()).unwrap();

    invalidated_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("generation was not invalidated by the worker");

    let new_install = Arc::new(AtomicUsize::new(0));
    let new_install_seen = Arc::clone(&new_install);
    arm_trigger(ADDRESS, TriggerRearmPolicy::Never, |context| {
        context.install(test_candidate(0x7fff_3010));
        TriggerOutcome::Matched
    });
    run_live_trigger(ADDRESS, &mut hook, move |_| {
        new_install_seen.fetch_add(1, Ordering::SeqCst);
        DynamicInstallReport {
            requested: 1,
            installed: 1,
            ..Default::default()
        }
    });

    wait_until(|| new_install.load(Ordering::SeqCst) == 1);
    assert_eq!(old_install.load(Ordering::SeqCst), 0);
    assert_eq!(old_complete.load(Ordering::SeqCst), 0);
    assert!(!disarm_trigger(ADDRESS));
    assert_ne!(generation, current_trigger_generation());
}

#[test]
fn live_trigger_request_arms_at_the_resolved_address() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1100;
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let request = LiveTriggerRequest::new(
        "gdi32.dll",
        "GetGlyphOutlineA",
        TriggerRearmPolicy::Never,
        move |context| {
            seen.fetch_add(1, Ordering::SeqCst);
            context.install(test_candidate(0x7fff_3100));
            TriggerOutcome::Matched
        },
    );

    let armed = request.arm(|module, function| {
        assert_eq!(module, "gdi32.dll");
        assert_eq!(function, "GetGlyphOutlineA");
        Some(ADDRESS)
    });
    assert!(armed);
    assert!(trigger_is_armed(ADDRESS));

    let mut hook = empty_context();
    run_live_trigger(ADDRESS, &mut hook, |candidates| DynamicInstallReport {
        requested: candidates.len(),
        installed: candidates.len(),
        ..Default::default()
    });

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!disarm_trigger(ADDRESS));
}

#[test]
fn live_trigger_request_is_ignored_when_name_resolution_fails() {
    let _serial = run_serial();
    const ADDRESS: usize = 0x7fff_1101;
    let request = LiveTriggerRequest::new(
        "gdi32.dll",
        "GetGlyphOutlineA",
        TriggerRearmPolicy::Never,
        |_context| TriggerOutcome::Matched,
    );

    let armed = request.arm(|_module, _function| None);

    assert!(!armed);
    assert!(!trigger_is_armed(ADDRESS));
}

#[test]
fn dynamic_queue_full_is_nonblocking_and_returns_the_job_for_safe_rearm() {
    let _serial = run_serial();
    const BLOCKER: usize = 0x7fff_100b;
    let generation = current_trigger_generation();
    let queue = DynamicInstallQueue::new();
    let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);

    let first = test_dynamic_job(BLOCKER, generation, move |_| {
        started_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        DynamicInstallReport {
            requested: 1,
            installed: 1,
            ..Default::default()
        }
    });
    assert!(queue.try_enqueue(first).is_ok());
    started_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("queue worker did not start the blocking job");

    for index in 0..DYNAMIC_INSTALL_QUEUE_CAPACITY {
        assert!(
            queue
                .try_enqueue(test_dynamic_job(BLOCKER + index + 1, generation, |_| {
                    DynamicInstallReport {
                        requested: 1,
                        installed: 1,
                        ..Default::default()
                    }
                }))
                .is_ok()
        );
    }

    let rejected = match queue.try_enqueue(test_dynamic_job(
        BLOCKER + DYNAMIC_INSTALL_QUEUE_CAPACITY + 1,
        generation,
        |_| DynamicInstallReport::default(),
    )) {
        Err(job) => job,
        Ok(()) => panic!("full queue accepted an unbounded job"),
    };
    assert_eq!(rejected.candidate_count, 1);

    release_tx.send(()).unwrap();
    queue.shutdown();
}

fn test_dynamic_job(
    address: usize,
    generation: u64,
    installer: impl FnOnce(Vec<HookCandidate>) -> DynamicInstallReport + Send + 'static,
) -> DynamicInstallJob {
    let trigger = ArmedTrigger {
        fun: Arc::new(|_| TriggerOutcome::Matched),
        rearm: TriggerRearmPolicy::OnInstallFailure,
        generation,
    };
    DynamicInstallJob {
        address,
        trigger,
        generation,
        outcome: TriggerOutcome::Matched,
        execution_failed: false,
        candidate_count: 1,
        rearm_prevented: false,
        candidates: vec![test_candidate(address + 0x100)],
        installer: Some(Box::new(installer)),
        completion: None,
    }
}

#[test]
fn decode_event_utf8_round_trip() {
    let config = HookConfig {
        architecture: Architecture::X64,
        name: "t",
        hook_type: crate::params::HookType::USING_STRING.union(crate::params::HookType::CODEC_UTF8),
        extraction: ExtractionSpec {
            source: ExtractionSource::Register(Register::Rax),
            encoding: SourceEncoding::Utf8,
            read: TextReadOptions::null_terminated(16 * 1024),
            indirect: Indirection::Direct,
            length_offset: None,
            padding: 0,
        },
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    };
    let identity = crate::text::HookIdentity::new(1, 0x1000);
    let text_context = crate::text::TextContext {
        thread_id: Some(7),
        instruction_pointer: 0x1000,
        stack_pointer: 0x2000,
        retn: 0x3000,
        split: None,
    };
    let output = ExtractOutput {
        bytes: "こんにちは".as_bytes().to_vec(),
        split: None,
        retn: 0,
    };
    let event = decode_event(identity, text_context, &config, output).unwrap();
    assert_eq!(event.text, "こんにちは");
}

#[cfg(windows)]
#[test]
fn decode_event_ansi_uses_the_declared_codepage() {
    let config = HookConfig {
        architecture: Architecture::X64,
        name: "t",
        hook_type: crate::params::HookType::USING_STRING,
        extraction: ExtractionSpec {
            source: ExtractionSource::Register(Register::Rax),
            encoding: SourceEncoding::Ansi { codepage: 932 },
            read: TextReadOptions::null_terminated(16 * 1024),
            indirect: Indirection::Direct,
            length_offset: None,
            padding: 0,
        },
        split: None,
        filter: None,
        text_fun: None,
        line_separator: &[],
    };
    let identity = crate::text::HookIdentity::new(1, 0x1000);
    let text_context = crate::text::TextContext {
        thread_id: Some(7),
        instruction_pointer: 0x1000,
        stack_pointer: 0x2000,
        retn: 0x3000,
        split: None,
    };
    let output = ExtractOutput {
        bytes: vec![0x82, 0xa0],
        split: None,
        retn: 0,
    };

    let event = decode_event(identity, text_context, &config, output).unwrap();
    assert_eq!(event.text, "あ");
    assert!(!event.replaced_invalid);
}

#[test]
fn process_reader_rejects_null() {
    let reader = ProcessMemoryReader;
    assert!(reader.read(0, 8).is_none());
    assert!(reader.read(0x1000, 0).is_none());
}

#[test]
fn leaked_embed_buffers_stay_readable_after_many_calls() {
    let first_address = leak_embed_buffer(vec![0xAB, 0x00]);
    assert_ne!(first_address, 0);

    for value in 0..64u8 {
        assert_ne!(leak_embed_buffer(vec![value, 0]), 0);
    }

    let first_bytes = unsafe { std::slice::from_raw_parts(first_address as *const u8, 2) };
    assert_eq!(first_bytes, [0xAB, 0x00]);
}

#[test]
fn read_run_stops_at_a_terminator_before_an_unreadable_page() {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    };
    const PAGE: usize = 0x1000;
    let base = unsafe { VirtualAlloc(std::ptr::null(), PAGE * 3, MEM_RESERVE, PAGE_READWRITE) };
    assert!(!base.is_null());
    let committed = unsafe { VirtualAlloc(base, PAGE * 2, MEM_COMMIT, PAGE_READWRITE) };
    assert!(!committed.is_null());
    let base = base as usize;
    let write = |address: usize, bytes: &[u8]| unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
    };
    let reader = ProcessMemoryReader;

    for unit in [1usize, 2, 4] {
        let text: Vec<u8> = [0x41u8, 0, 0, 0].into_iter().take(unit).collect();
        let mut stored = text.repeat(3);
        stored.extend(std::iter::repeat_n(0u8, unit));

        let at_end = base + PAGE * 2 - stored.len();
        write(at_end, &stored);
        assert_eq!(read_run(&reader, at_end, 4096, unit), Some(text.repeat(3)));

        let straddling = base + PAGE - unit - unit / 2;
        write(straddling, &stored);
        assert_eq!(
            read_run(&reader, straddling, 4096, unit),
            Some(text.repeat(3))
        );
    }

    write(base + PAGE * 2 - 2, b"AB");
    assert_eq!(read_run(&reader, base + PAGE * 2 - 2, 4096, 1), None);
    unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) };
}
