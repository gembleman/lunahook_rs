use super::*;
use crate::engine::DetectionEvidence;

#[test]
fn detect_requires_the_igs_sample_executable() {
    let adapter = IrongamesystemAdapter;
    let ok = DetectionEvidence::new(Architecture::X86, ["igs_sample.exe"]);
    assert_eq!(adapter.detect(&ok), DetectionResult::Match);
    let none = DetectionEvidence::new(Architecture::X86, Vec::<String>::new());
    assert_eq!(adapter.detect(&none), DetectionResult::NoMatch);
    assert!(adapter.is_engine_certain());
}

#[test]
fn trigger_request_targets_get_glyph_outline_w() {
    let request = irongamesystem_trigger_request();
    assert_eq!(request.module, GLYPH_W_MODULE);
    assert_eq!(request.function, GLYPH_W_SYMBOL);
    assert_eq!(request.function, "GetGlyphOutlineW");
}

#[cfg(target_arch = "x86")]
mod x86_trigger {
    use super::*;
    use crate::context::HookContext;

    fn empty_context() -> HookContext {
        unsafe { std::mem::zeroed() }
    }

    #[test]
    fn installs_candidate_when_ebp_chain_and_call_resolve() {
        let mut entry_frame = [0u8; 8];
        let mut code = [0x90u8; 0x40];
        let call_offset = 0x10usize;
        let rel: i32 = 0x50;
        code[call_offset] = 0xe8;
        code[call_offset + 1..call_offset + 5].copy_from_slice(&rel.to_le_bytes());
        let entry_addr = code.as_ptr() as usize;

        entry_frame[4..8].copy_from_slice(&(entry_addr as u32).to_le_bytes());
        let frame_addr = entry_frame.as_ptr() as usize;

        let mut ebp_slot = [0u8; 4];
        ebp_slot.copy_from_slice(&(frame_addr as u32).to_le_bytes());
        let ebp_addr = ebp_slot.as_ptr() as usize;

        let mut hook = empty_context();
        hook.ebp = ebp_addr;
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = irongamesystem_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Matched);
        let candidates = context.candidates();
        assert_eq!(candidates.len(), 1);
        let call_addr = entry_addr + call_offset;
        let expected_target = call_addr.wrapping_add(5).wrapping_add(rel as u32 as usize);
        assert_eq!(candidates[0].address, expected_target);
        assert_eq!(candidates[0].config.name, "IronGameSystem");
    }

    #[test]
    fn misses_when_ebp_is_unreadable() {
        let mut hook = empty_context();
        hook.ebp = 0;
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = irongamesystem_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }

    #[test]
    fn misses_when_no_call_opcode_within_scan_limit() {
        let mut entry_frame = [0u8; 8];
        let code = vec![0x90u8; CALL_SCAN_LIMIT + 0x10];
        let entry_addr = code.as_ptr() as usize;

        entry_frame[4..8].copy_from_slice(&(entry_addr as u32).to_le_bytes());
        let frame_addr = entry_frame.as_ptr() as usize;

        let mut ebp_slot = [0u8; 4];
        ebp_slot.copy_from_slice(&(frame_addr as u32).to_le_bytes());
        let ebp_addr = ebp_slot.as_ptr() as usize;

        let mut hook = empty_context();
        hook.ebp = ebp_addr;
        let mut context = DynamicHookContext::new(0x1234, &mut hook);

        let outcome = irongamesystem_trigger(&mut context);

        assert_eq!(outcome, TriggerOutcome::Miss);
        assert!(context.candidates().is_empty());
    }
}
