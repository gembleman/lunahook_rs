use super::*;
use crate::engine::DetectionEvidence;
use crate::engine::test_support::{assert_wrong_arch, detection, evidence, executable};

fn cb_range(
    base: usize,
    add_off: usize,
    cmp_off: usize,
    mov_off: usize,
    call_off: usize,
) -> Vec<u8> {
    let mut bytes = vec![0x41; 0x4000];

    bytes[add_off] = 3;
    bytes[add_off + 1] = 0x45;
    bytes[add_off + 2] = 0x08;

    bytes[cmp_off] = 0x3d;
    bytes[cmp_off + 1] = 0xff;
    bytes[cmp_off + 2] = 0x07;
    bytes[cmp_off + 3] = 0x00;
    bytes[cmp_off + 4] = 0x00;

    bytes[mov_off] = 0xb8;
    bytes[mov_off + 1] = 0x01;
    bytes[mov_off + 2] = 0x10;
    bytes[mov_off + 3] = 0x00;
    bytes[mov_off + 4] = 0x00;

    let aligned = (base + mov_off) & !0xf;
    bytes[call_off] = 0xe8;
    let rel = (aligned as u32)
        .wrapping_sub(base as u32)
        .wrapping_sub(call_off as u32)
        .wrapping_sub(4);
    bytes[call_off + 1..call_off + 5].copy_from_slice(&rel.to_le_bytes());

    bytes[call_off + 5] = 0x83;
    bytes[call_off + 6] = 0xc4;
    bytes[call_off + 7] = 0x04;
    bytes
}

#[test]
fn detect_is_documented_no_match_and_gates_x64() {
    let adapter = CaramelBoxAdapter;
    assert_eq!(
        adapter.detect(&detection(&["trial.bin"])),
        DetectionResult::NoMatch
    );
    assert_eq!(adapter.detect(&detection(&[])), DetectionResult::NoMatch);
    let x64 = DetectionEvidence::new(Architecture::X64, ["trial.bin"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn discover_resolves_the_operand_chain_to_the_ecx_or_stack_hook() {
    let adapter = CaramelBoxAdapter;
    let base = 0x100000usize;

    let bytes = cb_range(base, 0x20fd, 0x2100, 0x2080, 0x2200);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x2080);
    assert_eq!(candidates[0].config.name, "CaramelBox");
    assert!(candidates[0].config.text_fun.is_some());

    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
}

#[test]
fn discover_uses_regoffset_ecx_when_the_call_tail_does_not_add_esp() {
    let adapter = CaramelBoxAdapter;
    let base = 0x100000usize;
    let mut bytes = cb_range(base, 0x20fd, 0x2100, 0x2080, 0x2200);

    bytes[0x2205] = 0x90;
    bytes[0x2206] = 0x90;
    bytes[0x2207] = 0x90;
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Register(Register::Ecx)
    );
}

#[test]
fn discover_fails_the_whole_attach_when_no_caller_targets_the_mov() {
    let adapter = CaramelBoxAdapter;
    let base = 0x100000usize;

    let mut bytes = cb_range(base, 0x20fd, 0x2100, 0x2080, 0x2200);
    bytes[0x2200] = 0x90;
    assert_eq!(
        adapter.discover(&evidence(vec![executable(base, bytes)])),
        DiscoveryResult::NoMatch
    );
}

#[test]
fn text_fun_parses_furigana_and_lead_bytes_and_sets_split() {
    use crate::context::HookContext;

    let text: [u8; 10] = [0x41, 0x28, 0x42, 0x2c, 0x43, 0x29, 0x44, 0x82, 0x90, 0x00];

    #[cfg(target_arch = "x86")]
    let (text_ptr, _guard) = (text.as_ptr() as usize, ());
    #[cfg(all(windows, target_arch = "x86_64"))]
    let (text_ptr, _guard) = {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
        };

        let mut mapped: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut hint = 0x10000usize;
        while hint < 0x8000_0000 && mapped.is_null() {
            mapped = unsafe {
                VirtualAlloc(
                    hint as *const core::ffi::c_void,
                    0x1000,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            hint += 0x1_0000;
        }
        assert!(
            !mapped.is_null(),
            "VirtualAlloc could not map a page below 4 GiB"
        );

        unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), mapped.cast(), text.len()) };
        (mapped as usize, mapped)
    };
    #[cfg(not(any(target_arch = "x86", all(windows, target_arch = "x86_64"))))]
    {
        return;
    }

    let mut stack = [0usize; 64];
    let base = stack.as_mut_ptr() as *mut u8;

    unsafe { (base.add(4) as *mut u32).write_unaligned(text_ptr as u32) };
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    context.stack = stack.as_mut_ptr();
    let hp = HookConfig::caramel_box(ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1))))
        .hook_param(0x1000)
        .unwrap();
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    caramel_box_text_fun(&context, &hp, &mut buffer, &mut split);

    assert_eq!(buffer.as_bytes(), &[0x41, 0x42, 0x44, 0x82, 0x90]);
    assert_eq!(split, Some(0));
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        unsafe {
            windows_sys::Win32::System::Memory::VirtualFree(
                _guard.cast(),
                0,
                windows_sys::Win32::System::Memory::MEM_RELEASE,
            );
        }
    }
}

#[test]
fn milky_detect_matches_the_dll_and_gates_x64() {
    let adapter = CaramelBoxMilkAjiAdapter;
    assert_eq!(
        adapter.detect(&detection(&["SdActiRc.dll"])),
        DetectionResult::Match
    );
    assert_eq!(
        adapter.detect(&detection(&["readme.txt"])),
        DetectionResult::NoMatch
    );
    let x64 = DetectionEvidence::new(Architecture::X64, ["SdActiRc.dll"]);
    assert_wrong_arch(adapter.detect(&x64), Architecture::X86, Architecture::X64);
}

#[test]
fn milky_discover_promotes_the_signature_to_the_aligned_function() {
    let adapter = CaramelBoxMilkAjiAdapter;
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];

    bytes[0x2000..0x200f].copy_from_slice(&MILKY_SIG);
    bytes[0x1efc..0x1f00].copy_from_slice(&[0xcc; 4]);
    let input = evidence(vec![executable(base, bytes)]);
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x1f00);
    assert_eq!(candidates[0].config.name, "CaramelBox");
    assert_eq!(
        candidates[0].config.extraction.source,
        ExtractionSource::Stack(StackSlot::X86(X86StackSlot(1)))
    );
    let param = candidates[0]
        .config
        .hook_param(candidates[0].address)
        .unwrap();
    assert_eq!(param.offset, 4);
}
