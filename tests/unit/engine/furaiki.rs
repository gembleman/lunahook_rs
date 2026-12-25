use super::*;
use crate::context::HookContext;
use crate::engine::{DetectionEvidence, ScanEvidence, ScanRange};
#[cfg(windows)]
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};

#[cfg(windows)]
struct VirtualTestBuffer {
    ptr: *mut u8,
    len: usize,
}

#[cfg(windows)]
impl VirtualTestBuffer {
    fn new(len: usize) -> Self {
        let ptr = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!ptr.is_null(), "VirtualAlloc 실패");
        Self {
            ptr: ptr.cast(),
            len,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

#[cfg(windows)]
impl Drop for VirtualTestBuffer {
    fn drop(&mut self) {
        let result = unsafe { VirtualFree(self.ptr.cast(), 0, MEM_RELEASE) };
        assert_ne!(result, 0, "VirtualFree 실패");
    }
}

fn context_with_eax(value: usize) -> HookContext {
    let mut context: HookContext = unsafe { std::mem::zeroed() };
    #[cfg(target_arch = "x86")]
    {
        context.eax = value;
    }
    #[cfg(target_arch = "x86_64")]
    {
        context.rax = value;
    }
    context
}

#[test]
fn detect_requires_all_three_gate_globs() {
    let adapter = FuraikiAdapter;
    let input = DetectionEvidence::new(
        Architecture::X86,
        vec!["bin/Grp_1.dat", "bin/Snd_1.dat", "ap/1.dat"],
    );
    assert_eq!(adapter.detect(&input), DetectionResult::Match);
    let partial = DetectionEvidence::new(Architecture::X86, vec!["bin/Grp_1.dat", "bin/Snd_1.dat"]);
    assert_eq!(adapter.detect(&partial), DetectionResult::NoMatch);
    let wrong_arch = DetectionEvidence::new(Architecture::X64, [] as [&str; 0]);
    if let DetectionResult::Unsupported { required, .. } = adapter.detect(&wrong_arch) {
        assert_eq!(required, Architecture::X86);
    } else {
        panic!("expected Unsupported for x64");
    }
}

#[test]
fn discover_hooks_the_raw_signature_match() {
    let adapter = FuraikiAdapter;
    let mut bytes = vec![0x41; 0x400];
    let sig = crate::discovery::BytePattern::must_parse(SIG)
        .bytes()
        .to_vec();
    bytes[0x100..0x100 + sig.len()].copy_from_slice(&sig);
    let range = ScanRange::new(0x10000, bytes, true).unwrap();
    let out = adapter.discover(&ScanEvidence::new(Architecture::X86, vec![range]));
    match out {
        DiscoveryResult::Found(candidates) => {
            assert_eq!(candidates[0].address, 0x10000 + 0x100);
            assert_eq!(candidates[0].config.name, "Furaiki");
            let param = candidates[0]
                .config
                .hook_param(candidates[0].address)
                .unwrap();
            assert_eq!(param.offset, 0);
            assert!(param.flags.contains(HookType::FULL_STRING));
            assert!(param.flags.contains(HookType::USING_STRING));
            assert!(param.flags.contains(HookType::NO_CONTEXT));
            assert!(param.text_fun.is_some());
        }
        other => panic!("expected Found, got {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn text_fun_concatenates_strided_chunks() {
    let mut root = VirtualTestBuffer::new(2252 + 256);
    let root = root.as_mut_slice();
    root[2252..2256].copy_from_slice(&3u32.to_le_bytes());
    let mut w = |pos: usize, s: &[u8]| {
        root[pos..pos + s.len()].copy_from_slice(s);
    };
    w(203, b"A");
    w(203 + 256, b"B\0C");
    w(203 + 512, b"D");
    let ctx = context_with_eax(root.as_ptr() as usize);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    furaiki_text_fun(&ctx, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"ABD");
}

#[cfg(windows)]
#[test]
fn text_fun_empty_count_emits_first_chunk_only() {
    let mut root = VirtualTestBuffer::new(2252 + 256);
    let root = root.as_mut_slice();
    root[2252..2256].copy_from_slice(&0u32.to_le_bytes());
    root[203..208].copy_from_slice(b"hello");
    let ctx = context_with_eax(root.as_ptr() as usize);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    furaiki_text_fun(&ctx, &HookParam::default(), &mut buffer, &mut split);
    assert_eq!(buffer.as_bytes(), b"hello");
}

#[cfg(windows)]
#[test]
fn text_fun_keeps_long_strided_text_until_the_wire_limit() {
    let count = 20usize;
    let chunk_len = 250usize;
    let mut root = VirtualTestBuffer::new(2252 + count * 256);
    let root = root.as_mut_slice();
    for index in 0..count {
        if index == 8 {
            continue;
        }
        let start = 203 + index * 256;
        root[start..start + chunk_len].fill(b'A' + (index % 26) as u8);
    }
    root[2252..2256].copy_from_slice(&(count as u32).to_le_bytes());

    let ctx = context_with_eax(root.as_ptr() as usize);
    let mut buffer = FilterBuffer::new();
    let mut split = None;
    furaiki_text_fun(&ctx, &HookParam::default(), &mut buffer, &mut split);

    let expected = ((count - 1) * chunk_len).min(crate::protocol::TEXT_BUFFER_SIZE);
    assert_eq!(buffer.len(), expected);
}
