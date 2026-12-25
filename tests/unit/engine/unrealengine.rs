use super::*;
use crate::engine::ScanEvidence;
use crate::engine::test_support::executable;
use crate::params::FilterFun;

fn with_signature(bytes: &mut [u8], off: usize, sig: &[u8]) {
    bytes[off..off + sig.len()].copy_from_slice(sig);
}

fn w(text: &str) -> Vec<u16> {
    text.chars().map(|c| c as u16).collect()
}

fn run_filter(filter: FilterFun, text: &str) -> Vec<u16> {
    let mut buffer = FilterBuffer::from_utf16(&w(text));
    filter(&mut buffer, &HookParam::new(0));
    buffer.as_utf16().into_owned()
}

#[test]
fn discover_entergram_then_xxx_eagerly() {
    let adapter = UnrealEngineAdapter::new();
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];

    with_signature(&mut bytes, 0x1000, XXX_START);
    with_signature(&mut bytes, 0x1040, XXX_SIGNATURE);

    with_signature(&mut bytes, 0x2000, ENTERGRAM_SIGNATURE);

    with_signature(&mut bytes, 0x3000, UE5_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(base, bytes)]);

    let candidates = adapter.discover(&input).candidates().to_vec();

    assert_eq!(candidates.len(), 2);
    let mut addresses: Vec<usize> = candidates.iter().map(|c| c.address).collect();
    addresses.sort_unstable();
    assert_eq!(
        addresses,
        vec![base + 0x1000, base + 0x2000 + 14],
        "xxx (0x1000) and ENTERGRAM (+14) join eagerly"
    );
}

#[test]
fn discover_falls_to_ue5_when_entergram_absent() {
    let adapter = UnrealEngineAdapter::new();
    let base = 0x100000usize;
    let mut bytes = vec![0x41; 0x4000];
    with_signature(&mut bytes, 0x3000, UE5_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(base, bytes)]);
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].address, base + 0x3000);
    assert_eq!(candidates[0].config.name, "UnrealEngine5");
}

#[test]
fn discover_reaches_ue42_only_when_left_is_empty() {
    let adapter = UnrealEngineAdapter::new();
    let base = 0x100000usize;

    let mut only_ue42 = vec![0x41; 0x4000];
    with_signature(&mut only_ue42, 0x1000, UE42_1_START);
    with_signature(&mut only_ue42, 0x1010, UE42_1_SIGNATURE);
    with_signature(&mut only_ue42, 0x1200, UE42_2_START);
    with_signature(&mut only_ue42, 0x1210, UE42_2_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(base, only_ue42)]);
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 2, "ue42_1 | ue42_2 eager pair");
    let mut addresses: Vec<usize> = candidates.iter().map(|c| c.address).collect();
    addresses.sort_unstable();
    assert_eq!(addresses, vec![base + 0x1000, base + 0x1200]);

    let mut both = vec![0x41; 0x4000];
    with_signature(&mut both, 0x2000, ENTERGRAM_SIGNATURE);
    with_signature(&mut both, 0x1000, UE42_1_START);
    with_signature(&mut both, 0x1010, UE42_1_SIGNATURE);
    with_signature(&mut both, 0x1200, UE42_2_START);
    with_signature(&mut both, 0x1210, UE42_2_SIGNATURE);
    let input = ScanEvidence::new(Architecture::X64, [executable(base, both)]);
    let candidates = adapter.discover(&input).candidates().to_vec();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0].address,
        base + 0x2000 + 14,
        "ue42 short-circuited"
    );
}

#[test]
fn discover_is_no_match_on_empty_or_x86() {
    let adapter = UnrealEngineAdapter::new();
    let input = ScanEvidence::new(
        Architecture::X64,
        [executable(0x100000, vec![0x41; 0x4000])],
    );
    assert_eq!(adapter.discover(&input), DiscoveryResult::NoMatch);
    let x86 = ScanEvidence::new(Architecture::X86, []);
    assert!(matches!(
        adapter.discover(&x86),
        DiscoveryResult::Unsupported { .. }
    ));
}

#[test]
fn entergram_filter_strips_the_pipe_book_and_drops_spaces_newlines() {
    assert_eq!(run_filter(entergram_filter, "|《 a》 text"), w(" text"));
    assert_eq!(run_filter(entergram_filter, "x|《c》d"), w("xd"));
    assert_eq!(run_filter(entergram_filter, "a　b\nc"), w("abc"));
    assert_eq!(run_filter(entergram_filter, "plain"), w("plain"));
}

#[test]
fn ue5_filter_trims_the_seen_prefix_between_lines() {
    assert_eq!(run_filter(ue5_filter, "0123456789"), w("0123456789"));

    assert_eq!(run_filter(ue5_filter, "0123456789hello"), w("hello"));

    assert_eq!(run_filter(ue5_filter, "hello"), w("hello"));

    assert_eq!(run_filter(ue5_filter, "helloworld"), w("world"));
}

#[test]
fn unrealengine_ascii_filter_drops_pure_ascii_lines() {
    assert_eq!(run_filter(unrealengine_ascii_filter, "Menu"), w(""));
    assert_eq!(run_filter(unrealengine_ascii_filter, "日本語"), w("日本語"));
}

#[test]
fn ue_filter_parity_and_prefix_dedupe() {
    *UE_FILTER_0.lock().unwrap() = (0, Vec::new());

    assert_eq!(run_filter(ue_filter_0, "aaaa"), w(""));

    assert_eq!(run_filter(ue_filter_0, "bbbb"), w("bbbb"));

    assert_eq!(run_filter(ue_filter_0, "bbbbcc"), w(""));

    assert_eq!(run_filter(ue_filter_0, "bbbbcc"), w("cc"));

    assert_eq!(run_filter(ue_filter_0, "bbbbccdd"), w(""));
}

#[test]
#[cfg(target_arch = "x86_64")]
fn unrealengine4_text_fun_reads_the_rcx_plus_sixteen_string() {
    let mut units: Vec<u16> = w("hello");
    units.push(0);

    let mut block = [0u8; 32];
    block[16..24].copy_from_slice(&(units.as_ptr() as usize).to_le_bytes());
    let mut context: crate::context::X64HookContext = unsafe { std::mem::zeroed() };
    context.rcx = block.as_ptr() as usize;
    let mut buf = FilterBuffer::new();
    let mut split = None;
    let hp = HookParam::new(0);
    unrealengine4_text_fun(&context, &hp, &mut buf, &mut split);
    assert_eq!(buf.as_utf16(), w("hello"));

    buf.clear();
    context.rcx = 0;
    unrealengine4_text_fun(&context, &hp, &mut buf, &mut split);
    assert!(buf.is_empty());
}
