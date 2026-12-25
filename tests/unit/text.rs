use super::*;
use std::sync::{Arc, Mutex};

#[test]
fn utf8_and_utf16_decode_with_nul_rules() {
    let utf8 = TextBuffer::from_utf8(b"hello\0ignored", TextReadOptions::default()).unwrap();
    assert_eq!(utf8.as_str(), "hello");
    let utf16 = TextBuffer::from_utf16(&[0x41, 0, 0x42], TextReadOptions::default()).unwrap();
    assert_eq!(utf16.as_str(), "A");
    let embedded = TextBuffer::from_utf8(b"a\0b", TextReadOptions::length(3)).unwrap();
    assert_eq!(embedded.as_str().as_bytes(), b"a\0b");
}

#[test]
fn invalid_sequences_are_explicit() {
    assert_eq!(
        TextBuffer::from_utf8(&[0xf0, 0x28], TextReadOptions::length(2)),
        Err(TextDecodeError::InvalidUtf8)
    );
    let replaced = TextBuffer::from_utf8(
        &[0xf0, 0x28],
        TextReadOptions::length(2).with_invalid_policy(InvalidEncodingPolicy::Replace),
    )
    .unwrap();
    assert!(replaced.replaced_invalid());
    assert_eq!(
        TextBuffer::from_utf16(&[0xd800], TextReadOptions::length(1)),
        Err(TextDecodeError::InvalidUtf16)
    );
}

#[test]
fn empty_and_large_are_bounded() {
    assert!(TextBuffer::from_utf8(b"", TextReadOptions::length(0)).is_ok());
    assert_eq!(
        TextBuffer::from_utf8(b"abc", TextReadOptions::null_terminated(0)),
        Err(TextDecodeError::ZeroLimit)
    );
    let input = vec![b'x'; DEFAULT_MAX_UNITS + 1];
    assert_eq!(
        TextBuffer::from_utf8(&input, TextReadOptions::length(DEFAULT_MAX_UNITS + 1)),
        Err(TextDecodeError::LengthExceedsLimit)
    );
}

#[test]
fn pointer_reads_enforce_terminator_and_length_modes() {
    let no_terminator = *b"xy";
    assert_eq!(
        unsafe {
            TextBuffer::from_utf8_ptr(
                no_terminator.as_ptr(),
                TextReadOptions::null_terminated(no_terminator.len()),
            )
        },
        Err(TextDecodeError::MissingTerminator)
    );

    let embedded = [b'a', 0, b'b'];
    let preserved = unsafe {
        TextBuffer::from_utf8_ptr(embedded.as_ptr(), TextReadOptions::length(embedded.len()))
    }
    .unwrap();
    assert_eq!(preserved.as_str().as_bytes(), b"a\0b");
    let stopped = unsafe {
        TextBuffer::from_utf8_ptr(
            embedded.as_ptr(),
            TextReadOptions {
                mode: TextReadMode::length_until_nul(embedded.len()),
                invalid: InvalidEncodingPolicy::Reject,
            },
        )
    }
    .unwrap();
    assert_eq!(stopped.as_str(), "a");

    let wide = [0x41, 0, 0x42];
    let wide_stopped = unsafe {
        TextBuffer::from_utf16_ptr(
            wide.as_ptr(),
            TextReadOptions {
                mode: TextReadMode::length_until_nul(wide.len()),
                invalid: InvalidEncodingPolicy::Reject,
            },
        )
    }
    .unwrap();
    assert_eq!(wide_stopped.as_str(), "A");
}

struct RecordingSink(Mutex<Vec<TextEvent>>);
impl TextSink for RecordingSink {
    fn send(&self, event: TextEvent) -> Result<(), TextSinkError> {
        self.0.lock().unwrap().push(event);
        Ok(())
    }
}

#[test]
fn event_owns_metadata_and_text() {
    let sink = Arc::new(RecordingSink(Mutex::new(Vec::new())));
    let hook = TextHook::new(
        TextEmitter::new(sink.clone()),
        HookIdentity::new(7, 0x1234),
        TextReadOptions::length(5),
    );
    hook.send_utf8(TextContext::default(), b"hello").unwrap();
    let event = sink.0.lock().unwrap().pop().unwrap();
    assert_eq!(event.hook.id, 7);
    assert_eq!(event.text, "hello");
}

struct FailingSink;
impl TextSink for FailingSink {
    fn send(&self, _: TextEvent) -> Result<(), TextSinkError> {
        Err(TextSinkError::Failed("test"))
    }
}

struct PanickingSink;
impl TextSink for PanickingSink {
    fn send(&self, _: TextEvent) -> Result<(), TextSinkError> {
        panic!("sink panic")
    }
}

#[test]
fn sink_failure_and_panic_are_isolated() {
    let event = TextEvent::new(
        HookIdentity::new(1, 2),
        TextContext::default(),
        TextBuffer::from_utf8(b"x", TextReadOptions::length(1)).unwrap(),
        Vec::new(),
    );
    assert_eq!(
        TextEmitter::new(Arc::new(FailingSink)).emit(event.clone()),
        Err(TextSinkError::Failed("test"))
    );
    assert_eq!(
        TextEmitter::new(Arc::new(PanickingSink)).emit(event),
        Err(TextSinkError::Panicked)
    );
}

struct ReentrantSink {
    emitter: Mutex<Option<TextEmitter>>,
}
impl TextSink for ReentrantSink {
    fn send(&self, event: TextEvent) -> Result<(), TextSinkError> {
        self.emitter.lock().unwrap().as_ref().unwrap().emit(event)
    }
}

#[test]
fn reentrancy_is_rejected() {
    let sink = Arc::new(ReentrantSink {
        emitter: Mutex::new(None),
    });
    let emitter = TextEmitter::new(sink.clone());
    *sink.emitter.lock().unwrap() = Some(emitter.clone());
    let event = TextEvent::new(
        HookIdentity::new(1, 2),
        TextContext::default(),
        TextBuffer::from_utf8(b"x", TextReadOptions::length(1)).unwrap(),
        Vec::new(),
    );
    assert_eq!(emitter.emit(event), Err(TextSinkError::Reentrant));
}

#[test]
fn channel_sink_is_nonblocking_and_reports_backpressure() {
    let (sink, receiver) = ChannelTextSink::bounded(1);
    let event = TextEvent::new(
        HookIdentity::new(1, 2),
        TextContext::default(),
        TextBuffer::from_utf8(b"x", TextReadOptions::length(1)).unwrap(),
        Vec::new(),
    );
    sink.send(event.clone()).unwrap();
    assert_eq!(sink.send(event.clone()), Err(TextSinkError::ChannelFull));
    assert_eq!(receiver.recv().unwrap(), event);
    drop(receiver);
    assert_eq!(sink.send(event), Err(TextSinkError::ChannelDisconnected));
}
