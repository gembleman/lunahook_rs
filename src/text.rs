use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, mpsc};

const DEFAULT_MAX_UNITS: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TextEncoding {
    Utf8,
    Utf16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum InvalidEncodingPolicy {
    Reject,

    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Terminator {
    Preserve,
    StopAtNul,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TextReadMode {
    NullTerminated {
        max_units: usize,
    },

    Length {
        units: usize,
        terminator: Terminator,
    },

    SingleChar,
}

impl TextReadMode {
    pub const fn null_terminated(max_units: usize) -> Self {
        Self::NullTerminated { max_units }
    }

    pub const fn length(units: usize) -> Self {
        Self::Length {
            units,
            terminator: Terminator::Preserve,
        }
    }

    pub const fn length_until_nul(units: usize) -> Self {
        Self::Length {
            units,
            terminator: Terminator::StopAtNul,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TextReadOptions {
    pub mode: TextReadMode,
    pub invalid: InvalidEncodingPolicy,
}

impl TextReadOptions {
    pub const fn null_terminated(max_units: usize) -> Self {
        Self {
            mode: TextReadMode::null_terminated(max_units),
            invalid: InvalidEncodingPolicy::Reject,
        }
    }

    pub const fn length(units: usize) -> Self {
        Self {
            mode: TextReadMode::length(units),
            invalid: InvalidEncodingPolicy::Reject,
        }
    }

    pub const fn with_invalid_policy(mut self, invalid: InvalidEncodingPolicy) -> Self {
        self.invalid = invalid;
        self
    }
}

impl Default for TextReadOptions {
    fn default() -> Self {
        Self::null_terminated(DEFAULT_MAX_UNITS)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextDecodeError {
    NullPointer,
    ZeroLimit,
    LengthExceedsLimit,
    MissingTerminator,
    InvalidUtf8,
    InvalidUtf16,

    UnsupportedMode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextBuffer {
    text: String,
    encoding: TextEncoding,
    source_units: usize,
    replaced_invalid: bool,
}

impl TextBuffer {
    pub fn from_utf8(input: &[u8], options: TextReadOptions) -> Result<Self, TextDecodeError> {
        let units = slice_units(input, options, 0)?;
        let bytes = &input[..units];
        let (text, replaced_invalid) = match std::str::from_utf8(bytes) {
            Ok(value) => (value.to_owned(), false),
            Err(_) if options.invalid == InvalidEncodingPolicy::Replace => {
                (String::from_utf8_lossy(bytes).into_owned(), true)
            }
            Err(_) => return Err(TextDecodeError::InvalidUtf8),
        };
        Ok(Self {
            text,
            encoding: TextEncoding::Utf8,
            source_units: units,
            replaced_invalid,
        })
    }

    pub fn from_utf16(input: &[u16], options: TextReadOptions) -> Result<Self, TextDecodeError> {
        let units = slice_units(input, options, 0)?;
        let values = &input[..units];
        let (text, replaced_invalid) = match String::from_utf16(values) {
            Ok(value) => (value, false),
            Err(_) if options.invalid == InvalidEncodingPolicy::Replace => {
                (String::from_utf16_lossy(values), true)
            }
            Err(_) => return Err(TextDecodeError::InvalidUtf16),
        };
        Ok(Self {
            text,
            encoding: TextEncoding::Utf16,
            source_units: units,
            replaced_invalid,
        })
    }

    pub unsafe fn from_utf8_ptr(
        input: *const u8,
        options: TextReadOptions,
    ) -> Result<Self, TextDecodeError> {
        if input.is_null() {
            return Err(TextDecodeError::NullPointer);
        }
        let units = unsafe { ptr_units(input, options, 0) }?;
        let bytes = unsafe { std::slice::from_raw_parts(input, units) };
        Self::from_utf8(
            bytes,
            TextReadOptions {
                mode: TextReadMode::length(units),
                invalid: options.invalid,
            },
        )
    }

    pub unsafe fn copy_bytes_ptr(
        input: *const u8,
        options: TextReadOptions,
    ) -> Result<Vec<u8>, TextDecodeError> {
        if input.is_null() {
            return Err(TextDecodeError::NullPointer);
        }
        let units = unsafe { ptr_units(input, options, 0) }?;
        let bytes = unsafe { std::slice::from_raw_parts(input, units) };
        Ok(bytes.to_vec())
    }

    pub unsafe fn from_utf16_ptr(
        input: *const u16,
        options: TextReadOptions,
    ) -> Result<Self, TextDecodeError> {
        if input.is_null() {
            return Err(TextDecodeError::NullPointer);
        }
        let units = unsafe { ptr_units(input, options, 0) }?;
        let values = unsafe { std::slice::from_raw_parts(input, units) };
        Self::from_utf16(
            values,
            TextReadOptions {
                mode: TextReadMode::length(units),
                invalid: options.invalid,
            },
        )
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn into_string(self) -> String {
        self.text
    }

    pub const fn encoding(&self) -> TextEncoding {
        self.encoding
    }

    pub const fn source_units(&self) -> usize {
        self.source_units
    }

    pub const fn replaced_invalid(&self) -> bool {
        self.replaced_invalid
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

fn bounded_units(requested: usize, max_units: usize) -> Result<usize, TextDecodeError> {
    if max_units == 0 {
        return Err(TextDecodeError::ZeroLimit);
    }
    if requested > max_units {
        return Err(TextDecodeError::LengthExceedsLimit);
    }
    Ok(requested)
}

fn slice_units<T>(
    input: &[T],
    options: TextReadOptions,
    _offset: usize,
) -> Result<usize, TextDecodeError>
where
    T: PartialEq + Default,
{
    match options.mode {
        TextReadMode::NullTerminated { max_units } => {
            let limit = max_units.min(input.len());
            if max_units == 0 {
                return Err(TextDecodeError::ZeroLimit);
            }
            Ok(input[..limit]
                .iter()
                .position(|unit| *unit == T::default())
                .unwrap_or(limit))
        }
        TextReadMode::Length { units, terminator } => {
            let units = bounded_units(units, DEFAULT_MAX_UNITS)?;
            let units = units.min(input.len());
            if terminator == Terminator::StopAtNul {
                Ok(input[..units]
                    .iter()
                    .position(|unit| *unit == T::default())
                    .unwrap_or(units))
            } else {
                Ok(units)
            }
        }
        TextReadMode::SingleChar => Err(TextDecodeError::UnsupportedMode),
    }
}

unsafe fn ptr_units<T: PartialEq + Default>(
    input: *const T,
    options: TextReadOptions,
    _offset: usize,
) -> Result<usize, TextDecodeError> {
    match options.mode {
        TextReadMode::NullTerminated { max_units } => {
            if max_units == 0 {
                return Err(TextDecodeError::ZeroLimit);
            }
            for index in 0..max_units {
                if unsafe { input.add(index).read() } == T::default() {
                    return Ok(index);
                }
            }
            Err(TextDecodeError::MissingTerminator)
        }
        TextReadMode::Length { units, terminator } => {
            let units = bounded_units(units, DEFAULT_MAX_UNITS)?;
            if terminator == Terminator::StopAtNul {
                for index in 0..units {
                    if unsafe { input.add(index).read() } == T::default() {
                        return Ok(index);
                    }
                }
            }
            Ok(units)
        }
        TextReadMode::SingleChar => Err(TextDecodeError::UnsupportedMode),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookIdentity {
    pub id: u64,
    pub address: usize,
    pub name: std::sync::Arc<str>,
    pub user_value: usize,
}

impl HookIdentity {
    pub fn new(id: u64, address: usize) -> Self {
        Self {
            id,
            address,
            name: std::sync::Arc::from(""),
            user_value: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TextContext {
    pub thread_id: Option<u32>,
    pub instruction_pointer: usize,
    pub stack_pointer: usize,

    pub retn: usize,

    pub split: Option<usize>,
}

impl TextContext {
    pub fn from_hook_context(
        context: &crate::context::HookContext,
        thread_id: Option<u32>,
        instruction_pointer: usize,
    ) -> Self {
        Self {
            thread_id,
            instruction_pointer,
            stack_pointer: context.stack as usize,
            retn: 0,
            split: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextEvent {
    pub hook: HookIdentity,
    pub context: TextContext,
    pub text: String,
    pub encoding: TextEncoding,
    pub source_units: usize,
    pub replaced_invalid: bool,

    pub raw_bytes: Vec<u8>,
}

impl TextEvent {
    pub fn new(
        hook: HookIdentity,
        context: TextContext,
        buffer: TextBuffer,
        raw_bytes: Vec<u8>,
    ) -> Self {
        Self {
            hook,
            context,
            text: buffer.text,
            encoding: buffer.encoding,
            source_units: buffer.source_units,
            replaced_invalid: buffer.replaced_invalid,
            raw_bytes,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TextSinkError {
    Reentrant,
    Panicked,
    ChannelFull,
    ChannelDisconnected,
    Failed(&'static str),
}

pub trait TextSink: Send + Sync + 'static {
    fn send(&self, event: TextEvent) -> Result<(), TextSinkError>;

    fn respond(&self, _event: &TextEvent) -> Result<Option<Vec<u8>>, TextSinkError> {
        Ok(None)
    }
}

pub type SharedTextSink = Arc<dyn TextSink>;

thread_local! {
    static SEND_DEPTH: Cell<usize> = const { Cell::new(0) };
}

#[derive(Clone)]
pub struct TextEmitter {
    sink: SharedTextSink,
}

impl TextEmitter {
    pub fn new(sink: SharedTextSink) -> Self {
        Self { sink }
    }

    pub fn emit(&self, event: TextEvent) -> Result<(), TextSinkError> {
        let already_sending = SEND_DEPTH.with(|depth| {
            let value = depth.get();
            depth.set(value.saturating_add(1));
            value != 0
        });
        if already_sending {
            SEND_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
            return Err(TextSinkError::Reentrant);
        }
        let result = catch_unwind(AssertUnwindSafe(|| self.sink.send(event)))
            .unwrap_or(Err(TextSinkError::Panicked));
        SEND_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
        result
    }

    pub fn emit_with_response(&self, event: TextEvent) -> Result<Option<Vec<u8>>, TextSinkError> {
        let response_event = event.clone();
        let already_sending = SEND_DEPTH.with(|depth| {
            let value = depth.get();
            depth.set(value.saturating_add(1));
            value != 0
        });
        if already_sending {
            SEND_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
            return Err(TextSinkError::Reentrant);
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            self.sink.send(event)?;
            self.sink.respond(&response_event)
        }))
        .unwrap_or(Err(TextSinkError::Panicked));
        SEND_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
        result
    }
}

#[derive(Clone)]
pub struct TextHook {
    emitter: TextEmitter,
    pub identity: HookIdentity,
    pub options: TextReadOptions,
}

impl TextHook {
    pub fn new(emitter: TextEmitter, identity: HookIdentity, options: TextReadOptions) -> Self {
        Self {
            emitter,
            identity,
            options,
        }
    }

    pub fn send(&self, context: TextContext, buffer: TextBuffer) -> Result<(), TextSinkError> {
        self.emitter.emit(TextEvent::new(
            self.identity.clone(),
            context,
            buffer,
            Vec::new(),
        ))
    }

    pub fn send_utf8(&self, context: TextContext, input: &[u8]) -> Result<(), TextHookError> {
        self.send(context, TextBuffer::from_utf8(input, self.options)?)
            .map_err(TextHookError::Sink)
    }

    pub fn send_utf16(&self, context: TextContext, input: &[u16]) -> Result<(), TextHookError> {
        self.send(context, TextBuffer::from_utf16(input, self.options)?)
            .map_err(TextHookError::Sink)
    }

    pub unsafe fn send_utf8_ptr(
        &self,
        context: TextContext,
        input: *const u8,
    ) -> Result<(), TextHookError> {
        let buffer = unsafe { TextBuffer::from_utf8_ptr(input, self.options)? };
        self.send(context, buffer).map_err(TextHookError::Sink)
    }

    pub unsafe fn send_utf16_ptr(
        &self,
        context: TextContext,
        input: *const u16,
    ) -> Result<(), TextHookError> {
        let buffer = unsafe { TextBuffer::from_utf16_ptr(input, self.options)? };
        self.send(context, buffer).map_err(TextHookError::Sink)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TextHookError {
    Decode(TextDecodeError),
    Sink(TextSinkError),
}

impl From<TextDecodeError> for TextHookError {
    fn from(value: TextDecodeError) -> Self {
        Self::Decode(value)
    }
}

pub struct ChannelTextSink {
    sender: mpsc::SyncSender<TextEvent>,
}

impl ChannelTextSink {
    pub fn bounded(capacity: usize) -> (Self, mpsc::Receiver<TextEvent>) {
        let (sender, receiver) = mpsc::sync_channel(capacity);
        (Self { sender }, receiver)
    }
}

impl TextSink for ChannelTextSink {
    fn send(&self, event: TextEvent) -> Result<(), TextSinkError> {
        self.sender.try_send(event).map_err(|error| match error {
            mpsc::TrySendError::Full(_) => TextSinkError::ChannelFull,
            mpsc::TrySendError::Disconnected(_) => TextSinkError::ChannelDisconnected,
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/text.rs"]
mod tests;
