use super::{HostInfo, host_log, live_session};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_BODY: usize = 1024 * 1024;

const LOG_FIRST_REQUESTS: usize = 3;
const LOG_EVERY: usize = 100;

static PORT: OnceLock<i32> = OnceLock::new();

static RECEIVED: AtomicUsize = AtomicUsize::new(0);

static STRING_ACCESSORS_DROPPED: AtomicBool = AtomicBool::new(false);

static UNSENT: AtomicUsize = AtomicUsize::new(0);

pub(super) fn listening_port() -> i32 {
    *PORT.get_or_init(|| {
        let port = start().unwrap_or(0);
        note(&format!("jsbridge: listening on 127.0.0.1:{port}"));
        port
    })
}

fn note(message: &str) {
    if let Some(io) = live_session().and_then(|session| session.current_io()) {
        host_log(&io, HostInfo::Console, message.as_bytes());
    }
}

fn start() -> Option<i32> {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    std::thread::Builder::new()
        .name("luna-jsbridge".to_owned())
        .spawn(move || serve(&listener))
        .ok()?;
    crate::residency::pin();
    Some(i32::from(port))
}

fn serve(listener: &TcpListener) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        if let Some(body) = read_request(&mut stream) {
            deliver(&body);
        }
        respond_with_empty_body(&mut stream);
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(end) = find_header_end(&buffer) {
            break end;
        }
        if buffer.len() > MAX_BODY {
            return None;
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let length = content_length(&buffer[..header_end])?;
    if length > MAX_BODY {
        return None;
    }
    let mut body = buffer.split_off(header_end);
    while body.len() < length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(length);
    Some(body)
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|start| start + 4)
}

fn content_length(headers: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(headers).ok()?;
    for line in text.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().ok();
        }
    }
    Some(0)
}

fn retire_string_accessors() {
    if STRING_ACCESSORS_DROPPED.swap(true, Ordering::Relaxed) {
        return;
    }
    let hooks = crate::engine::v8::take_string_accessor_hooks();
    if hooks.is_empty() {
        return;
    }
    for address in &hooks {
        crate::install::uninstall_candidate(*address);
    }
    note(&format!(
        "jsbridge: the JS channel carries text; dropped {} v8::String hooks",
        hooks.len()
    ));
}

fn deliver(body: &[u8]) {
    let seen = RECEIVED.fetch_add(1, Ordering::Relaxed);
    if seen < LOG_FIRST_REQUESTS || seen.is_multiple_of(LOG_EVERY) {
        note(&format!("jsbridge: request #{seen}, {} bytes", body.len()));
    }
    let Ok(text) = std::str::from_utf8(body) else {
        note("jsbridge: body is not utf-8");
        return;
    };
    if text.is_empty() {
        return;
    }
    let framed = text.starts_with('\u{1}');
    let units: Vec<u16> = text.encode_utf16().collect();
    let Some(parsed) = crate::engine::v8::parse_before(&units) else {
        if seen < LOG_FIRST_REQUESTS {
            note(&format!(
                "jsbridge: framed={framed}, but the frame did not parse"
            ));
        }
        return;
    };
    let address = crate::engine::v8::luna_content_bypass as *const () as usize;
    let sent = crate::install::emit_utf16_for(address, &parsed.payload, Some(parsed.split));
    if sent {
        UNSENT.store(0, Ordering::Relaxed);
        retire_string_accessors();
    } else {
        let unsent = UNSENT.fetch_add(1, Ordering::Relaxed);
        if unsent == 0 || unsent.is_multiple_of(LOG_EVERY) {
            note(&format!(
                "jsbridge: parsed a frame but nothing took it at {address:#x} \
                 (#{unsent}); the content bypass hook is likely not installed"
            ));
        }
    }
    if seen < LOG_FIRST_REQUESTS {
        note(&format!(
            "jsbridge: name={} split={} sent={sent}",
            parsed.name, parsed.split
        ));
    }
}

fn respond_with_empty_body(stream: &mut TcpStream) {
    let _ = stream.write_all(
        b"HTTP/1.1 200 OK\r\n\
          Access-Control-Allow-Origin: *\r\n\
          Content-Type: text/plain; charset=utf-8\r\n\
          Content-Length: 0\r\n\
          Connection: close\r\n\
          \r\n",
    );
    let _ = stream.flush();
}

#[cfg(test)]
#[path = "../../tests/unit/host/jsbridge.rs"]
mod tests;
