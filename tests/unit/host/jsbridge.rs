use super::*;
use std::io::{Read, Write};
use std::net::TcpStream;

#[test]
fn header_end_is_found_after_the_blank_line() {
    assert_eq!(find_header_end(b"POST / HTTP/1.1\r\n\r\nbody"), Some(19));
    assert_eq!(find_header_end(b"POST / HTTP/1.1\r\n"), None);
}

#[test]
fn content_length_is_case_insensitive_and_defaults_to_zero() {
    assert_eq!(
        content_length(b"POST / HTTP/1.1\r\nContent-Length: 42\r\n\r\n"),
        Some(42)
    );
    assert_eq!(
        content_length(b"POST / HTTP/1.1\r\ncontent-length:  7 \r\n\r\n"),
        Some(7)
    );
    assert_eq!(
        content_length(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        Some(0)
    );
}

#[test]
fn a_post_gets_a_cors_answer_and_the_body_reaches_the_bypass() {
    let port = start().expect("루프백 포트를 연다");
    let body = "\u{1}LUNAFROMJS\u{1}rpgmakermv\u{3}18\u{4}0\u{2}こんにちは";
    let request = format!(
        "POST /sakurakouji HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );

    let mut stream = TcpStream::connect(("127.0.0.1", port as u16)).expect("서버에 붙는다");
    stream.write_all(request.as_bytes()).expect("요청을 보낸다");
    stream.flush().expect("flush");

    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("응답을 읽는다");
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert!(
        answer.contains("Access-Control-Allow-Origin: *"),
        "{answer}"
    );
    assert!(answer.contains("Content-Length: 0"), "{answer}");
}
