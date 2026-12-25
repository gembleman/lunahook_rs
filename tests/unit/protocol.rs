use super::*;

#[test]
fn rpc_frame_packs_length_prefixed_args() {
    let frame = rpc_frame(rpc_id::REMOVE_HOOK, &[&0xdead_beef_cafe_u64.to_le_bytes()])
        .expect("small frames fit");
    assert_eq!(read_u32(&frame, offset_of!(RpcHeader, id)), 1);
    assert_eq!(read_u32(&frame, offset_of!(RpcHeader, payload_size)), 12);
    assert_eq!(read_u32(&frame, 8), 8);
    assert_eq!(&frame[12..], &0xdead_beef_cafe_u64.to_le_bytes());
    assert_eq!(frame.len(), size_of::<RpcHeader>() + 4 + 8);
}

#[test]
fn rpc_frame_drops_oversized_messages_like_callraw() {
    let big = vec![0u8; PIPE_BUFFER_SIZE];
    assert!(rpc_frame(rpc_id::NOTIFY_TEXT, &[&big]).is_none());
    let ok = vec![0u8; PIPE_BUFFER_SIZE - size_of::<RpcHeader>() - 4];
    assert!(rpc_frame(rpc_id::NOTIFY_TEXT, &[&ok]).is_some());
}

#[test]
fn dispatch_round_trips_scalar_and_struct_commands() {
    let frame = rpc_frame(rpc_id::RESTORE_REMOVED_HOOKS, &[]).expect("small frame");
    assert!(matches!(
        dispatch_host_rpc(&frame).unwrap().1,
        Some(HostCommand::RestoreRemovedHooks)
    ));

    let frame = rpc_frame(rpc_id::REMOVE_HOOK, &[&0xdead_beef_cafe_u64.to_le_bytes()])
        .expect("small frame");
    let (id, cmd) = dispatch_host_rpc(&frame).unwrap();
    assert_eq!(id, rpc_id::REMOVE_HOOK);
    match cmd {
        Some(HostCommand::RemoveHook(address)) => {
            assert_eq!(address, 0xdead_beef_cafe_u64)
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let mut hp_buf = vec![0u8; size_of::<RawHookParam>()];
    write_u64(&mut hp_buf, offset_of!(RawHookParam, address), 0x1234_5678);
    write_u32(
        &mut hp_buf,
        offset_of!(RawHookParam, jittype),
        crate::params::JitType::RPCS3 as u32,
    );
    let frame = rpc_frame(rpc_id::NEW_HOOK, &[&hp_buf]).expect("small frame");
    match dispatch_host_rpc(&frame).unwrap().1 {
        Some(HostCommand::NewHook(hp)) => {
            assert_eq!(hp.address, 0x1234_5678);
            assert_eq!(hp.jittype, crate::params::JitType::RPCS3);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let frame = rpc_frame(
        rpc_id::SET_DETECTED_CODEPAGE,
        &[&932u32.to_le_bytes(), &0x5555_u64.to_le_bytes()],
    )
    .expect("small frame");
    match dispatch_host_rpc(&frame).unwrap().1 {
        Some(HostCommand::SetDetectedCodepage {
            codepage,
            hp_address,
        }) => {
            assert_eq!(codepage, 932);
            assert_eq!(hp_address, 0x5555);
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn dispatch_ignores_notifications_unknown_ids_and_truncation() {
    let (id, cmd) = dispatch_host_rpc(&notify_prepared_ok().unwrap()).unwrap();
    assert_eq!(id, rpc_id::NOTIFY_PREPARED_OK);
    assert!(cmd.is_none());

    let (id, cmd) = dispatch_host_rpc(&rpc_frame(999, &[b"x"]).unwrap()).unwrap();
    assert_eq!(id, 999);
    assert!(cmd.is_none());

    let mut frame = rpc_frame(rpc_id::REMOVE_HOOK, &[&7u64.to_le_bytes()]).unwrap();
    frame.truncate(frame.len() - 2);

    let payload = read_u32(&frame, 4) - 2;
    write_u32(&mut frame, 4, payload);
    assert!(matches!(dispatch_host_rpc(&frame).unwrap(), (_, None)));

    for payload in [u32::MAX, u32::MAX - 7] {
        write_u32(&mut frame, 4, payload);
        assert!(matches!(dispatch_host_rpc(&frame).unwrap(), (_, None)));
    }

    let err = dispatch_host_rpc(&[0u8; 2]).unwrap_err();
    assert!(matches!(err, ProtocolError::BufferTooSmall { .. }));
}

#[test]
fn engine_notification_carries_the_detected_engine_name() {
    let frame = notify_engine_detected("KiriKiri").expect("small engine notification");
    assert_eq!(read_u32(&frame, 0), rpc_id::NOTIFY_ENGINE_DETECTED);
    assert_eq!(read_u32(&frame, 4), 4 + "KiriKiri".len() as u32);
    assert_eq!(read_u32(&frame, 8), "KiriKiri".len() as u32);
    assert_eq!(&frame[12..], b"KiriKiri");
}

#[test]
fn dispatch_makearg_zero_fills_short_struct_arguments() {
    let mut hp_buf = vec![0u8; 16];
    write_u64(&mut hp_buf, offset_of!(RawHookParam, address), 0x77);
    let frame = rpc_frame(rpc_id::NEW_HOOK, &[&hp_buf]).expect("small frame");
    match dispatch_host_rpc(&frame).unwrap().1 {
        Some(HostCommand::NewHook(hp)) => {
            assert_eq!(hp.address, 0x77);
            assert_eq!(hp.hook_type, 0);
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn dispatch_query_i18n_and_respond_i18n() {
    let frame = rpc_frame(rpc_id::QUERY_I18N, &[]).unwrap();
    assert!(matches!(
        dispatch_host_rpc(&frame).unwrap().1,
        Some(HostCommand::QueryI18n)
    ));

    let frame = rpc_frame(
        rpc_id::RESPOND_I18N,
        &[&7i32.to_le_bytes()[..], b"ok".as_slice()],
    )
    .unwrap();
    match dispatch_host_rpc(&frame).unwrap().1 {
        Some(HostCommand::RespondI18n { lang_key, result }) => {
            assert_eq!(lang_key, 7);
            assert_eq!(result, b"ok");
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn text_output_message_rejects_oversized_payload() {
    let tp = ThreadParam::default();
    let hp = RawHookParam::default();
    let payload = vec![0u8; TEXT_BUFFER_SIZE + 1];
    let err = TextOutputMessage::new(tp, hp, 0, &payload).unwrap_err();
    assert!(matches!(
        err,
        ProtocolError::PayloadTooLarge { max, .. } if max == TEXT_BUFFER_SIZE
    ));
}

#[test]
fn text_output_message_serializes_header_and_payload() {
    let tp = ThreadParam {
        process_id: 4321,
        addr: 0x10,
        ctx: 0x20,
        ctx2: 0x30,
    };
    let hp = RawHookParam {
        address: 0xabcd,
        ..RawHookParam::default()
    };
    let payload = b"hello";
    let msg = TextOutputMessage::new(tp, hp, 99, payload).unwrap();
    assert_eq!(
        msg.wire_len(),
        size_of::<TextOutputHeader>() + payload.len()
    );

    let mut out = vec![0u8; msg.wire_len()];
    let written = msg.write_into(&mut out).unwrap();
    assert_eq!(written, msg.wire_len());

    assert_eq!(read_u32(&out, offset_of!(TextOutputHeader, tp)), 4321);
    assert_eq!(
        read_u64(
            &out,
            offset_of!(TextOutputHeader, hp) + offset_of!(RawHookParam, address)
        ),
        0xabcd
    );
    assert_eq!(read_u64(&out, offset_of!(TextOutputHeader, kind)), 99);
    assert_eq!(&out[size_of::<TextOutputHeader>()..], payload);
}

#[test]
fn text_output_message_write_into_rejects_short_buffer() {
    let tp = ThreadParam::default();
    let hp = RawHookParam::default();
    let msg = TextOutputMessage::new(tp, hp, 0, b"x").unwrap();
    let mut out = vec![0u8; 2];
    let err = msg.write_into(&mut out).unwrap_err();
    assert!(matches!(err, ProtocolError::BufferTooSmall { .. }));
}

#[test]
fn serialize_text_output_reused_scratch_matches_fresh_images() {
    let tp = ThreadParam {
        process_id: 7,
        addr: 0x1234,
        ctx: 0x5555,
        ctx2: 0x6666,
    };
    let mut hp = RawHookParam {
        address: 0xabcd,
        codepage: 932,
        detected_codepage: 65001,
        ..RawHookParam::default()
    };
    hp.name[..4].copy_from_slice(b"test");
    let kind = hp.hook_type;

    let fresh = |payload: &[u8]| {
        let mut out = Vec::new();
        serialize_text_output(&mut out, &tp, &hp, kind, payload, 932).unwrap();
        out
    };

    let mut scratch = Vec::new();
    let long_payload = vec![0xABu8; TEXT_BUFFER_SIZE];
    let written_long =
        serialize_text_output(&mut scratch, &tp, &hp, kind, &long_payload, 932).unwrap();
    assert_eq!(scratch[..written_long], fresh(&long_payload));

    let short_payload = b"hi";
    let written_short =
        serialize_text_output(&mut scratch, &tp, &hp, kind, short_payload, 932).unwrap();
    assert!(written_short < written_long);
    assert_eq!(scratch.len(), written_short);
    assert_eq!(scratch, fresh(short_payload));
}
