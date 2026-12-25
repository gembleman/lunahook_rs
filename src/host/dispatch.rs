use super::*;

const MAX_CHECK_FILE_UNITS: usize = 1 << 20;

pub fn communication_initialize(
    io: &Arc<dyn PipeIo>,
    files: &mut Vec<String>,
    mut dispatch: &mut dyn for<'a> FnMut(&'a Arc<dyn PipeIo>, HostCommand) -> bool,
) -> bool {
    if !io.write_hook(&[0u8; VERSION_WIRE_SIZE]) {
        return false;
    }
    if !io.write_hook(&COMPATIBLE_SIG_BYTES) {
        return false;
    }

    let cwd = std::env::current_dir()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cwd_units: Vec<u16> = cwd.encode_utf16().collect();
    if !io.write_hook(&(cwd_units.len() as u32).to_le_bytes()) {
        return false;
    }
    let cwd_message = crate::protocol::u16_units_to_le_bytes(&cwd_units);
    if !io.write_hook(&cwd_message) {
        return false;
    }

    loop {
        let mut size_bytes = [0u8; 4];
        if io.read_host(&mut size_bytes) != Some(4) {
            return false;
        }
        let size = i32::from_le_bytes(size_bytes);
        if size == -1 {
            break;
        }
        if size < 0 || size as usize > MAX_CHECK_FILE_UNITS {
            return false;
        }
        let mut name_buf = vec![0u8; size as usize * 2];
        if !read_exact(&**io, &mut name_buf) {
            return false;
        }
        files.push(String::from_utf16le_lossy(&name_buf));
    }

    if !send_i18n_keys(io, &mut dispatch) {
        return false;
    }

    match protocol::notify_prepared_ok() {
        Some(frame) => io.write_hook(&frame),
        None => false,
    }
}

fn send_i18n_keys(
    io: &Arc<dyn PipeIo>,
    dispatch: &mut dyn for<'a> FnMut(&'a Arc<dyn PipeIo>, HostCommand) -> bool,
) -> bool {
    let mut requests = {
        let table = I18N_TABLE.lock().expect("i18n table poisoned");
        let mut keys: Vec<i32> = table.keys().copied().collect();
        keys.sort_unstable();
        keys.into_iter()
            .map(|key| {
                let entry = table.get(&key).expect("key from its own map");
                (key, entry.default_raw.clone())
            })
            .collect::<Vec<_>>()
    };
    for (key, default_raw) in requests.drain(..) {
        if let Some(frame) = request_i18n_frame(key, &default_raw)
            && !io.write_hook(&frame)
        {
            return false;
        }

        if !pump_one_command(io, dispatch) {
            return false;
        }
    }
    true
}

pub fn pump_one_command(
    io: &Arc<dyn PipeIo>,
    dispatch: &mut dyn for<'a> FnMut(&'a Arc<dyn PipeIo>, HostCommand) -> bool,
) -> bool {
    let mut buffer = [0u8; PIPE_BUFFER_SIZE];
    match io.read_host(&mut buffer) {
        None => false,
        Some(0) => false,
        Some(count) => {
            let Ok((id, command)) = crate::protocol::dispatch_host_rpc(&buffer[..count]) else {
                return true;
            };
            if id == protocol::rpc_id::DETACH {
                return false;
            }
            match command {
                Some(command) => dispatch(io, command),
                None => true,
            }
        }
    }
}

fn read_exact(io: &dyn PipeIo, buf: &mut [u8]) -> bool {
    let mut filled = 0;
    while filled < buf.len() {
        match io.read_host(&mut buf[filled..]) {
            Some(0) | None => return false,
            Some(n) => filled += n,
        }
    }
    true
}

pub fn handle_command(session: &HostSession, io: &Arc<dyn PipeIo>, command: HostCommand) -> bool {
    match command {
        HostCommand::Detach => false,
        HostCommand::NewHook(hp) => {
            let n = USER_HOOK_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
            let mut hp = *hp;
            set_raw_name(&mut hp, format!("UserHook{n}"));
            new_hook(session, io, &hp);
            true
        }
        HostCommand::RemoveHook(address) => {
            remove_hook(session, io, address as usize);
            true
        }
        HostCommand::RestoreRemovedHooks => {
            restore_removed_hooks(session, io);
            true
        }
        HostCommand::InstallProbe { address, slots } => {
            install_probe(session, io, address as usize, slots);
            true
        }
        HostCommand::SetDetectedCodepage {
            codepage,
            hp_address,
        } => {
            set_detected_codepage(session, codepage, hp_address);
            true
        }
        HostCommand::InsertPcHooks(which) => {
            if let Some((label, count)) = evidence::install_pc_hooks(session, io.clone(), which) {
                host_log(
                    io,
                    HostInfo::Console,
                    format!("{label}: {count}").as_bytes(),
                );
            }
            true
        }
        HostCommand::QueryI18n => {
            let mut dispatch =
                |io: &Arc<dyn PipeIo>, command: HostCommand| handle_command(session, io, command);
            send_i18n_keys(io, &mut dispatch)
        }
        HostCommand::RespondI18n { lang_key, result } => {
            store_i18n_response(lang_key, result);
            true
        }
        HostCommand::FindHook(sp) => {
            if !nul_terminated_u16(&sp.text).is_empty() {
                search_for_text(session, io, &sp.text, sp.codepage);
            } else {
                let spawn_io = io.clone();
                let sp = *sp;
                crate::residency::adopt(std::thread::spawn(move || {
                    search_for_hooks(spawn_io, sp);
                }));
                host_log(io, HostInfo::Console, b"FIND_HOOK: search thread started");
            }
            true
        }
    }
}
