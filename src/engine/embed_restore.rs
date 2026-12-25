use std::sync::Mutex;

pub(crate) struct RestoreSlot {
    state: Mutex<Option<(usize, Vec<u8>)>>,
}

impl RestoreSlot {
    pub(crate) const fn new() -> Self {
        Self {
            state: Mutex::new(None),
        }
    }

    pub(crate) fn save(&self, address: usize, len: usize) -> bool {
        let Some(bytes) = crate::engine::safe_read::bytes(address, len) else {
            return false;
        };
        if bytes.len() != len {
            return false;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        *state = Some((address, bytes));
        true
    }

    pub(crate) fn restore(&self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some((address, bytes)) = state.take() {
            let _ = crate::engine::safe_write::bytes(address, &bytes);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/engine/embed_restore.rs"]
mod tests;
