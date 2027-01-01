// One full datagram of reusable storage per worker. Never borrow a
// thread-local across an await. A pending write owns its bytes until the
// transport accepts them, even if its task is moved to a different worker.
pub(crate) const RECV_BYTES: usize = u16::MAX as usize;
thread_local! {
    static SPARE: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}
pub(crate) struct Scratch(pub(crate) Vec<u8>);
impl Scratch {
    pub(crate) fn take() -> Self {
        let mut bytes = SPARE.with(std::cell::Cell::take);
        if bytes.is_empty() {
            bytes.resize(RECV_BYTES, 0);
        }
        Self(bytes)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // At most one spare is kept, even if many sends resume together.
        let _ = SPARE.try_with(|slot| slot.set(std::mem::take(&mut self.0)));
    }
}
