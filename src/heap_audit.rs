//! Diagnostic builds only. Account for live Rust allocations, recording call
//! sites for larger blocks without copying payloads or reading application data.
//! Snapshot output is local stderr, never part of the controller response.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::HashMap,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

const FLOOR: usize = 256;
type Trace = [usize; 12];
type Record = (usize, Trace);
static LIVE: LazyLock<Mutex<HashMap<usize, Record>>> = LazyLock::new(Default::default);
static BYTES: AtomicUsize = AtomicUsize::new(0);
thread_local! { static BUSY: Cell<bool> = const { Cell::new(false) }; }

fn outside_recorder(run: impl FnOnce()) {
    let _ = BUSY.try_with(|flag| {
        if !flag.replace(true) {
            run();
            flag.set(false);
        }
    });
}

struct Audit;

#[global_allocator]
static ALLOC: Audit = Audit;

fn add(p: *mut u8, size: usize) {
    if p.is_null() {
        return;
    }
    outside_recorder(|| {
        BYTES.fetch_add(size, Relaxed);
        if size < FLOOR {
            return;
        }
        let mut trace = Trace::default();
        // Apple backtrace writes at most the supplied number of pointer slots.
        unsafe { libc::backtrace(trace.as_mut_ptr().cast(), trace.len() as i32) };
        LIVE.lock().unwrap().insert(p as usize, (size, trace));
    });
}
fn remove(p: *mut u8, size: usize) {
    outside_recorder(|| {
        BYTES.fetch_sub(size, Relaxed);
        if size >= FLOOR {
            LIVE.lock().unwrap().remove(&(p as usize));
        }
    });
}

// SAFETY: System owns every allocation and its original layout; only observe
// pointer values while the block is owned, never dereference the payload.
unsafe impl GlobalAlloc for Audit {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        add(p, layout.size());
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        add(p, layout.size());
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        remove(ptr, layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }
}

pub(crate) fn snapshot() {
    outside_recorder(|| {
        #[allow(deprecated)] // libc's Darwin binding is available in all supported SDKs.
        let slide = unsafe { libc::_dyld_get_image_vmaddr_slide(0) } as usize;
        let mut groups = HashMap::<Record, usize>::new();
        let (total, sampled);
        {
            let blocks = LIVE.lock().unwrap();
            total = BYTES.load(Relaxed);
            sampled = blocks.values().map(|x| x.0).sum::<usize>();
            for &record in blocks.values() {
                *groups.entry(record).or_default() += 1;
            }
        }
        let mut data: Vec<_> = groups
            .into_iter()
            .filter(|((n, _), c)| n * c >= 4096)
            .collect();
        data.sort_unstable_by_key(|((n, _), c)| std::cmp::Reverse(n * c));
        let rows: Vec<_> = data
            .into_iter()
            .map(|((n, trace), count)| {
                let offsets: Vec<_> = trace
                    .into_iter()
                    .filter_map(|pc| pc.checked_sub(slide))
                    .filter(|&v| (0x100000000..0x110000000).contains(&v))
                    .collect();
                (n, count, offsets)
            })
            .collect();
        eprintln!(
            "SEOTO_HEAP {}",
            serde_json::json!({"live":total,"tracked":sampled,"groups":rows})
        );
    });
}
