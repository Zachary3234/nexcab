//! Allocation regression for nested truncated MessagePack containers.
//!
//! A nested chain of containers declaring large lengths relative to the small
//! input must not reserve capacity for the same remaining bytes at every
//! level. The tracking allocator measures peak live allocation during decoding.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use nexcab_protocol::node_message::{MessageError, decode_message};

struct TrackingAllocator;

static CURRENT_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarding to the system allocator with the same layout.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let current = CURRENT_BYTES.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK_BYTES.fetch_max(current, Ordering::SeqCst);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the pointer came from System.alloc with this layout.
        unsafe { System.dealloc(pointer, layout) };
        CURRENT_BYTES.fetch_sub(layout.size(), Ordering::SeqCst);
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

#[test]
fn nested_truncated_containers_grow_only_with_parsed_elements() {
    const LEVELS: usize = 40;
    let mut payload = Vec::new();
    for level in 0..LEVELS {
        let remaining_after_header = 3 * (LEVELS - level - 1);
        assert!(remaining_after_header <= usize::from(u16::MAX));
        payload.push(0xdc);
        payload.extend_from_slice(&(remaining_after_header as u16).to_be_bytes());
    }
    assert_eq!(payload.len(), 3 * LEVELS);

    let baseline = CURRENT_BYTES.load(Ordering::SeqCst);
    PEAK_BYTES.store(baseline, Ordering::SeqCst);
    let error = decode_message(&payload).expect_err("nested truncated payload must be rejected");
    assert!(matches!(error, MessageError::Malformed(_)));
    let peak_delta = PEAK_BYTES.load(Ordering::SeqCst).saturating_sub(baseline);
    eprintln!(
        "nested truncated payload_bytes={} levels={} peak_alloc_delta={} bytes",
        payload.len(),
        LEVELS,
        peak_delta
    );
    assert!(
        peak_delta < 4096,
        "nested containers reserved beyond parsed progress: peak delta {peak_delta} bytes"
    );
}
