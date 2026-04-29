//! Indexer concurrency presets — controls thread count, I/O priority, and
//! buffer sizing based on the desired balance between throughput and
//! system responsivity.
//!
//! Full media-type detection and config exposure are deferred to Phase 3.5.
//! Phase 1.4 applies thread count cap and I/O priority at pool startup.

/// How aggressively the indexer uses system resources.
///
/// The default is [`Responsivity`](Self::Responsivity) — indexing runs in the
/// background without the user noticing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IndexerPreset {
    /// Index quietly in the background.  One indexer thread, below-normal
    /// I/O priority, 256 KiB read buffer (assumes SSD; HDD tuning is Phase 3.5).

    Responsivity,
    /// Use most of the machine to finish indexing quickly.  N-1 indexer threads,
    /// normal priority, 512 KiB read buffer (assumes SSD).
    #[default]
    Speed,
}

impl IndexerPreset {
    /// Maximum number of files that may be indexed concurrently.
    pub fn thread_count(self) -> usize {
        match self {
            Self::Responsivity => 1,
            Self::Speed => std::thread::available_parallelism()
                .map(|n| n.get().saturating_sub(1).max(1))
                .unwrap_or(1),
        }
    }

    /// `BufReader` buffer size for the blocking file-read pass (P9).
    pub fn read_buffer_bytes(self) -> usize {
        match self {
            // Assumes SSD; HDD preset (1 MiB) is Phase 3.5.
            Self::Responsivity => 256 * 1024,
            Self::Speed => 512 * 1024,
        }
    }

    /// Set the current thread's I/O (and CPU) priority to match the preset.
    /// Called at the start of each `spawn_blocking` closure so it applies only
    /// to the indexing work, not to the entire process.
    pub fn apply_thread_priority(self) {
        if self == Self::Speed {
            return; // normal priority — no syscall needed
        }
        set_below_normal_priority();
    }
}

/// Lower the calling thread's scheduling priority.  No-op on unsupported
/// platforms so the worst case is slightly elevated indexer priority, not a
/// build failure.
fn set_below_normal_priority() {
    #[cfg(windows)]
    // SAFETY: GetCurrentThread/SetThreadPriority are always safe to call on the
    // current thread. THREAD_PRIORITY_BELOW_NORMAL (-1) is a valid priority.
    unsafe {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentThread() -> isize;
            fn SetThreadPriority(h_thread: isize, n_priority: i32) -> i32;
        }
        SetThreadPriority(GetCurrentThread(), -1); // THREAD_PRIORITY_BELOW_NORMAL
    }

    #[cfg(target_os = "linux")]
    // SAFETY: ioprio_set with IOPRIO_WHO_THREAD and tid=0 (self) is always safe.
    unsafe {
        // IOPRIO_CLASS_BE=2, best-effort priority 7 (lowest)
        let prio: libc::c_int = (2 << 13) | 7;
        libc::syscall(libc::SYS_ioprio_set, 1i32 /* IOPRIO_WHO_THREAD */, 0i32, prio);
    }

    #[cfg(target_os = "macos")]
    // SAFETY: setiopolicy_np on IOPOL_SCOPE_THREAD only affects the calling thread.
    unsafe {
        extern "C" {
            fn setiopolicy_np(iotype: i32, scope: i32, policy: i32) -> i32;
        }
        // IOPOL_TYPE_DISK=1, IOPOL_SCOPE_THREAD=1, IOPOL_THROTTLE=1
        setiopolicy_np(1, 1, 1);
    }
}
