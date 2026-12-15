use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use pyo3::prelude::*;

struct ProgressInner {
    done: AtomicU64,
    total: AtomicU64,
    cancelled: AtomicBool,
    phase: Mutex<&'static str>,
}

#[pyclass(module = "vipyrus._native", skip_from_py_object)]
#[derive(Clone)]
pub struct ScanProgress {
    inner: Arc<ProgressInner>,
}

#[pymethods]
impl ScanProgress {
    #[new]
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(ProgressInner {
                done: AtomicU64::new(0),
                total: AtomicU64::new(0),
                cancelled: AtomicBool::new(false),
                phase: Mutex::new("idle"),
            }),
        }
    }

    #[getter]
    fn done(&self) -> u64 {
        self.inner.done.load(Ordering::Relaxed)
    }

    #[getter]
    fn total(&self) -> u64 {
        self.inner.total.load(Ordering::Relaxed)
    }

    #[getter]
    fn percent(&self) -> f64 {
        let done = self.inner.done.load(Ordering::Relaxed);
        let total = self.inner.total.load(Ordering::Relaxed);

        if total == 0 {
            0.0
        } else {
            (done as f64 / total as f64) * 100.0
        }
    }

    #[getter]
    fn cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Relaxed)
    }

    #[getter]
    fn phase(&self) -> String {
        self.inner
            .phase
            .lock()
            .map(|phase| *phase)
            .unwrap_or("unknown")
            .to_string()
    }

    pub(crate) fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Relaxed);
    }
}

impl ScanProgress {
    pub(crate) fn set_total(&self, total: u64) {
        self.inner.total.store(total, Ordering::Relaxed);
    }
    pub(crate) fn add_done(&self, delta: u64) {
        self.inner.done.fetch_add(delta, Ordering::Relaxed);
    }
    pub(crate) fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Relaxed)
    }
    pub(crate) fn set_phase(&self, phase: &'static str) {
        if let Ok(mut current) = self.inner.phase.lock() {
            *current = phase;
        }
    }
    pub(crate) fn finish(&self) {
        let mut total = self.inner.total.load(Ordering::Relaxed);
        if total == 0 {
            total = 1;
            self.inner.total.store(total, Ordering::Relaxed);
        }
        self.inner.done.store(total, Ordering::Relaxed);
        self.set_phase("done");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_percent_and_finish() {
        let progress = ScanProgress::new();
        progress.set_total(200);
        progress.add_done(50);

        assert_eq!(progress.done(), 50);
        assert_eq!(progress.total(), 200);
        assert!((progress.percent() - 25.0).abs() < 1e-9);

        progress.finish();
        assert_eq!(progress.done(), 200);
        assert!((progress.percent() - 100.0).abs() < 1e-9);
    }

    #[test]
    fn cancel_flag_is_sticky() {
        let progress = ScanProgress::new();
        assert!(!progress.cancelled());
        progress.cancel();
        assert!(progress.cancelled());
        assert!(progress.is_cancelled());
    }

    #[test]
    fn phase_moves_from_idle_to_done() {
        let progress = ScanProgress::new();
        assert_eq!(progress.phase(), "idle");
        progress.set_phase("hashing");
        assert_eq!(progress.phase(), "hashing");
        progress.finish();
        assert_eq!(progress.phase(), "done");
    }

    #[test]
    fn empty_scan_finishes_at_one_hundred_percent() {
        let progress = ScanProgress::new();
        progress.finish();
        assert_eq!(progress.percent(), 100.0);
    }
}
