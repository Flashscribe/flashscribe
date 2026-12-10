//! Driving immediately-ready futures from synchronous code.
//!
//! The disk seam is async, but some consumers are synchronous (redb's
//! `StorageBackend`). Both the real `StdDisk` (blocking syscalls) and the
//! simulator's `SimDisk` complete every operation on first poll, so a single
//! poll is enough (yields are re-polled). The deterministic multi-task scheduler that explores
//! request interleavings lives in `fs-sim`.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

thread_local! {
    static BLOCK_ON_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Whether this thread is inside [`block_on`]: futures polled there must not
/// wait on another thread (see `real::offload`).
pub(crate) fn in_block_on() -> bool {
    BLOCK_ON_DEPTH.with(|d| d.get() > 0)
}

/// Runs a future that completes without waiting on anything external.
///
/// Futures that merely *yield* (return `Pending` and are immediately ready
/// again, like the simulator's scheduling points) are re-polled until done.
///
/// # Panics
/// If the future stays `Pending` for a very long time, which means it awaited
/// something outside the seam (a real socket, a timer).
pub fn block_on<F: Future>(fut: F) -> F::Output {
    struct Depth;
    impl Drop for Depth {
        fn drop(&mut self) {
            BLOCK_ON_DEPTH.with(|d| d.set(d.get() - 1));
        }
    }
    BLOCK_ON_DEPTH.with(|d| d.set(d.get() + 1));
    let _depth = Depth;
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!(
        "block_on: future never completed; only immediately-ready or yielding I/O may be driven synchronously"
    )
}

/// Runs `futs` concurrently and returns their outputs in order. Each poll
/// polls every unfinished future in index order, so under a deterministic
/// executor the interleaving is a function of the futures alone.
pub async fn join_all<F: Future>(futs: Vec<F>) -> Vec<F::Output> {
    struct JoinAll<F: Future> {
        futs: Vec<Option<std::pin::Pin<Box<F>>>>,
        out: Vec<Option<F::Output>>,
    }
    // Never pinned in place: the futures are boxed, outputs are moved out.
    impl<F: Future> Unpin for JoinAll<F> {}
    impl<F: Future> Future for JoinAll<F> {
        type Output = Vec<F::Output>;
        fn poll(
            self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            let this = self.get_mut();
            let mut pending = false;
            for (i, slot) in this.futs.iter_mut().enumerate() {
                if let Some(f) = slot {
                    match f.as_mut().poll(cx) {
                        std::task::Poll::Ready(v) => {
                            this.out[i] = Some(v);
                            *slot = None;
                        }
                        std::task::Poll::Pending => pending = true,
                    }
                }
            }
            if pending {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(this.out.iter_mut().filter_map(Option::take).collect())
            }
        }
    }
    let n = futs.len();
    JoinAll {
        futs: futs.into_iter().map(|f| Some(Box::pin(f))).collect(),
        out: (0..n).map(|_| None).collect(),
    }
    .await
}

/// Runs two futures concurrently and returns both outputs. Each poll polls
/// `a` then `b` (while unfinished), so the interleaving is deterministic.
pub async fn join2<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = Box::pin(a);
    let mut b = Box::pin(b);
    let (mut ra, mut rb) = (None, None);
    std::future::poll_fn(move |cx| {
        if ra.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            ra = Some(v);
        }
        if rb.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            rb = Some(v);
        }
        if ra.is_some() && rb.is_some() {
            Poll::Ready((ra.take().expect("a"), rb.take().expect("b")))
        } else {
            Poll::Pending
        }
    })
    .await
}

#[cfg(test)]
mod join_tests {
    use super::*;

    #[test]
    fn join2_returns_both() {
        assert_eq!(block_on(join2(async { 1 }, async { "b" })), (1, "b"));
    }

    #[test]
    fn joins_in_order() {
        let futs: Vec<_> = (0..5).map(|i| async move { i * 2 }).collect();
        assert_eq!(block_on(join_all(futs)), vec![0, 2, 4, 6, 8]);
    }
}
