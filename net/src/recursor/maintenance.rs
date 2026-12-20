//! Housekeeping for a recursive resolver's caches.
//!
//! Caches only ever *skip* expired entries when reading; something has to
//! delete them, or a long-running resolver's database grows without bound.
//! [`spawn_cleanup`] does that on a timer.

use std::sync::Arc;
use std::time::Duration;

use ::metrics::counter;
use jiff::Timestamp;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::telemetry;

use super::delegation::DelegationCache;
use crate::cache::DnsCache;

/// A running cleanup task. Dropping it stops the task.
#[derive(Debug)]
pub struct CleanupTask(JoinHandle<()>);

impl CleanupTask {
    /// Stop cleaning up.
    pub fn stop(self) {}
}

impl Drop for CleanupTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Every `interval`, remove expired entries from both caches. Failures are
/// logged and retried at the next tick.
///
/// Must be called from within a Tokio runtime. The first cleanup is one
/// `interval` from now, not immediately.
pub fn spawn_cleanup<A, D>(interval: Duration, answers: Arc<A>, delegations: Arc<D>) -> CleanupTask
where
    A: DnsCache + Send + Sync + ?Sized + 'static,
    D: DelegationCache + ?Sized + 'static,
{
    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let now = Timestamp::now();
            match delegations.cleanup(now).await {
                Ok(()) => debug!("cleaned up delegations"),
                Err(error) => {
                    counter!(telemetry::CLEANUP_FAILURES, "cache" => "delegation").increment(1);
                    warn!(%error, "delegation cleanup failed");
                }
            }
            match answers.cleanup(now).await {
                Ok(()) => debug!("cleaned up answers"),
                Err(error) => {
                    counter!(telemetry::CLEANUP_FAILURES, "cache" => "answer").increment(1);
                    warn!(%error, "answer cache cleanup failed");
                }
            }
        }
    });
    CleanupTask(task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::BoxError;
    use crate::lookup::QueryLookup;
    use crate::recursor::delegation::Delegation;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use walnut_proto::op::Query;
    use walnut_proto::rr::Name;

    #[derive(Default)]
    struct Counting {
        cleanups: AtomicUsize,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl DnsCache for Counting {
        async fn insert(&self, _: &QueryLookup, _: Timestamp) -> Result<(), BoxError> {
            Ok(())
        }
        async fn get(&self, _: Query, _: Timestamp) -> Result<Option<QueryLookup>, BoxError> {
            Ok(None)
        }
        async fn cleanup(&self, _: Timestamp) -> Result<(), BoxError> {
            self.cleanups.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err("boom".into())
            } else {
                Ok(())
            }
        }
    }

    #[async_trait::async_trait]
    impl DelegationCache for Counting {
        async fn closest(&self, _: &Name, _: Timestamp) -> Result<Option<Delegation>, BoxError> {
            Ok(None)
        }
        async fn insert(&self, _: &Delegation, _: Timestamp) -> Result<(), BoxError> {
            Ok(())
        }
        async fn cleanup(&self, _: Timestamp) -> Result<(), BoxError> {
            self.cleanups.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                Err("boom".into())
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn cleans_both_caches_repeatedly() {
        let answers = Arc::new(Counting::default());
        let delegations = Arc::new(Counting::default());
        let task = spawn_cleanup(
            Duration::from_millis(10),
            answers.clone(),
            delegations.clone(),
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        drop(task);
        assert!(answers.cleanups.load(Ordering::SeqCst) >= 2);
        assert!(delegations.cleanups.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn dropping_the_task_stops_it_and_errors_do_not() {
        let answers = Arc::new(Counting {
            fail: true,
            ..Default::default()
        });
        let delegations = Arc::new(Counting {
            fail: true,
            ..Default::default()
        });
        let task = spawn_cleanup(
            Duration::from_millis(10),
            answers.clone(),
            delegations.clone(),
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        // Failing cleanups keep being retried.
        assert!(answers.cleanups.load(Ordering::SeqCst) >= 2);

        drop(task);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let after = answers.cleanups.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(answers.cleanups.load(Ordering::SeqCst), after);
    }

    #[tokio::test]
    async fn the_first_cleanup_waits_an_interval() {
        let answers = Arc::new(Counting::default());
        let delegations = Arc::new(Counting::default());
        let _task = spawn_cleanup(Duration::from_secs(3600), answers.clone(), delegations);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(answers.cleanups.load(Ordering::SeqCst), 0);
    }
}
