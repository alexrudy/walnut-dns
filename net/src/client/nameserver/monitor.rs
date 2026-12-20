//! What we have learned about how well a channel is working.
//!
//! Each monitored channel tracks:
//! - a [`PriorityTier`]: is it connected, failing, etc.;
//! - a smoothed round trip time ([`SmoothedTimer`]);
//! - how many requests are currently in flight ([`Activity`]).
//!
//! The values change constantly, so anything which *orders* channels should
//! first take a [`StatsSnapshot`] of each and sort on those. Comparing live
//! stats during a sort is not a consistent ordering.

use std::{
    cmp::Ordering as CmpOrdering,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use pin_project::pin_project;

use super::HealthConfig;
use crate::client::DnsClientError;
use crate::messages::Protocol;
use walnut_proto::op::Message;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PriorityTier {
    Connected = 1,
    Connectionless,
    NotConnected,
    Failing,
}

impl fmt::Display for PriorityTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PriorityTier::Connected => write!(f, "Connected"),
            PriorityTier::Connectionless => write!(f, "Connectionless"),
            PriorityTier::NotConnected => write!(f, "NotConnected"),
            PriorityTier::Failing => write!(f, "Failing"),
        }
    }
}

/// Milliseconds since `start`, plus one, so that zero can mean "never".
fn stamp(start: Instant, now: Instant) -> u64 {
    now.saturating_duration_since(start).as_millis() as u64 + 1
}

/// Seconds between two stamps.
fn stamp_seconds(earlier: u64, later: u64) -> f64 {
    later.saturating_sub(earlier) as f64 / 1000.0
}

/// A smoothed round trip time, which decays towards "fast" when not updated.
///
/// Recording a sample blends it with the previous value, weighting recent
/// samples more heavily the longer it has been since the last one. Reading
/// the value applies an exponential decay since the last update. The decay:
///
/// 1. helps distribute load, and
/// 2. helps detect positive network changes, such as a server which has
///    recovered from a failure.
#[derive(Debug)]
pub struct SmoothedTimer {
    srtt_microseconds: AtomicU32,
    start: Instant,
    /// Stamp of the last update, zero if never updated.
    last_update: AtomicU64,
}

// Generally, fast DNS should respond in less than 50ms, so this will hunt for servers that can do at least this good.
const BASELINE_RESPONSE: Duration = Duration::from_millis(50);

impl Default for SmoothedTimer {
    fn default() -> Self {
        Self::new(BASELINE_RESPONSE)
    }
}

impl SmoothedTimer {
    /// Create a new `SmoothedTimer` with the given initial SRTT, which is
    /// replaced by the first measurement.
    pub fn new(initial_srtt: Duration) -> Self {
        Self {
            srtt_microseconds: AtomicU32::new(Self::clamp(initial_srtt)),
            start: Instant::now(),
            last_update: AtomicU64::new(0),
        }
    }

    fn clamp(duration: Duration) -> u32 {
        duration.as_micros().min(Self::MAX_SRTT_MICROS as u128) as u32
    }

    /// Record a measured round trip time.
    pub fn record(&self, rtt: Duration) {
        self.record_at(rtt, Instant::now());
    }

    fn record_at(&self, rtt: Duration, now: Instant) {
        let rtt = Self::clamp(rtt);
        let stamped = stamp(self.start, now);
        let previous = self.last_update.swap(stamped, Ordering::AcqRel);

        let _ = self
            .srtt_microseconds
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                if previous == 0 {
                    // The first measurement replaces the guess.
                    return Some(rtt);
                }
                // An arbitrarily low weight is used when computing the factor
                // to ensure that recent RTT measurements are weighted more
                // heavily.
                let factor =
                    compute_srtt_factor(stamp_seconds(previous, stamped), Self::UPDATE_WEIGHT);
                let blended = (1.0 - factor) * f64::from(rtt) + factor * f64::from(current);
                Some((blended.round() as u32).min(Self::MAX_SRTT_MICROS))
            });
    }

    /// Record a failure by setting the SRTT to its maximum. The decay, and the
    /// next successful measurement, bring it back down.
    pub fn penalize(&self) {
        self.penalize_at(Instant::now());
    }

    fn penalize_at(&self, now: Instant) {
        self.srtt_microseconds
            .store(Self::MAX_SRTT_MICROS, Ordering::SeqCst);
        self.last_update
            .store(stamp(self.start, now), Ordering::Release);
    }

    /// Returns the SRTT in microseconds at `now`, after applying a time based decay.
    fn current_at(&self, now: Instant) -> f64 {
        let srtt = f64::from(self.srtt_microseconds.load(Ordering::Acquire));

        let last_update = self.last_update.load(Ordering::Acquire);
        if last_update == 0 {
            return srtt;
        }

        let since_last_update = stamp_seconds(last_update, stamp(self.start, now));
        srtt * compute_srtt_factor(since_last_update, Self::DECAY_WEIGHT)
    }

    const MAX_SRTT_MICROS: u32 = Duration::from_secs(5).as_micros() as u32;
    const DECAY_WEIGHT: u32 = 180;
    const UPDATE_WEIGHT: u32 = 3;
}

/// Returns an exponentially weighted value in the range of 0.0 < x < 1.0
///
/// Computes the value using the following formula:
///
/// e<sup>(-t<sub>now</sub> - t<sub>last</sub>) / weight</sup>
///
/// As the duration since the `last_update` approaches the provided `weight`,
/// the returned value decreases.
fn compute_srtt_factor(last_update: f64, weight: u32) -> f64 {
    let exponent = (-last_update.max(1.0)) / f64::from(weight);
    exponent.exp()
}

#[derive(Debug)]
pub(crate) struct AtomicPriorityTier {
    tier: std::sync::atomic::AtomicU8,
    start: Instant,
    /// Stamp of the last failure, zero if none.
    failed_at: AtomicU64,
    /// The tier this channel returns to when a failure expires.
    base: PriorityTier,
    /// How long a failure lasts.
    backoff: Duration,
}

impl AtomicPriorityTier {
    pub(crate) fn new(tier: PriorityTier, backoff: Duration) -> Self {
        Self {
            tier: std::sync::atomic::AtomicU8::new(tier as u8),
            start: Instant::now(),
            failed_at: AtomicU64::new(0),
            base: tier,
            backoff,
        }
    }

    pub(crate) fn for_protocol(protocol: &Protocol, backoff: Duration) -> Self {
        match protocol {
            Protocol::Udp => Self::new(PriorityTier::Connectionless, backoff),
            _ => Self::new(PriorityTier::NotConnected, backoff),
        }
    }

    /// The tier at `now`. A failure expires after the configured backoff.
    fn get_at(&self, now: Instant) -> PriorityTier {
        let tier = match self.tier.load(Ordering::Relaxed) {
            1 => PriorityTier::Connected,
            2 => PriorityTier::Connectionless,
            3 => PriorityTier::NotConnected,
            4 => PriorityTier::Failing,
            _ => unreachable!(),
        };

        if tier == PriorityTier::Failing {
            let failed = self.failed_at.load(Ordering::Acquire);
            let elapsed = stamp_seconds(failed, stamp(self.start, now));
            if failed != 0 && elapsed >= self.backoff.as_secs_f64() {
                return self.base;
            }
        }
        tier
    }

    pub(crate) fn failed(&self) {
        self.failed_at_instant(Instant::now());
    }

    fn failed_at_instant(&self, now: Instant) {
        self.failed_at
            .store(stamp(self.start, now), Ordering::Release);
        self.set(PriorityTier::Failing);
    }

    pub(crate) fn connected(&self, protocol: &Protocol) {
        match protocol {
            Protocol::Udp => self.set(PriorityTier::Connectionless),
            _ => self.set(PriorityTier::Connected),
        }
    }

    pub(crate) fn set(&self, tier: PriorityTier) {
        self.tier.store(tier as u8, Ordering::Relaxed);
    }

    pub fn response(self: &Arc<AtomicPriorityTier>, protocol: &Protocol) -> ResponsePriority {
        ResponsePriority::new(self.clone(), *protocol)
    }
}

#[derive(Debug, Clone)]
pub struct ResponsePriority {
    inner: Arc<AtomicPriorityTier>,
    protocol: Protocol,
}

impl ResponsePriority {
    pub fn new(inner: Arc<AtomicPriorityTier>, protocol: Protocol) -> Self {
        Self { inner, protocol }
    }

    pub fn connected(&self) {
        self.inner.connected(&self.protocol);
    }

    pub fn error(&self) {
        self.inner.failed();
    }
}

#[derive(Debug, Clone)]
pub struct Activity(Arc<AtomicUsize>);

impl Activity {
    pub fn new() -> Self {
        Self(Arc::new(AtomicUsize::new(0)))
    }

    pub fn acquire(&self) -> ActivityGuard {
        self.0.fetch_add(1, Ordering::Relaxed);
        ActivityGuard(self.0.clone())
    }

    /// Requests currently in flight.
    pub fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub struct ActivityGuard(Arc<AtomicUsize>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The stats of a channel at one moment. Unlike [`ConnectionStats`] this does
/// not change, so it has a consistent ordering: healthiest first, then
/// least busy, then fastest.
#[derive(Debug, Clone, Copy)]
pub struct StatsSnapshot {
    priority: PriorityTier,
    active: usize,
    srtt_microseconds: f64,
}

impl StatsSnapshot {
    pub fn priority(&self) -> PriorityTier {
        self.priority
    }

    pub fn active(&self) -> usize {
        self.active
    }

    pub fn srtt(&self) -> Duration {
        Duration::from_micros(self.srtt_microseconds as u64)
    }
}

impl PartialEq for StatsSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == CmpOrdering::Equal
    }
}

impl Eq for StatsSnapshot {}

impl PartialOrd for StatsSnapshot {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for StatsSnapshot {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.priority
            .cmp(&other.priority)
            .then(self.active.cmp(&other.active))
            .then(self.srtt_microseconds.total_cmp(&other.srtt_microseconds))
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionStats {
    priority: Arc<AtomicPriorityTier>,
    roundtriptime: Arc<SmoothedTimer>,
    active: Activity,
}

impl ConnectionStats {
    pub fn new(protocol: &Protocol, health: &HealthConfig) -> Self {
        Self {
            priority: Arc::new(AtomicPriorityTier::for_protocol(
                protocol,
                health.failure_backoff,
            )),
            roundtriptime: Arc::new(SmoothedTimer::default()),
            active: Activity::new(),
        }
    }

    /// Record a failure: demote this channel, and penalize its round trip time.
    #[cfg(test)]
    pub fn fail(&self) {
        self.priority.failed();
        self.roundtriptime.penalize();
    }

    /// The current stats, fixed at this moment.
    pub fn snapshot(&self) -> StatsSnapshot {
        self.snapshot_at(Instant::now())
    }

    fn snapshot_at(&self, now: Instant) -> StatsSnapshot {
        StatsSnapshot {
            priority: self.priority.get_at(now),
            active: self.active.count(),
            srtt_microseconds: self.roundtriptime.current_at(now),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MonitoredConnection<S> {
    service: S,
    monitor: ConnectionStats,
    protocol: Protocol,
}

impl<S> MonitoredConnection<S> {
    pub fn new(protocol: &Protocol, service: S, health: &HealthConfig) -> Self {
        Self {
            service,
            monitor: ConnectionStats::new(protocol, health),
            protocol: *protocol,
        }
    }

    pub fn monitor(&self) -> &ConnectionStats {
        &self.monitor
    }

    pub fn protocol(&self) -> &Protocol {
        &self.protocol
    }

    #[allow(dead_code)]
    pub fn inner(&self) -> &S {
        &self.service
    }
}

impl<S> tower::Service<Message> for MonitoredConnection<S>
where
    S: tower::Service<Message, Response = Message, Error = DnsClientError>,
{
    type Response = Message;
    type Error = DnsClientError;
    type Future = MonitoredFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&mut self, req: Message) -> Self::Future {
        MonitoredFuture::new(self.service.call(req), &self.monitor, &self.protocol)
    }
}

#[pin_project]
pub struct MonitoredFuture<F> {
    #[pin]
    future: F,
    activity: Option<ActivityGuard>,
    priority: Option<ResponsePriority>,
    speed: Arc<SmoothedTimer>,
    started: Instant,
}

impl<F> MonitoredFuture<F> {
    fn new(future: F, monitor: &ConnectionStats, protocol: &Protocol) -> Self {
        let activity = Some(monitor.active.acquire());
        let priority = Some(monitor.priority.response(protocol));
        let speed = monitor.roundtriptime.clone();
        Self {
            future,
            activity,
            priority,
            speed,
            started: Instant::now(),
        }
    }
}

impl<F, T> Future for MonitoredFuture<F>
where
    F: Future<Output = Result<T, DnsClientError>>,
{
    type Output = F::Output;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let result = ready!(this.future.poll(cx));
        let priority = this.priority.take();
        match &result {
            Ok(_) => {
                this.speed.record(this.started.elapsed());
                if let Some(priority) = priority {
                    priority.connected();
                }
            }
            // Only the transport failing says anything about the channel. A
            // well formed answer which is an error is the server working.
            Err(error) if error.is_transport_failure() => {
                this.speed.penalize();
                if let Some(priority) = priority {
                    priority.error();
                }
            }
            Err(_) => {}
        }
        this.activity.take();
        Poll::Ready(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;
    const SECS: fn(u64) -> Duration = Duration::from_secs;

    fn micros(timer: &SmoothedTimer, at: Instant) -> f64 {
        timer.current_at(at)
    }

    #[test]
    fn unmeasured_timer_starts_at_the_baseline() {
        let timer = SmoothedTimer::default();
        assert_eq!(timer.current_at(Instant::now()), 50_000.0);
    }

    #[test]
    fn first_measurement_replaces_the_baseline() {
        let timer = SmoothedTimer::default();
        let t0 = timer.start;
        timer.record_at(MS(20), t0);
        // Only the (clamped, one second) decay since the update applies.
        let current = micros(&timer, t0);
        assert!((19_000.0..=20_000.0).contains(&current), "{current}");
    }

    #[test]
    fn samples_are_smoothed_not_replaced() {
        let timer = SmoothedTimer::default();
        let t0 = timer.start;
        timer.record_at(MS(100), t0);

        // One second later the old value still carries most of the weight.
        timer.record_at(MS(200), t0 + SECS(1));
        let quick = micros(&timer, t0 + SECS(1));
        assert!((125_000.0..=131_000.0).contains(&quick), "{quick}");

        // A long gap makes the new sample dominate.
        let timer = SmoothedTimer::default();
        timer.record_at(MS(100), t0);
        timer.record_at(MS(200), t0 + SECS(30));
        let slow = micros(&timer, t0 + SECS(30));
        assert!(slow > 195_000.0, "{slow}");
    }

    #[test]
    fn idle_timer_decays() {
        let timer = SmoothedTimer::default();
        let t0 = timer.start;
        timer.record_at(MS(100), t0);

        let soon = micros(&timer, t0 + SECS(2));
        let later = micros(&timer, t0 + SECS(180));
        let much_later = micros(&timer, t0 + SECS(1800));
        assert!(soon > later && later > much_later);
        // After one decay weight, about 1/e of the original.
        assert!((35_000.0..=39_000.0).contains(&later), "{later}");
    }

    #[test]
    fn penalty_is_large_and_recovers() {
        let timer = SmoothedTimer::default();
        let t0 = timer.start;
        timer.record_at(MS(20), t0);
        timer.penalize_at(t0 + SECS(1));
        assert!(micros(&timer, t0 + SECS(1)) > 4_000_000.0);

        // The next good sample, a while later, brings it back down.
        timer.record_at(MS(20), t0 + SECS(30));
        assert!(micros(&timer, t0 + SECS(30)) < 100_000.0);
    }

    #[test]
    fn srtt_is_reported_in_the_right_units() {
        let stats = ConnectionStats::new(&Protocol::Udp, &HealthConfig::default());
        stats.roundtriptime.record(MS(20));
        let srtt = stats.snapshot().srtt();
        assert!(srtt > MS(15) && srtt <= MS(20), "{srtt:?}");
    }

    #[test]
    fn failures_expire() {
        let stats = ConnectionStats::new(&Protocol::Tcp, &HealthConfig::default());
        let t0 = Instant::now();
        assert_eq!(stats.snapshot_at(t0).priority(), PriorityTier::NotConnected);

        stats.priority.failed_at_instant(t0);
        assert_eq!(
            stats.snapshot_at(t0 + SECS(10)).priority(),
            PriorityTier::Failing
        );
        // After the backoff it goes back to being worth a try.
        assert_eq!(
            stats.snapshot_at(t0 + SECS(31)).priority(),
            PriorityTier::NotConnected
        );
    }

    #[test]
    fn failure_backoff_is_configurable() {
        let health = HealthConfig::default().with_failure_backoff(SECS(5));
        let stats = ConnectionStats::new(&Protocol::Tcp, &health);
        let t0 = Instant::now();
        stats.priority.failed_at_instant(t0);

        assert_eq!(
            stats.snapshot_at(t0 + SECS(4)).priority(),
            PriorityTier::Failing
        );
        assert_eq!(
            stats.snapshot_at(t0 + SECS(6)).priority(),
            PriorityTier::NotConnected
        );
    }

    #[test]
    fn snapshots_order_by_tier_then_load_then_speed() {
        let healthy_slow = ConnectionStats::new(&Protocol::Udp, &HealthConfig::default());
        healthy_slow.roundtriptime.record(MS(80));
        let healthy_fast = ConnectionStats::new(&Protocol::Udp, &HealthConfig::default());
        healthy_fast.roundtriptime.record(MS(10));
        let failing = ConnectionStats::new(&Protocol::Udp, &HealthConfig::default());
        failing.fail();
        let busy = ConnectionStats::new(&Protocol::Udp, &HealthConfig::default());
        busy.roundtriptime.record(MS(1));
        let _guard = busy.active.acquire();

        let mut all = [
            ("failing", failing.snapshot()),
            ("busy", busy.snapshot()),
            ("slow", healthy_slow.snapshot()),
            ("fast", healthy_fast.snapshot()),
        ];
        all.sort_by_key(|(_, snapshot)| *snapshot);
        let names: Vec<_> = all.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["fast", "slow", "busy", "failing"]);
    }
}
