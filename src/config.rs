//! The package's settings, read from `WEBHOOK_*` environment variables.

use std::time::Duration;

use laravel::config::Section;
use laravel::time::ExactDuration;

/// The package's settings.
///
/// Each field reads an environment variable; an application may change any field in `src/app.rs`
/// with `config.section_mut::<WebhookConfig>()` inside `with_config`. The variable names match
/// the Go package's.
#[derive(Debug, Clone, Section)]
pub struct WebhookConfig {
    /// The header that carries the signature of sent webhooks, and of the calls an
    /// [`Endpoint`](crate::Endpoint) receives with the default [`Hmac`](crate::Hmac) validator.
    #[env("WEBHOOK_SIGNATURE_HEADER", default = "Signature")]
    pub signature_header: String,

    /// How long a sent webhook waits for its response, in whole seconds.
    #[env("WEBHOOK_TIMEOUT", seconds, default = 3)]
    pub timeout: ExactDuration,

    /// How many times a queued webhook is attempted before it fails for good. At most
    /// [`MAX_TRIES`](crate::MAX_TRIES).
    #[env("WEBHOOK_TRIES", default = 3)]
    pub tries: u32,

    /// The queue that sent webhooks and received calls are processed on. The connection's
    /// default queue is used unless set.
    #[env("WEBHOOK_QUEUE")]
    pub queue: Option<String>,

    /// How many days of received calls `webhook:prune` keeps when it runs without `--days`.
    #[env("WEBHOOK_PRUNE_DAYS", default = 30)]
    pub prune_days: u32,

    /// Run `webhook:prune` every day at midnight on the application's scheduler.
    #[env("WEBHOOK_SCHEDULE_PRUNE", default = false)]
    pub schedule_prune: bool,

    /// Check the TLS certificate of the hosts webhooks are sent to. Turn it off only for hosts
    /// with self-signed certificates you trust.
    #[env("WEBHOOK_VERIFY_SSL", default = true)]
    pub verify_ssl: bool,

    /// The `User-Agent` header of sent webhooks. The application's HTTP client's is used unless
    /// set.
    #[env("WEBHOOK_USER_AGENT")]
    pub user_agent: Option<String>,

    /// The waits before each retry of a sent webhook; the last one repeats. Set it in code. Empty
    /// unless set, which means the waits grow tenfold from 10 seconds, as
    /// [`exponential`]`(10s, 10, tries - 1)` returns.
    pub backoff: Vec<Duration>,
}

impl WebhookConfig {
    /// The waits before each retry of a webhook tried `tries` times: [`backoff`](Self::backoff),
    /// or the default exponential waits when it's empty.
    #[must_use]
    pub fn backoff_for(&self, tries: u32) -> Vec<Duration> {
        if self.backoff.is_empty() {
            exponential(Duration::from_secs(10), 10, tries.saturating_sub(1))
        } else {
            self.backoff.clone()
        }
    }
}

/// The longest wait [`exponential`] returns: 100,000 seconds, about 28 hours.
const CEILING: Duration = Duration::from_secs(100_000);

/// Returns `retries` waits that grow by `factor` from `first`, such as 10s, 100s, 1000s for
/// `exponential(Duration::from_secs(10), 10, 3)`. Each wait is at most 100,000 seconds.
///
/// ```
/// use std::time::Duration;
///
/// let waits = crenspire_webhook::exponential(Duration::from_secs(10), 10, 3);
///
/// assert_eq!(waits, [Duration::from_secs(10), Duration::from_secs(100), Duration::from_secs(1000)]);
/// ```
#[must_use]
pub fn exponential(first: Duration, factor: u32, retries: u32) -> Vec<Duration> {
    let mut waits = Vec::new();
    let mut wait = first;
    for _ in 0..retries {
        waits.push(wait.min(CEILING));
        wait = wait.saturating_mul(factor.max(1)).min(CEILING);
    }

    waits
}
