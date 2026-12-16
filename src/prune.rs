//! The `webhook:prune` command, which deletes old received calls.

use laravel::config::Section;
use laravel::console::{Console, command};
use laravel::time::ToSpan;

use crate::call::WebhookCall;
use crate::config::WebhookConfig;

/// Deletes the calls received more than `days` days ago by the named endpoints or, when none are
/// named, by every endpoint, and returns how many it deleted.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn prune(days: u32, endpoints: &[String]) -> laravel::Result<u64> {
    let cutoff = laravel::now().checked_sub(i64::from(days).days())?;
    let mut query = WebhookCall::query().filter(WebhookCall::created_at.lt(cutoff));
    if !endpoints.is_empty() {
        query = query.filter(WebhookCall::name.is_in(endpoints.to_vec()));
    }

    query.delete().await
}

/// Delete received webhook calls older than the retention period.
#[command("webhook:prune")]
pub async fn prune_command(
    /// Only prune the calls of these endpoints (all unless given).
    endpoints: Vec<String>,
    /// Delete calls older than this many days (`WEBHOOK_PRUNE_DAYS` unless given).
    #[arg(long)]
    days: Option<u32>,
    config: Section<WebhookConfig>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let days = days.unwrap_or(config.prune_days);
    if days == 0 {
        console.error("`--days` must be 1 or more.");

        return Ok(2);
    }

    let deleted = prune(days, &endpoints).await?;
    console.success(format!("Deleted {deleted} webhook calls older than {days} days."));

    Ok(0)
}
