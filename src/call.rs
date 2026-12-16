//! The `WebhookCall` model: a webhook call the application received.

use laravel::model::{model, update};
use laravel::time::Timestamp;
use serde::de::DeserializeOwned;

/// A webhook call the application received, stored in the `webhook_calls` table.
///
/// It's an ordinary model, so you may query it yourself:
///
/// ```no_run
/// use crenspire_webhook::WebhookCall;
///
/// # async fn example() -> laravel::Result<()> {
/// let failed = WebhookCall::query()
///     .filter(WebhookCall::name.eq("stripe"))
///     .filter(WebhookCall::exception.is_not_null())
///     .get()
///     .await?;
/// # Ok(()) }
/// ```
#[model]
pub struct WebhookCall {
    /// The call's key.
    pub id: i64,
    /// The name of the [`Endpoint`](crate::Endpoint) that received the call.
    pub name: String,
    /// The full URL the call was posted to.
    pub url: String,
    /// The stored request headers, as an object of arrays of values, or `None`.
    pub headers: Option<serde_json::Value>,
    /// The decoded JSON body, or `None` when the body isn't JSON.
    pub payload: Option<serde_json::Value>,
    /// The body exactly as it was received.
    pub raw_payload: Option<String>,
    /// The error the call's processing failed with, or `None`.
    pub exception: Option<String>,
    /// When the call was processed, or `None` while it waits or after it failed.
    pub processed_at: Option<Timestamp>,
    /// When the call was received.
    pub created_at: Timestamp,
    /// When the call last changed.
    pub updated_at: Timestamp,
}

impl WebhookCall {
    /// The first stored value of the header `name`, compared without regard to case.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let headers = self.headers.as_ref()?.as_object()?;
        let (_, values) = headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name))?;

        values.as_array()?.first()?.as_str()
    }

    /// The body exactly as it was received.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.raw_payload.as_deref().unwrap_or_default().as_bytes()
    }

    /// Decodes the body as JSON into a `T`.
    ///
    /// # Errors
    ///
    /// Fails when the body isn't JSON that fits `T`.
    pub fn payload_as<T: DeserializeOwned>(&self) -> serde_json::Result<T> {
        serde_json::from_slice(self.body())
    }
}

/// Records that `call` was processed, clearing any exception an earlier attempt stored.
///
/// # Errors
///
/// Fails when the update fails.
pub async fn mark_processed(call: &mut WebhookCall) -> laravel::Result<()> {
    let exception: Option<String> = None;
    update!(call {
        processed_at: laravel::now(),
        exception,
    })
    .await?;

    Ok(())
}

/// Records that processing `call` failed with `error`.
///
/// # Errors
///
/// Fails when the update fails.
pub async fn mark_failed(call: &mut WebhookCall, error: &laravel::Error) -> laravel::Result<()> {
    let processed_at: Option<Timestamp> = None;
    update!(call {
        exception: error.to_string(),
        processed_at,
    })
    .await?;

    Ok(())
}
