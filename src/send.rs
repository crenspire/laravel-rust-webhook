//! Sending webhooks: the `send` builder, the queued `CallWebhook` job, and its events.

use std::collections::BTreeMap;
use std::time::Duration;

use laravel::config::queue::ConnectionConfig;
use laravel::event::Event;
use laravel::http::Method;
use laravel::http::client::{self, PendingRequest, Response};
use laravel::queue::{Attempt, JobId, Queueable, job};
use serde::Serialize;

use crate::webhooks::Webhooks;

/// The most tries a webhook may have. The queue counts the releases that schedule a webhook's
/// retries as attempts, so [`CallWebhook`] allows this many attempts and stops earlier on its own.
pub const MAX_TRIES: u32 = 25;

/// Dispatched when a sent webhook gets a `2xx` response.
#[derive(Debug, Clone, Event)]
pub struct WebhookSent {
    /// The webhook as it was sent.
    pub webhook: CallWebhook,
    /// The attempt that succeeded, counting from 1.
    pub attempt: u32,
    /// The response the webhook got.
    pub response: Response,
}

/// Dispatched when an attempt of a webhook fails, before it's retried or fails for good.
#[derive(Debug, Clone, Event)]
pub struct WebhookAttemptFailed {
    /// The webhook as it was sent.
    pub webhook: CallWebhook,
    /// The attempt that failed, counting from 1.
    pub attempt: u32,
    /// The response the attempt got, or `None` when it got none (such as when the host couldn't
    /// be reached or the request timed out).
    pub response: Option<Response>,
    /// Why the attempt failed.
    pub error: client::Error,
}

/// Dispatched once a webhook has failed for good: its last attempt failed.
#[derive(Debug, Clone, Event)]
pub struct WebhookFailed {
    /// The webhook as it was sent.
    pub webhook: CallWebhook,
    /// The last attempt, counting from 1.
    pub attempt: u32,
    /// The last attempt's response, or `None` when it got none.
    pub response: Option<Response>,
    /// Why the webhook failed.
    pub error: laravel::Error,
}

/// The ways a webhook can't be dispatched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// The webhook has no URL.
    #[error("the webhook has no URL: pass one to `crenspire_webhook::send`")]
    MissingUrl,
    /// The webhook has no secret and wasn't marked unsigned.
    #[error("the webhook to {0} has no secret: call `secret`, or `do_not_sign` to send it unsigned")]
    MissingSecret(String),
    /// The payload doesn't encode as JSON.
    #[error("the payload of the webhook to {0} doesn't encode as JSON: {1}")]
    Payload(String, String),
    /// The webhook's tries are out of range.
    #[error("the webhook to {0} can't be tried {1} times: give it between 1 and {MAX_TRIES} tries")]
    Tries(String, u32),
}

/// A webhook being built with [`send`]. Options left unset take the package's
/// [`WebhookConfig`](crate::WebhookConfig).
#[derive(Debug, Clone)]
#[must_use = "a webhook is sent only when you dispatch it"]
pub struct PendingWebhook {
    url: String,
    method: Method,
    payload: Result<serde_json::Value, String>,
    secret: Option<String>,
    unsigned: bool,
    headers: BTreeMap<String, String>,
    meta: serde_json::Value,
    tries: Option<u32>,
    backoff: Option<Vec<Duration>>,
    timeout: Option<Duration>,
    verify_ssl: Option<bool>,
    user_agent: Option<String>,
    signature_header: Option<String>,
    queue: Option<String>,
    connection: Option<String>,
    delay: Option<Duration>,
}

/// Starts a webhook to `url`, which [`dispatch`](PendingWebhook::dispatch) queues or
/// [`dispatch_sync`](PendingWebhook::dispatch_sync) sends at once:
///
/// ```no_run
/// use serde_json::json;
///
/// # async fn example(secret: &str) -> laravel::Result<()> {
/// crenspire_webhook::send("https://example.com/hooks")
///     .payload(json!({ "event": "invoice.paid", "id": 42 }))
///     .secret(secret)
///     .meta(json!({ "subscription": 3 }))
///     .tries(5)
///     .dispatch()
///     .await?;
/// # Ok(()) }
/// ```
pub fn send(url: impl Into<String>) -> PendingWebhook {
    PendingWebhook {
        url: url.into(),
        method: Method::POST,
        payload: Ok(serde_json::Value::Null),
        secret: None,
        unsigned: false,
        headers: BTreeMap::new(),
        meta: serde_json::Value::Null,
        tries: None,
        backoff: None,
        timeout: None,
        verify_ssl: None,
        user_agent: None,
        signature_header: None,
        queue: None,
        connection: None,
        delay: None,
    }
}

impl PendingWebhook {
    /// Sets the HTTP method, which is `POST` unless set.
    pub fn method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    /// Sets the value sent as the JSON body.
    pub fn payload(mut self, payload: impl Serialize) -> Self {
        self.payload = serde_json::to_value(payload).map_err(|error| error.to_string());
        self
    }

    /// Sets the secret that signs the body.
    pub fn secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = Some(secret.into());
        self
    }

    /// Sends the webhook without a signature header. Without it, a webhook without a secret
    /// fails to dispatch.
    pub fn do_not_sign(mut self) -> Self {
        self.unsigned = true;
        self
    }

    /// Adds a header to the request, replacing an earlier one with the same name.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    /// Adds headers to the request.
    pub fn headers<K: Into<String>, V: Into<String>>(mut self, headers: impl IntoIterator<Item = (K, V)>) -> Self {
        for (name, value) in headers {
            self.headers.insert(name.into(), value.into());
        }
        self
    }

    /// Attaches data that isn't sent, but that the [`WebhookSent`], [`WebhookAttemptFailed`],
    /// and [`WebhookFailed`] events carry, such as the subscription the webhook belongs to.
    pub fn meta(mut self, meta: impl Serialize) -> Self {
        self.meta = serde_json::to_value(meta).unwrap_or(serde_json::Value::Null);
        self
    }

    /// Sets how many times the webhook is attempted, which is `WEBHOOK_TRIES` unless set.
    pub fn tries(mut self, tries: u32) -> Self {
        self.tries = Some(tries);
        self
    }

    /// Sets the waits before each retry; the last one repeats. Unless set, they are
    /// [`WebhookConfig::backoff`](crate::WebhookConfig::backoff), or the default exponential
    /// waits for the webhook's tries.
    pub fn backoff(mut self, waits: impl IntoIterator<Item = Duration>) -> Self {
        self.backoff = Some(waits.into_iter().collect());
        self
    }

    /// Sets how long each attempt waits for a response, which is `WEBHOOK_TIMEOUT` unless set.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets whether the host's TLS certificate is checked, which is `WEBHOOK_VERIFY_SSL` unless
    /// set.
    pub fn verify_ssl(mut self, verify: bool) -> Self {
        self.verify_ssl = Some(verify);
        self
    }

    /// Sets the `User-Agent` header, which is `WEBHOOK_USER_AGENT` unless set.
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Sets the header that carries the signature, which is `WEBHOOK_SIGNATURE_HEADER` unless
    /// set.
    pub fn signature_header(mut self, name: impl Into<String>) -> Self {
        self.signature_header = Some(name.into());
        self
    }

    /// Sets the queue the webhook waits on, which is `WEBHOOK_QUEUE` unless set.
    pub fn on_queue(mut self, queue: impl Into<String>) -> Self {
        self.queue = Some(queue.into());
        self
    }

    /// Sets the queue connection, which is the default connection unless set.
    pub fn on_connection(mut self, connection: impl Into<String>) -> Self {
        self.connection = Some(connection.into());
        self
    }

    /// Waits `delay` before the first attempt.
    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    /// Queues the webhook as a [`CallWebhook`] job and returns its ID.
    ///
    /// # Errors
    ///
    /// Fails with a [`SendError`] for a webhook that can't be sent, and when the job can't be
    /// queued. On the `sync` connection, which runs the job at once, also fails with the
    /// webhook's error.
    pub async fn dispatch(self) -> laravel::Result<JobId> {
        let webhooks = laravel::resolve::<Webhooks>().await?;
        let (connection, delay) = (self.connection.clone(), self.delay);
        let job = self.job_with(&webhooks)?;

        let mut dispatch = laravel::queue::dispatch(job.clone());
        if let Some(queue) = job.queue {
            dispatch = dispatch.on_queue(queue);
        }
        if let Some(connection) = connection {
            dispatch = dispatch.on_connection(connection);
        }
        if let Some(delay) = delay {
            dispatch = dispatch.delay(delay);
        }

        dispatch.await
    }

    /// Sends the webhook now, in this process, retrying failed attempts after the webhook's
    /// backoff, and returns the last attempt's error. It dispatches the same events as a queued
    /// webhook. Each wait holds up the caller, so prefer [`dispatch`](Self::dispatch) in requests.
    ///
    /// # Errors
    ///
    /// Fails with a [`SendError`] for a webhook that can't be sent, or with the last attempt's
    /// error.
    pub async fn dispatch_sync(self) -> laravel::Result<Response> {
        let webhooks = laravel::resolve::<Webhooks>().await?;
        let job = self.job_with(&webhooks)?;

        job.send_now().await
    }

    /// Returns the [`CallWebhook`] job that [`dispatch`](Self::dispatch) queues, with the
    /// package's settings filled in.
    ///
    /// # Errors
    ///
    /// Fails with a [`SendError`] for a webhook that can't be sent.
    pub async fn job(self) -> laravel::Result<CallWebhook> {
        let webhooks = laravel::resolve::<Webhooks>().await?;

        Ok(self.job_with(&webhooks)?)
    }

    fn job_with(self, webhooks: &Webhooks) -> Result<CallWebhook, SendError> {
        let config = webhooks.config();
        if self.url.is_empty() {
            return Err(SendError::MissingUrl);
        }
        if self.secret.is_none() && !self.unsigned {
            return Err(SendError::MissingSecret(self.url));
        }
        let payload = self
            .payload
            .map_err(|error| SendError::Payload(self.url.clone(), error))?;
        let body =
            serde_json::to_string(&payload).map_err(|error| SendError::Payload(self.url.clone(), error.to_string()))?;

        let tries = self.tries.unwrap_or(config.tries);
        if tries == 0 || tries > MAX_TRIES {
            return Err(SendError::Tries(self.url, tries));
        }
        let backoff = match (self.backoff, self.tries) {
            (Some(backoff), _) => backoff,
            (None, Some(tries)) => crate::exponential(Duration::from_secs(10), 10, tries - 1),
            (None, None) => config.backoff_for(tries),
        };
        let signature = match (&self.secret, self.unsigned) {
            (Some(secret), false) => Some(webhooks.sign(body.as_bytes(), secret)),
            _ => None,
        };

        Ok(CallWebhook {
            url: self.url,
            method: self.method.to_string(),
            body,
            signature,
            signature_header: self.signature_header.unwrap_or_else(|| config.signature_header.clone()),
            headers: self.headers,
            meta: self.meta,
            tries,
            backoff_ms: backoff
                .iter()
                .map(|wait| u64::try_from(wait.as_millis()).unwrap_or(u64::MAX))
                .collect(),
            timeout_ms: u64::try_from(self.timeout.unwrap_or(*config.timeout).as_millis()).unwrap_or(u64::MAX),
            verify_ssl: self.verify_ssl.unwrap_or(config.verify_ssl),
            user_agent: self.user_agent.or_else(|| config.user_agent.clone()),
            queue: self.queue.or_else(|| config.queue.clone()),
        })
    }
}

/// The queued job that sends a webhook built with [`send`].
///
/// The signature is computed when the webhook is dispatched, so the queue stores the signature
/// rather than the secret. The job's tries and backoff are the webhook's own: a failed attempt
/// releases the job until its next try, and the last failed attempt fails it for good.
#[derive(Debug, Clone, Queueable)]
pub struct CallWebhook {
    /// Where the webhook is sent.
    pub url: String,
    /// The HTTP method, such as `POST`.
    pub method: String,
    /// The JSON body.
    pub body: String,
    /// The body's signature, or `None` for an unsigned webhook.
    pub signature: Option<String>,
    /// The header that carries the signature.
    pub signature_header: String,
    /// The extra request headers.
    pub headers: BTreeMap<String, String>,
    /// The data the events carry, which isn't sent.
    pub meta: serde_json::Value,
    /// How many times the webhook is attempted.
    pub tries: u32,
    /// The waits before each retry, in milliseconds; the last one repeats.
    pub backoff_ms: Vec<u64>,
    /// How long each attempt waits for a response, in milliseconds.
    pub timeout_ms: u64,
    /// Whether the host's TLS certificate is checked.
    pub verify_ssl: bool,
    /// The `User-Agent` header, or `None` for the application's.
    pub user_agent: Option<String>,
    /// The queue the job waits on, or `None` for the connection's default.
    pub queue: Option<String>,
}

#[job(name = "webhook.call", tries = 25, timeout = 2.minutes())]
impl CallWebhook {
    async fn handle(self, attempt: &Attempt) -> laravel::Result<()> {
        let number = attempt.number();
        match self.request().send().await {
            Ok(response) => {
                dispatch(WebhookSent {
                    webhook: self,
                    attempt: number,
                    response,
                })
                .await;
            }
            Err(error) => {
                let response = error.response().cloned();
                dispatch(WebhookAttemptFailed {
                    webhook: self.clone(),
                    attempt: number,
                    response,
                    error: error.clone(),
                })
                .await;
                // A `sync` connection doesn't run released jobs, so a webhook there has one try.
                if number < self.tries.min(MAX_TRIES) && !runs_inline(attempt.connection()) {
                    attempt.release(self.backoff(number));
                } else {
                    attempt.fail(error);
                }
            }
        }

        Ok(())
    }

    async fn failed(self, error: &laravel::Error, attempt: &Attempt) -> laravel::Result<()> {
        let response = error
            .downcast_ref::<client::Error>()
            .and_then(client::Error::response)
            .cloned();
        dispatch(WebhookFailed {
            webhook: self,
            attempt: attempt.number(),
            response,
            error: error.clone(),
        })
        .await;

        Ok(())
    }
}

impl CallWebhook {
    /// The wait before the retry after attempt `number`.
    fn backoff(&self, number: u32) -> Duration {
        let index = usize::try_from(number.saturating_sub(1)).unwrap_or(usize::MAX);
        self.backoff_ms
            .get(index)
            .or(self.backoff_ms.last())
            .map_or(Duration::ZERO, |wait| Duration::from_millis(*wait))
    }

    /// The request that sends the webhook.
    fn request(&self) -> PendingRequest {
        let method = Method::from_bytes(self.method.as_bytes()).unwrap_or(Method::POST);
        let mut request = client::request(method, self.url.clone())
            .timeout(Duration::from_millis(self.timeout_ms.max(1)))
            .accept_json()
            .body(self.body.clone(), "application/json")
            .ensure_successful();
        for (name, value) in &self.headers {
            request = request.header(name, value);
        }
        if let Some(signature) = &self.signature {
            request = request.header(&self.signature_header, signature);
        }
        if let Some(user_agent) = &self.user_agent {
            request = request.user_agent(user_agent);
        }
        if !self.verify_ssl {
            request = request.configure_transport(|transport| transport.danger_accept_invalid_certs(true));
        }

        request
    }

    /// Sends the webhook in this process, retrying as its tries and backoff allow.
    async fn send_now(self) -> laravel::Result<Response> {
        let tries = self.tries.clamp(1, MAX_TRIES);
        let mut number = 1;
        loop {
            match self.request().send().await {
                Ok(response) => {
                    dispatch(WebhookSent {
                        webhook: self,
                        attempt: number,
                        response: response.clone(),
                    })
                    .await;

                    return Ok(response);
                }
                Err(error) => {
                    let response = error.response().cloned();
                    dispatch(WebhookAttemptFailed {
                        webhook: self.clone(),
                        attempt: number,
                        response: response.clone(),
                        error: error.clone(),
                    })
                    .await;
                    if number >= tries {
                        let error = laravel::Error::from(error);
                        dispatch(WebhookFailed {
                            webhook: self,
                            attempt: number,
                            response,
                            error: error.clone(),
                        })
                        .await;

                        return Err(error);
                    }
                    let wait = self.backoff(number);
                    if !wait.is_zero() {
                        laravel::task::sleep(wait).await;
                    }
                    number += 1;
                }
            }
        }
    }
}

/// Whether the queue connection named `connection` runs each job as it's dispatched.
fn runs_inline(connection: &str) -> bool {
    matches!(
        laravel::config().queue.connections.get(connection),
        Some(ConnectionConfig::Sync)
    )
}

/// Dispatches `event`, reporting a listener's error rather than returning it, so a failing
/// listener never sends a webhook again.
async fn dispatch<E: Send + Sync + 'static>(event: E) {
    if let Err(error) = laravel::event::dispatch(event).await {
        laravel::report(error);
    }
}
