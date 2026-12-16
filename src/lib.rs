//! Receive and send webhooks in [Laravel Rust](https://github.com/laravel/rust-framework), in the
//! spirit of `spatie/laravel-webhook-client` and `spatie/laravel-webhook-server` combined.
//!
//! To receive webhooks, describe each provider as an [`Endpoint`] and give it to the provider.
//! The package adds a route for each (no session, no CSRF check), verifies each call's signature
//! against the raw body, stores valid calls in the `webhook_calls` table, and processes them on
//! the queue:
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use crenspire_webhook::{Endpoint, GitHub, Stripe, WebhookCall, WebhookServiceProvider};
//! use laravel::Application;
//!
//! async fn handle_stripe(call: WebhookCall) -> laravel::Result<()> {
//!     // Process call.payload...
//!     Ok(())
//! }
//!
//! async fn handle_github(call: WebhookCall) -> laravel::Result<()> {
//!     Ok(())
//! }
//!
//! Application::configure().with_providers(|providers| {
//!     providers.add(
//!         WebhookServiceProvider::new()
//!             .endpoint(
//!                 Endpoint::new("stripe", "/webhooks/stripe")
//!                     .validator(Stripe::new(Duration::from_secs(300)))
//!                     .handle(handle_stripe),
//!             )
//!             .endpoint(
//!                 Endpoint::new("github", "/webhooks/github")
//!                     .validator(GitHub)
//!                     .handle(handle_github),
//!             ),
//!     );
//! });
//! ```
//!
//! To send a webhook, build it with [`send`] and dispatch it. A queued job signs the JSON body,
//! posts it, and retries it with exponential backoff:
//!
//! ```no_run
//! # async fn example(secret: &str) -> laravel::Result<()> {
//! crenspire_webhook::send("https://example.com/hooks")
//!     .payload(serde_json::json!({ "event": "order.shipped", "id": 7 }))
//!     .secret(secret)
//!     .dispatch()
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! # Configuration
//!
//! [`WebhookConfig`] reads these environment variables, the same as the Go package's:
//!
//! | Variable | Default | Meaning |
//! | --- | --- | --- |
//! | `WEBHOOK_SIGNATURE_HEADER` | `Signature` | Header of the signature of sent webhooks and of calls the default [`Hmac`] validator checks. |
//! | `WEBHOOK_TIMEOUT` | `3` | Seconds a sent webhook waits for its response. |
//! | `WEBHOOK_TRIES` | `3` | Attempts of a queued webhook (at most [`MAX_TRIES`]). |
//! | `WEBHOOK_QUEUE` | none | Queue for sent webhooks and for processing received calls. |
//! | `WEBHOOK_PRUNE_DAYS` | `30` | Days of received calls `webhook:prune` keeps. |
//! | `WEBHOOK_SCHEDULE_PRUNE` | `false` | Run `webhook:prune` daily. |
//! | `WEBHOOK_VERIFY_SSL` | `true` | Check the TLS certificates of webhook hosts. |
//! | `WEBHOOK_USER_AGENT` | none | `User-Agent` of sent webhooks. |
//! | `WEBHOOK_<NAME>_SECRET` | none | Secret of the endpoint `<name>` when it sets none. |
//!
//! The package targets Laravel Rust 0.3, which is in beta, and may need changes when the framework
//! releases breaking changes.

#![warn(missing_docs)]

mod call;
mod config;
mod endpoint;
mod prune;
mod receive;
mod send;
mod signature;
mod webhooks;

use std::collections::HashMap;
use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

pub use self::call::{WebhookCall, mark_failed, mark_processed};
pub use self::config::{WebhookConfig, exponential};
pub use self::endpoint::Endpoint;
pub use self::prune::{prune, prune_command};
pub use self::receive::{CallFailed, InvalidSignature, ProcessCall, process, receive};
pub use self::send::{
    CallWebhook, MAX_TRIES, PendingWebhook, SendError, WebhookAttemptFailed, WebhookFailed, WebhookSent, send,
};
pub use self::signature::{GitHub, Hmac, SignatureError, SignatureValidator, Stripe, equal, sign, stripe_header};
pub use self::webhooks::{Signer, Webhooks};

laravel::db::migrations!(fn migrations = "database/migrations");

/// The endpoints' secrets read from `WEBHOOK_<NAME>_SECRET`, by endpoint name.
#[derive(Debug, Clone, Default)]
struct EndpointSecrets(HashMap<String, String>);

/// The package's service provider. Register it in `src/app.rs` with `with_providers`.
///
/// It reads [`WebhookConfig`] from the environment, adds the `webhook_calls` migration, a route
/// for each [`Endpoint`], the [`Webhooks`] service, and the `webhook:prune` command, and refuses
/// to boot with a setting that can't work, such as an endpoint without a secret.
#[derive(Clone, Default)]
pub struct WebhookServiceProvider {
    endpoints: Vec<Endpoint>,
    signer: Option<Signer>,
}

impl std::fmt::Debug for WebhookServiceProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookServiceProvider")
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

impl WebhookServiceProvider {
    /// A provider without endpoints, which only sends webhooks until you add some.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an endpoint that receives webhooks.
    #[must_use]
    pub fn endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoints.push(endpoint);
        self
    }

    /// Sets how sent webhooks are signed from their JSON body and secret, which is [`sign`] (the
    /// hex HMAC-SHA256 of the body) unless set.
    #[must_use]
    pub fn signer(mut self, signer: impl Fn(&[u8], &str) -> String + Send + Sync + 'static) -> Self {
        self.signer = Some(Arc::new(signer));
        self
    }
}

impl ServiceProvider for WebhookServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);

        let secrets = self
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.secret().is_empty())
            .filter_map(|endpoint| {
                let secret = env.get::<String>(&secret_variable(endpoint.name()))?;
                Some((endpoint.name().to_owned(), secret))
            })
            .collect();
        config.set(EndpointSecrets(secrets));
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<WebhookConfig>().clone();
        let secrets = app.config().get::<EndpointSecrets>().cloned().unwrap_or_default();
        let signer = self.signer.clone().unwrap_or_else(|| Arc::new(sign));
        let schedule_prune = config.schedule_prune;
        let webhooks = Webhooks::new(config, &self.endpoints, &secrets.0, signer);

        // Only paths that can be routed: the boot check reports the others.
        let mut paths: Vec<String> = Vec::new();
        for endpoint in webhooks.endpoints() {
            let path = endpoint.path();
            if path.starts_with('/') && !paths.iter().any(|seen| seen == path) {
                paths.push(path.to_owned());
            }
        }
        if !paths.is_empty() {
            app.routing().routes(move |route| {
                for path in &paths {
                    route.post(path, receive);
                }
            });
        }

        app.instance(webhooks);
        app.migrations().add(migrations());
        app.discover(env!("CARGO_CRATE_NAME"));
        if schedule_prune {
            app.schedule().command("webhook:prune").daily();
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let webhooks = app.resolve::<Webhooks>().await?;
        let problems = webhooks.problems();
        if problems.is_empty() {
            return Ok(());
        }

        Err(laravel::abort_with(500, format!("webhook: {}", problems.join("; "))))
    }
}

/// The environment variable an endpoint named `name` reads its secret from when it sets none:
/// `WEBHOOK_`, the name in upper case with each character other than a letter or digit replaced
/// by `_`, and `_SECRET`.
///
/// ```
/// assert_eq!(crenspire_webhook::secret_variable("stripe-connect"), "WEBHOOK_STRIPE_CONNECT_SECRET");
/// ```
#[must_use]
pub fn secret_variable(name: &str) -> String {
    let upper: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();

    format!("WEBHOOK_{upper}_SECRET")
}
