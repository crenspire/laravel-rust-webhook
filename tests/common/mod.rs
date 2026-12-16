//! The test application: four endpoints, an in-memory SQLite database, and the package's
//! migration.

#![allow(dead_code, reason = "each test crate uses a part of the helpers")]

use std::time::Duration;

use crenspire_webhook::{Endpoint, GitHub, Stripe, WebhookCall, WebhookServiceProvider};
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;

/// The secret every test endpoint signs with.
pub const SECRET: &str = "whsec_test";

/// A JSON body.
pub const BODY: &str = r#"{"type":"invoice.paid","id":42}"#;

/// The error the failing endpoint's handler returns.
pub const FAILURE: &str = "the handler failed";

async fn processed(_call: WebhookCall) -> laravel::Result<()> {
    Ok(())
}

async fn failing(_call: WebhookCall) -> laravel::Result<()> {
    Err(laravel::Error::msg(FAILURE))
}

pub fn provider() -> WebhookServiceProvider {
    WebhookServiceProvider::new()
        .endpoint(
            Endpoint::new("default", "/webhooks/default")
                .signing_secret(SECRET)
                .handle(processed),
        )
        .endpoint(
            Endpoint::new("stripe", "/webhooks/stripe")
                .signing_secret(SECRET)
                .validator(Stripe::new(Duration::from_secs(300)))
                .handle(processed),
        )
        .endpoint(
            Endpoint::new("github", "/webhooks/github")
                .signing_secret(SECRET)
                .validator(GitHub)
                .should_process(|request, _payload| request.header("x-github-event") == Some("push"))
                .store_headers(["X-GitHub-Event"])
                .handle(processed),
        )
        .endpoint(
            Endpoint::new("failing", "/webhooks/failing")
                .signing_secret(SECRET)
                .handle(failing),
        )
}

pub fn configure_with(provider: WebhookServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DB_CONNECTION", "sqlite"), ("DATABASE_URL", "sqlite::memory:")])
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .refresh_database()
}

pub fn configure() -> ApplicationBuilder {
    configure_with(provider())
}

pub fn create() -> Application {
    configure().create()
}

/// Every stored call, oldest first.
pub async fn calls() -> laravel::Result<Vec<WebhookCall>> {
    WebhookCall::query().order_by(WebhookCall::id).get().await
}
