mod common;

use std::time::Duration;

use common::SECRET;
use crenspire_webhook::{CallWebhook, WebhookAttemptFailed, WebhookFailed, WebhookSent, exponential, send, sign};
use laravel::event;
use laravel::http::Method;
use laravel::http::client::{self, Error};
use laravel::queue;
use laravel::testing::prelude::*;
use serde_json::json;

const URL: &str = "https://example.com/hooks";

fn payload() -> serde_json::Value {
    json!({ "event": "order.shipped", "id": 7 })
}

#[laravel::test(app = common::create)]
async fn dispatch_queues_a_signed_webhook(_app: Application) -> laravel::Result<()> {
    let queue = queue::fake();

    send(URL)
        .payload(payload())
        .secret(SECRET)
        .header("X-Tenant", "acme")
        .meta(json!({ "subscription": 3 }))
        .tries(5)
        .on_queue("webhooks")
        .dispatch()
        .await?;

    queue.assert_pushed_where::<CallWebhook>(|pushed| {
        let job = pushed.job();
        pushed.queue() == "webhooks"
            && job.url == URL
            && job.signature.as_deref() == Some(sign(job.body.as_bytes(), SECRET).as_str())
            && job.signature_header == "Signature"
            && job.headers.get("X-Tenant").map(String::as_str) == Some("acme")
            && job.tries == 5
            && job.backoff_ms == [10_000, 100_000, 1_000_000, 10_000_000]
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_webhook_is_posted_with_its_signature(_app: Application) -> laravel::Result<()> {
    let http = client::fake().with("example.com/*", 200);
    let events = event::fake().only::<WebhookSent>().only::<WebhookFailed>();

    send(URL)
        .payload(payload())
        .secret(SECRET)
        .user_agent("Acme-Webhooks/1.0")
        .meta(json!({ "subscription": 3 }))
        .dispatch()
        .await?;

    http.assert_sent(|request| {
        request.method() == Method::POST
            && request.url() == URL
            && request.has_header("content-type", "application/json")
            && request.has_header("signature", &sign(request.body(), SECRET))
            && request.has_header("user-agent", "Acme-Webhooks/1.0")
            && request.data()["event"] == "order.shipped"
    });
    events.assert_dispatched_where::<WebhookSent>(|sent| {
        sent.attempt == 1 && sent.response.status() == 200 && sent.webhook.meta["subscription"] == 3
    });
    events.assert_not_dispatched::<WebhookFailed>();

    Ok(())
}

#[laravel::test]
async fn the_signature_header_of_sent_webhooks_is_configurable() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([("WEBHOOK_SIGNATURE_HEADER", "X-Acme-Signature")])
        .create();

    app.scope(async || {
        let http = client::fake();

        send(URL).payload(payload()).secret(SECRET).dispatch_sync().await?;

        http.assert_sent(|request| request.has_header("x-acme-signature", &sign(request.body(), SECRET)));

        Ok(())
    })
    .await
}

/// An app whose default queue connection keeps jobs, so a released job runs again later.
fn queued() -> Application {
    common::configure().with_env("QUEUE_CONNECTION", "database").create()
}

#[laravel::test(app = queued)]
async fn a_failed_attempt_is_released_until_its_next_try(app: Application) -> laravel::Result<()> {
    let _http = client::fake().with("example.com/*", 500);
    let events = event::fake().only::<WebhookAttemptFailed>().only::<WebhookFailed>();

    let job = send(URL).payload(payload()).secret(SECRET).tries(3).job().await?;
    app.job(job.clone())
        .attempt(2)
        .await
        .assert_released_after(Duration::from_secs(100));

    events.assert_dispatched_where::<WebhookAttemptFailed>(|failed| {
        failed.attempt == 2
            && failed
                .response
                .as_ref()
                .is_some_and(|response| response.status() == 500)
            && matches!(failed.error, Error::Status(_))
    });
    events.assert_not_dispatched::<WebhookFailed>();

    app.job(job).attempt(3).await.assert_failed();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_webhook_that_fails_for_good_dispatches_webhook_failed(_app: Application) {
    let _http = client::fake().with("example.com/*", client::failed_connection());
    let events = event::fake().only::<WebhookAttemptFailed>().only::<WebhookFailed>();

    // Tests run jobs on the `sync` connection, which gives a webhook one try.
    let result = send(URL).payload(payload()).secret(SECRET).dispatch().await;

    assert!(result.is_err());
    events.assert_dispatched_times::<WebhookAttemptFailed>(1);
    events.assert_dispatched_where::<WebhookFailed>(|failed| failed.attempt == 1 && failed.response.is_none());
}

#[laravel::test(app = common::create)]
async fn dispatch_sync_retries_in_process(_app: Application) -> laravel::Result<()> {
    let http = client::fake().with(
        "example.com/*",
        client::sequence().push(503).push(client::failed_connection()).push(204),
    );
    let events = event::fake().only::<WebhookSent>().only::<WebhookAttemptFailed>();

    let response = send(URL)
        .payload(payload())
        .secret(SECRET)
        .tries(3)
        .backoff([Duration::ZERO])
        .dispatch_sync()
        .await?;

    assert_eq!(response.status(), 204);
    http.assert_sent_count(3);
    events.assert_dispatched_times::<WebhookAttemptFailed>(2);
    events.assert_dispatched_where::<WebhookSent>(|sent| sent.attempt == 3);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn dispatch_sync_fails_after_the_last_try(_app: Application) {
    let http = client::fake().with("example.com/*", 500);
    let events = event::fake().only::<WebhookFailed>();

    let result = send(URL)
        .payload(payload())
        .secret(SECRET)
        .tries(2)
        .backoff([Duration::ZERO])
        .dispatch_sync()
        .await;

    assert!(result.is_err());
    http.assert_sent_count(2);
    events.assert_dispatched_where::<WebhookFailed>(|failed| failed.attempt == 2);
}

#[laravel::test(app = common::create)]
async fn a_webhook_without_a_secret_isnt_sent(_app: Application) -> laravel::Result<()> {
    let http = client::fake();

    assert!(send(URL).payload(payload()).dispatch().await.is_err());
    http.assert_nothing_sent();

    send(URL).payload(payload()).do_not_sign().dispatch_sync().await?;
    http.assert_sent(|request| request.header("signature").is_none());

    Ok(())
}

#[laravel::test]
async fn the_job_takes_its_settings_from_the_environment() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([
            ("WEBHOOK_TRIES", "4"),
            ("WEBHOOK_QUEUE", "hooks"),
            ("WEBHOOK_TIMEOUT", "10"),
        ])
        .create();
    let job = app
        .scope(async || send(URL).payload(payload()).secret(SECRET).job().await)
        .await?;
    assert_eq!(job.tries, 4);
    assert_eq!(job.queue.as_deref(), Some("hooks"));
    assert_eq!(job.timeout_ms, 10_000);
    assert_eq!(job.backoff_ms, [10_000, 100_000, 1_000_000]);

    let job = app
        .scope(async || {
            send(URL)
                .payload(payload())
                .secret(SECRET)
                .backoff([Duration::from_secs(60)])
                .job()
                .await
        })
        .await?;
    assert_eq!(job.backoff_ms, [60_000]);

    Ok(())
}

#[test]
fn exponential_waits_grow_and_stop_at_the_ceiling() {
    let waits = exponential(Duration::from_secs(10), 10, 6);

    assert_eq!(
        waits,
        [10, 100, 1_000, 10_000, 100_000, 100_000].map(Duration::from_secs)
    );
    assert!(exponential(Duration::from_secs(1), 2, 0).is_empty());
}
