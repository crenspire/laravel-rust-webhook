mod common;

use common::{BODY, FAILURE, SECRET, calls};
use crenspire_webhook::{
    CallFailed, Endpoint, InvalidSignature, ProcessCall, SignatureError, WebhookCall, WebhookServiceProvider, sign,
    stripe_header,
};
use laravel::event;
use laravel::queue;
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn a_valid_call_is_stored_and_processed(app: Application) -> laravel::Result<()> {
    app.post("/webhooks/default")
        .header("content-type", "application/json")
        .header("signature", sign(BODY.as_bytes(), SECRET))
        .body(BODY)
        .await
        .assert_ok();

    let stored = calls().await?;
    assert_eq!(stored.len(), 1);
    let call = &stored[0];
    assert_eq!(call.name, "default");
    assert!(call.url.ends_with("/webhooks/default"));
    assert_eq!(call.body(), BODY.as_bytes());
    assert_eq!(call.header("Signature"), Some(sign(BODY.as_bytes(), SECRET).as_str()));
    assert_eq!(
        call.payload.as_ref().and_then(|payload| payload["type"].as_str()),
        Some("invoice.paid")
    );
    assert!(call.processed_at.is_some());
    assert_eq!(call.exception, None);

    let decoded: serde_json::Value = call.payload_as()?;
    assert_eq!(decoded["id"], 42);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_call_is_processed_on_the_queue(app: Application) -> laravel::Result<()> {
    let queue = queue::fake();

    app.post("/webhooks/default")
        .header("signature", sign(BODY.as_bytes(), SECRET))
        .body(BODY)
        .await
        .assert_ok();

    let call = calls().await?.remove(0);
    queue.assert_pushed_where::<ProcessCall>(|job| job.job().call_id == call.id);
    assert!(call.processed_at.is_none());

    drop(queue);
    app.job(ProcessCall { call_id: call.id }).await.assert_succeeded();
    assert!(calls().await?[0].processed_at.is_some());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_call_without_a_signature_is_refused_with_401(app: Application) {
    let events = event::fake().only::<InvalidSignature>();

    app.post("/webhooks/default").body(BODY).await.assert_unauthorized();

    app.assert_database_count("webhook_calls", 0).await;
    events.assert_dispatched_where::<InvalidSignature>(|refused| {
        refused.endpoint == "default" && refused.error == SignatureError::Missing
    });
}

#[laravel::test(app = common::create)]
async fn a_call_with_a_wrong_signature_is_refused_with_403(app: Application) {
    let events = event::fake().only::<InvalidSignature>();

    app.post("/webhooks/default")
        .header("signature", sign(BODY.as_bytes(), "another secret"))
        .body(BODY)
        .await
        .assert_forbidden();
    app.post("/webhooks/default")
        .header("signature", sign(br#"{"id":43}"#, SECRET))
        .body(BODY)
        .await
        .assert_forbidden();

    app.assert_database_count("webhook_calls", 0).await;
    events.assert_dispatched_times::<InvalidSignature>(2);
}

#[laravel::test(app = common::create)]
async fn stripe_signatures_are_checked_with_a_tolerance(app: Application) {
    app.freeze_time();
    let now = laravel::now().timestamp();

    app.post("/webhooks/stripe")
        .header("stripe-signature", stripe_header(BODY.as_bytes(), SECRET, now))
        .body(BODY)
        .await
        .assert_ok();
    app.assert_database_count("webhook_calls", 1).await;

    let events = event::fake().only::<InvalidSignature>();
    let old = now - laravel::time::SignedDuration::from_mins(10);
    app.post("/webhooks/stripe")
        .header("stripe-signature", stripe_header(BODY.as_bytes(), SECRET, old))
        .body(BODY)
        .await
        .assert_forbidden();
    events.assert_dispatched_where::<InvalidSignature>(|refused| refused.error == SignatureError::Expired);

    app.post("/webhooks/stripe")
        .header("stripe-signature", "t=123,v1=nonsense")
        .body(BODY)
        .await
        .assert_forbidden();
    app.assert_database_count("webhook_calls", 1).await;
}

#[laravel::test(app = common::create)]
async fn stripe_accepts_any_of_several_signatures(app: Application) {
    let valid = stripe_header(BODY.as_bytes(), SECRET, laravel::now().timestamp());
    let (timestamp, signature) = valid.split_once(',').unwrap_or_default();
    let header = format!("{timestamp},v1={},{signature}", "0".repeat(64));

    app.post("/webhooks/stripe")
        .header("stripe-signature", header)
        .body(BODY)
        .await
        .assert_ok();
}

#[laravel::test(app = common::create)]
async fn github_signatures_and_the_should_process_filter(app: Application) -> laravel::Result<()> {
    let signature = format!("sha256={}", sign(BODY.as_bytes(), SECRET));

    app.post("/webhooks/github")
        .header("x-hub-signature-256", &signature)
        .header("x-github-event", "ping")
        .body(BODY)
        .await
        .assert_ok();
    app.assert_database_count("webhook_calls", 0).await;

    app.post("/webhooks/github")
        .header("x-hub-signature-256", &signature)
        .header("x-github-event", "push")
        .body(BODY)
        .await
        .assert_ok();
    let stored = calls().await?;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].header("x-github-event"), Some("push"));
    assert_eq!(stored[0].header("x-hub-signature-256"), None);

    app.post("/webhooks/github")
        .header("x-hub-signature-256", sign(BODY.as_bytes(), SECRET))
        .header("x-github-event", "push")
        .body(BODY)
        .await
        .assert_forbidden();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_failing_handler_stores_the_exception(app: Application) -> laravel::Result<()> {
    let events = event::fake().only::<CallFailed>();

    app.post("/webhooks/failing")
        .header("signature", sign(BODY.as_bytes(), SECRET))
        .body(BODY)
        .await
        .assert_ok();

    let call = calls().await?.remove(0);
    assert_eq!(call.exception.as_deref(), Some(FAILURE));
    assert!(call.processed_at.is_none());
    events.assert_dispatched_where::<CallFailed>(|failed| failed.call.id == call.id);

    app.job(ProcessCall { call_id: call.id }).await.assert_failed();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_body_that_isnt_json_is_stored_raw(app: Application) -> laravel::Result<()> {
    let form = "event=paid&id=42";

    app.post("/webhooks/default")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("signature", sign(form.as_bytes(), SECRET))
        .body(form)
        .await
        .assert_ok();

    let call = calls().await?.remove(0);
    assert_eq!(call.body(), form.as_bytes());
    assert_eq!(call.payload, None);

    Ok(())
}

async fn processed(_call: WebhookCall) -> laravel::Result<()> {
    Ok(())
}

#[laravel::test]
async fn the_secret_is_read_from_the_environment() {
    let app = common::configure_with(
        WebhookServiceProvider::new().endpoint(Endpoint::new("acme-hooks", "/webhooks/acme").handle(processed)),
    )
    .with_envs([("WEBHOOK_ACME_HOOKS_SECRET", "from-env")])
    .create();

    app.post("/webhooks/acme")
        .header("signature", sign(BODY.as_bytes(), "from-env"))
        .body(BODY)
        .await
        .assert_ok();
}

#[laravel::test]
async fn the_signature_header_is_configurable() {
    let app = common::configure()
        .with_envs([("WEBHOOK_SIGNATURE_HEADER", "X-Signature")])
        .create();

    app.post("/webhooks/default")
        .header("x-signature", sign(BODY.as_bytes(), SECRET))
        .body(BODY)
        .await
        .assert_ok();
}

#[laravel::test]
async fn an_endpoint_without_a_secret_stops_the_application() {
    let error = common::configure_with(
        WebhookServiceProvider::new().endpoint(Endpoint::new("stripe", "/webhooks/stripe").handle(processed)),
    )
    .create()
    .boot()
    .await
    .expect_err("booting should fail")
    .to_string();

    assert!(error.contains("WEBHOOK_STRIPE_SECRET"), "{error}");
}

#[laravel::test]
async fn an_endpoint_that_processes_nothing_stops_the_application() {
    let error = common::configure_with(
        WebhookServiceProvider::new().endpoint(Endpoint::new("stripe", "webhooks/stripe").signing_secret(SECRET)),
    )
    .create()
    .boot()
    .await
    .expect_err("booting should fail")
    .to_string();

    assert!(error.contains("give it `handle` or `job`"), "{error}");
    assert!(error.contains("starts with `/`"), "{error}");
}
