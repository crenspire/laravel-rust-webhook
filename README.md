# Webhook

<!-- crenspire:header -->
![Laravel Rust 0.4](https://img.shields.io/badge/Laravel%20Rust-0.4-ff2d20) ![Rust 1.99+](https://img.shields.io/badge/rust-1.99%2B-dea584) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Also available for Laravel Go: [crenspire/laravel-go-webhook](https://github.com/crenspire/laravel-go-webhook).

<!-- crenspire:docs -->
**Documentation:** [crenspire.github.io/laravel-rust-webhook](https://crenspire.github.io/laravel-rust-webhook/)

Receive and send webhooks in [Laravel Rust](https://github.com/laravel/rust-framework), in the spirit of `spatie/laravel-webhook-client` and `spatie/laravel-webhook-server` combined. It is the Rust counterpart of the Go package `github.com/crenspire/laravel-go-webhook`: same table, same columns, same environment variables, same command.

> [!NOTE]
> Laravel Rust is in beta (0.x). This crate targets `laravel-rust` 0.4 and may need changes when the framework releases breaking changes.

## Installation

```shell
cargo add crenspire-webhook
```

Until the crate is published on crates.io, add it from GitHub instead:

```shell
cargo add crenspire-webhook --git https://github.com/crenspire/laravel-rust-webhook
```

Register the provider in `src/app.rs`, with an `Endpoint` for each provider that calls you:

```rust
use std::time::Duration;

use crenspire_webhook::{Endpoint, GitHub, Stripe, WebhookCall, WebhookServiceProvider};

async fn handle_stripe(call: WebhookCall) -> laravel::Result<()> {
    let event: serde_json::Value = call.payload_as()?;
    // ...
    Ok(())
}

Application::configure()
    .with_providers(|providers| {
        providers.add(
            WebhookServiceProvider::new()
                .endpoint(
                    Endpoint::new("stripe", "/webhooks/stripe")
                        .validator(Stripe::new(Duration::from_secs(300)))
                        .handle(handle_stripe),
                )
                .endpoint(
                    Endpoint::new("github", "/webhooks/github")
                        .validator(GitHub)
                        .should_process(|request, _| request.header("x-github-event") == Some("push"))
                        .store_headers(["X-GitHub-Event", "X-GitHub-Delivery"])
                        .handle(deploys::handle_github),
                ),
        );
    })
```

Then run `laravel migrate`, which creates the `webhook_calls` table.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `WEBHOOK_SIGNATURE_HEADER` | `Signature` | Signature header of sent webhooks, and of received calls the default `Hmac` validator checks. |
| `WEBHOOK_TIMEOUT` | `3` | Seconds a sent webhook waits for its response. |
| `WEBHOOK_TRIES` | `3` | Attempts of a queued webhook (1 to 25). |
| `WEBHOOK_QUEUE` | connection default | Queue for sent webhooks and for processing received calls. |
| `WEBHOOK_PRUNE_DAYS` | `30` | Days of received calls `webhook:prune` keeps. |
| `WEBHOOK_SCHEDULE_PRUNE` | `false` | Run `webhook:prune` daily on the scheduler. |
| `WEBHOOK_VERIFY_SSL` | `true` | Check the TLS certificates of webhook hosts. |
| `WEBHOOK_USER_AGENT` | the app's | `User-Agent` of sent webhooks. |
| `WEBHOOK_<NAME>_SECRET` | none | Secret of the endpoint `<name>` when it sets none (`WEBHOOK_STRIPE_SECRET`). |

Change a setting in code with `config.section_mut::<WebhookConfig>()` in `with_config`, for example `backoff`. Sign sent webhooks differently with `WebhookServiceProvider::new().signer(|body, secret| ...)`. The application refuses to boot when a setting can't work, such as an endpoint without a secret.

## Receiving webhooks

Each endpoint gets a `POST` route without session or CSRF middleware. A call:

1. has its signature checked against the raw body: no signature is a `401`, a wrong or expired one a `403`, and an `InvalidSignature` event is dispatched;
2. passes the endpoint's `should_process` filter, if any (a refused call is answered `200` and not stored);
3. is stored in `webhook_calls` (`name`, `url`, `headers`, `payload` when the body is JSON, `raw_payload`, `exception`, `processed_at`, timestamps);
4. is processed on the queue, and answered with `{"message":"ok"}` (or the endpoint's `respond` response).

| Validator | Default header | Format |
| --- | --- | --- |
| `Hmac` (default) | `WEBHOOK_SIGNATURE_HEADER` | hex HMAC-SHA256 of the raw body |
| `GitHub` | `X-Hub-Signature-256` | `sha256=<hex HMAC-SHA256>` |
| `Stripe::new(tolerance)` | `Stripe-Signature` | `t=<unix>,v1=<hex HMAC-SHA256 of "<unix>.<body>">`, any of several `v1` |

Comparisons are constant-time. Write your own by implementing `SignatureValidator`.

`handle` runs in the package's `ProcessCall` job: success sets `processed_at`, an error is stored in `exception`, dispatches `CallFailed`, and fails the job. To use a job of your own, call `.job(|call| MyJob { call_id: call.id })` and record the outcome with `mark_processed` / `mark_failed`. Process a stored call again with `crenspire_webhook::process(&call)`.

Delete old calls with `laravel webhook:prune` (or `--days=7 stripe`), or `crenspire_webhook::prune(days, &endpoints)`.

## Sending webhooks

```rust
crenspire_webhook::send("https://example.com/hooks")
    .payload(json!({ "event": "order.shipped", "id": order.id }))
    .secret(&subscription.secret)
    .header("X-Tenant", "acme")
    .meta(json!({ "subscription_id": subscription.id }))
    .tries(5)
    .backoff([Duration::from_secs(10), Duration::from_secs(60)])
    .dispatch()
    .await?;
```

`dispatch` queues a `CallWebhook` job that posts the JSON body with a `Signature` header, waiting `WEBHOOK_TIMEOUT` for a `2xx`. The signature is computed at dispatch, so the queue stores the signature rather than the secret. A failed attempt releases the job until its next try; unless set, the waits grow tenfold from 10 seconds (`exponential(10s, 10, tries - 1)`). Other options: `method`, `headers`, `timeout`, `verify_ssl(false)`, `user_agent`, `signature_header`, `on_queue`, `on_connection`, `delay`, `do_not_sign`.

`dispatch_sync()` sends now, in-process, retrying after the backoff, and returns the response or the last error. `job()` returns the job without dispatching it.

| Event | When |
| --- | --- |
| `WebhookSent` | An attempt got a `2xx` |
| `WebhookAttemptFailed` | An attempt failed |
| `WebhookFailed` | The webhook failed for good |
| `InvalidSignature` | A received call was refused |
| `CallFailed` | Processing a received call failed |

On a `sync` queue connection a webhook gets one try, since that connection doesn't run released jobs.

## Testing

Sign test calls with `sign(body, secret)` or `stripe_header(body, secret, laravel::now().timestamp())`, fake sent webhooks with `client::fake()`, and assert queued ones with `queue::fake()`:

```rust
app.post("/webhooks/default")
    .header("signature", crenspire_webhook::sign(BODY.as_bytes(), SECRET))
    .body(BODY)
    .await
    .assert_ok();
```

Run the crate's tests with `cargo test`.

## Roadmap

- Per-endpoint queue and connection.
- A table for outgoing webhook attempts.
- More validators (Shopify, Slack, Paddle).

## More packages

This package is one of crenspire's community packages for Laravel Rust. See them all at [github.com/crenspire](https://github.com/crenspire).

## License

MIT. See [LICENSE](LICENSE).
