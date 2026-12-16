mod common;

use common::calls;
use crenspire_webhook::{WebhookCall, prune};
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;

async fn store(name: &str, at: Timestamp) -> laravel::Result<WebhookCall> {
    create!(WebhookCall {
        name: name,
        url: format!("https://app.test/webhooks/{name}"),
        raw_payload: "{}",
        created_at: at,
        updated_at: at,
    })
    .await
}

#[laravel::test(app = common::create)]
async fn prune_deletes_old_calls(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let now = laravel::now();

    store("stripe", now.checked_sub(40.days())?.timestamp()).await?;
    store("github", now.checked_sub(40.days())?.timestamp()).await?;
    store("stripe", now.checked_sub(10.days())?.timestamp()).await?;

    app.command("webhook:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Deleted 2 webhook calls");
    app.assert_database_count("webhook_calls", 1).await;

    app.command("webhook:prune --days=5").await.assert_successful();
    app.assert_database_count("webhook_calls", 0).await;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn prune_only_the_named_endpoints(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let old = laravel::now().checked_sub(40.days())?.timestamp();
    store("stripe", old).await?;
    store("github", old).await?;

    assert_eq!(prune(30, &["stripe".to_owned()]).await?, 1);
    assert_eq!(calls().await?[0].name, "github");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn prune_refuses_zero_days(app: Application) {
    app.command("webhook:prune --days=0").await.assert_exit_code(2);
}
