use laravel::db::Transaction;

/// Creates the `webhook_calls` table, which stores the webhook calls the application receives.
/// The name and the columns match the Go package's migration, so both stacks can share one
/// database.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("webhook_calls", |table| {
            table.id();
            table.string("name").index();
            table.text("url");
            table.json("headers").nullable();
            table.json("payload").nullable();
            table.long_text("raw_payload").nullable();
            table.text("exception").nullable();
            table.timestamp("processed_at").nullable();
            table.timestamps();

            table.index("created_at");
        })
        .await
}
