use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("privacy_audit_logs", |table| {
            table.id();
            table.string("actor_type").nullable();
            table.string("actor_id").nullable();
            table.string("action").index();
            table.string("subject_type").nullable();
            table.string("subject_id").nullable();
            table.json("columns").nullable();
            table.string("purpose").nullable();
            table.json("metadata").nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.string("previous_hash").length(64).nullable();
            table.string("hash").length(64);
            table.timestamp("created_at");
            table.index(["subject_type", "subject_id"]);
        })
        .await?;

    tx.schema()
        .create("privacy_consent_records", |table| {
            table.id();
            table.string("subject_type").nullable();
            table.string("subject_id").nullable();
            table.string("anonymous_id").nullable().index();
            table.string("purpose");
            table.string("version").nullable();
            table.string("action");
            table.string("source").nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.json("metadata").nullable();
            table.timestamp("expires_at").nullable();
            table.timestamp("created_at");
            table.index(["subject_type", "subject_id", "purpose"]);
        })
        .await?;

    tx.schema()
        .create("privacy_tombstones", |table| {
            table.id();
            table.string("model_type");
            table.string("model_id");
            table.string("column");
            table.string("fingerprint").length(64);
            table.timestamps();
            table.unique(["model_type", "model_id", "column"]);
        })
        .await?;
    Ok(())
}
