use laravel::config::Env;
use laravel::db::{self, Values, col};
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use laravel_rust_privacy::{
    ConsentSubject, Details, Entry, Field, ModelSpec, PrivacyServiceProvider, Purpose, Quasi,
    Strategy, Subject, anonymize, audit, consent, export, inventory, k_anonymity, retention,
};
use serde_json::json;

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("SESSION_DRIVER", "memory"),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
        ]))
        .with_providers(|providers| {
            providers.add(
                PrivacyServiceProvider::new()
                    .model(
                        ModelSpec::new("Customer", "customers")
                            .field(
                                Field::new("name")
                                    .anonymize(Strategy::Mask)
                                    .detail("category", "identity"),
                            )
                            .field(
                                Field::new("email")
                                    .anonymize(Strategy::Hash)
                                    .retention(2.years())
                                    .detail("category", "contact"),
                            )
                            .field(Field::new("phone").retention(2.years()))
                            .field(Field::new("tax_id").anonymize(Strategy::Keep)),
                    )
                    .purpose(
                        "marketing",
                        Purpose {
                            version: Some("v2".into()),
                            expires_after: None,
                        },
                    )
                    .purpose("analytics", Purpose::default()),
            );
        })
        .refresh_database()
        .create()
}

async fn customers() -> laravel::Result<()> {
    db::default_connection()?
        .schema()
        .create("customers", |table| {
            table.id();
            table.string("name").nullable();
            table.string("email").nullable();
            table.string("phone").nullable();
            table.string("tax_id").nullable();
            table.string("zip").nullable();
            table.integer("age").nullable();
            table.string("diagnosis").nullable();
            table.timestamp("created_at").nullable();
        })
        .await?;
    Ok(())
}

async fn customer(name: &str, created_at: Timestamp) -> laravel::Result<i64> {
    let id = db::table("customers")
        .insert_get_id(
            Values::new()
                .set("name", name)
                .set("email", format!("{}@example.com", name.to_lowercase()))
                .set("phone", "+55 11 99999-0000")
                .set("tax_id", "123.456.789-00")
                .set("created_at", created_at),
            "id",
        )
        .await?;
    Ok(id)
}

#[test]
fn strategies_apply() {
    let key = "secret";
    assert_eq!(Strategy::Mask.apply(&json!("Taylor"), key), json!("T*****"));
    assert_eq!(Strategy::Nullify.apply(&json!("x"), key), json!(null));
    assert_eq!(Strategy::Keep.apply(&json!("x"), key), json!("x"));
    assert_eq!(Strategy::Hash.apply(&json!(null), key), json!(null));
    let hashed = Strategy::Hash.apply(&json!("x"), key);
    assert_eq!(hashed.as_str().map(str::len), Some(64));
    assert_eq!(
        hashed,
        Strategy::Hash.apply(&json!("x"), key),
        "deterministic, so still joinable"
    );
}

#[tokio::test]
async fn inventory_export_and_erasure() -> laravel::Result<()> {
    let app = app();
    app.scope(async || {
        customers().await?;
        let id = customer("Taylor", Timestamp::now()).await?;

        let rows = inventory();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["model"], "Customer");
        assert_eq!(rows[0]["column"], "name");
        assert_eq!(rows[0]["anonymize"], "mask");
        assert_eq!(rows[0]["category"], "identity");
        assert_eq!(rows[1]["retention"], "2y");

        let data = export("Customer", id).await?.expect("the customer exists");
        assert_eq!(data["email"], "taylor@example.com");
        assert!(!data.contains_key("zip"), "only declared columns");

        let columns = anonymize("Customer", id).await?;
        assert_eq!(columns, ["name", "email", "phone"]);
        let data = export("Customer", id).await?.unwrap();
        assert_eq!(data["name"], "T*****");
        assert_eq!(data["email"].as_str().map(str::len), Some(64));
        assert_eq!(data["phone"], json!(null));
        assert_eq!(data["tax_id"], "123.456.789-00", "Keep survives erasure");

        let logs = laravel_rust_privacy::AuditLog::query().get().await?;
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].action, "anonymized");
        assert_eq!(logs[0].subject_id.as_deref(), Some(id.to_string().as_str()));
        assert_eq!(laravel_rust_privacy::Tombstone::query().count().await?, 3);

        assert!(anonymize("Nope", 1).await.is_err());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn the_audit_log_is_append_only_and_chained() -> laravel::Result<()> {
    let app = app();
    app.scope(async || {
        let taylor = Subject::new("User", 1);
        audit::record(Entry {
            actor: Some(taylor.clone()),
            subject: Some(Subject::new("Customer", 7)),
            columns: vec!["email".into()],
            purpose: Some("support".into()),
            ..Entry::new("viewed")
        })
        .await?;
        let second = audit::record(Entry::new("exported")).await?;
        let third = audit::record(Entry::new("viewed")).await?;
        assert_eq!(
            second.previous_hash.as_ref(),
            Some(&audit::AuditLog::query().first().await?.unwrap().hash)
        );
        assert_eq!(audit::verify().await?, None);

        let mut log = second.clone();
        assert!(
            laravel::model::update!(log { action: "deleted" })
                .await
                .is_err(),
            "append-only"
        );
        assert!(third.clone().delete().await.is_err(), "append-only");
        let mut log = second.clone();
        laravel::model::update!(log {
            ip_address: Some("0.0.0.0".to_owned())
        })
        .await?;
        assert_eq!(
            audit::verify().await?,
            None,
            "request details may be anonymized"
        );

        db::table("privacy_audit_logs")
            .filter(col("id").eq(second.id))
            .update(Values::new().set("action", "tampered"))
            .await?;
        assert_eq!(audit::verify().await?, Some(second.id));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn consent_ledger() -> laravel::Result<()> {
    let app = app();
    app.scope(async || {
        let user = ConsentSubject::User(Subject::new("User", 1));
        assert!(!consent::has(&user, "marketing", None).await?);

        let record =
            consent::grant(&user, "marketing", Details::default().source("banner")).await?;
        assert_eq!(record.version.as_deref(), Some("v2"), "the current version");
        assert!(consent::has(&user, "marketing", None).await?);
        assert!(!consent::has(&user, "marketing", Some("v3")).await?);

        consent::revoke(&user, "marketing", Details::default()).await?;
        assert!(!consent::has(&user, "marketing", None).await?);
        assert_eq!(consent::history(&user, Some("marketing")).await?.len(), 2);
        assert!(
            consent::grant(&user, "unknown", Details::default())
                .await
                .is_err()
        );
        assert!(record.clone().delete().await.is_err(), "append-only");

        // A visitor decides, then logs in.
        let visitor = ConsentSubject::Anonymous("visitor-1".into());
        consent::grant(&visitor, "analytics", Details::default()).await?;
        consent::grant(&visitor, "marketing", Details::default()).await?;
        let claimed = consent::claim("visitor-1", &Subject::new("User", 1)).await?;
        assert_eq!(
            claimed.len(),
            2,
            "the visitor decided after the user's revoke"
        );
        assert!(consent::has(&user, "analytics", None).await?);
        assert!(consent::has(&user, "marketing", None).await?);
        assert!(
            consent::claim("visitor-1", &Subject::new("User", 1))
                .await?
                .is_empty(),
            "claiming twice is a no-op"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn retention_anonymizes_expired_columns_and_reapplies_after_a_restore() -> laravel::Result<()>
{
    let app = app();
    app.scope(async || {
        customers().await?;
        let old = customer("Old", "2020-01-01T00:00:00Z".parse().unwrap()).await?;
        let fresh = customer("Fresh", Timestamp::now()).await?;

        let report = retention::apply(true).await?;
        assert_eq!(report.len(), 2, "email and phone share the 2-year group");
        assert!(report.iter().all(|row| row.records == 1));
        assert_eq!(
            export("Customer", old).await?.unwrap()["phone"],
            "+55 11 99999-0000",
            "dry run"
        );

        retention::apply(false).await?;
        let data = export("Customer", old).await?.unwrap();
        assert_eq!(data["phone"], json!(null));
        assert_eq!(data["email"].as_str().map(str::len), Some(64));
        assert_eq!(data["name"], "Old", "name has no retention");
        assert_eq!(
            export("Customer", fresh).await?.unwrap()["phone"],
            "+55 11 99999-0000"
        );
        assert!(
            retention::apply(false)
                .await?
                .iter()
                .all(|row| row.records == 0),
            "tombstoned"
        );

        // A backup restore brings the phone back.
        db::table("customers")
            .filter(col("id").eq(old))
            .update(Values::new().set("phone", "+55 11 99999-0000"))
            .await?;
        assert_eq!(retention::reapply().await?, 1);
        assert_eq!(
            export("Customer", old).await?.unwrap()["phone"],
            json!(null)
        );
        assert_eq!(retention::reapply().await?, 0);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn k_anonymity_and_l_diversity() -> laravel::Result<()> {
    let app = app();
    app.scope(async || {
        customers().await?;
        for (zip, age, diagnosis) in [
            ("01310-100", 31, "flu"),
            ("01311-200", 35, "cold"),
            ("01312-300", 38, "flu"),
            ("22041-000", 52, "flu"),
            ("22042-000", 57, "flu"),
        ] {
            db::table("customers")
                .insert(
                    Values::new()
                        .set("zip", zip)
                        .set("age", age)
                        .set("diagnosis", diagnosis),
                )
                .await?;
        }

        let raw = k_anonymity("customers", &["zip".into(), "age".into()], 2, None).await?;
        assert_eq!((raw.groups, raw.k, raw.rows_below_k), (5, 1, 5));

        let generalized = [
            Quasi::column("zip").prefix(3),
            Quasi::column("age").range(10),
        ];
        let result = k_anonymity("customers", &generalized, 2, Some("diagnosis")).await?;
        assert_eq!(result.rows, 5);
        assert_eq!(result.groups, 2);
        assert_eq!(result.k, 2);
        assert_eq!(result.rows_below_k, 0);
        assert_eq!(result.l, Some(1), "the 220/50-59 group only has flu");

        assert!(
            k_anonymity("customers", &generalized, 0, None)
                .await
                .is_err()
        );
        Ok(())
    })
    .await
}
