//! Retention: anonymize columns whose period ended, and keep tombstones so a restored backup can
//! be re-anonymized ([`reapply`]).

use std::collections::{BTreeMap, BTreeSet};

use laravel::db::{self, col};
use laravel::model::{create, model, update};
use laravel::time::Timestamp;
use serde_json::Value;

use crate::{Field, Key, Record, Strategy, hmac_hex, shift, with_config, write_anonymized};

/// One anonymized column of one record, with a fingerprint of its anonymized value.
#[model(table = "privacy_tombstones")]
pub struct Tombstone {
    pub id: i64,
    pub model_type: String,
    pub model_id: String,
    pub column: String,
    pub fingerprint: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// One line of a retention run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionRow {
    pub model: String,
    pub column: String,
    pub retention: String,
    pub records: u64,
}

fn fingerprint(value: &Value, key: &str) -> String {
    hmac_hex(key, &value.to_string())
}

/// Record that `column` of the record now holds the anonymized `value`.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn tombstone(
    model: &str,
    id: &str,
    column: &str,
    value: &Value,
    key: &str,
) -> laravel::Result<()> {
    let fingerprint = fingerprint(value, key);
    let existing = Tombstone::query()
        .filter(
            Tombstone::model_type.eq(model)
                & Tombstone::model_id.eq(id)
                & Tombstone::column.eq(column),
        )
        .first()
        .await?;
    match existing {
        Some(mut tombstone) => {
            update!(tombstone { fingerprint }).await?;
        }
        None => {
            create!(Tombstone {
                model_type: model,
                model_id: id,
                column,
                fingerprint,
            })
            .await?;
        }
    }
    Ok(())
}

/// `Keep` only shields a column from erasure requests; once retention ends it is nullified.
fn strategy(field: &Field) -> Strategy {
    if field.anonymize == Strategy::Keep {
        Strategy::Nullify
    } else {
        field.anonymize
    }
}

/// Anonymize every column whose retention period ended (counted from the model's retention start
/// column). Already tombstoned records are skipped. With `dry_run`, only counts.
///
/// # Errors
///
/// Fails when a query fails or there's no hash key.
pub async fn apply(dry_run: bool) -> laravel::Result<Vec<RetentionRow>> {
    let models = with_config(|config| config.models.clone());
    let mut report = Vec::new();

    for spec in &models {
        let mut groups: BTreeMap<String, Vec<&Field>> = BTreeMap::new();
        for field in &spec.fields {
            if let Some(span) = field.retention {
                groups.entry(format!("{span:#}")).or_default().push(field);
            }
        }

        for (retention, fields) in groups {
            let span = fields[0].retention.unwrap_or_default();
            let cutoff = shift(span, false)?;
            // ponytail: reads every expired key each run and skips tombstoned ones in memory;
            // add an indexed "anonymized" marker if that ever gets slow.
            let rows: Vec<Record> = db::table(spec.table.as_str())
                .select([spec.key.as_str()])
                .filter(
                    col(&spec.retention_start).is_not_null()
                        & col(&spec.retention_start).lt(cutoff),
                )
                .get()
                .await?;
            let done: BTreeSet<String> = Tombstone::query()
                .filter(
                    Tombstone::model_type.eq(spec.name.clone())
                        & Tombstone::column.eq(fields[0].column.clone()),
                )
                .pluck(Tombstone::model_id)
                .await?
                .into_iter()
                .collect();

            let mut records = 0;
            for row in rows {
                let Some(id) = row.0.get(&spec.key).and_then(Key::from_value) else {
                    continue;
                };
                if done.contains(&id.to_string()) {
                    continue;
                }
                records += 1;
                if !dry_run {
                    write_anonymized(spec, &id, &fields, strategy).await?;
                }
            }
            for field in &fields {
                report.push(RetentionRow {
                    model: spec.name.clone(),
                    column: field.column.clone(),
                    retention: retention.clone(),
                    records,
                });
            }
        }
    }
    Ok(report)
}

/// Re-anonymize tombstoned columns whose value changed since (such as after restoring a
/// backup). Returns how many columns were re-anonymized.
///
/// # Errors
///
/// Fails when a query fails or there's no hash key.
pub async fn reapply() -> laravel::Result<u64> {
    let (models, key) =
        with_config(|config| (config.models.clone(), config.key().map(str::to_owned)));
    let key = key?;
    let mut count = 0;

    // ponytail: one query per tombstone; batch by model if tombstones reach the millions.
    for tombstone in Tombstone::query()
        .order_by(Tombstone::id.asc())
        .get()
        .await?
    {
        let Some(spec) = models
            .iter()
            .find(|model| model.name == tombstone.model_type)
        else {
            continue;
        };
        let Some(field) = spec
            .fields
            .iter()
            .find(|field| field.column == tombstone.column)
        else {
            continue;
        };
        let id = match tombstone.model_id.parse::<i64>() {
            Ok(id) => Key::Int(id),
            Err(_) => Key::Text(tombstone.model_id.clone()),
        };
        let row: Option<Record> = db::table(spec.table.as_str())
            .select([field.column.as_str()])
            .filter(id.condition(&spec.key))
            .first()
            .await?;
        let Some(row) = row else { continue };
        let current = row.0.get(&field.column).cloned().unwrap_or(Value::Null);
        if fingerprint(&current, &key) == tombstone.fingerprint {
            continue;
        }
        write_anonymized(spec, &id, &[field], strategy).await?;
        count += 1;
    }
    Ok(count)
}
