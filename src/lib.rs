//! Privacy engine for Laravel for Rust: declare which columns of your models hold personal data,
//! then get an inventory, data export, anonymization (erasure), retention with tombstones, a
//! hash-chained append-only audit log, a consent ledger and k-anonymity measurement.
//!
//! The engine reads and writes your tables by name through the query builder, so it works with
//! any model: register each one as a [`ModelSpec`] on the [`PrivacyServiceProvider`].

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::Authenticatable;
use laravel::config::{Config, Env};
use laravel::console::clap;
use laravel::container::Registrar;
use laravel::db::{self, AnyRow, FromRow, Values, col};
use laravel::foundation::ServiceProvider;
use laravel::time::Span;
use serde_json::{Map, Value};
use sha2::Sha256;

pub mod anonymity;
pub mod audit;
pub mod consent;
pub mod retention;

pub use anonymity::{KAnonymity, Quasi, k_anonymity};
pub use audit::{AuditLog, Entry};
pub use consent::{ConsentRecord, ConsentSubject, Details, Purpose};
pub use retention::{RetentionRow, Tombstone};

/// What happens to a column's value on erasure or when its retention ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Strategy {
    /// Set to `NULL`.
    Nullify,
    /// HMAC-SHA256 of the value (keyed with the hash key): still joinable, no longer readable.
    Hash,
    /// Keep the first character, mask the rest with `*`.
    Mask,
    /// Keep on erasure (legal duty). Retention still nullifies it when its period ends.
    Keep,
}

impl Strategy {
    /// Apply the strategy. `NULL` stays `NULL`.
    #[must_use]
    pub fn apply(self, value: &Value, key: &str) -> Value {
        if value.is_null() || self == Self::Keep {
            return value.clone();
        }
        match self {
            Self::Nullify => Value::Null,
            Self::Hash => Value::String(hmac_hex(key, &plain(value))),
            Self::Mask => {
                let text = plain(value);
                let mut chars = text.chars();
                let first: String = chars.next().into_iter().collect();
                Value::String(first + &"*".repeat(chars.count()))
            }
            Self::Keep => value.clone(),
        }
    }
}

/// A value as text: strings without quotes, everything else as JSON.
fn plain(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Now plus (`forward`) or minus a calendar span, counted in UTC.
fn shift(span: Span, forward: bool) -> laravel::Result<laravel::time::Timestamp> {
    let now = laravel::time::Timestamp::now().to_zoned_datetime(laravel::time::tz::TimeZone::UTC);
    let moved = if forward {
        now.checked_add(span)?
    } else {
        now.checked_sub(span)?
    };
    Ok(moved.timestamp())
}

fn hmac_hex(key: &str, message: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC takes any key length");
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// One column declared as personal data.
#[derive(Debug, Clone)]
pub struct Field {
    pub column: String,
    /// Counted from the model's retention start column; `None` = kept until erased.
    pub retention: Option<Span>,
    pub anonymize: Strategy,
    /// Free-form inventory details: category, purpose, legal basis, sensitive...
    pub details: BTreeMap<String, String>,
}

impl Field {
    /// A column anonymized by nullifying, with no retention period.
    #[must_use]
    pub fn new(column: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            retention: None,
            anonymize: Strategy::Nullify,
            details: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn anonymize(mut self, strategy: Strategy) -> Self {
        self.anonymize = strategy;
        self
    }

    /// `Field::new("phone").retention(5.years())`.
    #[must_use]
    pub fn retention(mut self, period: Span) -> Self {
        self.retention = Some(period);
        self
    }

    /// `.detail("category", "contact").detail("legal_basis", "contract")`.
    #[must_use]
    pub fn detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

/// A model (table) holding personal data.
#[derive(Debug, Clone)]
pub struct ModelSpec {
    /// Name used in tombstones, audit entries and the inventory, such as `User`.
    pub name: String,
    pub table: String,
    pub key: String,
    /// Retention is counted from this column, default `created_at`.
    pub retention_start: String,
    pub fields: Vec<Field>,
}

impl ModelSpec {
    #[must_use]
    pub fn new(name: impl Into<String>, table: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            key: "id".into(),
            retention_start: "created_at".into(),
            fields: Vec::new(),
        }
    }

    #[must_use]
    pub fn key(mut self, column: impl Into<String>) -> Self {
        self.key = column.into();
        self
    }

    #[must_use]
    pub fn retention_start(mut self, column: impl Into<String>) -> Self {
        self.retention_start = column.into();
        self
    }

    #[must_use]
    pub fn field(mut self, field: Field) -> Self {
        self.fields.push(field);
        self
    }
}

/// Who did something or whom it is about: a type label and an id, both strings.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Subject {
    pub kind: String,
    pub id: String,
}

impl Subject {
    #[must_use]
    pub fn new(kind: impl Into<String>, id: impl ToString) -> Self {
        Self {
            kind: kind.into(),
            id: id.to_string(),
        }
    }

    /// An app user: the type's name (`User`) and its `auth_id`.
    #[must_use]
    pub fn of<U: Authenticatable>(user: &U) -> Self {
        let name = std::any::type_name::<U>();
        Self::new(
            name.rsplit("::").next().unwrap_or(name),
            plain(&serde_json::to_value(user.auth_id()).unwrap_or_default()),
        )
    }
}

/// Package config: the models, consent purposes and hash key.
#[derive(Debug, Clone, Default)]
pub struct PrivacyConfig {
    pub models: Vec<ModelSpec>,
    pub purposes: BTreeMap<String, Purpose>,
    /// `PRIVACY_HASH_KEY`, falling back to `APP_KEY`.
    pub hash_key: String,
}

impl PrivacyConfig {
    /// The current config (inside the application context).
    #[must_use]
    pub fn current() -> std::sync::Arc<Config> {
        laravel::config::config()
    }

    /// # Errors
    ///
    /// Fails when no model has this name.
    pub fn model(&self, name: &str) -> laravel::Result<&ModelSpec> {
        self.models
            .iter()
            .find(|model| model.name == name)
            .ok_or_else(|| {
                laravel::Error::msg(format!(
                    "No privacy model named [{name}]: register it on PrivacyServiceProvider."
                ))
            })
    }

    /// # Errors
    ///
    /// Fails without a hash key.
    pub fn key(&self) -> laravel::Result<&str> {
        if self.hash_key.is_empty() {
            return Err(laravel::Error::msg(
                "Set PRIVACY_HASH_KEY or APP_KEY to hash personal data.",
            ));
        }
        Ok(&self.hash_key)
    }
}

fn with_config<T>(read: impl FnOnce(&PrivacyConfig) -> T) -> T {
    read(laravel::config::config().section::<PrivacyConfig>())
}

/// A row read by column name, values as JSON (integers, floats, text, booleans or null).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Record(pub Map<String, Value>);

impl FromRow for Record {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        let names: Vec<String> = row.column_names().into_iter().map(str::to_owned).collect();
        Ok(Self(
            names
                .into_iter()
                .enumerate()
                .map(|(index, name)| (name, cell(row, index)))
                .collect(),
        ))
    }
}

fn cell(row: &AnyRow, index: usize) -> Value {
    if let Ok(value) = row.try_get::<Option<i64>>(index) {
        return value.map_or(Value::Null, Value::from);
    }
    if let Ok(value) = row.try_get::<Option<f64>>(index) {
        return value.map_or(Value::Null, Value::from);
    }
    if let Ok(value) = row.try_get::<Option<String>>(index) {
        return value.map_or(Value::Null, Value::from);
    }
    if let Ok(value) = row.try_get::<Option<bool>>(index) {
        return value.map_or(Value::Null, Value::from);
    }
    Value::Null
}

/// A primary key value: integer or text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    Int(i64),
    Text(String),
}

impl Key {
    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Number(number) => number.as_i64().map(Self::Int),
            Value::String(text) => Some(Self::Text(text.clone())),
            _ => None,
        }
    }

    fn condition(&self, column: &str) -> db::Condition {
        match self {
            Self::Int(id) => col(column).eq(*id),
            Self::Text(id) => col(column).eq(id.clone()),
        }
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Int(id) => write!(f, "{id}"),
            Self::Text(id) => f.write_str(id),
        }
    }
}

impl From<i64> for Key {
    fn from(id: i64) -> Self {
        Self::Int(id)
    }
}

impl From<&str> for Key {
    fn from(id: &str) -> Self {
        Self::Text(id.into())
    }
}

impl From<String> for Key {
    fn from(id: String) -> Self {
        Self::Text(id)
    }
}

fn set_value(values: Values, column: &str, value: &Value) -> Values {
    match value {
        Value::Null => values.set(column, None::<String>),
        Value::Number(number) if number.is_i64() => values.set(column, number.as_i64()),
        Value::Number(number) => values.set(column, number.as_f64()),
        Value::Bool(flag) => values.set(column, *flag),
        other => values.set(column, plain(other)),
    }
}

/// Personal data inventory: one row per declared column, with `model`, `table`, `column`,
/// `retention`, `anonymize` and the field's details.
#[must_use]
pub fn inventory() -> Vec<BTreeMap<String, String>> {
    with_config(|config| {
        config
            .models
            .iter()
            .flat_map(|model| {
                model.fields.iter().map(|field| {
                    let mut row = field.details.clone();
                    row.insert("model".into(), model.name.clone());
                    row.insert("table".into(), model.table.clone());
                    row.insert("column".into(), field.column.clone());
                    row.insert(
                        "retention".into(),
                        field
                            .retention
                            .map(|span| format!("{span:#}"))
                            .unwrap_or_default(),
                    );
                    row.insert(
                        "anonymize".into(),
                        serde_json::to_value(field.anonymize)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                    );
                    row
                })
            })
            .collect()
    })
}

/// The declared personal data of one record (data portability / access request).
///
/// # Errors
///
/// Fails for an unknown model or when the query fails.
pub async fn export(
    model: &str,
    id: impl Into<Key>,
) -> laravel::Result<Option<Map<String, Value>>> {
    let spec = with_config(|config| config.model(model).cloned())?;
    let columns: Vec<&str> = spec
        .fields
        .iter()
        .map(|field| field.column.as_str())
        .collect();
    let row: Option<Record> = db::table(spec.table.as_str())
        .select(columns)
        .filter(id.into().condition(&spec.key))
        .first()
        .await?;
    Ok(row.map(|record| record.0))
}

/// Erase one record's personal data: apply each field's strategy (`Keep` fields stay), tombstone
/// the columns and append an `anonymized` audit entry. Returns the columns anonymized.
///
/// # Errors
///
/// Fails for an unknown model, a missing record, or when a query fails.
pub async fn anonymize(model: &str, id: impl Into<Key>) -> laravel::Result<Vec<String>> {
    let spec = with_config(|config| config.model(model).cloned())?;
    let id = id.into();
    let fields: Vec<&Field> = spec
        .fields
        .iter()
        .filter(|field| field.anonymize != Strategy::Keep)
        .collect();
    let columns = write_anonymized(&spec, &id, &fields, |field| field.anonymize).await?;
    audit::record(Entry {
        subject: Some(Subject::new(&spec.name, &id)),
        columns: columns.clone(),
        ..Entry::new("anonymized")
    })
    .await?;
    Ok(columns)
}

/// Read the fields, apply `strategy`, write them back and tombstone them, in one transaction.
async fn write_anonymized(
    spec: &ModelSpec,
    id: &Key,
    fields: &[&Field],
    strategy: impl Fn(&Field) -> Strategy,
) -> laravel::Result<Vec<String>> {
    if fields.is_empty() {
        return Ok(Vec::new());
    }
    let key = with_config(|config| config.key().map(str::to_owned))?;
    let columns: Vec<String> = fields.iter().map(|field| field.column.clone()).collect();
    let row: Record = db::table(spec.table.as_str())
        .select(columns.clone())
        .filter(id.condition(&spec.key))
        .first()
        .await?
        .ok_or_else(|| laravel::abort_with(404, format!("{} [{id}] not found.", spec.name)))?;

    let mut values = Values::new();
    let mut anonymized = Vec::new();
    for field in fields {
        let current = row.0.get(&field.column).cloned().unwrap_or(Value::Null);
        let next = strategy(field).apply(&current, &key);
        values = set_value(values, &field.column, &next);
        anonymized.push((field.column.clone(), next));
    }

    let table = spec.table.clone();
    let key_column = spec.key.clone();
    let name = spec.name.clone();
    let id = id.clone();
    db::transaction(async |_| {
        db::table(table.as_str())
            .filter(id.condition(&key_column))
            .update(values)
            .await?;
        for (column, value) in &anonymized {
            retention::tombstone(&name, &id.to_string(), column, value, &key).await?;
        }
        Ok(())
    })
    .await?;
    Ok(columns)
}

/// Registers the models, purposes, migration and the `privacy:*` commands.
#[derive(Debug, Clone, Default)]
pub struct PrivacyServiceProvider {
    models: Vec<ModelSpec>,
    purposes: BTreeMap<String, Purpose>,
}

impl PrivacyServiceProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn model(mut self, model: ModelSpec) -> Self {
        self.models.push(model);
        self
    }

    /// Declare a consent purpose. Once any purpose is declared, unknown purposes are rejected.
    #[must_use]
    pub fn purpose(mut self, name: impl Into<String>, purpose: Purpose) -> Self {
        self.purposes.insert(name.into(), purpose);
        self
    }
}

impl ServiceProvider for PrivacyServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let hash_key = env
            .get::<String>("PRIVACY_HASH_KEY")
            .filter(|key| !key.is_empty())
            .or_else(|| config.app.key.clone())
            .unwrap_or_default();
        config.set(PrivacyConfig {
            models: self.models.clone(),
            purposes: self.purposes.clone(),
            hash_key,
        });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.commands().add::<InventoryCommand>();
        app.commands().add::<RetentionCommand>();
        app.commands().add::<ReapplyCommand>();
        app.commands().add::<VerifyCommand>();
    }
}

/// `privacy:inventory [--json]`.
#[derive(clap::Parser)]
#[command(
    name = "privacy:inventory",
    about = "List the declared personal data columns"
)]
pub struct InventoryCommand {
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl InventoryCommand {
    async fn handle(self) -> laravel::Result<()> {
        let rows = inventory();
        if self.json {
            println!("{}", serde_json::to_string_pretty(&rows)?);
        } else if rows.is_empty() {
            println!("No personal data declared. Register models on PrivacyServiceProvider.");
        } else {
            for row in rows {
                let line: Vec<String> = row.iter().map(|(k, v)| format!("{k}={v}")).collect();
                println!("{}", line.join("  "));
            }
        }
        Ok(())
    }
}

/// `privacy:retention [--dry-run]`.
#[derive(clap::Parser)]
#[command(
    name = "privacy:retention",
    about = "Anonymize personal data whose retention period ended"
)]
pub struct RetentionCommand {
    #[arg(long)]
    dry_run: bool,
}

#[laravel::console::command]
impl RetentionCommand {
    async fn handle(self) -> laravel::Result<()> {
        let report = retention::apply(self.dry_run).await?;
        if report.is_empty() {
            println!("No personal data with a retention period declared.");
        }
        let verb = if self.dry_run {
            "would anonymize"
        } else {
            "anonymized"
        };
        for row in report {
            println!(
                "{}.{} ({}): {verb} {}",
                row.model, row.column, row.retention, row.records
            );
        }
        Ok(())
    }
}

/// `privacy:reapply`.
#[derive(clap::Parser)]
#[command(
    name = "privacy:reapply",
    about = "Re-anonymize tombstoned columns that came back (backup restore)"
)]
pub struct ReapplyCommand;

#[laravel::console::command]
impl ReapplyCommand {
    async fn handle(self) -> laravel::Result<()> {
        println!("{} column(s) re-anonymized.", retention::reapply().await?);
        Ok(())
    }
}

/// `privacy:audit-verify`.
#[derive(clap::Parser)]
#[command(
    name = "privacy:audit-verify",
    about = "Check that the audit log hash chain is intact"
)]
pub struct VerifyCommand;

#[laravel::console::command]
impl VerifyCommand {
    async fn handle(self) -> laravel::Result<()> {
        match audit::verify().await? {
            None => {
                println!("The audit log is intact.");
                Ok(())
            }
            Some(id) => Err(laravel::Error::msg(format!(
                "The audit log chain breaks at entry #{id}: it or the entry before it was altered, removed or inserted."
            ))),
        }
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
