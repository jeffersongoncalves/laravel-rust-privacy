//! Append-only, hash-chained log of who did what to whose personal data.
//!
//! Each entry stores the HMAC-SHA256 of its content and the previous entry's hash, so
//! [`verify`] finds an entry that was altered, removed from the middle or inserted out of order.

use laravel::http::Request;
use laravel::model::{Changes, Hooks, create, model};
use laravel::time::Timestamp;
use serde_json::{Value, json};

use crate::{Subject, hmac_hex, with_config};

#[model(hooks, table = "privacy_audit_logs")]
pub struct AuditLog {
    pub id: i64,
    pub actor_type: Option<String>,
    pub actor_id: Option<String>,
    pub action: String,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub columns: Option<Value>,
    pub purpose: Option<String>,
    pub metadata: Option<Value>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub previous_hash: Option<String>,
    pub hash: String,
    pub created_at: Timestamp,
}

impl Hooks for AuditLog {
    /// Only the request details may change (to anonymize them); the rest is append-only.
    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        if changes
            .iter()
            .any(|change| !["ip_address", "user_agent"].contains(&change.column))
        {
            return Err(laravel::Error::msg("Audit logs are append-only."));
        }
        Ok(())
    }

    async fn deleting(&self) -> laravel::Result<()> {
        Err(laravel::Error::msg(
            "Audit logs are append-only and cannot be deleted.",
        ))
    }
}

impl AuditLog {
    /// The JSON array the hash covers (request details excluded, so they can be anonymized).
    #[must_use]
    pub fn chain_payload(&self) -> Value {
        payload(
            self.previous_hash.as_deref(),
            [self.actor_type.as_deref(), self.actor_id.as_deref()],
            &self.action,
            [self.subject_type.as_deref(), self.subject_id.as_deref()],
            self.columns.as_ref(),
            self.purpose.as_deref(),
            self.metadata.as_ref(),
            self.created_at,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn payload(
    previous_hash: Option<&str>,
    actor: [Option<&str>; 2],
    action: &str,
    subject: [Option<&str>; 2],
    columns: Option<&Value>,
    purpose: Option<&str>,
    metadata: Option<&Value>,
    created_at: Timestamp,
) -> Value {
    json!([
        previous_hash,
        actor[0],
        actor[1],
        action,
        subject[0],
        subject[1],
        columns,
        purpose,
        metadata,
        created_at.strftime("%Y-%m-%d %H:%M:%S").to_string(),
    ])
}

fn split(subject: Option<&Subject>) -> (Option<String>, Option<String>) {
    subject.map_or((None, None), |s| (Some(s.kind.clone()), Some(s.id.clone())))
}

/// An entry to append. Column names only, never values.
#[derive(Debug, Clone, Default)]
pub struct Entry {
    pub action: String,
    pub subject: Option<Subject>,
    pub actor: Option<Subject>,
    pub columns: Vec<String>,
    pub purpose: Option<String>,
    pub metadata: Option<Value>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

impl Entry {
    #[must_use]
    pub fn new(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            ..Self::default()
        }
    }

    /// Fill the IP address and user agent from the request.
    #[must_use]
    pub fn request(mut self, request: &Request) -> Self {
        self.ip_address = Some(request.ip().to_string());
        self.user_agent = request.header("user-agent").map(str::to_owned);
        self
    }
}

/// Constant-time check of the stored hash.
fn intact(log: &AuditLog, key: &str) -> bool {
    use hmac::{Hmac, KeyInit, Mac};
    let Ok(expected) = hex::decode(&log.hash) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes()) else {
        return false;
    };
    mac.update(log.chain_payload().to_string().as_bytes());
    mac.verify_slice(&expected).is_ok()
}

/// Append an entry, chained to the latest one.
///
/// # Errors
///
/// Fails without a hash key or when the insert fails.
pub async fn record(entry: Entry) -> laravel::Result<AuditLog> {
    let key = with_config(|config| config.key().map(str::to_owned))?;
    laravel::db::transaction(async |_| {
        // ponytail: no row lock, so two concurrent writers can fork the chain; verify() reports it.
        let previous = AuditLog::query()
            .order_by(AuditLog::id.desc())
            .first()
            .await?
            .map(|log| log.hash);
        let columns = (!entry.columns.is_empty()).then(|| json!(entry.columns));
        let created_at = Timestamp::from_second(Timestamp::now().as_second())?;
        let (actor_type, actor_id) = split(entry.actor.as_ref());
        let (subject_type, subject_id) = split(entry.subject.as_ref());
        let hash = hmac_hex(
            &key,
            &payload(
                previous.as_deref(),
                [actor_type.as_deref(), actor_id.as_deref()],
                &entry.action,
                [subject_type.as_deref(), subject_id.as_deref()],
                columns.as_ref(),
                entry.purpose.as_deref(),
                entry.metadata.as_ref(),
                created_at,
            )
            .to_string(),
        );
        create!(AuditLog {
            actor_type,
            actor_id,
            action: entry.action.clone(),
            subject_type,
            subject_id,
            columns,
            purpose: entry.purpose.clone(),
            metadata: entry.metadata.clone(),
            ip_address: entry.ip_address.clone(),
            user_agent: entry.user_agent.clone(),
            previous_hash: previous,
            hash,
            created_at,
        })
        .await
    })
    .await
}

/// Walk the chain and return the id of the first broken entry; `None` when intact. The oldest
/// kept entry is the anchor, so pruning old entries keeps the rest verifiable.
///
/// # Errors
///
/// Fails without a hash key or when the query fails.
pub async fn verify() -> laravel::Result<Option<i64>> {
    let key = with_config(|config| config.key().map(str::to_owned))?;
    // ponytail: loads the whole log; switch to chunk_by_id when it grows past memory.
    let logs = AuditLog::query().order_by(AuditLog::id.asc()).get().await?;
    let mut previous: Option<Option<String>> = None;
    for log in logs {
        let chained = previous
            .as_ref()
            .is_none_or(|hash| *hash == log.previous_hash);
        if !chained || !intact(&log, &key) {
            return Ok(Some(log.id));
        }
        previous = Some(Some(log.hash));
    }
    Ok(None)
}
