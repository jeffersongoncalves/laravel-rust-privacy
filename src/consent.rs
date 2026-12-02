//! Append-only consent ledger. A subject is a user ([`Subject`]) or a visitor's anonymous id.

use laravel::http::Request;
use laravel::model::{Changes, Hooks, create, model};
use laravel::time::{Span, Timestamp};
use serde_json::{Value, json};

use crate::{Subject, with_config};

/// A consent purpose: its current terms version and how long a grant lasts.
#[derive(Debug, Clone, Default)]
pub struct Purpose {
    /// Grants for another version don't count for [`has`].
    pub version: Option<String>,
    /// A grant expires this long after it was given.
    pub expires_after: Option<Span>,
}

#[model(hooks, table = "privacy_consent_records")]
pub struct ConsentRecord {
    pub id: i64,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub anonymous_id: Option<String>,
    pub purpose: String,
    pub version: Option<String>,
    /// `granted` or `revoked`.
    pub action: String,
    pub source: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Option<Value>,
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

impl Hooks for ConsentRecord {
    /// Only the request details may change (to anonymize them): record a new decision instead.
    async fn updating(&mut self, changes: &Changes<Self>) -> laravel::Result<()> {
        if changes
            .iter()
            .any(|change| !["ip_address", "user_agent"].contains(&change.column))
        {
            return Err(laravel::Error::msg(
                "Consent records are append-only: record a new grant or revoke instead.",
            ));
        }
        Ok(())
    }

    async fn deleting(&self) -> laravel::Result<()> {
        Err(laravel::Error::msg(
            "Consent records are append-only and cannot be deleted. Anonymize them instead.",
        ))
    }
}

impl ConsentRecord {
    /// A grant that hasn't expired.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.action == "granted" && self.expires_at.is_none_or(|at| at > Timestamp::now())
    }
}

/// Whose decision it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentSubject {
    User(Subject),
    /// A visitor, such as a random id kept in a cookie.
    Anonymous(String),
}

impl From<Subject> for ConsentSubject {
    fn from(subject: Subject) -> Self {
        Self::User(subject)
    }
}

/// Optional details of a decision.
#[derive(Debug, Clone, Default)]
pub struct Details {
    /// Defaults to the purpose's current version.
    pub version: Option<String>,
    /// Where the decision was made: `banner`, `settings`...
    pub source: Option<String>,
    pub metadata: Option<Value>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

impl Details {
    /// The IP address and user agent of the request.
    #[must_use]
    pub fn from_request(request: &Request) -> Self {
        Self {
            ip_address: Some(request.ip().to_string()),
            user_agent: request.header("user-agent").map(str::to_owned),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }
}

fn purpose(name: &str) -> laravel::Result<Purpose> {
    with_config(|config| {
        if config.purposes.is_empty() {
            return Ok(Purpose::default());
        }
        config.purposes.get(name).cloned().ok_or_else(|| {
            laravel::abort_with(
                422,
                format!("Unknown consent purpose [{name}]. Declare it on PrivacyServiceProvider."),
            )
        })
    })
}

/// The purpose's current terms version.
///
/// # Errors
///
/// Fails for an undeclared purpose (once any purpose is declared).
pub fn current_version(name: &str) -> laravel::Result<Option<String>> {
    Ok(purpose(name)?.version)
}

/// Record a grant.
///
/// # Errors
///
/// Fails for an undeclared purpose or when the insert fails.
pub async fn grant(
    subject: &ConsentSubject,
    purpose_name: &str,
    details: Details,
) -> laravel::Result<ConsentRecord> {
    let declared = purpose(purpose_name)?;
    let expires_at = match declared.expires_after {
        Some(span) => Some(crate::shift(span, true)?),
        None => None,
    };
    let version = details.version.clone().or(declared.version);
    write(
        subject,
        purpose_name,
        "granted",
        version,
        details,
        expires_at,
    )
    .await
}

/// Record a revocation.
///
/// # Errors
///
/// Fails for an undeclared purpose or when the insert fails.
pub async fn revoke(
    subject: &ConsentSubject,
    purpose_name: &str,
    details: Details,
) -> laravel::Result<ConsentRecord> {
    let version = current_version(purpose_name)?;
    write(subject, purpose_name, "revoked", version, details, None).await
}

async fn write(
    subject: &ConsentSubject,
    purpose: &str,
    action: &str,
    version: Option<String>,
    details: Details,
    expires_at: Option<Timestamp>,
) -> laravel::Result<ConsentRecord> {
    let (subject_type, subject_id, anonymous_id) = match subject {
        ConsentSubject::User(user) => (Some(user.kind.clone()), Some(user.id.clone()), None),
        ConsentSubject::Anonymous(id) => (None, None, Some(id.clone())),
    };
    create!(ConsentRecord {
        subject_type,
        subject_id,
        anonymous_id,
        purpose,
        version,
        action,
        source: details.source,
        ip_address: details.ip_address,
        user_agent: details.user_agent,
        metadata: details.metadata,
        expires_at,
        created_at: Timestamp::now(),
    })
    .await
}

fn query(subject: &ConsentSubject) -> laravel::db::Builder<ConsentRecord> {
    match subject {
        ConsentSubject::User(user) => ConsentRecord::query().filter(
            ConsentRecord::subject_type.eq(user.kind.clone())
                & ConsentRecord::subject_id.eq(user.id.clone()),
        ),
        ConsentSubject::Anonymous(id) => {
            ConsentRecord::query().filter(ConsentRecord::anonymous_id.eq(id.clone()))
        }
    }
}

/// The subject's latest decision for a purpose.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn latest(
    subject: &ConsentSubject,
    purpose: &str,
) -> laravel::Result<Option<ConsentRecord>> {
    query(subject)
        .filter(ConsentRecord::purpose.eq(purpose))
        .order_by(ConsentRecord::id.desc())
        .first()
        .await
}

/// Every decision, oldest first, optionally for one purpose.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn history(
    subject: &ConsentSubject,
    purpose: Option<&str>,
) -> laravel::Result<Vec<ConsentRecord>> {
    let mut records = query(subject);
    if let Some(purpose) = purpose {
        records = records.filter(ConsentRecord::purpose.eq(purpose));
    }
    records.order_by(ConsentRecord::id.asc()).get().await
}

/// The latest decision is an unexpired grant for the required version (the purpose's current
/// version when `version` is `None`).
///
/// # Errors
///
/// Fails for an undeclared purpose or when the query fails.
pub async fn has(
    subject: &ConsentSubject,
    purpose: &str,
    version: Option<&str>,
) -> laravel::Result<bool> {
    let required = match version {
        Some(version) => Some(version.to_owned()),
        None => current_version(purpose)?,
    };
    Ok(latest(subject, purpose).await?.is_some_and(|record| {
        record.is_active()
            && required
                .as_ref()
                .is_none_or(|required| record.version.as_ref() == Some(required))
    }))
}

/// Carry a visitor's decisions over to the account they log into. For each purpose the visitor's
/// latest decision is copied (source `claimed`, original record id in the metadata) unless the
/// user already decided after it. Returns the records created.
///
/// # Errors
///
/// Fails when a query fails.
pub async fn claim(anonymous_id: &str, user: &Subject) -> laravel::Result<Vec<ConsentRecord>> {
    let visitor = ConsentSubject::Anonymous(anonymous_id.to_owned());
    let owner = ConsentSubject::User(user.clone());
    let mut seen = std::collections::BTreeSet::new();
    let mut claimed = Vec::new();

    for record in query(&visitor)
        .order_by(ConsentRecord::id.desc())
        .get()
        .await?
    {
        if !seen.insert(record.purpose.clone()) {
            continue;
        }
        if let Some(own) = latest(&owner, &record.purpose).await? {
            // A claimed record counts as of the decision it copied.
            let order = if own.source.as_deref() == Some("claimed") {
                own.metadata
                    .as_ref()
                    .and_then(|m| m.get("claimed_record_id"))
                    .and_then(Value::as_i64)
                    .unwrap_or(own.id)
            } else {
                own.id
            };
            if order >= record.id {
                continue;
            }
        }
        let (subject_type, subject_id) = (Some(user.kind.clone()), Some(user.id.clone()));
        claimed.push(
            create!(ConsentRecord {
                subject_type,
                subject_id,
                anonymous_id: None::<String>,
                purpose: record.purpose.clone(),
                version: record.version.clone(),
                action: record.action.clone(),
                source: Some("claimed".to_owned()),
                ip_address: record.ip_address.clone(),
                user_agent: record.user_agent.clone(),
                metadata: Some(
                    json!({ "anonymous_id": anonymous_id, "claimed_record_id": record.id })
                ),
                expires_at: record.expires_at,
                created_at: Timestamp::now(),
            })
            .await?,
        );
    }
    Ok(claimed)
}
