//! k-anonymity and l-diversity over a table's quasi-identifiers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use laravel::db;
use serde_json::Value;

use crate::{Record, plain};

type Generalizer = Arc<dyn Fn(&Value) -> Value + Send + Sync>;

/// A quasi-identifier column, optionally generalized before grouping.
#[derive(Clone)]
pub struct Quasi {
    pub column: String,
    generalize: Option<Generalizer>,
}

impl std::fmt::Debug for Quasi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Quasi")
            .field("column", &self.column)
            .finish_non_exhaustive()
    }
}

impl Quasi {
    #[must_use]
    pub fn column(column: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            generalize: None,
        }
    }

    /// Keep the first `length` characters (`01310-100` → `013`; an ISO date → its year with 4).
    #[must_use]
    pub fn prefix(self, length: usize) -> Self {
        self.with(move |value| match value {
            Value::Null => Value::Null,
            other => Value::String(plain(other).chars().take(length).collect()),
        })
    }

    /// Bucket a number into `start-end` ranges of `size` (`37` with 10 → `30-39`).
    #[must_use]
    pub fn range(self, size: i64) -> Self {
        self.with(
            move |value| match value.as_f64().or_else(|| value.as_str()?.parse().ok()) {
                #[allow(clippy::cast_possible_truncation)]
                Some(number) if size > 0 => {
                    let start = (number / size as f64).floor() as i64 * size;
                    Value::String(format!("{start}-{}", start + size - 1))
                }
                _ => Value::Null,
            },
        )
    }

    /// Any generalizer.
    #[must_use]
    pub fn with(mut self, generalize: impl Fn(&Value) -> Value + Send + Sync + 'static) -> Self {
        self.generalize = Some(Arc::new(generalize));
        self
    }

    fn apply(&self, value: &Value) -> Value {
        self.generalize
            .as_ref()
            .map_or_else(|| value.clone(), |generalize| generalize(value))
    }
}

impl From<&str> for Quasi {
    fn from(column: &str) -> Self {
        Self::column(column)
    }
}

/// The result of a k-anonymity measurement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KAnonymity {
    pub rows: u64,
    /// Distinct combinations of quasi-identifier values.
    pub groups: u64,
    /// The smallest group: the data set is k-anonymous for this k.
    pub k: u64,
    /// Rows in groups smaller than the target k.
    pub rows_below_k: u64,
    /// With a sensitive column: the fewest distinct sensitive values in a group (l-diversity).
    pub l: Option<u64>,
}

impl KAnonymity {
    /// Measure over rows already grouped: each item is the quasi-identifier values and the
    /// sensitive value.
    #[must_use]
    pub fn measure(
        rows: impl IntoIterator<Item = (Vec<Value>, Option<Value>)>,
        target: u64,
    ) -> Self {
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut sensitive: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut any_sensitive = false;
        for (quasi, value) in rows {
            let key = Value::Array(quasi).to_string();
            if let Some(value) = value {
                any_sensitive = true;
                sensitive
                    .entry(key.clone())
                    .or_default()
                    .insert(value.to_string());
            }
            *counts.entry(key).or_default() += 1;
        }
        Self {
            rows: counts.values().sum(),
            groups: counts.len() as u64,
            k: counts.values().min().copied().unwrap_or(0),
            rows_below_k: counts.values().filter(|count| **count < target).sum(),
            l: any_sensitive.then(|| {
                sensitive
                    .values()
                    .map(|set| set.len() as u64)
                    .min()
                    .unwrap_or(0)
            }),
        }
    }
}

/// Measure k-anonymity of `table` over the quasi-identifiers: every combination of their
/// (generalized) values should be shared by at least `k` rows.
///
/// # Errors
///
/// Fails when `k` is 0 or the query fails (such as an unknown column).
pub async fn k_anonymity(
    table: &str,
    quasi: &[Quasi],
    k: u64,
    sensitive: Option<&str>,
) -> laravel::Result<KAnonymity> {
    if k == 0 {
        return Err(laravel::abort_with(422, "k must be at least 1."));
    }
    let mut columns: Vec<&str> = quasi.iter().map(|q| q.column.as_str()).collect();
    columns.extend(sensitive);
    // ponytail: loads the selected columns of every row; fine off-peak, page it for huge tables.
    let rows: Vec<Record> = db::table(table).select(columns).get().await?;
    Ok(KAnonymity::measure(
        rows.into_iter().map(|row| {
            let values = quasi
                .iter()
                .map(|q| q.apply(row.0.get(&q.column).unwrap_or(&Value::Null)))
                .collect();
            let sensitive =
                sensitive.map(|column| row.0.get(column).cloned().unwrap_or(Value::Null));
            (values, sensitive)
        }),
        k,
    ))
}
