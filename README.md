![Laravel Rust Privacy](banners/laravel-rust-privacy.png)

# Laravel Rust Privacy

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-privacy?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-privacy/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-privacy/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-privacy/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-privacy?style=flat-square)](LICENSE.md)

Privacy engine for [Laravel for Rust](https://laravel.com/rust). Declare which columns of your tables hold personal data, then use it for:

- **Inventory**: list every declared column with its details.
- **Export**: return one record's personal data (access and portability requests).
- **Erasure**: anonymize a record's personal data.
- **Retention**: anonymize data whose retention period has ended, with tombstones so a restored backup can be re-anonymized.
- **Audit log**: an append-only, hash-chained log of who did what to whose data.
- **Consent ledger**: grants and revocations, with terms versions, expiry and visitor-to-account claims.
- **k-anonymity**: measure k-anonymity and l-diversity of a table.

It is the shared engine for LGPD, GDPR, CCPA and similar compliance tooling.

Rust port of [jeffersongoncalves/laravel-privacy](https://github.com/jeffersongoncalves/laravel-privacy).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-privacy = { git = "https://github.com/jeffersongoncalves/laravel-rust-privacy" }
```

The crate enables `laravel-rust`'s `database` feature. Your app picks the driver (`database-sqlite`, `database-mysql` or `database-postgres`).

```rust
use laravel::time::ToSpan;
use laravel_rust_privacy::{Field, ModelSpec, PrivacyServiceProvider, Purpose, Strategy};

Application::configure()
    .with_providers(|providers| {
        providers.add(
            PrivacyServiceProvider::new()
                .model(
                    ModelSpec::new("User", "users") // key "id", retention counted from "created_at"
                        .field(Field::new("name").anonymize(Strategy::Mask).detail("category", "identity"))
                        .field(Field::new("email").anonymize(Strategy::Hash).detail("legal_basis", "contract"))
                        .field(Field::new("phone").retention(5.years()))
                        .field(Field::new("tax_id").anonymize(Strategy::Keep).retention(5.years())),
                )
                .purpose("marketing", Purpose { version: Some("v2".into()), expires_after: Some(1.year()) }),
        );
    })
```

The provider registers:

- **A migration**: it creates `privacy_audit_logs`, `privacy_consent_records` and `privacy_tombstones`.
- **Commands**: `privacy:inventory [--json]`, `privacy:retention [--dry-run]`, `privacy:reapply` and `privacy:audit-verify`.

Schedule retention yourself, for example `privacy:retention` daily.

| Env | Default | Meaning |
|---|---|---|
| `PRIVACY_HASH_KEY` | `APP_KEY` | HMAC key for the `Hash` strategy, tombstone fingerprints and the audit chain |

## Strategies

| Strategy | On erasure | When retention ends |
|---|---|---|
| `Nullify` (default) | `NULL` | `NULL` |
| `Hash` | HMAC-SHA256, hex (deterministic, so still joinable) | same |
| `Mask` | `Taylor` → `T*****` | same |
| `Keep` | Kept (legal duty) | `NULL` |

`Hash` and `Mask` write text, so use them on text columns.

## Usage

```rust
use laravel_rust_privacy::{anonymize, export, inventory};

let rows = inventory();                         // model, table, column, retention, anonymize + details
let data = export("User", 42).await?;           // Option<Map<column, value>>
let columns = anonymize("User", 42).await?;     // tombstones + an "anonymized" audit entry
```

Keys can be integers or strings: `export("Order", "01J…")`.

### Audit log

Pass column names only, never values.

```rust
use laravel_rust_privacy::{Entry, Subject, audit};

audit::record(Entry {
    actor: Some(Subject::of(&*user)),           // or Subject::new("Admin", 3)
    subject: Some(Subject::new("User", 42)),
    columns: vec!["email".into()],
    purpose: Some("support ticket #812".into()),
    ..Entry::new("viewed")
}.request(&request)).await?;

audit::verify().await?; // None = intact, Some(id) = first altered/removed/inserted entry
```

- Updating an entry (except `ip_address`/`user_agent`, which may be anonymized) or deleting one fails.
- Each entry stores the HMAC of its content and the previous hash.
- The oldest kept entry anchors the chain, so pruning old entries keeps the rest verifiable.

To log changes automatically, listen to your model's `Updated<User>` event and call `audit::record` with the changed personal columns.

### Consent

```rust
use laravel_rust_privacy::{ConsentSubject, Details, Subject, consent};

let user = ConsentSubject::User(Subject::of(&*auth_user));
consent::grant(&user, "marketing", Details::from_request(&request).source("banner")).await?;
consent::has(&user, "marketing", None).await?;            // latest is an unexpired grant for the current version
consent::revoke(&user, "marketing", Details::default()).await?;
consent::history(&user, Some("marketing")).await?;

// A visitor decides before logging in (id kept in a cookie), then claims on login:
let visitor = ConsentSubject::Anonymous(cookie_id);
consent::claim(&cookie_id, &Subject::of(&*auth_user)).await?;
```

Notes:

- Once any purpose is declared, other purpose names are rejected with `422`.
- Records are append-only.
- `claim` copies each of the visitor's latest decisions to the user, with source `claimed` and the original id in the metadata. It skips purposes the user decided on later, and claiming twice is a no-op.
- The PHP package's ready-made consent route is not included. Write a small handler that calls `grant`/`revoke` for your user type.

### Retention

`privacy:retention` anonymizes every column whose retention has ended, counted from the record's `retention_start` column. It then records a tombstone with a fingerprint of the anonymized value.

After restoring a backup, `privacy:reapply` re-anonymizes any tombstoned column whose value came back.

### k-anonymity

```rust
use laravel_rust_privacy::{Quasi, k_anonymity};

let result = k_anonymity(
    "patients",
    &[Quasi::column("zip").prefix(3), Quasi::column("age").range(10), Quasi::column("birth_date").prefix(4)],
    5,
    Some("diagnosis"),
).await?;
// rows, groups, k (smallest group), rows_below_k, l (fewest distinct diagnoses in a group)
```

`Quasi::with(|value| ...)` takes any generalizer. `KAnonymity::measure` works on rows you already loaded.

## Testing

```bash
cargo test
```

The tests use `refresh_database` with SQLite, which fails on Windows (sqlx can't rebuild drive-letter paths as URLs). Run them in CI or in Linux/WSL.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
