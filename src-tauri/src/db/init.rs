use anyhow::Context;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::SqlitePool;
use tauri::AppHandle;

use crate::core::Result;
use crate::db::{crypto, db_path};

pub async fn init(app: &AppHandle) -> Result<SqlitePool> {
    let path = db_path(app)?;
    let key = crypto::load_or_create_key(&path)?;

    if crypto::is_plaintext_sqlite(&path)? {
        log::info!(
            "detected legacy plaintext clipboard.db at {path:?}, migrating to SQLCipher encryption"
        );
        crypto::migrate_plaintext_to_encrypted(&path, &key).await?;
        log::info!("migrated clipboard.db to SQLCipher encryption successfully");
    }

    let options = crypto::encrypted_connect_options(&path, &key);

    let pool = SqlitePoolOptions::new()
        .connect_with(options)
        .await
        .with_context(|| format!("failed to open encrypted sqlite database at {path:?}"))?;

    let cipher_version: Option<String> = sqlx::query_scalar("PRAGMA cipher_version")
        .fetch_optional(&pool)
        .await
        .context("failed to verify SQLCipher engine")?;

    match cipher_version {
        Some(v) if !v.trim().is_empty() => {
            log::info!("SQLCipher active (version {v}) for {path:?}");
        }
        other => {
            return Err(anyhow::anyhow!(
                "SQLCipher engine is not active (PRAGMA cipher_version returned {other:?}); refusing to run unencrypted"
            )
            .into());
        }
    }

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("failed to run sqlite migrations")?;

    log::info!("encrypted sqlite pool ready at {path:?}");
    Ok(pool)
}
