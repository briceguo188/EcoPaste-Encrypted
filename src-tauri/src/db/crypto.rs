use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context};
use rand::RngCore;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{AssertSqlSafe, ConnectOptions, SqlitePool};
use zeroize::Zeroizing;

use crate::core::Result;

pub const SQLITE_PLAINTEXT_HEADER: &[u8; 16] = b"SQLite format 3\0";
const KEY_FILENAME: &str = "clipboard.key";
const KEY_BYTES_LEN: usize = 32;
const KEY_HEX_LEN: usize = KEY_BYTES_LEN * 2;

#[cfg(target_os = "windows")]
const DPAPI_ENTROPY: &[u8] = b"com.ayangweb.eco-paste.sqlcipher.v1";

pub fn key_path(db_path: &Path) -> PathBuf {
    db_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(KEY_FILENAME)
}

pub fn is_plaintext_sqlite(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let meta = fs::metadata(path).with_context(|| format!("failed to stat {path:?}"))?;
    if meta.len() < SQLITE_PLAINTEXT_HEADER.len() as u64 {
        return Ok(false);
    }
    let mut file = File::open(path).with_context(|| format!("failed to open {path:?}"))?;
    let mut header = [0u8; 16];
    file.read_exact(&mut header)
        .with_context(|| format!("failed to read sqlite header from {path:?}"))?;
    Ok(&header == SQLITE_PLAINTEXT_HEADER)
}

fn has_non_empty_file(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let meta = fs::metadata(path).with_context(|| format!("failed to stat {path:?}"))?;
    Ok(meta.len() > 0)
}

/// 加载或创建用于 SQLCipher 整库加密的 256-bit 密钥。
///
/// - Windows 端通过当前用户的 DPAPI (`CryptProtectData` / `CryptUnprotectData` + 应用熵值)
///   加密后存放在 `db/clipboard.key`；
/// - 若已存在非明文 `clipboard.db` 但缺少 `clipboard.key`，拒绝生成新密钥以免覆盖导致历史不可解。
pub fn load_or_create_key(db_path: &Path) -> Result<Zeroizing<String>> {
    let kp = key_path(db_path);
    if kp.exists() {
        let protected =
            fs::read(&kp).with_context(|| format!("failed to read key file at {kp:?}"))?;
        let raw = unprotect_key_bytes(&protected)?;
        let hex_key = String::from_utf8(raw.to_vec())
            .context("unprotected clipboard key is not valid UTF-8")?;
        let hex_key = Zeroizing::new(hex_key);
        validate_hex_key(&hex_key)?;
        return Ok(hex_key);
    }

    if has_non_empty_file(db_path)? && !is_plaintext_sqlite(db_path)? {
        return Err(anyhow!(
            "encrypted database exists at {db_path:?} but key file {kp:?} is missing; refusing to generate a new key"
        )
        .into());
    }

    let hex_key = generate_hex_key();
    let protected = protect_key_bytes(hex_key.as_bytes())?;

    if let Some(parent) = kp.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create key dir {parent:?}"))?;
    }

    let tmp_path = kp.with_extension("key.tmp");
    write_key_file(&tmp_path, &protected)?;
    fs::rename(&tmp_path, &kp)
        .with_context(|| format!("failed to persist key file from {tmp_path:?} to {kp:?}"))?;

    log::info!("created DPAPI-protected SQLCipher database key at {kp:?}");
    Ok(hex_key)
}

fn generate_hex_key() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; KEY_BYTES_LEN]);
    rand::rngs::OsRng.fill_bytes(&mut *raw);
    let mut hex = String::with_capacity(KEY_HEX_LEN);
    for b in raw.iter() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Zeroizing::new(hex)
}

fn validate_hex_key(key: &str) -> Result<()> {
    if key.len() != KEY_HEX_LEN || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow!(
            "invalid clipboard encryption key format (expected {KEY_HEX_LEN} hex characters)"
        )
        .into());
    }
    Ok(())
}

fn write_key_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .with_context(|| format!("failed to create key file {path:?}"))?;
    file.write_all(data)
        .with_context(|| format!("failed to write key file {path:?}"))?;
    file.sync_all()
        .with_context(|| format!("failed to flush key file {path:?}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to chmod 0600 on {path:?}"))?;
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn protect_key_bytes(plaintext: &[u8]) -> Result<Vec<u8>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).context("key too large for Windows DPAPI")?,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(DPAPI_ENTROPY.len()).context("DPAPI entropy too large")?,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    unsafe {
        CryptProtectData(
            &data_in,
            PCWSTR::null(),
            Some(&entropy as *const CRYPT_INTEGER_BLOB),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .context("Windows DPAPI CryptProtectData failed")?;

        if data_out.pbData.is_null() || data_out.cbData == 0 {
            return Err(anyhow!("Windows DPAPI CryptProtectData returned empty buffer").into());
        }

        let out = std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(data_out.pbData as *mut core::ffi::c_void));
        Ok(out)
    }
}

#[cfg(target_os = "windows")]
fn unprotect_key_bytes(protected: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(protected.len())
            .context("protected key blob too large for Windows DPAPI")?,
        pbData: protected.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(DPAPI_ENTROPY.len()).context("DPAPI entropy too large")?,
        pbData: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    unsafe {
        CryptUnprotectData(
            &data_in,
            None,
            Some(&entropy as *const CRYPT_INTEGER_BLOB),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
        .context("Windows DPAPI CryptUnprotectData failed (wrong Windows account or corrupted key)")?;

        if data_out.pbData.is_null() || data_out.cbData == 0 {
            return Err(anyhow!("Windows DPAPI CryptUnprotectData returned empty buffer").into());
        }

        let len = data_out.cbData as usize;
        let out = Zeroizing::new(std::slice::from_raw_parts(data_out.pbData, len).to_vec());
        std::ptr::write_bytes(data_out.pbData, 0, len);
        let _ = LocalFree(HLOCAL(data_out.pbData as *mut core::ffi::c_void));
        Ok(out)
    }
}

#[cfg(not(target_os = "windows"))]
fn protect_key_bytes(plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(plaintext.to_vec())
}

#[cfg(not(target_os = "windows"))]
fn unprotect_key_bytes(protected: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(protected.to_vec()))
}

fn sql_escape_single_quotes(s: &str) -> String {
    s.replace('\'', "''")
}

fn path_to_sql_literal(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| anyhow!("database path contains non-UTF-8 characters: {path:?}"))?;
    Ok(sql_escape_single_quotes(text))
}

/// 构造带 SQLCipher `PRAGMA key` 的连接选项（`sqlx 0.9` 保证 `key` 排在所有 PRAGMA 首位）。
pub fn encrypted_connect_options(path: &Path, key: &Zeroizing<String>) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .pragma("key", format!("'{}'", key.as_str()))
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .disable_statement_logging()
}

/// 将已有的明文 SQLite 数据库无损迁移为 SQLCipher 整库加密数据库。
///
/// 流程：
/// 1. 刷盘旧库 WAL (`wal_checkpoint(TRUNCATE)`) 并记录 `clipboard_items` 行数与 `user_version`；
/// 2. 通过 `ATTACH DATABASE ... AS encrypted KEY '...'` + `SELECT sqlcipher_export('encrypted')` 导出到临时文件；
/// 3. 校验新库不再以 `SQLite format 3\0` 开头、可用新密钥正常打开、重建 FTS5 索引且行数一致；
/// 4. 原子替换原文件，并覆写清零删除旧明文数据库及 `-wal`/`-shm` sidecar。
pub async fn migrate_plaintext_to_encrypted(
    db_path: &Path,
    key: &Zeroizing<String>,
) -> Result<()> {
    let tmp_path = db_path.with_extension("db.encrypting");
    remove_file_if_exists(&tmp_path)?;
    remove_sidecars(&tmp_path)?;

    let plain_options = SqliteConnectOptions::new()
        .filename(db_path)
        // SQLite 的 ATTACH DATABASE 会继承主连接的 SQLITE_OPEN_CREATE 标志；
        // 必须开启 create_if_missing(true)，否则无法新建 clipboard.db.encrypting 目标库。
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .disable_statement_logging();

    let plain_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(plain_options)
        .await
        .with_context(|| format!("failed to open plaintext sqlite database at {db_path:?}"))?;

    let expected_items_count = {
        let mut conn = plain_pool
            .acquire()
            .await
            .context("failed to acquire plaintext sqlite connection")?;

        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut *conn)
            .await
            .context("failed to checkpoint plaintext database before encryption")?;

        let has_items_table: Option<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'clipboard_items'",
        )
        .fetch_optional(&mut *conn)
        .await
        .context("failed to inspect plaintext schema")?;

        let count = if has_items_table.is_some() {
            let c: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM clipboard_items")
                .fetch_one(&mut *conn)
                .await
                .context("failed to count plaintext clipboard_items")?;
            Some(c)
        } else {
            None
        };

        let user_version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&mut *conn)
            .await
            .unwrap_or(0);

        let escaped_tmp = path_to_sql_literal(&tmp_path)?;
        let attach_sql = format!(
            "ATTACH DATABASE '{escaped_tmp}' AS encrypted KEY '{}'",
            key.as_str()
        );
        sqlx::query(AssertSqlSafe(attach_sql))
            .execute(&mut *conn)
            .await
            .context("failed to ATTACH encrypted target database")?;

        let export_res = sqlx::query("SELECT sqlcipher_export('encrypted')")
            .fetch_optional(&mut *conn)
            .await;

        if export_res.is_ok() && user_version != 0 {
            let uv_sql = format!("PRAGMA encrypted.user_version = {user_version}");
            sqlx::query(AssertSqlSafe(uv_sql))
                .execute(&mut *conn)
                .await
                .context("failed to preserve user_version on encrypted database")?;
        }

        let detach_res = sqlx::query("DETACH DATABASE encrypted")
            .execute(&mut *conn)
            .await;

        export_res.context("sqlcipher_export('encrypted') failed")?;
        detach_res.context("DETACH DATABASE encrypted failed")?;

        count
    };

    plain_pool.close().await;

    // 验证加密后的临时库：文件头非明文 + 密钥可解 + FTS5 重建 + 行数一致
    if is_plaintext_sqlite(&tmp_path)? {
        remove_file_if_exists(&tmp_path)?;
        return Err(anyhow!(
            "migration verification failed: output file still has plaintext SQLite header"
        )
        .into());
    }

    let verify_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(encrypted_connect_options(&tmp_path, key))
        .await
        .context("failed to open newly encrypted database for verification")?;

    let verify_res: anyhow::Result<()> = async {
        let _: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master")
            .fetch_one(&verify_pool)
            .await
            .context("failed to query sqlite_master on encrypted database")?;

        let has_fts: Option<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'clipboard_items_fts'",
        )
        .fetch_optional(&verify_pool)
        .await
        .context("failed to check clipboard_items_fts")?;

        if has_fts.is_some() {
            sqlx::query("INSERT INTO clipboard_items_fts(clipboard_items_fts) VALUES('rebuild')")
                .execute(&verify_pool)
                .await
                .context("failed to rebuild FTS5 index on encrypted database")?;
        }

        if let Some(expected) = expected_items_count {
            let actual: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM clipboard_items")
                .fetch_one(&verify_pool)
                .await
                .context("failed to verify clipboard_items row count")?;
            if actual != expected {
                return Err(anyhow!(
                    "encrypted migration row count mismatch: expected {expected}, got {actual}"
                ));
            }
        }

        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&verify_pool)
            .await
            .context("failed to checkpoint newly encrypted database")?;

        Ok(())
    }
    .await;

    verify_pool.close().await;

    if let Err(err) = verify_res {
        let _ = remove_file_if_exists(&tmp_path);
        let _ = remove_sidecars(&tmp_path);
        return Err(err.into());
    }

    remove_sidecars(&tmp_path)?;

    // 原子替换原库，成功后再安全覆写并删除旧明文数据库及 sidecar
    let old_plaintext = db_path.with_extension("db.plaintext.old");
    remove_file_if_exists(&old_plaintext)?;

    fs::rename(db_path, &old_plaintext)
        .with_context(|| format!("failed to stage old plaintext db {db_path:?}"))?;

    if let Err(err) = fs::rename(&tmp_path, db_path) {
        let _ = fs::rename(&old_plaintext, db_path);
        return Err(anyhow!("failed to move encrypted db into place: {err}").into());
    }

    let _ = secure_delete_sidecars(db_path);
    let _ = secure_delete_file(&old_plaintext);

    Ok(())
}

/// 从运行中的 SQLCipher 加密连接池导出一个跨设备可移植的标准 SQLite 临时副本（供 `.ecopastebak` 备份打包使用）。
pub async fn export_decrypted_copy(pool: &SqlitePool, dest_path: &Path) -> Result<()> {
    remove_file_if_exists(dest_path)?;
    let mut conn = pool
        .acquire()
        .await
        .context("failed to acquire encrypted sqlite connection for backup export")?;

    let escaped_dest = path_to_sql_literal(dest_path)?;
    let attach_sql = format!("ATTACH DATABASE '{escaped_dest}' AS plaintext KEY ''");
    sqlx::query(AssertSqlSafe(attach_sql))
        .execute(&mut *conn)
        .await
        .context("failed to ATTACH plaintext backup export database")?;

    let export_res = sqlx::query("SELECT sqlcipher_export('plaintext')")
        .fetch_optional(&mut *conn)
        .await;

    let detach_res = sqlx::query("DETACH DATABASE plaintext")
        .execute(&mut *conn)
        .await;

    export_res.context("sqlcipher_export('plaintext') failed")?;
    detach_res.context("DETACH DATABASE plaintext failed")?;

    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_file(path).with_context(|| format!("failed to remove {path:?}"))?;
    }
    Ok(())
}

fn remove_sidecars(db_path: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        remove_file_if_exists(&sidecar)?;
    }
    Ok(())
}

fn secure_delete_sidecars(db_path: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if sidecar.exists() {
            secure_delete_file(&sidecar)?;
        }
    }
    Ok(())
}

fn secure_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len();
        if len > 0 {
            if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                let zeros = [0u8; 65536];
                let _ = file.seek(SeekFrom::Start(0));
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len() as u64) as usize;
                    if file.write_all(&zeros[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk as u64;
                }
                let _ = file.sync_all();
            }
        }
    }
    fs::remove_file(path).with_context(|| format!("failed to remove {path:?}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_sqlcipher_engine_is_active() {
        let dir = tempdir().expect("tempdir");
        let db = dir.path().join("cipher_check.db");
        let key = generate_hex_key();
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(encrypted_connect_options(&db, &key))
            .await
            .expect("open encrypted db");

        let version: Option<String> = sqlx::query_scalar("PRAGMA cipher_version")
            .fetch_optional(&pool)
            .await
            .expect("query cipher_version");
        pool.close().await;

        assert!(
            version.as_deref().is_some_and(|v| !v.trim().is_empty()),
            "expected bundled SQLCipher cipher_version, got {version:?}"
        );
    }

    #[tokio::test]
    async fn test_encrypted_db_is_ciphertext_and_rejects_wrong_key() {
        let dir = tempdir().expect("tempdir");
        let db = dir.path().join("clipboard.db");
        let key = generate_hex_key();
        let wrong_key = generate_hex_key();

        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(encrypted_connect_options(&db, &key))
            .await
            .expect("create encrypted db");

        sqlx::query("CREATE TABLE secrets (val TEXT NOT NULL)")
            .execute(&pool)
            .await
            .expect("create table");
        sqlx::query("INSERT INTO secrets (val) VALUES ('super-secret-clipboard-token-999')")
            .execute(&pool)
            .await
            .expect("insert secret");
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&pool)
            .await
            .expect("checkpoint");
        pool.close().await;

        assert!(
            !is_plaintext_sqlite(&db).expect("check header"),
            "encrypted db must not have plaintext SQLite header"
        );
        let raw_bytes = fs::read(&db).expect("read raw db bytes");
        assert!(
            !raw_bytes
                .windows(b"super-secret-clipboard-token-999".len())
                .any(|w| w == b"super-secret-clipboard-token-999"),
            "plaintext secret must not appear anywhere on disk"
        );

        // Wrong key must fail when reading schema/data
        let bad_open = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(encrypted_connect_options(&db, &wrong_key))
            .await;
        if let Ok(bad_pool) = bad_open {
            let res: std::result::Result<String, _> =
                sqlx::query_scalar("SELECT val FROM secrets LIMIT 1")
                    .fetch_one(&bad_pool)
                    .await;
            bad_pool.close().await;
            assert!(res.is_err(), "wrong key must not decrypt database");
        }

        // Right key succeeds
        let good_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(encrypted_connect_options(&db, &key))
            .await
            .expect("open with right key");
        let val: String = sqlx::query_scalar("SELECT val FROM secrets LIMIT 1")
            .fetch_one(&good_pool)
            .await
            .expect("read with right key");
        good_pool.close().await;
        assert_eq!(val, "super-secret-clipboard-token-999");
    }

    #[tokio::test]
    async fn test_migrate_plaintext_with_fts5_and_export_portable_backup() {
        let dir = tempdir().expect("tempdir");
        let db = dir.path().join("clipboard.db");

        // 1. Create a realistic plaintext EcoPaste database with full 0001_init.sql schema + FTS5
        let plain_opts = SqliteConnectOptions::new()
            .filename(&db)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let plain_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(plain_opts)
            .await
            .expect("create plaintext db");

        sqlx::migrate!("./migrations")
            .run(&plain_pool)
            .await
            .expect("run migrations on plaintext db");

        sqlx::query(
            "INSERT INTO clipboard_items (id, kind, content, content_hash, search_text, platform, created_at, updated_at)
             VALUES ('item-1', 'text', 'secret-alpha-123', 'hash1', 'secret-alpha-123', 'windows', '2026-12-06T00:00:00Z', '2026-12-06T00:00:00Z')",
        )
        .execute(&plain_pool)
        .await
        .expect("insert item");
        plain_pool.close().await;

        assert!(is_plaintext_sqlite(&db).expect("plaintext header"));

        // 2. Migrate to SQLCipher using DPAPI-protected key
        let key = load_or_create_key(&db).expect("load_or_create_key");
        migrate_plaintext_to_encrypted(&db, &key)
            .await
            .expect("migrate plaintext to encrypted");

        assert!(!is_plaintext_sqlite(&db).expect("no longer plaintext"));
        assert!(!db.with_extension("db.plaintext.old").exists());
        assert!(!db.with_extension("db.encrypting").exists());

        // 3. Open encrypted DB, verify migrations, content, AND FTS5 trigram search
        let enc_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(encrypted_connect_options(&db, &key))
            .await
            .expect("open encrypted db");

        sqlx::migrate!("./migrations")
            .run(&enc_pool)
            .await
            .expect("migrations should remain intact");

        let content: String =
            sqlx::query_scalar("SELECT content FROM clipboard_items WHERE id = 'item-1'")
                .fetch_one(&enc_pool)
                .await
                .expect("read migrated item");
        assert_eq!(content, "secret-alpha-123");

        let fts_hits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM clipboard_items_fts WHERE clipboard_items_fts MATCH '\"alpha\"'",
        )
        .fetch_one(&enc_pool)
        .await
        .expect("fts5 trigram match");
        assert_eq!(fts_hits, 1);

        // 4. Verify portable decrypted backup export
        let backup_copy = dir.path().join("backup_portable.db");
        export_decrypted_copy(&enc_pool, &backup_copy)
            .await
            .expect("export decrypted copy");
        enc_pool.close().await;

        assert!(is_plaintext_sqlite(&backup_copy).expect("backup copy is portable plaintext"));
        let backup_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(&backup_copy).read_only(true))
            .await
            .expect("open portable backup");
        let exported: String =
            sqlx::query_scalar("SELECT content FROM clipboard_items WHERE id = 'item-1'")
                .fetch_one(&backup_pool)
                .await
                .expect("read exported row");
        backup_pool.close().await;
        assert_eq!(exported, "secret-alpha-123");
    }

    #[test]
    fn test_key_persistence_and_missing_key_guard() {
        let dir = tempdir().expect("tempdir");
        let db = dir.path().join("clipboard.db");

        let key1 = load_or_create_key(&db).expect("create key");
        let key2 = load_or_create_key(&db).expect("reload key");
        assert_eq!(key1.as_str(), key2.as_str());

        #[cfg(target_os = "windows")]
        {
            let key_bytes = fs::read(key_path(&db)).expect("read key file");
            assert_ne!(
                key_bytes.as_slice(),
                key1.as_bytes(),
                "DPAPI key file on Windows must not contain plaintext hex key"
            );
        }

        // Simulate existing encrypted DB with missing key -> must fail loudly
        fs::write(&db, b"non-plaintext-ciphertext-bytes-1234567890").expect("write dummy enc db");
        fs::remove_file(key_path(&db)).expect("remove key");
        assert!(
            load_or_create_key(&db).is_err(),
            "missing key with encrypted db must return error"
        );
    }
}
