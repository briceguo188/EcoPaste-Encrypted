//! EcoPaste v1 备份容器与受限 ZIP 解包。

use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tempfile::{NamedTempFile, TempDir};
use zeroize::Zeroizing;
use zip::read::{ArchiveOffset, Config, ZipFile};
use zip::ZipArchive;

use super::{
    BackupContainerMode, BackupExportMode, CONFIG_ARCHIVE_DIR, DB_ARCHIVE_DIR, DB_FILENAME,
    FORMAT_VERSION, MANIFEST_FILENAME, RESOURCES_ARCHIVE_DIR, SETTINGS_FILENAME,
};

const MAGIC: &[u8; 12] = b"ECOPASTEBAK1";
const ZIP_MAGIC: &[u8; 2] = b"PK";
const MAX_HEADER_BYTES: usize = 64 * 1024;
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_TIME_COST: u32 = 3;
const ARGON2_PARALLELISM: u32 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const MAX_ENCRYPTED_BYTES: u64 = 512 * MIB;
const MAX_ZIP_BYTES: u64 = 4 * GIB - 1;
const MAX_ENTRY_COUNT: usize = 50_000;
const MAX_DIRECTORY_BYTES: u64 = 32 * MIB;
const MAX_FILE_BYTES: u64 = 2 * GIB;
const MAX_JSON_BYTES: u64 = 16 * MIB;
const MAX_EXTRACTED_BYTES: u64 = 8 * GIB;
const MAX_PATH_BYTES: usize = 1024;
const MAX_PATH_COMPONENTS: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContainerHeader {
    format_version: u16,
    mode: BackupContainerMode,
    kdf: KdfHeader,
    cipher: CipherHeader,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KdfHeader {
    algorithm: String,
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
    salt: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherHeader {
    algorithm: String,
    nonce: Vec<u8>,
}

pub(super) fn inspect_backup(path: &Path) -> Result<BackupContainerMode> {
    let mut reader = open_backup(path)?;
    inspect_backup_reader(&mut reader)
}

fn inspect_backup_reader(reader: &mut impl Read) -> Result<BackupContainerMode> {
    Ok(match read_header(reader)? {
        Some(_) => BackupContainerMode::Encrypted,
        None => BackupContainerMode::Plain,
    })
}

pub(super) fn extract_backup(path: &Path, password: Option<&str>) -> Result<TempDir> {
    let mut reader = open_backup(path)?;
    let len = reader
        .get_ref()
        .metadata()
        .context("无法读取备份大小")?
        .len();
    ensure!(len <= MAX_ZIP_BYTES, "备份文件必须小于 4 GiB");
    let Some(header) = read_header(&mut reader)? else {
        ensure!(password.is_none_or(str::is_empty), "明文备份不应包含密码");
        return extract_payload_zip(reader);
    };

    ensure!(len <= MAX_ENCRYPTED_BYTES, "加密备份文件不能超过 512 MiB");
    let password = password
        .filter(|value| !value.is_empty())
        .context("请输入备份密码")?;
    let offset = reader.stream_position().context("无法读取备份位置")?;
    let body_len = len.checked_sub(offset).context("加密备份文件已损坏")?;
    ensure!(body_len >= TAG_LEN as u64, "加密备份文件已损坏");

    let mut payload = read_payload_bytes(reader, body_len)?;
    let cipher = backup_cipher(password, &header.kdf)?;
    let nonce = XNonce::from_slice(&header.cipher.nonce);
    cipher
        .decrypt_in_place(nonce, b"", &mut *payload)
        .map_err(|_| anyhow!("备份密码不正确或文件已损坏"))?;

    extract_payload_zip(Cursor::new(payload.as_slice()))
}

fn open_backup(path: &Path) -> Result<BufReader<File>> {
    let metadata = fs::metadata(path).context("无法读取备份文件")?;
    ensure!(metadata.is_file(), "请选择普通备份文件");
    let file = File::open(path).context("无法打开备份文件")?;
    Ok(BufReader::new(file))
}

fn read_header(reader: &mut impl Read) -> Result<Option<ContainerHeader>> {
    let mut magic = [0u8; MAGIC.len()];
    reader
        .read_exact(&mut magic[..ZIP_MAGIC.len()])
        .context("不是有效的 EcoPaste 备份文件")?;
    if &magic[..ZIP_MAGIC.len()] == ZIP_MAGIC {
        return Ok(None);
    }
    reader
        .read_exact(&mut magic[ZIP_MAGIC.len()..])
        .context("不是有效的 EcoPaste 备份文件")?;
    ensure!(&magic == MAGIC, "不是有效的 EcoPaste 备份文件");

    let mut len = [0u8; 4];
    reader.read_exact(&mut len).context("备份文件头无效")?;
    let header_len = u32::from_le_bytes(len) as usize;
    ensure!(
        (1..=MAX_HEADER_BYTES).contains(&header_len),
        "备份文件头无效"
    );

    let mut bytes = vec![0; header_len];
    reader.read_exact(&mut bytes).context("备份文件头无效")?;
    let header: ContainerHeader = serde_json::from_slice(&bytes).context("备份文件头无效")?;
    ensure!(
        header.format_version == FORMAT_VERSION,
        "暂不支持该备份格式版本"
    );
    ensure!(
        header.mode == BackupContainerMode::Encrypted
            && header.kdf.salt.len() == SALT_LEN
            && header.cipher.nonce.len() == NONCE_LEN,
        "加密备份文件头无效"
    );
    ensure!(
        header.kdf.algorithm == "argon2id" && header.cipher.algorithm == "xchacha20poly1305",
        "暂不支持该备份加密格式"
    );
    // 已发布的 v1 导出均使用这些参数。读入的参数须在分配密钥计算内存前检查。
    ensure!(
        header.kdf.memory_kib <= ARGON2_MEMORY_KIB
            && header.kdf.time_cost <= ARGON2_TIME_COST
            && header.kdf.parallelism <= ARGON2_PARALLELISM,
        "备份密码计算参数超出限制"
    );
    Ok(Some(header))
}

fn backup_cipher(password: &str, kdf: &KdfHeader) -> Result<XChaCha20Poly1305> {
    let params = Params::new(
        kdf.memory_kib,
        kdf.time_cost,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .context("备份密码计算参数无效")?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), &kdf.salt, key.as_mut())
        .context("无法计算备份密钥")?;
    XChaCha20Poly1305::new_from_slice(key.as_ref()).context("无法初始化备份加密算法")
}

fn read_payload_bytes(reader: impl Read, expected_bytes: u64) -> Result<Zeroizing<Vec<u8>>> {
    let mut payload = Zeroizing::new(Vec::new());
    let limit = expected_bytes + 1;
    payload
        .try_reserve_exact(usize::try_from(limit)?)
        .context("内存不足，无法读取备份")?;
    reader
        .take(limit)
        .read_to_end(&mut payload)
        .context("无法读取备份内容")?;
    ensure!(
        payload.len() as u64 == expected_bytes,
        "备份大小在读取期间发生变化"
    );
    Ok(payload)
}

pub(super) fn write_container(
    target: &Path,
    payload_path: &Path,
    mode: BackupExportMode,
    password: Option<&str>,
) -> Result<u64> {
    let reader = open_backup(payload_path)?;
    let len = reader.get_ref().metadata()?.len();
    if mode == BackupExportMode::Encrypted {
        ensure!(len < MAX_ENCRYPTED_BYTES, "加密备份文件不能超过 512 MiB");
    }
    let mut archive = open_payload_zip(reader)?;
    let mut remaining = MAX_EXTRACTED_BYTES;
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .context("无法检查导出的备份条目")?;
        validate_entry(&entry, &mut remaining)?;
    }
    let mut reader = archive.into_inner();
    reader.rewind()?;

    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).context("无法创建备份目录")?;
    let mut temp = NamedTempFile::new_in(parent).context("无法创建备份临时文件")?;
    match mode {
        BackupExportMode::Plain => {
            io::copy(&mut reader, &mut temp).context("无法保存备份内容")?;
        }
        BackupExportMode::Encrypted => {
            let password = password.context("请输入备份密码")?;
            let mut payload = read_payload_bytes(reader, len)?;
            let header = encrypt_payload(&mut payload, password)?;
            write_header(&mut temp, &header)?;
            ensure!(
                temp.as_file().metadata()?.len() + payload.len() as u64 <= MAX_ENCRYPTED_BYTES,
                "加密备份文件不能超过 512 MiB"
            );
            temp.write_all(&payload).context("无法保存加密备份内容")?;
        }
    }

    temp.flush().context("无法保存备份文件")?;
    temp.as_file().sync_all().context("无法同步备份文件")?;
    let size = temp.as_file().metadata()?.len();
    temp.persist(target).context("无法写入备份文件")?;
    Ok(size)
}

fn encrypt_payload(payload: &mut Vec<u8>, password: &str) -> Result<ContainerHeader> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let header = ContainerHeader {
        format_version: FORMAT_VERSION,
        mode: BackupContainerMode::Encrypted,
        kdf: KdfHeader {
            algorithm: "argon2id".to_owned(),
            memory_kib: ARGON2_MEMORY_KIB,
            time_cost: ARGON2_TIME_COST,
            parallelism: ARGON2_PARALLELISM,
            salt: salt.to_vec(),
        },
        cipher: CipherHeader {
            algorithm: "xchacha20poly1305".to_owned(),
            nonce: nonce.to_vec(),
        },
    };
    payload
        .try_reserve_exact(TAG_LEN)
        .context("内存不足，无法加密备份")?;
    backup_cipher(password, &header.kdf)?
        .encrypt_in_place(&XNonce::from(nonce), b"", payload)
        .map_err(|_| anyhow!("无法加密备份内容"))?;
    Ok(header)
}

fn write_header(writer: &mut impl Write, header: &ContainerHeader) -> Result<()> {
    let bytes = serde_json::to_vec(header).context("无法写入备份文件头")?;
    writer.write_all(MAGIC)?;
    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
    writer.write_all(&bytes)?;
    Ok(())
}

fn open_payload_zip<R: Read + Seek>(mut reader: R) -> Result<ZipArchive<R>> {
    let entry_count = check_zip_directory(&mut reader)?;
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let archive = ZipArchive::with_config(config, reader).context("无法读取备份 ZIP 目录")?;
    ensure!(
        archive.len() == entry_count && !archive.has_duplicate_names(),
        "备份 ZIP 条目不完整或包含重名条目"
    );
    Ok(archive)
}

fn check_zip_directory(reader: &mut (impl Read + Seek)) -> Result<usize> {
    const END_BYTES: u64 = 22;
    const MIN_ENTRY_BYTES: u64 = 46;
    let size = reader.seek(SeekFrom::End(0)).context("无法读取备份大小")?;
    ensure!(size <= MAX_ZIP_BYTES, "备份文件必须小于 4 GiB");
    let end_offset = size.checked_sub(END_BYTES).context("备份 ZIP 目录无效")?;
    reader.seek(SeekFrom::Start(end_offset))?;
    let mut end = [0u8; END_BYTES as usize];
    reader.read_exact(&mut end).context("备份 ZIP 目录无效")?;

    // V1 导出的 ZIP 没有尾注。先检查固定长度的目录尾记录，再让 ZIP 库分配目录条目。
    ensure!(
        &end[..4] == b"PK\x05\x06" && end[4..8] == [0; 4] && end[20..22] == [0; 2],
        "备份 ZIP 目录无效"
    );
    let count = usize::from(u16::from_le_bytes([end[10], end[11]]));
    ensure!(
        (1..=MAX_ENTRY_COUNT).contains(&count),
        "备份 ZIP 条目数必须在 1 至 50,000 之间"
    );
    ensure!(end[8..10] == end[10..12], "备份 ZIP 目录无效");
    let size = u64::from(u32::from_le_bytes([end[12], end[13], end[14], end[15]]));
    let offset = u64::from(u32::from_le_bytes([end[16], end[17], end[18], end[19]]));
    ensure!(
        (count as u64 * MIN_ENTRY_BYTES..=MAX_DIRECTORY_BYTES).contains(&size)
            && offset + size == end_offset,
        "备份 ZIP 目录无效或超过 32 MiB"
    );
    reader.seek(SeekFrom::Start(offset))?;
    let mut signature = [0u8; 4];
    reader.read_exact(&mut signature)?;
    ensure!(&signature == b"PK\x01\x02", "备份 ZIP 目录无效");
    Ok(count)
}

fn extract_payload_zip(reader: impl Read + Seek) -> Result<TempDir> {
    let mut archive = open_payload_zip(reader)?;
    archive
        .validate_header_consistency()
        .context("备份 ZIP 条目记录不一致")?;
    let temp = tempfile::tempdir().context("无法创建备份导入目录")?;
    let mut remaining = MAX_EXTRACTED_BYTES;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).context("无法读取备份 ZIP 条目")?;
        let path = temp.path().join(validate_entry(&entry, &mut remaining)?);
        if entry.is_dir() {
            fs::create_dir_all(&path).context("无法创建备份子目录")?;
            continue;
        }

        fs::create_dir_all(path.parent().context("备份 ZIP 路径无效")?)
            .context("无法创建备份子目录")?;
        let mut target = File::create_new(&path).context("备份包含重复路径或无法创建临时文件")?;
        let size = entry.size();
        let copied =
            io::copy(&mut entry.by_ref().take(size), &mut target).context("无法解压备份文件")?;
        ensure!(copied == size, "备份内容大小与记录不符");
        // 读取末尾以验证 CRC，并探测超出声明长度的数据。多出的字节不会写入磁盘。
        let mut extra = [0];
        ensure!(
            entry.read(&mut extra).context("无法验证压缩文件")? == 0,
            "备份内容大小与记录不符"
        );
    }
    Ok(temp)
}

fn validate_entry<R: Read>(entry: &ZipFile<'_, R>, remaining: &mut u64) -> Result<PathBuf> {
    let directory = entry.is_dir();
    let is_ordinary_file_type = entry.unix_mode().is_none_or(|mode| {
        let file_type = mode & 0o170000;
        file_type == 0 || file_type == if directory { 0o040000 } else { 0o100000 }
    });
    ensure!(
        !entry.is_symlink() && !entry.encrypted() && is_ordinary_file_type,
        "备份 ZIP 只支持普通文件和目录"
    );
    let name = entry.name().context("备份 ZIP 路径无效")?;
    let path = validate_entry_path(&name, directory)?;
    let limit = if directory {
        0
    } else if path == Path::new(MANIFEST_FILENAME) || path.starts_with(CONFIG_ARCHIVE_DIR) {
        MAX_JSON_BYTES
    } else {
        MAX_FILE_BYTES
    };
    ensure!(entry.size() <= limit, "备份单个条目超过大小限制");
    *remaining = remaining
        .checked_sub(entry.size())
        .context("备份解压后不能超过 8 GiB")?;
    Ok(path.to_path_buf())
}

fn validate_entry_path(name: &str, directory: bool) -> Result<&Path> {
    let name = if directory {
        name.strip_suffix('/').unwrap_or(name)
    } else {
        name
    };
    ensure!(
        name.len() <= MAX_PATH_BYTES
            && name.split('/').count() <= MAX_PATH_COMPONENTS
            && name.split('/').all(is_portable_component),
        "备份 ZIP 路径无效"
    );

    match name.split_once('/') {
        None if !directory && name == MANIFEST_FILENAME => {}
        None if directory
            && matches!(
                name,
                DB_ARCHIVE_DIR | CONFIG_ARCHIVE_DIR | RESOURCES_ARCHIVE_DIR
            ) => {}
        Some((DB_ARCHIVE_DIR, DB_FILENAME)) | Some((CONFIG_ARCHIVE_DIR, SETTINGS_FILENAME))
            if !directory => {}
        Some((RESOURCES_ARCHIVE_DIR, _)) => {}
        _ => bail!("备份 ZIP 含有不支持的条目"),
    }
    Ok(Path::new(name))
}

fn is_portable_component(component: &str) -> bool {
    if component.is_empty()
        || component.ends_with(['.', ' '])
        || component
            .chars()
            .any(|ch| ch.is_control() || "\\:<>\"|?*".contains(ch))
    {
        return false;
    }
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end()
        .to_ascii_uppercase();
    let device_number = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !device_number.is_some_and(|number| {
        matches!(
            number,
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    const PASSWORD: &str = "password-123";

    fn sample_zip() -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.add_directory("resources/", options).unwrap();
        for (name, content) in [
            ("manifest.json", b"{}".as_slice()),
            ("config/settings.json", b"{}"),
            ("db/clipboard.db", b"sample database"),
            ("resources/example.txt", b"sample resource"),
        ] {
            zip.start_file(name, options).unwrap();
            zip.write_all(content).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn imports_plain_and_encrypted_backups() {
        let dir = tempfile::tempdir().unwrap();
        let payload_path = dir.path().join("payload.zip");
        let source_bytes = sample_zip();
        fs::write(&payload_path, &source_bytes).unwrap();

        for (mode, container_mode, password) in [
            (BackupExportMode::Plain, BackupContainerMode::Plain, None),
            (
                BackupExportMode::Encrypted,
                BackupContainerMode::Encrypted,
                Some(PASSWORD),
            ),
        ] {
            let path = dir.path().join("demo.ecopastebak");
            let bytes = write_container(&path, &payload_path, mode, password).unwrap();
            assert_eq!(bytes, fs::metadata(&path).unwrap().len());
            assert_eq!(inspect_backup(&path).unwrap(), container_mode);
            if mode == BackupExportMode::Plain {
                assert_eq!(fs::read(&path).unwrap(), source_bytes);
            }
            let temp = extract_backup(&path, password).unwrap();
            assert_eq!(
                fs::read(temp.path().join("db/clipboard.db")).unwrap(),
                b"sample database"
            );
            assert_eq!(
                fs::read(temp.path().join("resources/example.txt")).unwrap(),
                b"sample resource"
            );
        }
        let path = dir.path().join("demo.ecopastebak");
        assert!(extract_backup(&path, Some("wrong password")).is_err());
        assert!(extract_backup(&path, None).is_err());
    }

    #[test]
    fn checks_shared_extraction_budget() {
        let mut archive = open_payload_zip(Cursor::new(sample_zip())).unwrap();
        let entry = archive.by_name("resources/example.txt").unwrap();
        let mut remaining = entry.size();
        assert!(validate_entry(&entry, &mut remaining).is_ok());
        assert_eq!(remaining, 0);
        assert!(validate_entry(&entry, &mut remaining).is_err());
    }

    #[test]
    fn rejects_oversized_kdf_parameters_during_header_read() {
        let header = ContainerHeader {
            format_version: FORMAT_VERSION,
            mode: BackupContainerMode::Encrypted,
            kdf: KdfHeader {
                algorithm: "argon2id".into(),
                memory_kib: ARGON2_MEMORY_KIB + 1,
                time_cost: ARGON2_TIME_COST,
                parallelism: ARGON2_PARALLELISM,
                salt: vec![0; SALT_LEN],
            },
            cipher: CipherHeader {
                algorithm: "xchacha20poly1305".into(),
                nonce: vec![0; NONCE_LEN],
            },
        };
        let mut bytes = Vec::new();
        write_header(&mut bytes, &header).unwrap();
        let err = read_header(&mut bytes.as_slice()).unwrap_err();
        assert_eq!(err.to_string(), "备份密码计算参数超出限制");
    }

    #[test]
    fn rejects_changed_payload_length() {
        assert_eq!(
            read_payload_bytes(&b"sample"[..], 6).unwrap().as_slice(),
            b"sample"
        );
        assert!(read_payload_bytes(&b"sample"[..], 5).is_err());
        assert!(read_payload_bytes(&b"sample"[..], 7).is_err());
    }

    #[test]
    fn accepts_only_backup_entry_paths() {
        assert!(validate_entry_path("config/settings.json", false).is_ok());
        assert!(validate_entry_path("resources/clipboard-images/origin/demo.png", false).is_ok());
        assert!(validate_entry_path("resources/", true).is_ok());
        assert!(validate_entry_path("manifest.json/", true).is_err());
        assert!(validate_entry_path("unrelated.txt", false).is_err());
        assert!(validate_entry_path("resources/sample. ", false).is_err());
    }
}
