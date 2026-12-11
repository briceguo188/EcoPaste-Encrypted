# EcoPaste v1.1.0 Encrypted Edition (SQLCipher + Windows DPAPI)

基于官方开源 `EcoPasteHub/EcoPaste` (`v1.1.0`) 改造的本地全库加密自编译版本。

## 安全改造清单

1. **SQLCipher 整库 AES-256 加密**（`src-tauri/Cargo.toml`, `src-tauri/src/db/crypto.rs`, `src-tauri/src/db/init.rs`）
   - 启用 `libsqlite3-sys` 的 `bundled-sqlcipher-vendored-openssl` 特性；
   - 启动时强制校验 `PRAGMA cipher_version`，若未激活加密引擎则拒绝运行；
   - 整个 `clipboard.db`（及 WAL 日志）在磁盘上全密文存储，不再包含 `SQLite format 3` 明文头或任何可读文本。
2. **Windows DPAPI 自动解锁**（`src-tauri/src/db/crypto.rs`）
   - 首次启动用 OS 密码学随机数（`OsRng`）生成 256-bit 密钥；
   - 通过当前 Windows 用户的 DPAPI（`CryptProtectData` + 独立应用熵值）加密后存放在 `db/clipboard.key`；
   - 仅当前 Windows 账户可无感自动解开，开机自启无需弹窗输密码；
   - 若存在已加密 `clipboard.db` 但缺少 `clipboard.key`，会明确报错退出，避免覆盖丢失历史。
3. **旧明文数据库无损自动迁移**（`src-tauri/src/db/crypto.rs`, `src-tauri/src/db/init.rs`）
   - 首次运行检测到旧版明文 `clipboard.db` 时，自动通过 `sqlcipher_export` 迁移至加密库、重建 `FTS5 trigram` 全文索引、逐条校验记录数完全一致后原子替换，并覆写清零删除旧明文文件及 `-wal`/`-shm`。
4. **备份导出跨机可移植**（`src-tauri/src/backup/mod.rs`）
   - 导出 `.ecopastebak` 时通过临时文件导出标准可移植副本（建议导出时开启备份包密码）；恢复导入时由 `db::init` 自动使用本机 DPAPI 密钥重新加密落盘。
5. **彻底禁用官方在线自动更新**（`src-tauri/tauri.conf.json`, `src-tauri/src/update.rs`）
   - 移除 `releases.ecopaste.cn` 更新检查与后台定时器，零外联，避免误升级回官版明文 `.exe`。

## 备份大小限制

`.ecopastebak` 继续使用 v1 格式。明文备份需小于 4 GiB，加密备份上限为 512 MiB。每份备份最多包含 50,000 个 ZIP 条目，目录记录上限为 32 MiB。解包后总大小上限为 8 GiB，单文件上限为 2 GiB，清单和设置文件各自上限为 16 MiB。导入会在应用备份数据前完成这些检查。

## GitHub Actions 云端编译（Windows x64）

1. 在 GitHub 创建一个**私有仓库**（例如 `EcoPaste-Encrypted`）；
2. 将本目录推送到 `main` 分支：
   ```powershell
   git remote set-url origin https://github.com/<你的用户名>/EcoPaste-Encrypted.git
   git push -u origin main
   ```
3. 打开仓库的 **Actions → Build Encrypted Windows EcoPaste**，等待运行完成（约 8–12 分钟，会自动执行 4 项 SQLCipher + DPAPI + FTS5 迁移单元测试，全部通过后才打包）；
4. 在本次运行的 **Artifacts** 中下载 `EcoPaste-1.1.0-Encrypted-Windows-x64`，内含：
   - `EcoPaste_1.1.0_x64-setup.exe`（安装包）
   - `EcoPaste.exe`（独立可执行文件）
   - `SHA256SUMS.txt`（校验和）

## 安装与验证

1. 先完全退出当前正在运行的旧版 EcoPaste，建议先手动复制备份一份 `%LOCALAPPDATA%\com.ayangweb.eco-paste\prod\db\clipboard.db`（验证无误后再安全删除备份）；
2. 运行下载好的 `EcoPaste_1.1.0_x64-setup.exe` 覆盖安装（或替换 `C:\Program Files\EcoPaste\EcoPaste.exe`）；
3. 启动 EcoPaste，确认原有剪贴板历史和搜索全部正常；
4. 验证磁盘已全库加密（在 PowerShell 运行，前 16 字节不再是 `SQLite format 3`，且同目录下出现 `clipboard.key`）：
   ```powershell
   [System.IO.File]::ReadAllBytes("$env:LOCALAPPDATA\com.ayangweb.eco-paste\prod\db\clipboard.db")[0..15]
   Get-ChildItem "$env:LOCALAPPDATA\com.ayangweb.eco-paste\prod\db"
   Get-Content "$env:LOCALAPPDATA\com.ayangweb.eco-paste\logs\EcoPaste.log" -Tail 15
   ```
   日志中应出现 `SQLCipher active (version ...)`。
