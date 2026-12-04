//! 本地落盘与安装注册表（文档 §2.8「可回滚」+ §4.2 第 3 步「落盘」）。
//!
//! ## 目录布局
//!
//! ```text
//! <cap_dir>/
//!   tools/<kind>/<name>/<version>/...      制品内容（按版本隔离，便于回滚）
//!   installer/registry.json                已装注册表（本地真源）
//!   installer/queue.json                   离线待装队列
//! ```
//!
//! 按版本隔离目录是回滚的前提：升级时旧版本目录**不删**，只把注册表的
//! `previous_version` 指过去；回滚就是「把指针挪回去」，无需重新下载。
//!
//! ## 原子写
//!
//! 所有 JSON 都走「写 `.tmp` → `rename`」：`rename` 在同分区上是原子的，
//! 因此断电/崩溃时**不会**留下截断的 `registry.json`（半份注册表比没有注册表更危险 ——
//! 它会解析失败，从而让「本地真源」彻底丢失）。临时文件带进程 id，避免多实例互踩。
//!
//! ## 为什么注册表是「全量快照」而不是增量日志
//!
//! 回执要求**全量**清单（用户已确认的原则：客户端本地是真源，服务端只是投影）。
//! 注册表本身就是全量快照，回执直接读它即可，不需要重放。这也让「解绑重配对后
//! 服务端投影重建」只需要一次上传。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::installer::manifest::{ArtifactKind, InstallError, InstallRequest, RiskLevel};

/// 注册表中的一条已装记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledRecord {
    /// 制品类型。
    pub kind: ArtifactKind,
    /// 制品名。
    pub name: String,
    /// 当前版本。
    pub version: String,
    /// 当前版本的 `content_hash`（幂等键的一半）。
    pub content_hash: String,
    /// 风险等级（回执与 UI 展示用）。
    pub risk: RiskLevel,
    /// 制品根目录（相对 `<cap_dir>`，存相对路径以便整目录搬迁后仍可用）。
    pub dir: String,
    /// 入口（相对制品根目录；空串表示无入口）。
    #[serde(default)]
    pub entrypoint: String,
    /// 上一版本（回滚目标）。首次安装为 `None`。
    #[serde(default)]
    pub previous_version: Option<String>,
    /// 上一版本的 `content_hash`（回滚时不需重算）。
    #[serde(default)]
    pub previous_content_hash: Option<String>,
    /// 安装时间（Unix 毫秒，0 表示未记录）。
    #[serde(default)]
    pub installed_at: i64,
    /// 服务端制品 id（回执关联用）。
    #[serde(default)]
    pub artifact_id: String,
}

impl InstalledRecord {
    /// 注册表键 `(kind, name)`。
    #[must_use]
    pub fn key(&self) -> (ArtifactKind, String) {
        (self.kind, self.name.clone())
    }

    /// 入口文件绝对路径（无入口时返回 `None`）。
    #[must_use]
    pub fn entrypoint_path(&self, cap_dir: &Path) -> Option<PathBuf> {
        if self.entrypoint.trim().is_empty() {
            return None;
        }
        Some(cap_dir.join(&self.dir).join(self.entrypoint.trim()))
    }
}

/// 注册表文件内容（带 schema 版本，便于将来迁移）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RegistryFile {
    #[serde(default)]
    schema: u32,
    #[serde(default)]
    records: Vec<InstalledRecord>,
}

/// 注册表当前 schema 版本。
const REGISTRY_SCHEMA: u32 = 1;

/// 本地安装注册表 + 制品落盘助手。
///
/// 这个类型只做**本地文件**的事：目录布局、原子写、名称校验。它不知道签名、
/// 不知道来源、不知道 Router —— 那些在 `installer/mod.rs` 编排。
#[derive(Debug, Clone)]
pub struct InstallerStore {
    /// 本地能力目录根。
    cap_dir: PathBuf,
    /// 已装记录（`(kind, name)` → 记录）。用 `BTreeMap` 保证序列化顺序稳定，
    /// 从而「内容不变 → 文件字节不变」，便于比对与排障。
    records: BTreeMap<(ArtifactKind, String), InstalledRecord>,
}

impl InstallerStore {
    /// 打开（或初始化）指定能力目录下的注册表。
    ///
    /// 注册表文件损坏时**不清空**而是返回错误：静默重置会让「已装清单」凭空消失，
    /// 进而向服务端回执一份空清单 —— 那是投影被打坏的起点。宁可启动失败让人看见。
    pub fn open(cap_dir: impl Into<PathBuf>) -> Result<Self, InstallError> {
        let cap_dir = cap_dir.into();
        let mut store = Self {
            cap_dir,
            records: BTreeMap::new(),
        };
        store.load()?;
        Ok(store)
    }

    /// 本地能力目录。
    #[must_use]
    pub fn cap_dir(&self) -> &Path {
        &self.cap_dir
    }

    fn installer_dir(&self) -> PathBuf {
        self.cap_dir.join("installer")
    }

    fn registry_path(&self) -> PathBuf {
        self.installer_dir().join("registry.json")
    }

    fn queue_path(&self) -> PathBuf {
        self.installer_dir().join("queue.json")
    }

    fn load(&mut self) -> Result<(), InstallError> {
        let path = self.registry_path();
        if !path.exists() {
            return Ok(());
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| InstallError::Io(format!("读取注册表 {} 失败：{e}", path.display())))?;
        if raw.trim().is_empty() {
            return Ok(());
        }
        let file: RegistryFile = serde_json::from_str(&raw).map_err(|e| {
            InstallError::Io(format!(
                "注册表 {} 解析失败（不会自动清空，请人工检查）：{e}",
                path.display()
            ))
        })?;
        for r in file.records {
            self.records.insert(r.key(), r);
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), InstallError> {
        let file = RegistryFile {
            schema: REGISTRY_SCHEMA,
            records: self.records.values().cloned().collect(),
        };
        let json = serde_json::to_string_pretty(&file)
            .map_err(|e| InstallError::Io(format!("序列化注册表失败：{e}")))?;
        write_atomic(&self.registry_path(), json.as_bytes())
    }

    /// 全部已装记录（按 `(kind, name)` 升序）。
    #[must_use]
    pub fn records(&self) -> Vec<InstalledRecord> {
        self.records.values().cloned().collect()
    }

    /// 查单条。
    #[must_use]
    pub fn get(&self, kind: ArtifactKind, name: &str) -> Option<&InstalledRecord> {
        self.records.get(&(kind, name.to_string()))
    }

    /// 制品根目录（相对 `<cap_dir>`），如 `tools/tool/read_file/1.0.0`。
    #[must_use]
    pub fn relative_dir(kind: ArtifactKind, name: &str, version: &str) -> String {
        format!(
            "tools/{}/{}/{}",
            kind.as_str(),
            name,
            sanitize_version(version)
        )
    }

    /// 制品的绝对落盘目录。
    #[must_use]
    pub fn artifact_dir(&self, kind: ArtifactKind, name: &str, version: &str) -> PathBuf {
        self.cap_dir.join(Self::relative_dir(kind, name, version))
    }

    /// 把制品字节落盘到 `<cap_dir>/tools/<kind>/<name>/<version>/`。
    ///
    /// 制品字节的**解释方式**由调用方决定（当前约定：单个文件写到
    /// `<entrypoint 文件名>`；无入口时写 `payload.bin`）。之所以不做 tar/zip 解包：
    /// 解包器本身就是一大块攻击面（zip slip），而当前服务端打包形态尚未定稿。
    /// 待 P1 制品格式定稿后在此扩展；届时 `content_hash` 的对象仍是**归档原始字节**。
    pub fn materialize(
        &self,
        request: &InstallRequest,
        bytes: &[u8],
    ) -> Result<PathBuf, InstallError> {
        let m = &request.manifest;
        let dir = self.artifact_dir(m.kind, &m.name, &m.version);
        std::fs::create_dir_all(&dir)
            .map_err(|e| InstallError::Io(format!("创建 {} 失败：{e}", dir.display())))?;

        let file_name = if m.entrypoint.trim().is_empty() {
            "payload.bin".to_string()
        } else {
            // entrypoint 已验证为安全相对路径；取其末段作为文件名（扁平布局）。
            m.entrypoint
                .trim()
                .replace('\\', "/")
                .rsplit('/')
                .next()
                .unwrap_or("payload.bin")
                .to_string()
        };

        let target = dir.join(&file_name);
        write_atomic(&target, bytes)?;
        Ok(target)
    }

    /// 写入/更新一条已装记录。
    ///
    /// **`previous_version` 的维护规则**（文档 §2.8 可回滚）：
    /// - 同 `(kind, name)` 且版本变化 → 把当前版本降级为 `previous_*`；
    /// - 同版本重装（hash 相同）→ 不动 `previous_*`（no-op 语义，幂等）；
    /// - 首次安装 → `previous_*` 保持 `None`。
    ///
    /// 返回是否发生了实际变化（`false` = 幂等 no-op）。
    pub fn upsert(&mut self, record: InstalledRecord) -> Result<bool, InstallError> {
        let key = record.key();
        // 先判断形态，再动 map（避免在借用 old 的同时可变借用 self.records）。
        enum Action {
            Noop,
            Fresh,
            Upgrade(InstalledRecord),
        }
        let action = match self.records.get(&key) {
            Some(old)
                if old.version == record.version && old.content_hash == record.content_hash =>
            {
                Action::Noop
            }
            Some(old) => {
                let mut upgraded = record.clone();
                upgraded.previous_version = Some(old.version.clone());
                upgraded.previous_content_hash = Some(old.content_hash.clone());
                Action::Upgrade(upgraded)
            }
            None => Action::Fresh,
        };
        match action {
            Action::Noop => Ok(false),
            Action::Fresh => {
                self.records.insert(key, record);
                self.flush()?;
                Ok(true)
            }
            Action::Upgrade(upgraded) => {
                self.records.insert(key, upgraded);
                self.flush()?;
                Ok(true)
            }
        }
    }

    /// 版本变化判定：`Some(true)` 表示「同键不同 hash，需要升级/降级」。
    #[must_use]
    pub fn needs_upgrade(&self, kind: ArtifactKind, name: &str, content_hash: &str) -> bool {
        match self.records.get(&(kind, name.to_string())) {
            Some(r) => r.content_hash != content_hash,
            None => true,
        }
    }

    /// 回滚到 `previous_version`。
    ///
    /// 只挪注册表指针，**不删**任何目录、**不触碰**工作区数据（§2.8 铁律）。
    pub fn rollback(
        &mut self,
        kind: ArtifactKind,
        name: &str,
    ) -> Result<InstalledRecord, InstallError> {
        let key = (kind, name.to_string());
        let current = self
            .records
            .get(&key)
            .ok_or_else(|| InstallError::Io(format!("未安装：{}", name)))?
            .clone();
        let prev_version = current
            .previous_version
            .clone()
            .ok_or_else(|| InstallError::Io(format!("{} 没有可回滚的历史版本", name)))?;
        let prev_hash = current.previous_content_hash.clone().unwrap_or_default();

        let mut rolled = current.clone();
        rolled.version = prev_version.clone();
        rolled.content_hash = prev_hash;
        rolled.dir = Self::relative_dir(kind, name, &prev_version);
        rolled.previous_version = None;
        rolled.previous_content_hash = None;
        self.records.insert(key, rolled.clone());
        self.flush()?;
        Ok(rolled)
    }

    /// 卸载：移除注册项并回收制品目录（**只回收制品**，不碰工作区）。
    ///
    /// 返回被移除的记录；未安装则返回 `Err`（调用方据此给出明确提示，
    /// 而不是假装成功 —— 静默成功会让服务端投影与本地真源分叉）。
    pub fn uninstall(
        &mut self,
        kind: ArtifactKind,
        name: &str,
    ) -> Result<InstalledRecord, InstallError> {
        let key = (kind, name.to_string());
        let record = self
            .records
            .remove(&key)
            .ok_or_else(|| InstallError::Io(format!("未安装：{}", name)))?;
        self.flush()?;

        // 回收该制品**所有版本**的目录（含 previous），但绝不动 cap_dir 之外的任何路径。
        let family = self.cap_dir.join("tools").join(kind.as_str()).join(name);
        if family.starts_with(&self.cap_dir) && family.exists() {
            if let Err(e) = std::fs::remove_dir_all(&family) {
                // 目录回收失败不回滚注册表操作（注册项已删，避免「幽灵已装」），
                // 但要留一条可读错误让上层记录。
                return Err(InstallError::Io(format!(
                    "已移除注册项，但回收目录 {} 失败：{e}",
                    family.display()
                )));
            }
        }
        Ok(record)
    }

    /// 读取离线队列（无文件则为空队列）。
    pub fn load_queue(&self) -> Result<Vec<InstallRequest>, InstallError> {
        let path = self.queue_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| InstallError::Io(format!("读取队列 {} 失败：{e}", path.display())))?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&raw).map_err(|e| InstallError::Io(format!("队列解析失败：{e}")))
    }

    /// 覆盖写入离线队列。
    pub fn save_queue(&self, queue: &[InstallRequest]) -> Result<(), InstallError> {
        let json = serde_json::to_string_pretty(queue)
            .map_err(|e| InstallError::Io(format!("序列化队列失败：{e}")))?;
        if queue.is_empty() {
            // 空队列直接删文件，避免留一个 `[]` 让人误以为「有队列但为空」
            let path = self.queue_path();
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| {
                    InstallError::Io(format!("清理空队列 {} 失败：{e}", path.display()))
                })?;
            }
            return Ok(());
        }
        write_atomic(&self.queue_path(), json.as_bytes())
    }
}

/// 版本号进目录名前的净化：只保留 ASCII 字母数字与 `.`/`-`/`_`，其余替换成 `_`。
///
/// 版本来自网络，直接拼进路径就是路径穿越。非法字符一律降级而不是报错，
/// 因为版本号本身已经由 `min_host_version`/幂等键的字符串比较把关。
fn sanitize_version(version: &str) -> String {
    let cleaned: String = version
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "0".to_string()
    } else {
        cleaned
    }
}

/// 原子写：先写带 pid 的临时文件，再 `rename` 覆盖。
///
/// 目录不存在时自动创建（`rename` 要求目标父目录存在）。
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), InstallError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| InstallError::Io(format!("创建目录 {} 失败：{e}", parent.display())))?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, bytes)
        .map_err(|e| InstallError::Io(format!("写临时文件 {} 失败：{e}", tmp.display())))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        InstallError::Io(format!("原子替换 {} 失败：{e}", path.display()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::manifest::ArtifactManifest;

    fn req(name: &str, version: &str, hash: &str) -> InstallRequest {
        InstallRequest::new(
            ArtifactManifest {
                id: format!("id-{name}"),
                kind: ArtifactKind::Tool,
                name: name.into(),
                version: version.into(),
                risk: RiskLevel::Readonly,
                install_mode: Default::default(),
                deps: vec![],
                entrypoint: format!("bin/{name}"),
                content_hash: hash.into(),
                signature: Some("ed25519:aa".into()),
                signature_key_id: None,
                min_host_version: None,
                origin: None,
                description: None,
            },
            Some(format!("{name}.bin")),
        )
    }

    fn record(name: &str, version: &str, hash: &str) -> InstalledRecord {
        InstalledRecord {
            kind: ArtifactKind::Tool,
            name: name.into(),
            version: version.into(),
            content_hash: hash.into(),
            risk: RiskLevel::Readonly,
            dir: InstallerStore::relative_dir(ArtifactKind::Tool, name, version),
            entrypoint: format!("bin/{name}"),
            previous_version: None,
            previous_content_hash: None,
            installed_at: 1,
            artifact_id: String::new(),
        }
    }

    #[test]
    fn registry_roundtrips_through_disk() {
        let dir = tempfile::tempdir().expect("tmp");
        {
            let mut store = InstallerStore::open(dir.path()).expect("open");
            assert!(store
                .upsert(record("read_file", "1.0.0", "sha256:aa"))
                .unwrap());
        }
        let store = InstallerStore::open(dir.path()).expect("reopen");
        let recs = store.records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].name, "read_file");
        assert_eq!(recs[0].version, "1.0.0");
    }

    #[test]
    fn upsert_same_version_and_hash_is_noop() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut store = InstallerStore::open(dir.path()).expect("open");
        assert!(store.upsert(record("a", "1.0.0", "sha256:aa")).unwrap());
        // 第二次同版本同 hash → 无变化
        assert!(!store.upsert(record("a", "1.0.0", "sha256:aa")).unwrap());
        assert!(store.records()[0].previous_version.is_none());
    }

    #[test]
    fn version_bump_records_previous_version() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut store = InstallerStore::open(dir.path()).expect("open");
        store.upsert(record("a", "1.0.0", "sha256:aa")).unwrap();
        assert!(store.upsert(record("a", "2.0.0", "sha256:bb")).unwrap());
        let rec = store.get(ArtifactKind::Tool, "a").expect("rec").clone();
        assert_eq!(rec.version, "2.0.0");
        assert_eq!(rec.previous_version.as_deref(), Some("1.0.0"));
        assert_eq!(rec.previous_content_hash.as_deref(), Some("sha256:aa"));
    }

    #[test]
    fn rollback_moves_pointer_without_touching_files() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut store = InstallerStore::open(dir.path()).expect("open");
        store.upsert(record("a", "1.0.0", "sha256:aa")).unwrap();
        store.upsert(record("a", "2.0.0", "sha256:bb")).unwrap();
        let rolled = store.rollback(ArtifactKind::Tool, "a").expect("rollback");
        assert_eq!(rolled.version, "1.0.0");
        assert_eq!(rolled.content_hash, "sha256:aa");
        assert!(
            store.rollback(ArtifactKind::Tool, "a").is_err(),
            "无可回滚版本时应报错"
        );
    }

    #[test]
    fn uninstall_removes_record_and_artifact_dirs_only() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut store = InstallerStore::open(dir.path()).expect("open");
        let request = req("a", "1.0.0", "sha256:aa");
        store.materialize(&request, b"bytes").expect("materialize");
        store.upsert(record("a", "1.0.0", "sha256:aa")).unwrap();

        // 工作区数据（模拟）必须原样保留
        let ws = dir.path().join("workspace-data");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("note.txt"), b"keep me").unwrap();

        store.uninstall(ArtifactKind::Tool, "a").expect("uninstall");
        assert!(store.records().is_empty());
        assert!(!dir.path().join("tools/tool/a").exists());
        assert!(ws.join("note.txt").exists(), "不得破坏工作区数据");
        assert!(
            store.uninstall(ArtifactKind::Tool, "a").is_err(),
            "重复卸载应报错"
        );
    }

    #[test]
    fn materialize_writes_under_version_dir() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = InstallerStore::open(dir.path()).expect("open");
        let path = store
            .materialize(&req("a", "1.2.3", "sha256:aa"), b"content")
            .expect("materialize");
        assert!(path.starts_with(dir.path().join("tools/tool/a/1.2.3")));
        assert_eq!(std::fs::read(&path).unwrap(), b"content");
    }

    #[test]
    fn version_containing_traversal_is_sanitized() {
        assert_eq!(sanitize_version("1.0.0"), "1.0.0");
        assert_eq!(sanitize_version("../evil"), ".._evil");
        assert!(!sanitize_version("../../x").contains('/'));
        assert_eq!(sanitize_version("   "), "0");
        let d = InstallerStore::relative_dir(ArtifactKind::Tool, "a", "..");
        assert!(!d.contains("//"));
        assert!(d.starts_with("tools/tool/a/"));
    }

    #[test]
    fn queue_saves_and_clears() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = InstallerStore::open(dir.path()).expect("open");
        assert!(store.load_queue().expect("empty").is_empty());
        store
            .save_queue(&[req("a", "1.0.0", "sha256:aa")])
            .expect("save");
        assert_eq!(store.load_queue().expect("load").len(), 1);
        assert!(dir.path().join("installer/queue.json").exists());
        store.save_queue(&[]).expect("clear");
        assert!(store.load_queue().expect("load").is_empty());
        assert!(!dir.path().join("installer/queue.json").exists());
    }

    #[test]
    fn corrupted_registry_fails_loudly_instead_of_resetting() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::create_dir_all(dir.path().join("installer")).unwrap();
        std::fs::write(dir.path().join("installer/registry.json"), b"{not json").unwrap();
        let err = InstallerStore::open(dir.path()).expect_err("必须报错");
        assert!(matches!(err, InstallError::Io(_)), "{err:?}");
        // 且绝不覆盖原文件（用户还能自己修）
        assert_eq!(
            std::fs::read(dir.path().join("installer/registry.json")).unwrap(),
            b"{not json"
        );
    }
}
