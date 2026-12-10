//! 写入快照（**回滚基线**，一期只落盘 + 可恢复，不暴露回滚工具入口）。
//!
//! ## 为什么需要它
//!
//! 端侧写入是**真实磁盘副作用**：模型误判原文、用户看错 diff、进程在写入中途
//! 崩溃，任何一种都会让用户文件永久变形。快照给出「回到写入前」的能力，
//! 让「让 Agent 改我的文件」这件事从不可逆变成可逆。
//!
//! ## 目录布局
//!
//! ```text
//! <state_dir>/snapshots/write/<utc_timestamp>-<seq>/
//!     ├── meta.json      # 工具名/原始绝对路径/大小/sha256/时间戳/是否原文件存在
//!     └── content.bin    # 原文件字节（原文件不存在时无此文件）
//! ```
//!
//! ## 三条硬约束
//!
//! 1. **快照目录绝不在工作区白名单根内**：否则 Agent 自己的 `glob`/`grep`
//!    会把快照当成项目文件扫出来，既污染结果又可能被它读到旧内容。
//! 2. **保留策略有上限**：单条过大或条数过多时按 FIFO 淘汰并记审计，
//!    不能让它无限膨胀成第二份工作区。
//! 3. **一期不暴露回滚入口**：`restore` 只在写入失败时内部调用。
//!    工具入口（`fs.rollback`）留待二期，但目录与 meta 结构现在就固定下来，
//!    二期加工具时无需迁移格式。

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod sha256;

use crate::snapshot::sha256::sha256_hex;

#[cfg(test)]
use std::sync::Arc;

/// 单条快照的大小上限（字节）。超过即**不备份**并显式记入 meta：
/// 「文件太大所以没备份」必须让调用方看得见，绝不能静默当成功。
pub const SNAPSHOT_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// 默认保留条数上限（超出按最旧淘汰）。
pub const SNAPSHOT_KEEP: usize = 100;

/// 默认保留天数上限（2026-12 D3 决策：7 天）。
///
/// 条数上限单独不够：100 条 × 单条最大 16MB 理论可达 1.6GB，且「一百次很快的
/// 小写入」会把一年前的快照一直留在盘上。TTL 保证**时间维度**的上界。
pub const SNAPSHOT_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// 快照目录总占用上限（2026-12 D3 决策：500MB）。
///
/// 条数与 TTL 都是「按个数/按时间」的间接约束，两者都不直接对应磁盘占用：
/// 100 条可能只有几 KB，也可能接近 1.6GB。总量上限才是**直接**给用户机器兜底的
/// 那一道闸，也是唯一能让「占用空间」这个 UI 数字有意义的那条约束。
pub const SNAPSHOT_MAX_TOTAL_BYTES: u64 = 500 * 1024 * 1024;

/// 一条快照的元信息（`meta.json`）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SnapshotMeta {
    /// 快照 ID（等于目录名）。
    pub id: String,
    /// 产生本次快照的工具名（`write_file` / `edit_file`）。
    pub tool: String,
    /// 被写入文件的**原始绝对路径**（回滚时按它写回）。
    pub path: String,
    /// 原文件在写入前是否存在。false = 本次是新建，回滚语义为「删除该文件」。
    pub existed: bool,
    /// 原文件字节数（existed=false 时为 0）。
    pub size: u64,
    /// 原文件 sha256（existed=false 时为空串）。
    pub sha256: String,
    /// 备份是否被跳过（文件超过 [`SNAPSHOT_MAX_BYTES`]）。
    pub skipped: bool,
    /// 跳过原因（`skipped=false` 时为空串）。
    pub skip_reason: String,
    /// 创建时间（UNIX 秒）。
    pub created_at: u64,
}

/// 快照仓库。进程内共享一份（`Arc`），目录不存在时按需创建。
///
/// `state_dir` 由宿主经配置下发，**必须在工作区白名单根之外**
/// （构造时不做校验：宿主才知道自己的根配置；运转注释里写明这条要求，
/// 并由装配处的单测钉死二者不重叠）。
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    root: PathBuf,
    keep: usize,
    /// 保留天数（秒）。0 表示不按时间淘汰。
    ttl_secs: u64,
    /// 目录总占用上限（字节）。0 表示不按总量淘汰。
    max_total_bytes: u64,
}

impl SnapshotStore {
    /// 创建仓库。`root` 是快照根目录（如 `<state_dir>/snapshots/write`）。
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            keep: SNAPSHOT_KEEP,
            ttl_secs: SNAPSHOT_TTL_SECS,
            max_total_bytes: SNAPSHOT_MAX_TOTAL_BYTES,
        }
    }

    /// 指定保留条数（主要用于测试）。
    #[must_use]
    pub fn with_keep(mut self, keep: usize) -> Self {
        self.keep = keep.max(1);
        self
    }

    /// 指定保留天数（秒；0 = 不按时间淘汰）。主要用于测试。
    #[must_use]
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = ttl_secs;
        self
    }

    /// 指定目录总占用上限（字节；0 = 不按总量淘汰）。主要用于测试。
    #[must_use]
    pub fn with_max_total_bytes(mut self, max: u64) -> Self {
        self.max_total_bytes = max;
        self
    }

    /// 快照根目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 为 `target` 建立写入前基线，返回快照 ID。
    ///
    /// 语义要点：
    /// - 目标**不存在**：仍生成一条 `existed=false` 的 meta（回滚语义是删除新文件），
    ///   但**不写 content.bin**；
    /// - 目标存在且超过 [`SNAPSHOT_MAX_BYTES`]：写 `skipped=true` 的 meta 并返回 ID，
    ///   调用方可据此告诉用户「本次写入不可回滚」；
    /// - 目标存在且在限内：完整备份字节 + sha256。
    pub async fn commit_baseline(&self, tool: &str, target: &Path) -> Result<String, String> {
        Self::ensure_root(&self.root).await?;

        let id = next_id();
        let dir = self.root.join(&id);
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| format!("创建快照目录失败: {e}"))?;

        let meta_exists = tokio::fs::metadata(target).await;
        let existed = meta_exists.is_ok();
        let size = meta_exists.as_ref().map(|m| m.len()).unwrap_or(0);

        let mut skipped = false;
        let mut skip_reason = String::new();
        let mut sha = String::new();

        if existed {
            if size > SNAPSHOT_MAX_BYTES {
                skipped = true;
                skip_reason = format!("文件 {size} 字节超过快照上限 {SNAPSHOT_MAX_BYTES} 字节");
            } else {
                let data = tokio::fs::read(target)
                    .await
                    .map_err(|e| format!("读取原文件失败: {e}"))?;
                sha = sha256_hex(&data);
                tokio::fs::write(dir.join("content.bin"), &data)
                    .await
                    .map_err(|e| format!("写入快照内容失败: {e}"))?;
            }
        }

        let meta = SnapshotMeta {
            id: id.clone(),
            tool: tool.to_string(),
            path: target.to_string_lossy().into_owned(),
            existed,
            size,
            sha256: sha,
            skipped,
            skip_reason,
            created_at: now_secs(),
        };
        let json = serde_json::to_vec_pretty(&meta).map_err(|e| format!("序列化 meta 失败: {e}"))?;
        tokio::fs::write(dir.join("meta.json"), json)
            .await
            .map_err(|e| format!("写入 meta 失败: {e}"))?;

        // 保留策略：超出上限时按 id 升序（时间递增）淘汰最旧的。
        let _ = self.prune().await;
        Ok(id)
    }

    /// 读取一条快照的 meta。
    pub async fn meta(&self, id: &str) -> Result<SnapshotMeta, String> {
        let raw = tokio::fs::read(self.root.join(id).join("meta.json"))
            .await
            .map_err(|e| format!("读取快照 {id} 失败: {e}"))?;
        serde_json::from_slice(&raw).map_err(|e| format!("解析快照 {id} meta 失败: {e}"))
    }

    /// 把快照内容恢复到原始路径。
    ///
    /// 语义：
    /// - `existed=false` → 删除写入产生的文件（那次写入是「新建」）；
    /// - `skipped=true` → 拒绝恢复并明确报错（**绝不假装恢复成功**）；
    /// - 其它 → 写回 `content.bin` 的原始字节。
    pub async fn restore(&self, id: &str) -> Result<(), String> {
        let meta = self.meta(id).await?;
        let target = PathBuf::from(&meta.path);

        if !meta.existed {
            match tokio::fs::remove_file(&target).await {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(format!("回滚删除新文件失败: {e}")),
            }
        }
        if meta.skipped {
            return Err(format!(
                "快照 {id} 未备份内容（{}），无法回滚",
                meta.skip_reason
            ));
        }
        let data = tokio::fs::read(self.root.join(id).join("content.bin"))
            .await
            .map_err(|e| format!("读取快照内容失败: {e}"))?;
        tokio::fs::write(&target, &data)
            .await
            .map_err(|e| format!("回滚写入失败: {e}"))?;
        Ok(())
    }

    /// 按三重策略淘汰快照，返回被淘汰的 ID 列表（升序）。
    ///
    /// ## 三层维度，缺一不可（2026-12 D3 决策：100 条 / 7 天 / 500MB）
    ///
    /// 1. **时间（TTL）**：超过 `ttl_secs` 的快照直接淘汰。防「一百次很快的小写入
    ///    把一年前的内容一直留在盘上」—— 条数上限对此完全无效。
    /// 2. **条数（keep）**：超出 `keep` 条的最旧快照淘汰。
    /// 3. **总量（max_total_bytes）**：目录实际占用超过上限时，从最旧开始继续淘汰
    ///    直到回到上限内。这是唯一**直接**对应磁盘占用的约束 —— 100 条可能只有
    ///    几 KB，也可能接近上限（100 × 16MB = 1.6GB），只有总量能给用户机器兜底。
    ///
    /// 顺序固定为「先时间、再条数、最后总量」：TTL 是明确失效的，先清掉能减少
    /// 后续计算量；总量放在最后，因为它需要重新统计真实占用。
    ///
    /// id 以「纳秒时间戳-序号」构成，字典序即时间序，故排序后取前缀即最旧。
    pub async fn prune(&self) -> Vec<String> {
        let mut ids = match Self::list_ids(&self.root).await {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        ids.sort();

        let mut evicted: Vec<String> = Vec::new();

        // ── 第 1 层：TTL ──
        if self.ttl_secs > 0 {
            let now = now_secs();
            let mut kept: Vec<String> = Vec::with_capacity(ids.len());
            for id in ids {
                if self.is_expired(&id, now).await {
                    if self.remove_entry(&id).await {
                        evicted.push(id);
                    }
                } else {
                    kept.push(id);
                }
            }
            ids = kept;
        }

        // ── 第 2 层：条数 ──
        if ids.len() > self.keep {
            let drop_count = ids.len() - self.keep;
            for id in ids.drain(..drop_count) {
                if self.remove_entry(&id).await {
                    evicted.push(id);
                }
            }
        }

        // ── 第 3 层：总量 ──
        if self.max_total_bytes > 0 && !ids.is_empty() {
            let mut total = self.total_bytes(&ids).await;
            // 从最旧开始删，直到回到上限内。
            let mut idx = 0usize;
            while total > self.max_total_bytes && idx < ids.len() {
                let id = &ids[idx];
                let freed = self.entry_bytes(id).await;
                if self.remove_entry(id).await {
                    evicted.push(id.clone());
                    total = total.saturating_sub(freed);
                }
                idx += 1;
            }
        }

        evicted.sort();
        evicted
    }

    /// 快照是否已超过 TTL。
    ///
    /// meta 缺失或不可解析时**不**视为过期：删掉一条读不懂的快照属于破坏性动作，
    /// 宁可保留（总量层随后仍会兜住）也不能因解析失败误删用户可回滚的内容。
    async fn is_expired(&self, id: &str, now: u64) -> bool {
        match self.meta(id).await {
            Ok(m) => now.saturating_sub(m.created_at) > self.ttl_secs,
            Err(_) => false,
        }
    }

    /// 删除一条快照目录，返回是否真的删掉了（用于统计淘汰结果）。
    async fn remove_entry(&self, id: &str) -> bool {
        tokio::fs::remove_dir_all(self.root.join(id))
            .await
            .is_ok()
    }

    /// 单条快照占用的字节数（content.bin 大小 + meta.json 大小）。
    async fn entry_bytes(&self, id: &str) -> u64 {
        let dir = self.root.join(id);
        let mut total = 0u64;
        if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                if let Ok(meta) = entry.metadata().await {
                    if meta.is_file() {
                        total += meta.len();
                    }
                }
            }
        }
        total
    }

    /// 一批快照的总占用字节数。
    async fn total_bytes(&self, ids: &[String]) -> u64 {
        let mut total = 0u64;
        for id in ids {
            total += self.entry_bytes(id).await;
        }
        total
    }

    /// 当前快照目录的总占用字节数与快照条数（供 UI 显示，避免静默占满磁盘）。
    pub async fn usage(&self) -> (u64, usize) {
        let ids = match Self::list_ids(&self.root).await {
            Ok(v) => v,
            Err(_) => return (0, 0),
        };
        let total = self.total_bytes(&ids).await;
        (total, ids.len())
    }

    /// 列出全部快照 ID（升序）。
    pub async fn list_ids(root: &Path) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut rd = match tokio::fs::read_dir(root).await {
            Ok(rd) => rd,
            // 目录还没建 = 没有任何快照，不是错误。
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(format!("读取快照目录失败: {e}")),
        };
        while let Some(entry) = rd.next_entry().await.map_err(|e| e.to_string())? {
            if entry
                .file_type()
                .await
                .map(|t| t.is_dir())
                .unwrap_or(false)
            {
                out.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    async fn ensure_root(root: &Path) -> Result<(), String> {
        tokio::fs::create_dir_all(root)
            .await
            .map_err(|e| format!("创建快照根目录失败: {e}"))
    }
}

/// 生成下一个快照 ID：`<UNIX 纳秒>-<进程内序号>`。
///
/// 用纳秒时间戳而非秒级：同一次 Run 里连续写多个文件时，秒级会撞 id。
fn next_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:020}-{seq:04}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> (tempfile::TempDir, Arc<SnapshotStore>) {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let store = Arc::new(SnapshotStore::new(tmp.path().join("snapshots")));
        (tmp, store)
    }

    #[tokio::test]
    async fn backs_up_existing_file_and_restores_bytes() {
        let (tmp, store) = store().await;
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original\n").expect("seed");

        let id = store
            .commit_baseline("write_file", &f)
            .await
            .expect("应建立基线");
        let meta = store.meta(&id).await.expect("meta 应可读");
        assert!(meta.existed);
        assert_eq!(meta.size, 9);
        assert!(!meta.sha256.is_empty());
        assert!(!meta.skipped);

        // 模拟写入毁掉文件，再回滚
        std::fs::write(&f, b"broken\n").expect("simulate");
        store.restore(&id).await.expect("应恢复成功");
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "original\n",
            "必须逐字节恢复到写入前"
        );
    }

    #[tokio::test]
    async fn missing_file_marks_existed_false_and_restore_deletes_it() {
        let (tmp, store) = store().await;
        let f = tmp.path().join("new.txt");

        let id = store
            .commit_baseline("write_file", &f)
            .await
            .expect("应建立基线");
        let meta = store.meta(&id).await.expect("meta 应可读");
        assert!(!meta.existed, "新建文件应标记 existed=false");

        // 模拟写入产生的新文件，回滚语义是「删除它」
        std::fs::write(&f, b"created\n").expect("simulate");
        store.restore(&id).await.expect("应删除成功");
        assert!(!f.exists(), "回滚后新文件应被删除");
    }

    #[tokio::test]
    async fn restore_is_idempotent_when_new_file_already_gone() {
        let (tmp, store) = store().await;
        let f = tmp.path().join("new.txt");
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");
        // 文件从未被创建，恢复也不该报错（幂等）
        store.restore(&id).await.expect("重复恢复应成功");
    }

    #[tokio::test]
    async fn oversize_file_is_marked_skipped_and_restore_refuses() {
        // 关键哨兵：备份被跳过时，restore 必须**报错**而不是假装成功。
        let (tmp, store) = store().await;
        let f = tmp.path().join("big.bin");
        let big = vec![b'x'; (SNAPSHOT_MAX_BYTES + 1) as usize];
        std::fs::write(&f, &big).expect("seed");

        let id = store.commit_baseline("write_file", &f).await.expect("baseline");
        let meta = store.meta(&id).await.expect("meta");
        assert!(meta.skipped, "超限文件应标记 skipped");
        assert!(!meta.skip_reason.is_empty());

        let err = store.restore(&id).await.expect_err("跳过的快照不可恢复");
        assert!(err.contains("无法回滚"), "{err}");
    }

    #[tokio::test]
    async fn prune_keeps_only_latest_n() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let store = SnapshotStore::new(tmp.path().join("snapshots")).with_keep(2);
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"v\n").expect("seed");

        let mut ids = Vec::new();
        for _ in 0..4 {
            ids.push(store.commit_baseline("write_file", &f).await.expect("baseline"));
        }
        let left = SnapshotStore::list_ids(store.root()).await.expect("list");
        assert_eq!(left.len(), 2, "应只保留最新 2 条，实际 {left:?}");
        // 最新的两条必须还在
        assert!(left.contains(&ids[2]) && left.contains(&ids[3]), "{left:?}");
    }

    #[tokio::test]
    async fn ids_are_unique_within_same_second() {
        // 同一次 Run 连续写多个文件不能撞 id。
        let (tmp, store) = store().await;
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"v\n").expect("seed");
        let a = store.commit_baseline("write_file", &f).await.expect("a");
        let b = store.commit_baseline("write_file", &f).await.expect("b");
        assert_ne!(a, b);
    }

    // ============ 三重留存策略（2026-12 D3：100 条 / 7 天 / 500MB）============

    /// TTL 层：超过保留时长的快照必须被淘汰，**即使条数远未达上限**。
    ///
    /// 这是条数策略的根本盲区：一百次很快的小写入会让一年前的快照一直留在盘上。
    #[tokio::test]
    async fn prune_evicts_expired_by_ttl_even_when_count_is_low() {
        let (tmp, _) = store().await;
        let root = tmp.path().join("snapshots");
        // TTL 设为 1 秒；keep 放大到 100，确保淘汰只可能来自 TTL 层。
        let store = SnapshotStore::new(root.clone()).with_ttl_secs(1).with_keep(100);

        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"v\n").expect("seed");
        let old_id = store.commit_baseline("write_file", &f).await.expect("old");

        // 把该快照的 created_at 改成很久以前（模拟过期）。
        let meta_path = root.join(&old_id).join("meta.json");
        let raw = std::fs::read_to_string(&meta_path).expect("read meta");
        let mut meta: SnapshotMeta = serde_json::from_str(&raw).expect("parse");
        meta.created_at = now_secs().saturating_sub(10_000);
        std::fs::write(&meta_path, serde_json::to_vec(&meta).expect("ser")).expect("write meta");

        let evicted = store.prune().await;
        assert_eq!(evicted, vec![old_id.clone()], "过期快照应被 TTL 层淘汰");
        let left = SnapshotStore::list_ids(&root).await.expect("list");
        assert!(left.is_empty(), "过期快照应已从磁盘移除，剩 {left:?}");
    }

    /// 总量层：超出字节上限时从最旧开始淘汰，**即使条数远未达上限**。
    ///
    /// 100 条可能只有几 KB，也可能接近 1.6GB —— 只有总量能直接给磁盘兜底。
    #[tokio::test]
    async fn prune_evicts_oldest_until_under_total_bytes_cap() {
        let (tmp, _) = store().await;
        let root = tmp.path().join("snapshots");
        // keep 放大、TTL 关掉，确保淘汰只可能来自总量层。
        let store = SnapshotStore::new(root.clone())
            .with_keep(100)
            .with_ttl_secs(0)
            .with_max_total_bytes(6_000);

        let f = tmp.path().join("a.txt");
        // 每条快照约 2KB（content.bin 2000 字节 + meta 若干百字节）。
        std::fs::write(&f, vec![b'x'; 2000]).expect("seed");

        let mut ids = Vec::new();
        for _ in 0..5 {
            ids.push(store.commit_baseline("write_file", &f).await.expect("baseline"));
        }

        let left = SnapshotStore::list_ids(&root).await.expect("list");
        let (usage_bytes, count) = store.usage().await;
        assert!(
            usage_bytes <= 6_000,
            "淘汰后占用应回到上限内，实际 {usage_bytes} 字节（剩 {count} 条）"
        );
        // 最新的必须还在（淘汰从最旧开始）。
        let newest = ids.last().expect("newest");
        assert!(left.contains(newest), "最新快照不得被淘汰，剩 {left:?}");
    }

    /// meta 不可解析时**不**按过期处理：宁可保留，也不能因读不懂而误删可回滚内容。
    #[tokio::test]
    async fn prune_keeps_entries_with_unreadable_meta() {
        let (tmp, _) = store().await;
        let root = tmp.path().join("snapshots");
        let store = SnapshotStore::new(root.clone()).with_ttl_secs(1).with_keep(100);

        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"v\n").expect("seed");
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");

        // 写坏 meta（无法解析）。
        std::fs::write(root.join(&id).join("meta.json"), b"not json").expect("corrupt");

        let evicted = store.prune().await;
        assert!(
            evicted.is_empty(),
            "meta 不可解析不应按过期删除（破坏性动作），实际淘汰 {evicted:?}"
        );
        assert!(root.join(&id).exists(), "读不懂的快照应被保留");
    }

    /// `usage()` 供 UI 显示占用；空目录返回 (0, 0) 而不是报错。
    #[tokio::test]
    async fn usage_reports_bytes_and_count() {
        let (tmp, _) = store().await;
        let root = tmp.path().join("snapshots");
        let store = SnapshotStore::new(root);

        assert_eq!(store.usage().await, (0, 0), "空目录应为 (0, 0)");

        let f = tmp.path().join("a.txt");
        std::fs::write(&f, vec![b'y'; 1000]).expect("seed");
        store.commit_baseline("write_file", &f).await.expect("baseline");

        let (bytes, count) = store.usage().await;
        assert_eq!(count, 1, "应有 1 条快照");
        assert!(bytes >= 1000, "占用应至少含 1000 字节内容，实际 {bytes}");
    }

    /// 默认配置就是 D3 决策值（防止有人误改常量）。
    #[tokio::test]
    async fn defaults_match_d3_decision() {
        assert_eq!(SNAPSHOT_KEEP, 100, "条数上限应为 100");
        assert_eq!(SNAPSHOT_TTL_SECS, 7 * 24 * 60 * 60, "TTL 应为 7 天");
        assert_eq!(
            SNAPSHOT_MAX_TOTAL_BYTES,
            500 * 1024 * 1024,
            "总占用上限应为 500MB"
        );
    }
}
