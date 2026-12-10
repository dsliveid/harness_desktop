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

    /// 把快照内容恢复到原始路径（**本地内部用，不过安全闸门**）。
    ///
    /// 语义：
    /// - `existed=false` → 删除写入产生的文件（那次写入是「新建」）；
    /// - `skipped=true` → 拒绝恢复并明确报错（**绝不假装恢复成功**）；
    /// - 其它 → 写回 `content.bin` 的原始字节。
    ///
    /// 🚨 **远程/跨端恢复必须用 [`Self::restore_checked`]**：本函数直接信任
    /// `meta.path` 写盘，而 meta.json 在用户机器上可被篡改。详见该函数注释。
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

    /// 读取一条快照的 meta（同步版）。
    ///
    /// 与 [`Self::meta`] 语义完全一致，只是用 `std::fs`：跨端恢复走
    /// `spawn_blocking` 的同步语义池，在那里 `block_on` 一个 async 函数会 panic
    /// （"Cannot start a runtime from within a runtime"），故必须有一条同步通路。
    fn meta_sync(&self, id: &str) -> Result<SnapshotMeta, String> {
        let raw = std::fs::read(self.root.join(id).join("meta.json"))
            .map_err(|e| format!("读取快照 {id} 失败: {e}"))?;
        serde_json::from_slice(&raw).map_err(|e| format!("解析快照 {id} meta 失败: {e}"))
    }

    /// [`Self::restore_checked`] 与 [`Self::restore_checked_sync`] 的**共用前置**：
    /// 校验 1（路径一致性）+ 校验 2（Policy 写闸门），返回恢复目标绝对路径。
    ///
    /// 🔴 抽出来的唯一目的是「两份实现不许漂移」：跨端恢复是越权写盘的高危入口，
    /// 一旦 async 版收紧、sync 版没跟上（或反之），收紧就只是自我安慰。
    /// 这里只做纯判定，**不碰磁盘内容**（失败时磁盘零改动）。
    fn restore_preflight(
        id: &str,
        expected_path: &str,
        meta: &SnapshotMeta,
        policy: &crate::security::guard::Policy,
    ) -> Result<PathBuf, String> {
        // ── 校验 1：路径一致性（仅在调用方给了期望路径时生效）──
        //
        // 🚨 关键：端侧 meta.path 记录的是**绝对路径**（commit_baseline 收到什么记什么），
        // 而服务端只知道**相对路径**（阶段 A 上报的是模型传入的 raw_path）。
        // 因此不能直接字符串比较，必须先把期望路径按工作区基准归一成绝对路径，
        // 再与 meta.path 比 —— 否则每一次合法恢复都会被"不一致"误拒。
        if !expected_path.trim().is_empty() {
            let want_abs = policy
                .absolutize(std::path::Path::new(expected_path))
                .map_err(|e| format!("恢复目标路径无法归一: {e}"))?;
            let want = normalize_rel(&want_abs.to_string_lossy());
            let have = normalize_rel(&meta.path);
            if want != have {
                return Err(format!(
                    "快照 {} 记录的路径与请求不一致（记录 {}，请求 {} 归一后为 {}），已拒绝恢复",
                    id, meta.path, expected_path, want
                ));
            }
        }

        // ── 校验 2：Policy 写闸门（归属判定的唯一真源，不可绕过）──
        //
        // 用 `check_path_for_write_input_creating_parents`：恢复语义与写入一致
        // （末级可不存在——例如快照是「新建文件」时，恢复要删掉它；父目录允许补建）。
        policy
            .check_path_for_write_input_creating_parents(std::path::Path::new(&meta.path))
            .map_err(|e| format!("恢复目标未通过安全闸门: {e}"))
    }

    /// 把快照恢复到**指定路径**，全程过安全闸门（跨端恢复唯一允许的入口）。
    ///
    /// ## 🔴 为什么不能直接复用 `restore`（2026-12 安全评审）
    ///
    /// [`Self::restore`] 直接信任 `meta.path` 写盘，风险有二：
    ///  1. **meta.json 可被篡改**：快照目录在用户机器上，恶意程序/误操作写入
    ///     伪造的 meta.json（path 指向 `~/.ssh/authorized_keys`）→ restore 照写；
    ///  2. **工作区根可能变更**：旧快照记录的绝对路径，在会话换工作区后
    ///     可能已落在白名单之外。
    ///
    /// 一旦把 `restore` 直接暴露成远程操作（`workspace.restore_snapshot`），
    /// 就等于给远端开了一个**不经 Policy 闸门的写盘入口**。这比「没有恢复
    /// 功能」危险得多。
    ///
    /// ## 三道校验（顺序不可调换）
    ///
    /// 1. **路径一致性**：`expected_path`（调用方声明的相对路径）与 `meta.path`
    ///    归一化后必须等价。防止「给一个 ID，就按端侧本地 meta 里的任意路径写盘」。
    /// 2. **Policy 写闸门**：`check_path_for_write_input_creating_parents`，
    ///    越界一律拒绝。这是**真正**的归属判定，前一条只是防篡改的补充。
    /// 3. **skipped 快照拒绝**：文件过大未备份内容时无内容可恢复，必须明确
    ///    报错而不是假装成功。
    ///
    /// `expected_path` 传空串表示「按 meta.path 恢复，但仍必须过闸门」——
    /// 供服务端未提供路径的旧场景使用（此时跳过第 1 道，第 2 道仍在）。
    pub async fn restore_checked(
        &self,
        id: &str,
        expected_path: &str,
        policy: &crate::security::guard::Policy,
    ) -> Result<(), String> {
        let meta = self.meta(id).await?;

        // 校验 1（路径一致性）+ 校验 2（Policy 写闸门）与同步版**共用同一份实现**，
        // 见 `restore_preflight`：跨端恢复是越权写盘入口，两份实现一旦漂移，
        // 收紧其中一侧就只是自我安慰。
        let real = Self::restore_preflight(id, expected_path, &meta, policy)?;

        // ── 校验 3 / 执行 ──
        if !meta.existed {
            // 快照是「写入前文件不存在」→ 恢复语义是删掉那次新建的文件。
            match tokio::fs::remove_file(&real).await {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(format!("回滚删除新文件失败: {e}")),
            }
        }
        if meta.skipped {
            // 文件过大未备份 → 无内容可恢复。绝不假装成功。
            return Err(format!(
                "快照 {id} 未备份内容（{}），无法恢复",
                meta.skip_reason
            ));
        }
        let data = tokio::fs::read(self.root.join(id).join("content.bin"))
            .await
            .map_err(|e| format!("读取快照内容失败: {e}"))?;
        tokio::fs::write(&real, &data)
            .await
            .map_err(|e| format!("恢复写入失败: {e}"))?;
        Ok(())
    }

    /// [`Self::restore_checked`] 的**同步版**，语义与三道校验**完全一致**。
    ///
    /// ## 为什么必须有一条同步通路
    ///
    /// 跨端恢复的入口是 `hd-runner::workspace_invoke::handle_workspace_invoke`，它是
    /// **同步函数**（跑在 `spawn_blocking` 语义的池子里）。在那里调
    /// `tokio::runtime::Handle::current().block_on(..)` 会 panic
    /// （"Cannot start a runtime from within a runtime"）——这不是风格问题，是必然崩。
    ///
    /// 因此本函数用 `std::fs` 实现同一套逻辑，并**复用** [`Self::restore_preflight`]
    /// 做校验 1/2：任何一侧的安全收紧都自动对另一侧生效，不存在漂移窗口。
    ///
    /// ## 与 async 版的差异
    ///
    /// **只有 IO 方式**（tokio::fs → std::fs）。校验顺序、错误文案、磁盘语义
    /// （existed=false 时删除、skipped 拒绝、失败时零改动）逐字保持一致。
    pub fn restore_checked_sync(
        &self,
        id: &str,
        expected_path: &str,
        policy: &crate::security::guard::Policy,
    ) -> Result<(), String> {
        let meta = self.meta_sync(id)?;
        let real = Self::restore_preflight(id, expected_path, &meta, policy)?;

        if !meta.existed {
            match std::fs::remove_file(&real) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(format!("回滚删除新文件失败: {e}")),
            }
        }
        if meta.skipped {
            return Err(format!(
                "快照 {id} 未备份内容（{}），无法恢复",
                meta.skip_reason
            ));
        }
        let data = std::fs::read(self.root.join(id).join("content.bin"))
            .map_err(|e| format!("读取快照内容失败: {e}"))?;
        std::fs::write(&real, &data).map_err(|e| format!("恢复写入失败: {e}"))?;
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

    /// [`Self::usage`] 的**同步版**（2026-12 D-UI）。
    ///
    /// ## 为什么必须有同步版
    ///
    /// 占用查询的入口在 `workspace_invoke`，那里跑在 `spawn_blocking` 语义池里。
    /// 在那里 `Handle::current().block_on(..)` 会 panic（"Cannot start a runtime
    /// from within a runtime"），故不能直接用 async 的 [`Self::usage`]。
    /// 与 `restore_checked` / `restore_checked_sync` 是同一处约束、同一种解法。
    ///
    /// ## 口径必须与 async 版**逐字一致**
    ///
    /// 三条判定（根不存在 ⇒ `(0,0)` / 只计普通文件 / 目录不可读计 0 但**仍计条数**）
    /// 由 `usage_matches_sync_variant` 钉死：它拿同一个仓库分别跑两条通路并比对。
    /// 只靠"照抄一遍"无法防漂移——这与 `restore_preflight` 抽出共用实现是同一动机，
    /// 但本处 IO 方式无法共用（tokio::fs vs std::fs），故用**等价性测试**替代。
    ///
    /// ## 只读
    ///
    /// 全程只有 `read_dir` / `metadata`，不创建目录、不淘汰、不改任何文件。
    pub fn usage_sync(&self) -> (u64, usize) {
        let ids = match Self::list_ids_sync(&self.root) {
            Ok(v) => v,
            Err(_) => return (0, 0),
        };
        let mut total = 0u64;
        for id in &ids {
            total += Self::entry_bytes_sync(&self.root, id);
        }
        (total, ids.len())
    }

    /// 列出全部快照 ID（同步版，口径同 [`Self::list_ids`]）。
    fn list_ids_sync(root: &Path) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(root) {
            Ok(rd) => rd,
            // 目录还没建 = 没有任何快照，不是错误。
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(format!("读取快照目录失败: {e}")),
        };
        for entry in rd.flatten() {
            // `file_type` 失败按"不是目录"处理：宁可多列一条（其字节数随后计 0），
            // 也不要因为一个坏项让整份占用统计变成 0（那会让 UI 谎报"没有占用"）。
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                out.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    /// 单条快照占用的字节数（同步版，口径同 [`Self::entry_bytes`]）。
    ///
    /// 只统计**普通文件**（`content.bin` + `meta.json`）；子目录不计，读不到计 0。
    fn entry_bytes_sync(root: &Path, id: &str) -> u64 {
        let dir = root.join(id);
        let mut total = 0u64;
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for entry in rd.flatten() {
                if let Ok(meta) = entry.metadata() {
                    if meta.is_file() {
                        total += meta.len();
                    }
                }
            }
        }
        total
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

/// 路径归一化，用于「记录路径 vs 请求路径」的一致性比较。
///
/// ## 为什么不能直接字符串相等
///
/// 同一个文件的写法可能不同：
/// - 分隔符：`a/b/c` vs `a\b\c`（Windows 上模型常混用）
/// - 冗余 `./` 段：`./a.txt`、`x/./y.txt`（`Policy::absolutize` 拼接后会产出这种形态）
/// - 冗余分隔符：`a//b` vs `a/b`
/// - 尾部斜杠：`a/` vs `a`
///
/// 直接 `==` 会把这些**等价路径**判成不一致，导致合法恢复被误拒。
///
/// ## 归一化规则（保守，不做危险简化）
///
/// - 统一分隔符为 `/`
/// - 压缩连续分隔符
/// - 去掉**所有** `.` 段（`.` 自我指涉，不影响目标）
/// - 去尾斜杠
///
/// 🚨 **不处理 `..`**：含 `..` 的路径保留原样参与比较 —— 它本来就该被
/// Policy 闸门拒绝（见 `restore_checked` 的校验 2），这里不做"帮它规范化"
/// 的好心，那会让穿越意图在比较阶段就被抹平。
fn normalize_rel(p: &str) -> String {
    let s = p.trim().replace('\\', "/");
    // 先去重连续分隔符，便于按段处理
    let mut compact = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                compact.push(ch);
            }
            prev_slash = true;
        } else {
            compact.push(ch);
            prev_slash = false;
        }
    }
    // 逐段过滤掉 "."（保留 ".."，它必须留给闸门判）
    let segs: Vec<&str> = compact
        .split('/')
        .filter(|seg| *seg != ".")
        .collect();
    let mut out = segs.join("/");
    // 去尾斜杠（`a/` 与 `a` 等价）
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> (tempfile::TempDir, Arc<SnapshotStore>) {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let store = Arc::new(SnapshotStore::new(tmp.path().join("snapshots")));
        (tmp, store)
    }

    /// 造一个以 `root` 为唯一白名单根的 Policy（供 restore_checked 的闸门测试用）。
    ///
    /// 不复用 `security::guard::tests::policy_for`：那是另一个模块的私有测试帮手，
    /// 跨模块引用会迫使它变 pub（只为测试放宽可见性不值得）。
    fn policy_for(root: &std::path::Path) -> crate::security::guard::Policy {
        crate::security::guard::Policy::new(vec![root.to_path_buf()], Vec::new())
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

    // ============ restore_checked：跨端恢复的安全闸门（2026-12 阶段 B）============

    /// 🔴 正常路径：内容真实恢复，且全程过闸门。
    #[tokio::test]
    async fn restore_checked_restores_content() {
        let (tmp, store) = store().await;
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original").expect("seed");
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");

        // 模拟被写坏
        std::fs::write(&f, b"broken").expect("simulate");

        let policy = policy_for(tmp.path());
        store
            .restore_checked(&id, "a.txt", &policy)
            .await
            .expect("正常恢复应成功");

        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "original",
            "必须逐字节恢复到写入前"
        );
    }

    /// 🔴 路径不一致 → 拒绝，且**磁盘零改动**。
    ///
    /// 这是防篡改的核心：攻击者若能改 meta.json 的 path，就能让端侧往任意
    /// 路径写快照内容。请求里带 expected_path 后，不一致就被拦在这里。
    #[tokio::test]
    async fn restore_checked_rejects_path_mismatch() {
        let (tmp, store) = store().await;
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original").expect("seed");
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");
        std::fs::write(&f, b"broken").expect("simulate");

        let policy = policy_for(tmp.path());
        let err = store
            .restore_checked(&id, "other.txt", &policy)
            .await
            .unwrap_err();
        assert!(
            err.contains("不一致"),
            "路径不一致应明确拒绝，实际: {err}"
        );
        // 关键：拒绝时磁盘必须保持原样
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "broken",
            "拒绝恢复时磁盘必须零改动"
        );
    }

    /// 🔴 目标在工作区外 → 闸门拒绝，且**磁盘零改动**。
    ///
    /// 构造手法：把 meta.json 的 path 改成工作区外的绝对路径（模拟被篡改），
    /// 同时 expected_path 传空串绕过第一道校验 —— 只剩 Policy 闸门这一道，
    /// 必须由它拦住。
    #[tokio::test]
    async fn restore_checked_rejects_outside_root() {
        let (tmp, store) = store().await;
        let root = tmp.path().join("work");
        std::fs::create_dir_all(&root).expect("mkdir root");
        let f = root.join("a.txt");
        std::fs::write(&f, b"original").expect("seed");
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");

        // 篡改 meta.path 指向工作区外
        let outside = tmp.path().join("outside-secret.txt");
        std::fs::write(&outside, b"secret").expect("seed outside");
        let meta_path = store.root().join(&id).join("meta.json");
        let raw = std::fs::read_to_string(&meta_path).expect("read meta");
        let mut meta: SnapshotMeta = serde_json::from_str(&raw).expect("parse");
        meta.path = outside.to_string_lossy().into_owned();
        std::fs::write(&meta_path, serde_json::to_vec(&meta).expect("ser")).expect("write meta");

        let policy = policy_for(&root);
        // expected_path 传空 → 跳过一致性校验，只剩闸门
        let err = store
            .restore_checked(&id, "", &policy)
            .await
            .unwrap_err();
        assert!(
            err.contains("安全闸门"),
            "工作区外目标必须被 Policy 闸门拒绝，实际: {err}"
        );
        // 关键：越界目标内容不得被覆盖
        assert_eq!(
            std::fs::read_to_string(&outside).expect("read"),
            "secret",
            "越界文件绝不能被写入"
        );
    }

    /// 等价路径写法应被接受（分隔符 / `./` 前缀 / 尾斜杠差异不应误拒）。
    ///
    /// 注意：端侧 meta.path 记的是**绝对路径**，所以这里不改 meta，
    /// 而是用「等价写法的相对路径」去请求 —— 归一后应全部命中同一个绝对路径。
    #[tokio::test]
    async fn restore_checked_accepts_equivalent_path_spellings() {
        let (tmp, store) = store().await;
        let dir = tmp.path().join("sub");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let f = dir.join("a.txt");
        std::fs::write(&f, b"original").expect("seed");

        // meta.path = 绝对路径（commit_baseline 的自然行为）
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");
        let policy = policy_for(tmp.path());

        // 同一目标的不同相对写法，归一后都应是同一个绝对路径
        for spelling in [
            "sub/a.txt",
            "./sub/a.txt",
            "sub\\a.txt",
            "sub//a.txt",
        ] {
            std::fs::write(&f, b"broken").expect("simulate");
            let r = store.restore_checked(&id, spelling, &policy).await;
            assert!(r.is_ok(), "等价写法 {spelling:?} 不应被误拒: {r:?}");
            assert_eq!(
                std::fs::read_to_string(&f).expect("read"),
                "original",
                "写法 {spelling:?} 应真实恢复内容"
            );
        }
    }

    // ============ restore_checked_sync：同一套闸门的同步通路（2026-12 阶段 B）============
    //
    // 跨端恢复的入口在 `spawn_blocking` 语义池里（同步上下文），在那里 `block_on`
    // 会 panic，故必须有一条同步通路。以下用例锁定它**与 async 版同闸门同语义**。

    /// 🔴 同步版正常路径：内容真实恢复。
    #[test]
    fn restore_checked_sync_restores_content() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let store = SnapshotStore::new(tmp.path().join("snapshots"));
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original").expect("seed");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let id = rt.block_on(store.commit_baseline("write_file", &f)).expect("baseline");

        std::fs::write(&f, b"broken").expect("simulate");
        let policy = policy_for(tmp.path());
        store
            .restore_checked_sync(&id, "a.txt", &policy)
            .expect("同步恢复应成功");
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "original",
            "同步版必须逐字节恢复到写入前"
        );
    }

    /// 🔴 同步版路径不一致 → 拒绝，且磁盘零改动（与 async 版同文案）。
    #[test]
    fn restore_checked_sync_rejects_path_mismatch() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let store = SnapshotStore::new(tmp.path().join("snapshots"));
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original").expect("seed");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let id = rt.block_on(store.commit_baseline("write_file", &f)).expect("baseline");
        std::fs::write(&f, b"broken").expect("simulate");

        let policy = policy_for(tmp.path());
        let err = store
            .restore_checked_sync(&id, "other.txt", &policy)
            .unwrap_err();
        assert!(err.contains("不一致"), "路径不一致应明确拒绝，实际: {err}");
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "broken",
            "拒绝恢复时磁盘必须零改动"
        );
    }

    /// skipped 快照（文件过大未备份）→ 明确报错，绝不假装成功。
    #[tokio::test]
    async fn restore_checked_rejects_skipped_snapshot() {
        let (tmp, store) = store().await;
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original").expect("seed");
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");

        // 人为把 meta 标成 skipped（模拟文件过大未备份）
        let meta_path = store.root().join(&id).join("meta.json");
        let raw = std::fs::read_to_string(&meta_path).expect("read meta");
        let mut meta: SnapshotMeta = serde_json::from_str(&raw).expect("parse");
        meta.skipped = true;
        meta.skip_reason = "文件过大".into();
        std::fs::write(&meta_path, serde_json::to_vec(&meta).expect("ser")).expect("write meta");

        let policy = policy_for(tmp.path());
        let err = store
            .restore_checked(&id, "a.txt", &policy)
            .await
            .unwrap_err();
        assert!(err.contains("未备份"), "skipped 快照应明确报不可恢复: {err}");
    }

    /// 快照不存在（已被 TTL/条数淘汰）→ 报错，不静默成功。
    #[tokio::test]
    async fn restore_checked_missing_snapshot_errors() {
        let (tmp, store) = store().await;
        let policy = policy_for(tmp.path());
        let err = store
            .restore_checked("no-such-snapshot", "a.txt", &policy)
            .await
            .unwrap_err();
        assert!(err.contains("读取快照"), "缺失快照应明确报错: {err}");
    }

    /// existed=false 的快照（那次写入是新建）→ 恢复语义是删除该文件。
    #[tokio::test]
    async fn restore_checked_deletes_file_that_was_new() {
        let (tmp, store) = store().await;
        let f = tmp.path().join("new.txt");
        // 文件不存在时建快照 → existed=false
        let id = store.commit_baseline("write_file", &f).await.expect("baseline");
        // 模拟那次写入真的创建了文件
        std::fs::write(&f, b"created").expect("simulate create");

        let policy = policy_for(tmp.path());
        store
            .restore_checked(&id, "new.txt", &policy)
            .await
            .expect("恢复应成功");

        assert!(!f.exists(), "existed=false 的快照恢复语义是删除该文件");
    }

    /// 归一化辅助函数自身的行为（含"不处理 .."这条安全约定）。
    #[test]
    fn normalize_rel_keeps_dotdot() {
        assert_eq!(normalize_rel("a/b"), "a/b");
        assert_eq!(normalize_rel("a\\b"), "a/b");
        assert_eq!(normalize_rel("./a/b"), "a/b");
        assert_eq!(normalize_rel("a//b"), "a/b");
        assert_eq!(normalize_rel("a/b/"), "a/b");
        // 🚨 .. 必须保留：它该由 Policy 闸门拒绝，不能在比较阶段被抹平
        assert_eq!(normalize_rel("../etc/passwd"), "../etc/passwd");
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

    /// 🔴 同步版与异步版的口径必须**逐项一致**（2026-12 D-UI）。
    ///
    /// 两条通路无法共用实现（`tokio::fs` vs `std::fs`），只能靠这条等价性测试防漂移。
    /// 一旦有人只改一侧（例如给某一侧加"跳过坏目录"，或统计粒度不同），
    /// UI 会在不同调用路径上给出两个不一样的数字 —— 而这种不一致**没人会报错**。
    ///
    /// 覆盖四种边界：
    /// - 根目录不存在（必须在两条通路都返回 `(0, 0)` 而不是报错）；
    /// - 空仓库；
    /// - 正常多条快照；
    /// - 混入一个**非目录垃圾项**（不计入条数）。
    #[tokio::test]
    async fn usage_sync_matches_async_variant() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("snapshots");
        let store = SnapshotStore::new(root.clone());

        // ① 根目录还不存在
        assert_eq!(store.usage_sync(), (0, 0), "根不存在时 sync 应为 (0, 0)");
        assert_eq!(store.usage_sync(), store.usage().await, "根不存在时两版必须一致");

        // ② 空仓库（commit 前先建目录的场景）
        std::fs::create_dir_all(&root).expect("mkdir");
        assert_eq!(store.usage_sync(), (0, 0), "空仓库 sync 应为 (0, 0)");
        assert_eq!(store.usage_sync(), store.usage().await);

        // ③ 正常多条
        for (name, size) in [("a.txt", 1000usize), ("b.txt", 2000)] {
            let f = tmp.path().join(name);
            std::fs::write(&f, vec![b'z'; size]).expect("seed");
            store.commit_baseline("write_file", &f).await.expect("baseline");
        }
        let sync = store.usage_sync();
        let async_ = store.usage().await;
        assert_eq!(sync, async_, "两版统计必须逐字一致（sync={sync:?} async={async_:?}）");
        assert_eq!(sync.1, 2, "应有 2 条快照");

        // ④ 混入非目录垃圾项：不得计入条数，也不得让统计崩掉
        std::fs::write(root.join("stray.txt"), b"junk").expect("stray");
        let sync = store.usage_sync();
        let async_ = store.usage().await;
        assert_eq!(sync, async_, "有垃圾项时两版仍需一致（sync={sync:?} async={async_:?}）");
        assert_eq!(sync.1, 2, "非目录项不得计入条数");
    }

    /// 🔴 占用查询必须**只读**：绝不能顺手做淘汰、建目录或改文件。
    ///
    /// 这是"一个查询接口把用户可回滚的内容删掉"的最坏方向，必须有一条用例守着。
    #[tokio::test]
    async fn usage_sync_has_no_side_effects() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("snapshots");
        let store = SnapshotStore::new(root.clone());

        let f = tmp.path().join("a.txt");
        std::fs::write(&f, vec![b'q'; 500]).expect("seed");
        store.commit_baseline("write_file", &f).await.expect("baseline");

        let before = store.usage_sync();
        let ids_before = SnapshotStore::list_ids(&root).await.expect("list");
        // 连查三次：任何"查着查着就淘汰"的实现都会在多次调用后缩水
        for _ in 0..3 {
            let _ = store.usage_sync();
        }
        let after = store.usage_sync();
        let ids_after = SnapshotStore::list_ids(&root).await.expect("list");

        assert_eq!(before, after, "反复查询不得改变占用统计");
        assert_eq!(ids_before, ids_after, "查询不得删除任何快照");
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
