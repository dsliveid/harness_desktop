//! `write_file` 端侧实现（**写入面第一个工具**，见 [`super::fs_util`] 写入面各节）。
//!
//! ## 与读取面的根本差异
//!
//! `read_file` 的风险是「把不该给的内容给了模型」，本工具的风险是
//! **「把不该改的文件改了」**——后果不可逆。因此除路径闸门外的额外措施是：
//!
//! | # | 措施 | 落点 |
//! |---|---|---|
//! | ① | 写入专用路径闸门（末级可不存在，但父目录须在根内） | [`Policy::check_path_for_write`] |
//! | ② | 体积上限**拒绝**而非截断（截断写会静默毁数据） | [`super::fs_util::WRITE_MAX_BYTES`] |
//! | ③ | 原子写（temp → fsync → rename），失败不留半截文件 | [`super::fs_util::atomic_write`] |
//! | ④ | 写前快照基线（原文件字节 + meta），失败/误写可恢复 | [`crate::snapshot`] |
//! | ⑤ | CRLF→LF 归一，与服务端逐字一致 | [`super::fs_util::normalize_write_content`] |
//!
//! ## 行为必须与服务端逐字一致
//!
//! 真源：`harness_go/internal/plugins/fs/fs.go:226` `invokeWriteFile`。
//! - 入参 `{path, content}`；
//! - 返回 `content` 文本为 `"已写入 <path>（+N/-M 行）\n\n<unified diff>"`，
//!   覆盖已有文件时动词换成 `"已覆盖"`；
//! - 数据字段含 `diff`（[`super::fs_util::FileDiff`] 契约）。
//!
//! 差异说明（**刻意为之**）：服务端额外返回 `snapshots`（快照 ID 对）。端侧
//! 快照只用于本地回滚，不参与跨端 reapply，故此处返回 `snapshot` 单个 ID，
//! 不伪装成同一字段名——伪装会让上层误以为可以拿去做 reapply。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::executor::fs_util::{
    self, build_file_diff, normalize_write_content, unified_diff, WRITE_MAX_BYTES,
};
use crate::executor::{ExecCtx, ExecError, ExecOutput, Executor, Limits, PathGate, ProgressSink};
use crate::security::guard::Policy;
use crate::snapshot::SnapshotStore;

/// 一次 `write_file` 的结果载荷。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WriteFileResult {
    /// 与本地（服务端）执行同形的文本：动词 + 行数统计 + unified diff。
    pub content: String,
    /// 回显路径（展示形态，已剥 `\\?\` 前缀）。
    pub path: String,
    /// 是否覆盖了已有文件（false = 新建）。
    pub overwritten: bool,
    /// 写入字节数（归一后的 UTF-8 字节长度）。
    pub bytes_written: usize,
    /// 文件级 diff（字段名与服务端 `pluginkit.FileDiff` 严格一致）。
    pub diff: fs_util::FileDiff,
    /// 写入前快照（新建文件时为 `None`，因为无内容可回滚）。
    ///
    /// ## 为什么是对象而不是纯 ID（2026-12 阶段 A 修正）
    ///
    /// 原先这里是 `Option<String>`（只有快照 ID）。服务端要把它落成一行快照记录
    /// 并在 UI 上展示，至少还需要**路径**（否则用户看到一串随机 ID 无从判断
    /// 改的是哪个文件）与**大小**（显示占用）。只给 ID 等于让服务端再猜一次。
    ///
    /// 故改为对象，字段与服务端 `device.WorkspaceSnapshotMeta` 逐字对齐。
    pub snapshot: Option<SnapshotRef>,
}

/// 端侧快照引用（随工具结果回传服务端，阶段 A）。
///
/// 🚨 只含**元数据**，不含内容：内容留在本机 `snapshots/write/` 下，
/// 服务端只据此登记一行引用记录。恢复必须经设备通道下发（阶段 B）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SnapshotRef {
    /// 快照 ID（`SnapshotStore` 的目录名）。
    pub id: String,
    /// 被快照文件的**相对路径**（相对会话工作区根）。
    ///
    /// 传相对路径而非本机绝对路径：服务端与 UI 都以工作区相对路径为键，
    /// 绝对路径会让同一文件在不同机器上产生不同键，无法比对与展示。
    pub path: String,
    /// 时序语义：`before`（写入前基线）/ `after`。
    pub kind: String,
    /// 原文件字节数（新建文件时为 0）。
    pub size: i64,
}

/// `write_file` 的 Executor 实现。
pub struct WriteFileExecutor {
    policy: Arc<Policy>,
    /// 快照仓库（`None` = 不落快照，仅用于不关心回滚的测试装配）。
    snapshots: Option<Arc<SnapshotStore>>,
}

impl WriteFileExecutor {
    pub fn new(policy: Arc<Policy>, snapshots: Option<Arc<SnapshotStore>>) -> Self {
        Self { policy, snapshots }
    }

    /// 解析参数：`(path, content)`。任何缺失/非法都在触达 IO 之前拒绝。
    fn parse_args(&self, args: &serde_json::Value) -> Result<(PathBuf, String), ExecError> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::BadArgs("write_file: path 不能为空".to_string()))?;

        // content 允许为空串（合法语义 = 清空文件），但**必须存在该字段**：
        // 把「忘传 content」当成「清空文件」是最危险的一种宽容。
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ExecError::BadArgs("write_file: content 不能为空（清空文件请显式传空串）".to_string()))?;

        Ok((PathBuf::from(path), content.to_string()))
    }
}

#[async_trait]
impl Executor for WriteFileExecutor {
    fn tool_name(&self) -> &'static str {
        // 服务端真源：`internal/plugins/fs/manifest.json` 的 `tools[].name`
        "write_file"
    }

    fn limits(&self) -> Limits {
        // 写入比读取重（可能几 MB + fsync），但仍要早于服务端超时失败
        Limits {
            timeout: Duration::from_secs(30),
            ..Limits::default()
        }
    }

    /// 🔴 写入目标末级**允许不存在**（`write_file` = 创建或覆盖）。
    ///
    /// 若不覆写，`Guarded` 的预校验会退回默认的 [`PathGate::Existing`]，
    /// 用「目标必须已存在」的闸门把每一次**新建**直接拒掉 —— 2026-12 会话
    /// d9763577 里 `build.sh` / `run.sh` / `.harness/todo.json` 连续失败即此因。
    fn path_gate(&self) -> PathGate {
        PathGate::WriteTarget
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &serde_json::Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let (raw_path, content) = self.parse_args(args)?;

        // 🔴 措施⑤：CRLF→LF 归一（对齐 fs.go:250）。必须在体积校验之前做，
        //    否则 CRLF 文本会因多出的 \r 而误触上限。
        let new_content = normalize_write_content(&content);

        // 🔴 措施②：体积上限 —— **拒绝而非截断**。
        if new_content.len() > WRITE_MAX_BYTES {
            return Err(ExecError::BadArgs(format!(
                "write_file: 内容 {} 字节超过端侧上限 {} 字节，已拒绝写入（截断写入会破坏文件，请分批写）",
                new_content.len(),
                WRITE_MAX_BYTES
            )));
        }

        // 🔴 措施①：写入专用路径闸门（两段式，2026-12 对齐能力代理通路）。
        //
        // 语义：末级可不存在；父目录缺失时，只要**最近存在的祖先**在白名单根内，
        // 就补建缺失的父目录（`Policy` 内部顺序：归属校验 → create_dir_all → 复跑严格四闸）。
        // 修复前这里走严格版 `check_path_for_write_input`，于是一个崭新工作区里
        // 首次写 `.harness/todo.json` 会被 `PathNotFound` 打断，导致 todo / create_plan
        // 全部失败（2026-12 实测事故）。
        let real = self
            .policy
            .check_path_for_write_input_creating_parents(&raw_path)?;
        let shown = fs_util::shown(&real);

        // 读取旧内容用于 diff 与「是否覆盖」判定。
        // 旧内容读取失败不该阻断写入（例如旧文件是二进制），但要区分「不存在」与「其它错误」。
        let exists = tokio::fs::metadata(&real).await.is_ok();
        let old_text = if exists {
            match fs_util::read_text_file(&real, &shown).await {
                Ok((text, _)) => text,
                // 旧文件是二进制 / 非 UTF-8：无法算文本 diff，用空串代替（diff 会显示为全新增）。
                // 这不算错误：write_file 的语义就是整体覆盖。
                Err(_) => String::new(),
            }
        } else {
            String::new()
        };

        // 🔴 措施④：写前快照基线。只对「已存在的文件」做快照——新建文件无内容可回滚。
        //
        // 快照 ID 与元数据一并构造：服务端要落成一行快照记录并在 UI 展示，
        // 光有 ID 不够（用户看不出改的是哪个文件），故带上相对路径与大小。
        let snapshot_ref = match (&self.snapshots, exists) {
            (Some(store), true) => {
                let id = store
                    .commit_baseline("write_file", &real)
                    .await
                    .map_err(|e| ExecError::Io(format!("快照基线失败: {e}")))?;
                Some(SnapshotRef {
                    id,
                    // 用**相对路径**：服务端与 UI 都以工作区相对路径为键。
                    path: raw_path.to_string_lossy().into_owned(),
                    kind: "before".to_string(),
                    size: old_text.len() as i64,
                })
            }
            _ => None,
        };

        // 🔴 措施③：原子写。失败时目标文件保持原样。
        if let Err(e) = fs_util::atomic_write(&real, &new_content).await {
            // 写入失败 → 无论快照是否成功，都尝试恢复基线，保证「失败即原样」。
            if let (Some(store), Some(snap)) = (&self.snapshots, &snapshot_ref) {
                let _ = store.restore(&snap.id).await;
            }
            return Err(e);
        }

        let d = build_file_diff(&shown.to_string_lossy(), &old_text, &new_content);
        let verb = if exists { "已覆盖" } else { "已写入" };
        let content_text = format!(
            "{} {}（+{}/-{} 行）\n\n{}",
            verb,
            shown.display(),
            d.additions,
            d.deletions,
            unified_diff(&d)
        );

        Ok(ExecOutput::untrusted(
            serde_json::to_value(WriteFileResult {
                content: content_text,
                path: shown.to_string_lossy().into_owned(),
                overwritten: exists,
                bytes_written: new_content.len(),
                diff: d,
                snapshot: snapshot_ref,
            })
            .map_err(|e| ExecError::Io(e.to_string()))?,
        ))
    }
}

/// 构造一个**不落快照**的写入执行器（供只需要写能力的装配点与单测使用）。
#[must_use]
pub fn write_file_executor(policy: Arc<Policy>) -> WriteFileExecutor {
    WriteFileExecutor::new(policy, None)
}

/// 供 `edit_file` 复用：读取目标文本 + 快照基线的组合（写入前的统一准备）。
///
/// ## 返回 `(原文, Option<SnapshotRef>)`（2026-12 阶段 A）
///
/// 原先第二项只有快照 ID（`Option<String>`）。服务端要把端侧快照落成一行记录
/// 并在 UI 展示，光有 ID 不够——还需要**路径**（否则用户看到一串随机 ID 无从
/// 判断改的是哪个文件）与**大小**（显示占用）。故改为与 `write_file` 同形的
/// [`SnapshotRef`]，避免两个写入工具的回传口径漂移。
///
/// 因此新增 `raw_path` 入参：快照里要落的是**相对路径**（相对会话工作区根），
/// 而 `real` 是本机绝对路径，二者不能互推（Windows 绝对路径还会带 `\\?\` 前缀）。
pub(crate) async fn prepare_write(
    store: Option<&SnapshotStore>,
    tool: &str,
    real: &std::path::Path,
    raw_path: &std::path::Path,
) -> Result<(String, Option<SnapshotRef>), ExecError> {
    let shown = fs_util::shown(real);
    let (text, _) = fs_util::read_text_file(real, &shown).await?;
    let snap = match store {
        Some(store) => {
            let id = store
                .commit_baseline(tool, real)
                .await
                .map_err(|e| ExecError::Io(format!("快照基线失败: {e}")))?;
            Some(SnapshotRef {
                id,
                // 用**相对路径**：与 `write_file` 保持同一口径（服务端/UI 均以此为键）。
                path: raw_path.to_string_lossy().into_owned(),
                kind: "before".to_string(),
                size: text.len() as i64,
            })
        }
        None => None,
    };
    Ok((text, snap))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::NoopSink;
    use serde_json::json;

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt", "run", Duration::from_secs(30), 0)
    }

    fn exec_of(root: &std::path::Path) -> WriteFileExecutor {
        WriteFileExecutor::new(
            Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new())),
            None,
        )
    }

    async fn write(
        root: &std::path::Path,
        args: serde_json::Value,
    ) -> Result<WriteFileResult, ExecError> {
        let out = exec_of(root).execute(&ctx(), &args, &NoopSink).await?;
        Ok(serde_json::from_value(out.result).expect("结果应可解码"))
    }

    /// 🔴 **必须走真实 `Guarded` 包装**才能覆盖生产链路。
    ///
    /// 2026-12 二次事故的关键教训：上面那些直接调 `exec_of(root).execute(...)` 的用例
    /// **绕过了 `Guarded`**，于是一个「`Guarded` 预校验把 write_file 新建动作全拒掉」
    /// 的缺陷在单测里完全看不见（185 个用例全绿，生产链路却 4 连挂）。
    /// 凡是涉及「预校验 / 闸门 / 白名单」的路径，都必须从 `Guarded` 入口进。
    async fn write_guarded(
        root: &std::path::Path,
        args: serde_json::Value,
    ) -> Result<WriteFileResult, ExecError> {
        use crate::security::guard::{AuditSink, Guarded, NullAuditSink};

        let policy = Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new()));
        let guarded = Guarded::new(
            WriteFileExecutor::new(Arc::clone(&policy), None),
            policy,
            Arc::new(NullAuditSink) as Arc<dyn AuditSink>,
        );
        let out = guarded.execute(&ctx(), &args, &NoopSink).await?;
        Ok(serde_json::from_value(out.result).expect("结果应可解码"))
    }

    /// 🔴 2026-12 二次事故（会话 d9763577 新 run）：`write_file` 新建文件在**真实链路**
    /// （经 `Guarded` 预校验）必须成功。
    ///
    /// 缺陷形态：`Guarded` 的「② 参数路径闸」一律用 `check_path_input`
    /// （要求**末级已存在**），而 `write_file` 的语义是「创建**或**覆盖」。
    /// 于是项目根下新建 `build.sh` / `run.sh` 全部死在预校验，报错路径还是
    /// **完整文件名**（闸门取末级），而 inner 的写闸门只可能报 parent ——
    /// 这个「报错粒度不一致」就是缺陷藏在预校验层而非执行层的指纹。
    #[tokio::test]
    async fn guarded_write_creates_new_file_at_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");

        let res = write_guarded(tmp.path(), json!({"path": "build.sh", "content": "echo hi\n"}))
            .await
            .expect("经 Guarded 新建根目录文件应成功（缺陷形态下报 path_not_found）");
        // 回显是**绝对路径**（`shown` 的形态），故校验文件名而非原样字面量。
        assert!(
            res.path.ends_with("build.sh"),
            "回显路径应以 build.sh 结尾，实际 {}",
            res.path
        );
        assert!(!res.overwritten, "新建文件 overwritten 应为 false");
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("build.sh")).expect("read"),
            "echo hi\n"
        );
    }

    /// 同一条真实链路：空工作区首次写 `.harness/todo.json`（父目录也不存在）必须成功。
    ///
    /// 与上面分两个用例：上面只考「末级不存在」，这里考「末级 + 父目录都不存在」，
    /// 两者在缺陷形态下报的都是 path_not_found，但修复点分别是预校验闸门与两段式建目录。
    #[tokio::test]
    async fn guarded_write_creates_harness_dir_in_empty_workspace() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        assert!(!tmp.path().join(".harness").exists(), "前提：目录尚不存在");

        write_guarded(
            tmp.path(),
            json!({"path": ".harness/todo.json", "content": "[]"}),
        )
        .await
        .expect("经 Guarded 在空工作区写 .harness/todo.json 应成功");

        assert!(
            tmp.path().join(".harness").is_dir(),
            "磁盘上必须真实出现 .harness"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".harness").join("todo.json")).expect("read"),
            "[]"
        );
    }

    /// 真实链路下白名单边界仍不得被放宽：根外目标必须拒绝。
    #[tokio::test]
    async fn guarded_write_still_rejects_outside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let err = write_guarded(
            &root,
            json!({"path": outside.join("evil.sh").to_string_lossy(), "content": "x"}),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert!(
            !outside.join("evil.sh").exists(),
            "白名单外绝不能产生文件"
        );
    }

    #[tokio::test]
    async fn creates_new_file() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let res = write(
            tmp.path(),
            json!({"path": tmp.path().join("a.txt").to_string_lossy(), "content": "hello\n"}),
        )
        .await
        .expect("应写入成功");
        assert!(!res.overwritten, "新建文件不该标记为覆盖");
        assert_eq!(res.diff.additions, 1);
        assert_eq!(res.diff.deletions, 0);
        assert!(res.snapshot.is_none(), "新建文件无内容可回滚，不该有快照");
        let got = std::fs::read_to_string(tmp.path().join("a.txt")).expect("read");
        assert_eq!(got, "hello\n");
    }

    #[tokio::test]
    async fn overwrites_existing_file() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "old\n").expect("seed");
        let res = write(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "content": "new\n"}),
        )
        .await
        .expect("应覆盖成功");
        assert!(res.overwritten);
        assert_eq!(res.diff.deletions, 1);
        assert_eq!(res.diff.additions, 1);
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "new\n");
    }

    #[tokio::test]
    async fn normalizes_crlf_to_lf() {
        // 跨端一致性关键：Windows 端写入也必须产出 LF，否则与服务端字节不同。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        write(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "content": "a\r\nb\r\n"}),
        )
        .await
        .expect("应写入成功");
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "a\nb\n");
    }

    #[tokio::test]
    async fn empty_content_clears_file() {
        // 显式空串是合法语义（清空），与「缺字段」必须区分开。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "old\n").expect("seed");
        write(tmp.path(), json!({"path": f.to_string_lossy(), "content": ""}))
            .await
            .expect("应写入成功");
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "");
    }

    #[tokio::test]
    async fn missing_content_field_is_rejected() {
        // 「忘传 content」绝不能被当成「清空文件」。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "keep\n").expect("seed");
        let err = write(tmp.path(), json!({"path": f.to_string_lossy()})).await
            .expect_err("缺 content 必须报错");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "keep\n",
            "报错时不得改动文件"
        );
    }

    #[tokio::test]
    async fn rejects_oversize_content_without_truncating() {
        // 关键哨兵：超限必须**拒绝**，且原文件一字不动（截断写入会静默毁数据）。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "keep\n").expect("seed");
        let huge = "x".repeat(WRITE_MAX_BYTES + 1);
        let err = write(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "content": huge}),
        )
        .await
        .expect_err("超限必须拒绝");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "keep\n");
    }

    #[tokio::test]
    async fn rejects_path_outside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::create_dir_all(&other).expect("mkdir");
        let err = write(
            &root,
            json!({"path": other.join("a.txt").to_string_lossy(), "content": "x"}),
        )
        .await
        .expect_err("越界必须拒绝");
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_directory_target() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let dir = tmp.path().join("adir");
        std::fs::create_dir(&dir).expect("mkdir");
        let err = write(
            tmp.path(),
            json!({"path": dir.to_string_lossy(), "content": "x"}),
        )
        .await
        .expect_err("目录不能作为写入目标");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }

    #[tokio::test]
    async fn creates_missing_parent_dirs_in_empty_workspace() {
        // 2026-12 事故回归：task.dispatch 直连写通道此前走严格闸门，
        // 空工作区首次写 `.harness/todo.json` 会被 PathNotFound 拒掉，
        // 与能力代理通路语义不一致。现在两侧都补建缺失父目录。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let res = write(
            tmp.path(),
            json!({"path": ".harness/todo.json", "content": "[]"}),
        )
        .await
        .expect("空工作区首次写应成功");
        assert!(
            tmp.path().join(".harness").is_dir(),
            "磁盘上必须真实出现 .harness"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".harness").join("todo.json")).expect("read"),
            "[]"
        );
        assert!(!res.overwritten);
    }

    #[tokio::test]
    async fn missing_parent_outside_root_is_rejected_without_mkdir() {
        // 🔴 两段式不得在白名单外产生任何建目录副作用。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        std::fs::create_dir_all(&root).expect("mkdir root");
        let outside = tmp.path().join("outside").join("a").join("b");
        let err = write(
            &root,
            json!({"path": outside.join("x.txt").to_string_lossy(), "content": "x"}),
        )
        .await
        .expect_err("根外写入必须拒绝");
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert!(
            !tmp.path().join("outside").join("a").exists(),
            "拒绝时绝不得先 create_dir_all"
        );
    }

    #[tokio::test]
    async fn no_temp_file_left_behind() {
        // 原子写必须清理临时文件，不能污染用户目录。
        let tmp = tempfile::tempdir().expect("tmpdir");
        write(
            tmp.path(),
            json!({"path": tmp.path().join("a.txt").to_string_lossy(), "content": "x\n"}),
        )
        .await
        .expect("应写入成功");
        let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("readdir")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".hd-write-"))
            .collect();
        assert!(leftovers.is_empty(), "残留临时文件: {leftovers:?}");
    }
}
