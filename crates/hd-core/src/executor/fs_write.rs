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
use crate::executor::{ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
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
    /// 写入前快照 ID（新建文件时为 `None`，因为无内容可回滚）。
    pub snapshot: Option<String>,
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

        // 🔴 措施①：写入专用路径闸门（末级可不存在，父目录须在根内）。
        // `*_input` 版本先做相对路径归一（工作区根拼接），再做四道闸。
        let real = self.policy.check_path_for_write_input(&raw_path)?;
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
        let snapshot_id = match (&self.snapshots, exists) {
            (Some(store), true) => Some(
                store
                    .commit_baseline("write_file", &real)
                    .await
                    .map_err(|e| ExecError::Io(format!("快照基线失败: {e}")))?,
            ),
            _ => None,
        };

        // 🔴 措施③：原子写。失败时目标文件保持原样。
        if let Err(e) = fs_util::atomic_write(&real, &new_content).await {
            // 写入失败 → 无论快照是否成功，都尝试恢复基线，保证「失败即原样」。
            if let (Some(store), Some(id)) = (&self.snapshots, &snapshot_id) {
                let _ = store.restore(id).await;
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
                snapshot: snapshot_id,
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
pub(crate) async fn prepare_write(
    store: Option<&SnapshotStore>,
    tool: &str,
    real: &std::path::Path,
) -> Result<(String, Option<String>), ExecError> {
    let shown = fs_util::shown(real);
    let (text, _) = fs_util::read_text_file(real, &shown).await?;
    let snap = match store {
        Some(store) => Some(
            store
                .commit_baseline(tool, real)
                .await
                .map_err(|e| ExecError::Io(format!("快照基线失败: {e}")))?,
        ),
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
