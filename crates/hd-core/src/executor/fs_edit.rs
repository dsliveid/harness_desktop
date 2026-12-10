//! `edit_file` 端侧实现（**精确替换编辑**，见 [`super::fs_util`] 写入面各节）。
//!
//! ## 与 `write_file` 的关键区别
//!
//! `write_file` 是「整体覆盖」，本工具是「精确替换」。因此多了一道**唯一命中**
//! 约束——它不是繁琐，而是防「改错地方」的核心机制：
//!
//! - `old_string` 命中 0 次 → 报错（模型对原文的认知与现实不符，必须先 `read_file`）；
//! - 命中 >1 次且未传 `replace_all=true` → 报错（无法确定改哪一处，猜测必然出错）；
//! - 命中 1 次 → 替换；
//! - `replace_all=true` → 全量替换（这是唯一合法出口，否则批量替换只能靠模型重复 N 次）。
//!
//! ## 行为必须与服务端逐字一致
//!
//! 真源：`harness_go/internal/plugins/fs/fs.go:269` `invokeEditFile`。
//! 三条错误文案、成功文案的形状都逐字对齐——切换执行面时模型不该察觉工具换了。
//!
//! ## 安全措施
//!
//! 除复用 [`write_file`](super::fs_write) 的原子写 / 快照 / 体积上限外，
//! 本工具**额外**做二进制与 UTF-8 严格校验：编辑二进制文件毫无意义且必然损坏它。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::executor::fs_util::{
    self, build_file_diff, normalize_write_content, unified_diff, WRITE_MAX_BYTES,
};
use crate::executor::fs_write::{prepare_write, SnapshotRef};
use crate::executor::{ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
use crate::security::guard::Policy;
use crate::snapshot::SnapshotStore;

#[cfg(test)]
use std::path::Path;

/// 一次 `edit_file` 的结果载荷。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EditFileResult {
    /// 与服务端同形的文本：`"已编辑 <path>（+N/-M 行）\n\n<unified diff>"`。
    pub content: String,
    /// 回显路径（展示形态）。
    pub path: String,
    /// 实际替换次数（`replace_all=true` 时可能 >1）。
    pub replacements: usize,
    /// 写入字节数（归一后的 UTF-8 字节长度）。
    pub bytes_written: usize,
    /// 文件级 diff。
    pub diff: fs_util::FileDiff,
    /// 写入前快照（本工具目标必定已存在，故恒为 `Some`，除非装配时未注入仓库）。
    ///
    /// ## 为什么是对象而不是纯 ID（2026-12 阶段 A 修正）
    ///
    /// 与 [`WriteFileResult`](super::fs_write::WriteFileResult) 同一口径：服务端要把它
    /// 落成一行快照记录并在 UI 上展示，至少还需要**路径**与**大小**。只回传裸 ID
    /// 会让服务端再猜一次「这串 ID 改的是哪个文件」。
    pub snapshot: Option<SnapshotRef>,
}

/// `edit_file` 的 Executor 实现。
pub struct EditFileExecutor {
    policy: Arc<Policy>,
    snapshots: Option<Arc<SnapshotStore>>,
}

impl EditFileExecutor {
    pub fn new(policy: Arc<Policy>, snapshots: Option<Arc<SnapshotStore>>) -> Self {
        Self { policy, snapshots }
    }

    /// 解析参数：`(path, old_string, new_string, replace_all)`。
    fn parse_args(&self, args: &serde_json::Value) -> Result<(PathBuf, String, String, bool), ExecError> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::BadArgs("edit_file: path 不能为空".to_string()))?;

        let old_string = args
            .get("old_string")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ExecError::BadArgs("edit_file: old_string 不能为空".to_string()))?;
        if old_string.is_empty() {
            // 空 old_string 会在原文里「匹配一切」，语义等价于整体覆盖 → 明确拒绝，
            // 并把用户引向正确工具。出处：fs.go:282-284。
            return Err(ExecError::BadArgs(
                "edit_file: old_string 不能为空（创建新文件请用 write_file）".to_string(),
            ));
        }

        // new_string 允许为空串（语义 = 删除匹配到的内容），但必须存在该字段。
        let new_string = args
            .get("new_string")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ExecError::BadArgs("edit_file: new_string 不能为空（删除内容请显式传空串）".to_string())
            })?;

        let replace_all = args
            .get("replace_all")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        Ok((
            PathBuf::from(path),
            old_string.to_string(),
            new_string.to_string(),
            replace_all,
        ))
    }
}

#[async_trait]
impl Executor for EditFileExecutor {
    fn tool_name(&self) -> &'static str {
        // 服务端真源：`internal/plugins/fs/manifest.json` 的 `tools[].name`
        "edit_file"
    }

    fn limits(&self) -> Limits {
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
        let (raw_path, old_string, new_string, replace_all) = self.parse_args(args)?;

        // 目标必须**已存在**：编辑不存在的文件是调用方错误，不能悄悄降级成创建。
        // 因此用 check_path（要求存在）而非 check_path_for_write。
        let real = self.policy.check_path_input(&raw_path)?;
        let shown = fs_util::shown(&real);

        // 读原文 + 建快照基线（共用 helper，避免两处口径漂移）。
        // `raw_path` 一并传入：快照里要落的是**相对路径**（服务端/UI 的键）。
        let (text, snapshot_ref) =
            prepare_write(self.snapshots.as_deref(), "edit_file", &real, &raw_path).await?;

        let normalized_old = normalize_write_content(&old_string);
        let normalized_new = normalize_write_content(&new_string);

        // 唯一命中校验（三条分支与服务端 fs.go:291-304 完全对应）。
        let count = text.matches(&normalized_old).count();
        match count {
            0 => {
                return Err(ExecError::BadArgs(format!(
                    "edit_file: old_string 在 {} 中未命中（先 read_file 确认原文）",
                    shown.display()
                )));
            }
            1 => {}
            n if !replace_all => {
                return Err(ExecError::BadArgs(format!(
                    "edit_file: old_string 在 {} 中命中 {n} 次，必须唯一（扩大上下文，或传 replace_all=true 全量替换）",
                    shown.display()
                )));
            }
            _ => {}
        }

        let new_text = if replace_all {
            text.replace(&normalized_old, &normalized_new)
        } else {
            text.replacen(&normalized_old, &normalized_new, 1)
        };
        let replacements = if replace_all { count } else { 1 };

        // 体积上限：编辑后的结果同样受约束（拒绝而非截断）。
        if new_text.len() > WRITE_MAX_BYTES {
            return Err(ExecError::BadArgs(format!(
                "edit_file: 编辑后内容 {} 字节超过端侧上限 {} 字节，已拒绝写入",
                new_text.len(),
                WRITE_MAX_BYTES
            )));
        }

        if let Err(e) = fs_util::atomic_write(&real, &new_text).await {
            // 写入失败 → 用快照恢复基线，保证「失败即原样」。
            if let (Some(store), Some(snap)) = (&self.snapshots, &snapshot_ref) {
                let _ = store.restore(&snap.id).await;
            }
            return Err(e);
        }

        let d = build_file_diff(&shown.to_string_lossy(), &text, &new_text);
        let content_text = format!(
            "已编辑 {}（+{}/-{} 行）\n\n{}",
            shown.display(),
            d.additions,
            d.deletions,
            unified_diff(&d)
        );

        Ok(ExecOutput::untrusted(
            serde_json::to_value(EditFileResult {
                content: content_text,
                path: shown.to_string_lossy().into_owned(),
                replacements,
                bytes_written: new_text.len(),
                diff: d,
                snapshot: snapshot_ref,
            })
            .map_err(|e| ExecError::Io(e.to_string()))?,
        ))
    }
}

/// 供装配点与单测使用的不落快照构造。
#[must_use]
pub fn edit_file_executor(policy: Arc<Policy>) -> EditFileExecutor {
    EditFileExecutor::new(policy, None)
}

/// 供跨端一致性测试引用：本工具接受的参数名（必须与服务端 manifest 逐字一致）。
pub const EDIT_FILE_ARG_KEYS: [&str; 4] = ["path", "old_string", "new_string", "replace_all"];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::NoopSink;
    use serde_json::json;

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt", "run", Duration::from_secs(30), 0)
    }

    fn exec_of(root: &Path) -> EditFileExecutor {
        EditFileExecutor::new(Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new())), None)
    }

    async fn edit(root: &Path, args: serde_json::Value) -> Result<EditFileResult, ExecError> {
        let out = exec_of(root).execute(&ctx(), &args, &NoopSink).await?;
        Ok(serde_json::from_value(out.result).expect("结果应可解码"))
    }

    #[tokio::test]
    async fn replaces_unique_occurrence() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "alpha\nbeta\ngamma\n").expect("seed");
        let res = edit(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "old_string": "beta", "new_string": "BETA"}),
        )
        .await
        .expect("应成功");
        assert_eq!(res.replacements, 1);
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "alpha\nBETA\ngamma\n"
        );
    }

    /// 阶段 A 回归哨兵：结果里的 `snapshot` 必须是**对象**（不是裸 ID 字符串），
    /// 且带相对路径与 `kind=before` —— 服务端据此落快照行并在 UI 展示。
    #[tokio::test]
    async fn snapshot_is_object_with_path_and_before_kind() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let seed = "alpha\nbeta\n";
        std::fs::write(tmp.path().join("a.txt"), seed).expect("seed");

        let exec = EditFileExecutor::new(
            Arc::new(Policy::new(vec![tmp.path().to_path_buf()], Vec::new())),
            Some(Arc::new(SnapshotStore::new(tmp.path().join("snapshots")))),
        );
        let out = exec
            .execute(
                &ctx(),
                &json!({"path": "a.txt", "old_string": "beta", "new_string": "BETA"}),
                &NoopSink,
            )
            .await
            .expect("应成功");

        let snap = &out.result["snapshot"];
        assert!(snap.is_object(), "snapshot 必须是对象，实际 {snap}");
        assert_eq!(snap["path"], "a.txt", "必须回传相对路径");
        assert_eq!(snap["kind"], "before");
        assert_eq!(snap["size"].as_i64(), Some(seed.len() as i64));
        assert!(
            !snap["id"].as_str().unwrap_or_default().is_empty(),
            "快照 ID 不能为空，实际 {snap}"
        );
    }

    #[tokio::test]
    async fn rejects_when_old_string_not_found() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "alpha\n").expect("seed");
        let err = edit(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "old_string": "zzz", "new_string": "x"}),
        )
        .await
        .expect_err("未命中必须报错");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "alpha\n");
    }

    #[tokio::test]
    async fn rejects_multiple_matches_without_replace_all() {
        // 🔴 关键哨兵：多命中且未显式要求全量替换时**必须报错**，
        //    猜一处去改是最容易「改错地方」的失败模式。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "dup\ndup\ndup\n").expect("seed");
        let err = edit(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "old_string": "dup", "new_string": "x"}),
        )
        .await
        .expect_err("多命中必须报错");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(
            err.to_string().contains("必须唯一"),
            "错误文案应提示唯一性约束：{err}"
        );
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "dup\ndup\ndup\n",
            "报错时文件不得被改动"
        );
    }

    #[tokio::test]
    async fn replaces_all_when_requested() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "dup\ndup\ndup\n").expect("seed");
        let res = edit(
            tmp.path(),
            json!({
                "path": f.to_string_lossy(),
                "old_string": "dup",
                "new_string": "x",
                "replace_all": true
            }),
        )
        .await
        .expect("应全量替换");
        assert_eq!(res.replacements, 3);
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "x\nx\nx\n");
    }

    #[tokio::test]
    async fn rejects_empty_old_string() {
        // 空 old_string 等价于「整体覆盖」，应引导去用 write_file。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "keep\n").expect("seed");
        let err = edit(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "old_string": "", "new_string": "x"}),
        )
        .await
        .expect_err("空 old_string 必须拒绝");
        assert!(err.to_string().contains("write_file"), "应提示改用 write_file：{err}");
    }

    #[tokio::test]
    async fn missing_new_string_is_rejected() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "keep\n").expect("seed");
        let err = edit(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "old_string": "keep"}),
        )
        .await
        .expect_err("缺 new_string 必须报错");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "keep\n");
    }

    #[tokio::test]
    async fn rejects_missing_target_file() {
        // 编辑不存在的文件必须是 NotFound，不能悄悄创建。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let err = edit(
            tmp.path(),
            json!({"path": tmp.path().join("nope.txt").to_string_lossy(),
                   "old_string": "a", "new_string": "b"}),
        )
        .await
        .expect_err("目标不存在必须报错");
        assert!(matches!(err, ExecError::PathNotFound { .. }), "{err:?}");
        assert!(!tmp.path().join("nope.txt").exists(), "不得创建文件");
    }

    #[tokio::test]
    async fn rejects_binary_file() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.bin");
        std::fs::write(&f, b"abc\0def").expect("seed");
        let err = edit(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "old_string": "abc", "new_string": "x"}),
        )
        .await
        .expect_err("二进制必须拒绝");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }

    #[tokio::test]
    async fn rejects_path_outside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let other = tmp.path().join("other");
        std::fs::create_dir_all(&root).expect("mkdir");
        std::fs::create_dir_all(&other).expect("mkdir");
        let victim = other.join("a.txt");
        std::fs::write(&victim, "secret\n").expect("seed");
        let err = edit(
            &root,
            json!({"path": victim.to_string_lossy(), "old_string": "secret", "new_string": "x"}),
        )
        .await
        .expect_err("越界必须拒绝");
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert_eq!(std::fs::read_to_string(&victim).expect("read"), "secret\n");
    }

    #[tokio::test]
    async fn normalizes_crlf_in_args() {
        // 参数里的 CRLF 与服务端一样归一，否则 Windows 端匹配不到 LF 原文。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, "a\nb\n").expect("seed");
        let res = edit(
            tmp.path(),
            json!({"path": f.to_string_lossy(), "old_string": "a\r\n", "new_string": "X\n"}),
        )
        .await
        .expect("CRLF 参数应被归一后命中");
        assert_eq!(res.replacements, 1);
        assert_eq!(std::fs::read_to_string(&f).expect("read"), "X\nb\n");
    }

    #[tokio::test]
    async fn arg_keys_match_server_manifest() {
        // 跨端一致性哨兵：参数名必须与服务端 manifest 逐字一致，
        // 否则服务端派发的 args 键对不上（R1 式漂移的同型风险）。
        assert_eq!(EDIT_FILE_ARG_KEYS, ["path", "old_string", "new_string", "replace_all"]);
    }
}
