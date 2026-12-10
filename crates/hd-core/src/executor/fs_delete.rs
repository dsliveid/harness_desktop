//! `delete_file` 端侧实现（2026-12 新增，补齐「清理 / 移动」类任务的闭环能力）。
//!
//! ## 为什么需要它
//!
//! 会话 d9763577 里模型已完成文件迁移，却在收尾时如实报告「本会话没有删除
//! 工具，以下文件我无法移除」，留下 4 个残留文件无法清理。核查确认服务端与
//! 端侧**双双没有**删除能力 —— 任何「移动（=复制+删除）」「清理临时文件」
//! 「删除废弃文件」的任务都无法闭环。
//!
//! ## 与服务端逐字一致的行为契约
//!
//! 真源：`harness_go/internal/plugins/fs/fs.go` 的 `invokeDeleteFile`。
//! - 入参 `{path}`；
//! - 目标不存在 → `PathNotFound`；
//! - 目标是目录 → `BadArgs`（**绝不递归删除**）；
//! - 成功 → `"已删除 <path>（快照 <id>，可回滚）"`。
//!
//! ## 🔴 安全设计（三条，勿简化）
//!
//! 1. **只删文件，绝不递归删目录**。目录删除是「一条指令清空工作区」的入口，
//!    而模型输入不可信（提示注入 / 路径幻觉 / 拼写错误）。闸门之后再 `metadata`
//!    确认是文件，目录一律 `BadArgs`。
//! 2. **目标必须存在**。故 [`Executor::path_gate`] 用默认的
//!    [`PathGate::Existing`]（与 `write_file` 的 `WriteTarget` 相反）：
//!    删除不存在的路径是调用方错误，不该当成「已删除」静默成功。
//! 3. **删除前落快照**。删除不可逆，`SnapshotStore::commit_baseline` 让误删
//!    可回滚；快照失败则拒绝删除（宁可删不掉，不能删了没法救）。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::executor::fs_write::SnapshotRef;
use crate::executor::{ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
use crate::security::guard::Policy;
use crate::snapshot::SnapshotStore;

/// `delete_file` 的 Executor 实现。
pub struct DeleteFileExecutor {
    policy: Arc<Policy>,
    /// 快照仓库（`None` = 不落快照，仅用于单测装配）。
    snapshots: Option<Arc<SnapshotStore>>,
}

impl DeleteFileExecutor {
    pub fn new(policy: Arc<Policy>, snapshots: Option<Arc<SnapshotStore>>) -> Self {
        Self { policy, snapshots }
    }

    /// 解析参数：`path`。缺失或空白在触达 IO 之前拒绝。
    fn parse_args(&self, args: &serde_json::Value) -> Result<PathBuf, ExecError> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::BadArgs("delete_file: path 不能为空".to_string()))?;
        Ok(PathBuf::from(path))
    }
}

#[async_trait]
impl Executor for DeleteFileExecutor {
    fn tool_name(&self) -> &'static str {
        // 服务端真源：`internal/plugins/fs/manifest.json` 的 `tools[].name`
        "delete_file"
    }

    fn limits(&self) -> Limits {
        // 删除是轻量元数据操作，但仍要早于服务端超时失败。
        Limits {
            timeout: Duration::from_secs(15),
            ..Limits::default()
        }
    }

    // 注意：**不覆写** `path_gate()`。
    //
    // 默认值 `PathGate::Existing` 正是删除要的语义：`Guarded` 的预校验会用
    // `check_path_input`（要求目标已存在）先挡一道。这与 `write_file` 相反
    // （那边覆写成 `WriteTarget` 因为新建文件末级天然不存在）。

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &serde_json::Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let raw_path = self.parse_args(args)?;

        // ① 路径闸门：relative 归一 + 三闸（.. / 绝对路径 / 组件级归属）。
        //    用 `check_path_input`（要求存在）而非 `check_path_for_write*`：
        //    删除的目标必须是已存在的真实路径。
        let real = self.policy.check_path_input(&raw_path)?;

        // ② 🔴 必须是普通文件，目录一律拒绝（绝不递归删除）。
        //
        //    这一步不能省：底层 `remove_file` 对目录本来也会失败，但错误形态是
        //    系统的 `IsADirectory`，模型读不懂「为什么不让我删」。这里主动给出
        //    可行动的文案，让模型知道该逐个删文件或交给用户。
        let meta = tokio::fs::symlink_metadata(&real).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ExecError::PathNotFound {
                    path: raw_path.to_string_lossy().into_owned(),
                }
            } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                ExecError::PathDenied {
                    path: raw_path.to_string_lossy().into_owned(),
                    reason: crate::executor::DenyReason::OutsideRoots,
                }
            } else {
                ExecError::Io(format!("读取 {} 元信息失败：{e}", real.display()))
            }
        })?;

        // 软链：解到真实目标再判类型（悬空链接直接拒绝，防「删软链却动了别处」）。
        let is_dir = if meta.file_type().is_symlink() {
            match tokio::fs::metadata(&real).await {
                Ok(m) => m.is_dir(),
                Err(_) => {
                    // 悬空软链：目标已不存在。按「不是普通文件」处理，
                    // 既不递归也不顺着链接去删外面的东西。
                    return Err(ExecError::BadArgs(format!(
                        "delete_file: {} 是悬空软链接，已拒绝（请先确认其指向）",
                        raw_path.display()
                    )));
                }
            }
        } else {
            meta.is_dir()
        };

        if is_dir {
            return Err(ExecError::BadArgs(format!(
                "delete_file: {} 是目录，本工具只删单个文件、不递归删除目录。\
                 如需清理目录内容请逐个删除其中文件，或由用户手工处理",
                raw_path.display()
            )));
        }

        // ③ 删除前落快照（失败即拒绝删除）。
        //
        //    删除不可逆：write_file 还能靠旧内容回滚，删除一旦落盘原内容就没了。
        //    沿用 S10 铁律「先快照后落盘」—— 宁可删不掉，也不能删了没法救。
        //
        //    回传**对象**而非裸 ID（2026-12 阶段 A）：与 write_file / edit_file 同一口径，
        //    服务端据此落一行快照记录并在 UI 展示，需要路径（相对）与大小。
        //    大小直接取删除前的 `meta.len()`（此刻文件还在，无需再读一遍内容）。
        let snapshot: Option<SnapshotRef> = match &self.snapshots {
            Some(store) => {
                let id = store
                    .commit_baseline("delete_file", &real)
                    .await
                    .map_err(|e| ExecError::Io(format!("删除前快照失败（已拒绝删除）: {e}")))?;
                Some(SnapshotRef {
                    id,
                    // 与写入面同口径：只回传相对路径。
                    path: raw_path.to_string_lossy().into_owned(),
                    kind: "before".to_string(),
                    size: meta.len() as i64,
                })
            }
            None => None,
        };

        // ④ 执行删除。
        tokio::fs::remove_file(&real).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ExecError::PathNotFound {
                    path: raw_path.to_string_lossy().into_owned(),
                }
            } else {
                ExecError::Io(format!("删除 {} 失败：{e}", real.display()))
            }
        })?;

        let shown = crate::executor::fs_util::shown(&real);
        let content = match &snapshot {
            Some(snap) => format!("已删除 {}（快照 {}，可回滚）", shown.display(), snap.id),
            None => format!("已删除 {}", shown.display()),
        };

        Ok(ExecOutput::untrusted(serde_json::json!({
            "content": content,
            "path": shown.to_string_lossy(),
            "snapshot": snapshot,
        })))
    }
}

/// 构造一个**不落快照**的删除执行器（供只需要删除能力的装配点与单测使用）。
#[must_use]
pub fn delete_file_executor(policy: Arc<Policy>) -> DeleteFileExecutor {
    DeleteFileExecutor::new(policy, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::{ExecCtx, NoopSink};
    use serde_json::json;

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt-del", "run-del", Duration::from_secs(10), 0)
    }

    fn exec_of(root: &std::path::Path) -> DeleteFileExecutor {
        DeleteFileExecutor::new(
            Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new())),
            None,
        )
    }

    #[tokio::test]
    async fn deletes_existing_file_and_it_disappears_from_disk() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let target = tmp.path().join("probe.txt");
        tokio::fs::write(&target, b"tmp").await.expect("setup");

        let out = exec_of(tmp.path())
            .execute(&ctx(), &json!({"path": "probe.txt"}), &NoopSink)
            .await
            .expect("删除已存在文件应成功");

        assert!(
            !target.exists(),
            "删除后磁盘上必须真实消失（缺陷形态下文件仍在）"
        );
        let text = out.result["content"].as_str().unwrap_or_default();
        assert!(text.contains("已删除"), "回显应说明已删除，实际 {text}");
    }

    /// 阶段 A 回归哨兵：`snapshot` 必须是**对象**（不是裸 ID 字符串），
    /// 带相对路径、`kind=before` 与删除前文件大小。
    #[tokio::test]
    async fn snapshot_is_object_with_path_and_before_kind() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let body = b"tmp-content";
        tokio::fs::write(tmp.path().join("probe.txt"), body)
            .await
            .expect("setup");

        let exec = DeleteFileExecutor::new(
            Arc::new(Policy::new(vec![tmp.path().to_path_buf()], Vec::new())),
            Some(Arc::new(SnapshotStore::new(tmp.path().join("snapshots")))),
        );
        let out = exec
            .execute(&ctx(), &json!({"path": "probe.txt"}), &NoopSink)
            .await
            .expect("删除已存在文件应成功");

        let snap = &out.result["snapshot"];
        assert!(snap.is_object(), "snapshot 必须是对象，实际 {snap}");
        assert_eq!(snap["path"], "probe.txt", "必须回传相对路径");
        assert_eq!(snap["kind"], "before");
        assert_eq!(snap["size"].as_i64(), Some(body.len() as i64));
        assert!(
            !snap["id"].as_str().unwrap_or_default().is_empty(),
            "快照 ID 不能为空，实际 {snap}"
        );
    }

    #[tokio::test]
    async fn missing_target_reports_not_found() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let err = exec_of(tmp.path())
            .execute(&ctx(), &json!({"path": "ghost.txt"}), &NoopSink)
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathNotFound { .. }), "{err:?}");
    }

    /// 🔴 目录必须显式拒绝，且**绝不能**被递归删掉。
    #[tokio::test]
    async fn directory_is_rejected_and_left_intact() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let dir = tmp.path().join("keep_me");
        tokio::fs::create_dir(&dir).await.expect("mkdir");
        tokio::fs::write(dir.join("inner.txt"), b"x")
            .await
            .expect("setup inner");

        let err = exec_of(tmp.path())
            .execute(&ctx(), &json!({"path": "keep_me"}), &NoopSink)
            .await
            .unwrap_err();

        assert!(matches!(err, ExecError::BadArgs(_)), "目录应报 BadArgs: {err:?}");
        assert!(dir.is_dir(), "目录本身必须仍在");
        assert!(
            dir.join("inner.txt").exists(),
            "目录内文件绝不能被递归删除"
        );
    }

    #[tokio::test]
    async fn outside_root_is_rejected_and_file_survives() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        tokio::fs::create_dir_all(&root).await.expect("mkdir root");
        tokio::fs::create_dir_all(&outside).await.expect("mkdir outside");
        let victim = outside.join("victim.txt");
        tokio::fs::write(&victim, b"x").await.expect("setup");

        let err = exec_of(&root)
            .execute(
                &ctx(),
                &json!({"path": victim.to_string_lossy()}),
                &NoopSink,
            )
            .await
            .unwrap_err();

        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert!(victim.exists(), "白名单外文件绝不能被删除");
    }

    #[tokio::test]
    async fn empty_path_is_rejected_before_touching_disk() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let err = exec_of(tmp.path())
            .execute(&ctx(), &json!({"path": "   "}), &NoopSink)
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }
}
