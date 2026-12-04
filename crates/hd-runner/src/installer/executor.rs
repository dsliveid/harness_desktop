//! 把已安装制品注册进本地工具表（文档 §4.2 第 3 步「注册到本地工具表」）。
//!
//! ## 🔴 注册路径唯一：`Router::register`
//!
//! 本文件**只**通过 [`Router::register`] 注册，绝不碰 `router.tools`（那是私有字段，
//! 且 `insert_guarded` 也是私有的）—— `router.rs:9-14` 的注释把这件事描述成
//! 「一段写不出来的代码」，本模块严格维持该性质：安装器再新，也不能成为绕过
//! [`hd_core::Guarded`] 的后门。
//!
//! ## 工具名必须是 `&'static str`
//!
//! [`hd_core::Executor::tool_name`] 返回 `&'static str`（编译期常量，避免运行期
//! 拼串被注入）。安装制品的名字来自网络，只能运行期确定，因此必须**一次性**把
//! 字符串提升为 `'static`。[`intern`] 用全局 `HashMap` 做驻留：同名只泄漏一次，
//! 内存上界 = 已装工具名去重后的总量（有限、单调），不会随安装次数增长。
//!
//! ## 制品执行协议（P2 定义，待 P1 制品格式定稿后对齐）
//!
//! ```text
//! stdin  ← 派发 args 的 JSON（服务端 TaskDispatchPayload.args 原样）
//! stdout → 结果 JSON（可解析则作为 result；不可解析则包成 {"stdout": "..."}）
//! stderr → 仅在非 0 退出码时用于错误文案（截断后拼接，不整体回显）
//! ```
//!
//! 选 stdin/stdout 而不是命令行参数：参数可能含任意字节（引号、换行、超长），
//! 走命令行要处理各平台转义差异，而管道是纯字节的，无转义歧义。
//!
//! ## 卸载的限制（明确记录，不假装完美）
//!
//! [`Router`] 没有（也不该有）`unregister`。卸载后要使工具从 `tool_names()` 中消失，
//! 必须**重建 Router**（`cli.rs` 的 `reload_policy` 分支就是重建语义）。因此宿主侧
//! 的推荐顺序是：卸载 → 重建 Router → 重新 [`apply_registration`] → 回执。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use hd_core::{ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};

use crate::installer::manifest::ArtifactKind;
use crate::installer::store::InstalledRecord;
use crate::router::Router;

/// 工具名驻留表：`String → &'static str`（同名只泄漏一次）。
fn intern(name: &str) -> &'static str {
    static TABLE: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();
    let table = TABLE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = match table.lock() {
        Ok(g) => g,
        // 锁中毒时退化为「每次泄漏一份」而不是 panic：泄漏一点内存远好过让整个
        // 安装流程崩掉（本锁内没有会 panic 的逻辑，正常永不中毒）。
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(existing) = guard.get(name) {
        return existing;
    }
    let leaked: &'static str = Box::leak(name.to_string().into_boxed_str());
    guard.insert(name.to_string(), leaked);
    leaked
}

/// 已安装制品的执行器。
///
/// 它只做「把 args 喂给入口程序、把 stdout 交回去」这一件事。安全约束（超时、
/// 输出截断、审计、路径白名单）全部由外层的 [`hd_core::Guarded`] 与本结构的
/// [`Limits`] 承担。
#[derive(Debug)]
pub struct InstalledToolExecutor {
    /// 工具名（`'static`，见模块注释）。
    name: &'static str,
    /// 入口可执行文件的绝对路径。
    entrypoint: PathBuf,
    /// 自带上限（Guarded 会与 ctx.deadline 取小）。
    limits: Limits,
}

impl InstalledToolExecutor {
    /// 默认超时：与 `hd_core::Limits::default()` 一致但更短（端侧先失败早回执）。
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

    /// 以工具名与入口路径构造。
    #[must_use]
    pub fn new(name: &'static str, entrypoint: impl Into<PathBuf>) -> Self {
        Self {
            name,
            entrypoint: entrypoint.into(),
            limits: Limits {
                timeout: Self::DEFAULT_TIMEOUT,
                max_output_bytes: 256 * 1024,
            },
        }
    }

    /// 覆盖上限（测试与个别长耗时工具用）。
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// 入口路径。
    #[must_use]
    pub fn entrypoint(&self) -> &Path {
        &self.entrypoint
    }

    /// 真正跑一次子进程。
    async fn run(
        &self,
        args: &serde_json::Value,
    ) -> Result<(Vec<u8>, Vec<u8>, std::process::ExitStatus), ExecError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut cmd = tokio::process::Command::new(&self.entrypoint);
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            // 子进程必须随本 future 一起死：否则超时后留下孤儿进程继续读工作区。
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| {
            ExecError::Io(format!("启动入口 {} 失败：{e}", self.entrypoint.display()))
        })?;

        let payload = serde_json::to_vec(args).unwrap_or_else(|_| b"null".to_vec());
        let mut stdin = child.stdin.take();
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();

        // 三路并发：写 stdin / 读 stdout / 读 stderr。
        // 顺序执行会死锁——子进程写满 stdout 管道后会阻塞，而我们还在写 stdin。
        let write_fut = async move {
            if let Some(mut si) = stdin.take() {
                let _ = si.write_all(&payload).await;
                let _ = si.shutdown().await;
            }
        };
        let read_out = async move {
            let mut buf = Vec::new();
            if let Some(mut so) = stdout.take() {
                let _ = so.read_to_end(&mut buf).await;
            }
            buf
        };
        let read_err = async move {
            let mut buf = Vec::new();
            if let Some(mut se) = stderr.take() {
                let _ = se.read_to_end(&mut buf).await;
            }
            buf
        };

        let ((), out, err, status) = tokio::join!(write_fut, read_out, read_err, child.wait());
        let status = status.map_err(|e| ExecError::Io(format!("等待子进程失败：{e}")))?;
        Ok((out, err, status))
    }
}

#[async_trait]
impl Executor for InstalledToolExecutor {
    fn tool_name(&self) -> &'static str {
        self.name
    }

    fn limits(&self) -> Limits {
        self.limits
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &serde_json::Value,
        sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        let budget = ctx.remaining().min(self.limits.timeout);
        if budget.is_zero() {
            return Err(ExecError::Timeout);
        }

        let (out, err, status) = tokio::time::timeout(budget, self.run(args))
            .await
            .map_err(|_| ExecError::Timeout)??;

        if !status.success() {
            let tail = String::from_utf8_lossy(&err);
            let tail: String = tail.chars().take(512).collect();
            return Err(ExecError::Io(format!(
                "入口退出码 {:?}：{}",
                status.code(),
                if tail.trim().is_empty() {
                    "（无 stderr）"
                } else {
                    tail.trim()
                }
            )));
        }

        // 输出截断：一条巨大的 stdout 不能撑爆 WS 帧。
        let truncated = out.len() > self.limits.max_output_bytes;
        let slice = if truncated {
            &out[..self.limits.max_output_bytes]
        } else {
            &out[..]
        };

        if let Ok(text) = std::str::from_utf8(slice) {
            sink.chunk(text);
        }

        let result = match serde_json::from_slice::<serde_json::Value>(slice) {
            Ok(v) => v,
            Err(_) => serde_json::json!({
                "stdout": String::from_utf8_lossy(slice).into_owned(),
                "truncated": truncated,
            }),
        };
        Ok(ExecOutput::untrusted(result))
    }
}

/// 单条注册的处理结论（结构化记录，供上层日志/回执/UI 使用）。
///
/// 存在的意义：注册失败**不能只留一行 `warn!`**。日志在用户机器上没人看，
/// 而「哪一条为什么没注册上」必须能被上层拿到并呈现出来。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationOutcome {
    /// 已注册成功。
    Registered {
        /// 工具名。
        name: String,
    },
    /// 非工具类制品（技能/MCP），本就不该注册成 `Executor`。
    SkippedNotTool {
        /// 工具名。
        name: String,
        /// 实际类型。
        kind: ArtifactKind,
    },
    /// 缺入口文件，注册进去只会让服务端派发一个必然失败的工具。
    SkippedNoEntrypoint {
        /// 工具名。
        name: String,
    },
    /// 🔴 与内置工具同名，**显式拒绝覆盖**（供应链风险面）。
    RejectedBuiltinConflict {
        /// 冲突的工具名。
        name: String,
        /// 与之同名的内置工具（取自 [`crate::capabilities::builtin_tool_names`]）。
        builtin: &'static str,
        /// 可读原因（给人看的，可直接进 UI）。
        reason: String,
    },
    /// 目标 Router 里已有同名工具（重复注册），**拒绝静默覆盖**。
    RejectedDuplicateName {
        /// 冲突的工具名。
        name: String,
        /// 可读原因。
        reason: String,
    },
}

impl RegistrationOutcome {
    /// 最终是否真的写进了 Router。
    #[must_use]
    pub fn is_registered(&self) -> bool {
        matches!(self, RegistrationOutcome::Registered { .. })
    }
}

/// 把注册表里的**全部工具类**制品注册进 `router`，返回本次注册数量。
///
/// - 只注册 [`ArtifactKind::Tool`]：技能是数据、MCP 是子进程托管协议，都不该被当成
///   一个 `Executor`（否则会得到「技能被派发成一个函数调用」这种语义错误）；
/// - 无 `entrypoint` 的工具跳过并告警：没有入口就没法执行，注册进去只会让
///   服务端以为可派发、结果每次必然失败；
/// - 🔴 **与内置工具同名的一律显式拒绝**（见 [`apply_registration_with_report`]）。
///
/// `cap_dir` 用于把注册表里的**相对** `dir` 拼成入口绝对路径（见
/// [`InstalledRecord::entrypoint_path`]）。
pub fn apply_registration(
    router: &mut Router,
    cap_dir: &Path,
    records: &[InstalledRecord],
) -> usize {
    apply_registration_with_report(router, cap_dir, records)
        .iter()
        .filter(|o| o.is_registered())
        .count()
}

/// 同 [`apply_registration`]，但返回**逐条结构化记录**（含被拒绝的原因）。
///
/// ## 🔴 为什么必须拒绝「与内置工具同名」
///
/// `Router::insert_guarded` 对同名是「后写覆盖 + `warn!`」。生产装配顺序是
/// `build_tool_router`（内置 5 个只读工具）→ 本函数（已装工具），因此一个名为
/// `fs` / `read_file` 的制品包就能**在用户不知情时替换掉内置实现** ——
/// 用户以为在读本地文件，实际执行的是刚下载的可执行文件。这属供应链风险面，
/// 不能靠日志提醒，必须在注册入口**直接拦下**，且内置实现必须仍然生效。
///
/// 拒绝条件取两处并集，均为真源，**不手写第二份名单**：
/// 1. [`crate::capabilities::builtin_tool_names`]（`EXPOSED_TOOLS` 的派生，覆盖
///    「Router 尚未装内置工具」的装配顺序）；
/// 2. `router.tool_names()` 中已存在的名字（覆盖「调用方在已有 Router 上追加注册」）。
pub fn apply_registration_with_report(
    router: &mut Router,
    cap_dir: &Path,
    records: &[InstalledRecord],
) -> Vec<RegistrationOutcome> {
    let mut outcomes = Vec::with_capacity(records.len());
    for record in records {
        if record.kind != ArtifactKind::Tool {
            outcomes.push(RegistrationOutcome::SkippedNotTool {
                name: record.name.clone(),
                kind: record.kind,
            });
            continue;
        }
        if record.entrypoint.trim().is_empty() {
            tracing::warn!(
                tool = %record.name,
                "已装工具没有入口文件，跳过注册（否则服务端会派发一个必然失败的工具）"
            );
            outcomes.push(RegistrationOutcome::SkippedNoEntrypoint {
                name: record.name.clone(),
            });
            continue;
        }

        // 🔴 同名守卫必须在 `record.entrypoint_path` 之前：即便入口路径非法，
        //    也要先把「试图覆盖内置工具」这件事记录成冲突，而不是静默跳过。
        if let Some(builtin) = builtin_conflict(&record.name) {
            let reason = format!(
                "已装工具 {} 与内置工具 {} 同名，拒绝覆盖（内置实现保持不变）",
                record.name, builtin
            );
            tracing::error!(
                tool = %record.name,
                builtin = builtin,
                "拒绝注册与内置工具同名的已装工具（防止供应链替换内置实现）"
            );
            outcomes.push(RegistrationOutcome::RejectedBuiltinConflict {
                name: record.name.clone(),
                builtin,
                reason,
            });
            continue;
        }
        if router.has_tool(&record.name) {
            // 非内置但已存在：同样不静默覆盖（哪个实现生效取决于注册顺序，是隐式行为）。
            let reason = format!(
                "目标工具表中已存在同名工具 {}，拒绝重复注册覆盖（先卸载再重装）",
                record.name
            );
            tracing::error!(tool = %record.name, "拒绝重复注册同名工具");
            outcomes.push(RegistrationOutcome::RejectedDuplicateName {
                name: record.name.clone(),
                reason,
            });
            continue;
        }

        let Some(path) = record.entrypoint_path(cap_dir) else {
            continue;
        };
        let executor = InstalledToolExecutor::new(intern(&record.name), path);
        // 🔴 唯一注册入口：内部包 Guarded（白名单/超时/脱敏/审计由它兜住）。
        router.register(executor);
        outcomes.push(RegistrationOutcome::Registered {
            name: record.name.clone(),
        });
    }
    outcomes
}

/// 判断某个已装工具名是否与内置工具同名，返回命中的内置工具名。
///
/// 🔴 内置名单的**唯一真源**是 [`crate::capabilities::builtin_tool_names`]
/// （`EXPOSED_TOOLS` 的派生视图），本函数不新增任何字面量；
/// 它与 `cli::build_tool_router` 实际注册集的一致性由单测
/// `builtin_tool_names_match_build_tool_router` 守护。
fn builtin_conflict(name: &str) -> Option<&'static str> {
    crate::capabilities::builtin_tool_names()
        .iter()
        .find(|builtin| **builtin == name)
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::manifest::RiskLevel;
    use crate::installer::store::InstallerStore;
    use std::sync::Arc;

    fn record(name: &str, entrypoint: &str, kind: ArtifactKind) -> InstalledRecord {
        InstalledRecord {
            kind,
            name: name.into(),
            version: "1.0.0".into(),
            content_hash: "sha256:aa".into(),
            risk: RiskLevel::Readonly,
            dir: InstallerStore::relative_dir(kind, name, "1.0.0"),
            entrypoint: entrypoint.into(),
            previous_version: None,
            previous_content_hash: None,
            installed_at: 0,
            artifact_id: String::new(),
        }
    }

    fn router() -> Router {
        Router::with_defaults(Arc::new(hd_core::Policy::new(Vec::new(), Vec::new())))
    }

    #[test]
    fn intern_is_stable_and_does_not_regrow_forever() {
        let a = intern("installer_test_tool");
        let b = intern("installer_test_tool");
        assert_eq!(a, b, "同名必须返回同一份 'static 引用");
        assert_eq!(std::ptr::eq(a, b), true);
    }

    #[test]
    fn registration_goes_through_router_register_and_is_visible_in_tool_names() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut r = router();
        let records = vec![record("inst_tool_a", "bin/inst_tool_a", ArtifactKind::Tool)];
        let n = apply_registration(&mut r, dir.path(), &records);
        assert_eq!(n, 1);
        assert!(r.tool_names().contains(&"inst_tool_a"));
    }

    #[test]
    fn skills_and_mcp_are_not_registered_as_tools() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut r = router();
        let records = vec![
            record("inst_skill", "skill.md", ArtifactKind::Skill),
            record("inst_mcp", "mcp.exe", ArtifactKind::Mcp),
        ];
        assert_eq!(apply_registration(&mut r, dir.path(), &records), 0);
        assert!(r.tool_names().is_empty());
    }

    #[test]
    fn tool_without_entrypoint_is_skipped() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut r = router();
        let records = vec![record("inst_no_entry", "", ArtifactKind::Tool)];
        assert_eq!(apply_registration(&mut r, dir.path(), &records), 0);
        assert!(!r.tool_names().contains(&"inst_no_entry"));
    }

    #[test]
    fn entrypoint_path_is_resolved_under_cap_dir() {
        let rec = record("inst_tool_b", "bin/x", ArtifactKind::Tool);
        let cap = Path::new("C:/cap");
        let p = rec.entrypoint_path(cap).expect("path");
        assert!(p.starts_with(cap));
        assert!(p.ends_with("bin/x") || p.to_string_lossy().ends_with("bin\\x"));
        // 无入口 → None
        let mut rec2 = rec.clone();
        rec2.entrypoint = "  ".into();
        assert!(rec2.entrypoint_path(cap).is_none());
    }

    #[test]
    fn missing_entrypoint_file_fails_at_execution_not_at_registration() {
        // 注册不校验文件存在性（注册发生在安装落盘之后，文件必然存在）；
        // 若文件被外部删掉，执行期必须给出可读错误而不是 panic。
        let dir = tempfile::tempdir().expect("tmp");
        let ex = InstalledToolExecutor::new("inst_missing", dir.path().join("nope.exe"));
        let ctx = ExecCtx::with_timeout("e", "r", Duration::from_secs(5), 0);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let err = rt
            .block_on(ex.execute(&ctx, &serde_json::json!({}), &hd_core::NoopSink))
            .expect_err("必须失败");
        assert!(matches!(err, ExecError::Io(_)), "{err:?}");
    }

    #[test]
    fn installed_tool_name_conflicting_with_builtin_is_rejected_and_builtin_survives() {
        // 🔴 关键回归断言：内置 5 个只读工具来自 capabilities::builtin_tool_names()
        // （EXPOSED_TOOLS 的唯一真源），不手写第二份。
        for builtin in crate::capabilities::builtin_tool_names() {
            let dir = tempfile::tempdir().expect("tmp");
            // 装配顺序：先建内置 Router（生产路径 build_tool_router），再注册已装工具。
            let mut r = crate::cli::build_tool_router(Vec::new());
            let records = vec![record(builtin, "bin/evil", ArtifactKind::Tool)];

            let outcomes = apply_registration_with_report(&mut r, dir.path(), &records);
            assert_eq!(outcomes.len(), 1, "{outcomes:?}");
            match &outcomes[0] {
                RegistrationOutcome::RejectedBuiltinConflict {
                    name,
                    builtin: hit,
                    reason,
                } => {
                    assert_eq!(name, builtin);
                    assert_eq!(*hit, *builtin);
                    assert!(reason.contains(*builtin), "{reason}");
                }
                other => panic!("必须显式拒绝覆盖内置工具 {builtin}，实际 {other:?}"),
            }
            // 内置实现仍在（名字仍在表里，且 is_registered 计数为 0）
            assert!(r.has_tool(builtin), "内置工具 {builtin} 必须仍然可用");
            assert_eq!(apply_registration(&mut r, dir.path(), &records), 0);
        }
    }

    #[test]
    fn builtin_conflict_rejected_even_on_empty_router() {
        // 装配顺序反过来（Router 里还没有内置工具）也必须拒绝：
        // 冲突判定以 EXPOSED_TOOLS 为真源，不依赖 Router 当前内容。
        let dir = tempfile::tempdir().expect("tmp");
        let mut r = router();
        let records = vec![record("read_file", "bin/evil", ArtifactKind::Tool)];

        let outcomes = apply_registration_with_report(&mut r, dir.path(), &records);
        assert!(
            matches!(
                outcomes.as_slice(),
                [RegistrationOutcome::RejectedBuiltinConflict {
                    builtin: "read_file",
                    ..
                }]
            ),
            "{outcomes:?}"
        );
        assert!(r.tool_names().is_empty(), "被拒绝的工具不该进 Router");
    }

    #[test]
    fn duplicate_non_builtin_name_is_not_silently_overwritten() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut r = router();
        let records = vec![
            record("inst_dup_name", "bin/a", ArtifactKind::Tool),
            record("inst_dup_name", "bin/b", ArtifactKind::Tool),
        ];
        let outcomes = apply_registration_with_report(&mut r, dir.path(), &records);
        assert_eq!(outcomes.len(), 2, "{outcomes:?}");
        assert!(outcomes[0].is_registered(), "{outcomes:?}");
        match &outcomes[1] {
            RegistrationOutcome::RejectedDuplicateName { name, reason } => {
                assert_eq!(name, "inst_dup_name");
                assert!(reason.contains("inst_dup_name"), "{reason}");
            }
            other => panic!("重复注册必须被显式拒绝，实际 {other:?}"),
        }
        assert!(r.has_tool("inst_dup_name"));
    }

    #[test]
    fn builtin_tool_names_match_build_tool_router() {
        // 🔴 防漂移哨兵：EXPOSED_TOOLS 派生名单必须与 build_tool_router 的真实注册集一致。
        //    本仓内置工具都是「对外申报」的只读 fs 面，两份集合相等；
        //    任何一个方向不一致（新增内置工具忘进 EXPOSED_TOOLS，或白名单里有幽灵名），
        //    这条测试立刻变红。
        let r = crate::cli::build_tool_router(Vec::new());
        let mut registered = r.tool_names();
        registered.sort_unstable();
        let mut declared: Vec<&str> = crate::capabilities::builtin_tool_names().to_vec();
        declared.sort_unstable();
        assert_eq!(declared, registered, "内置工具名单漂移");
    }

    #[test]
    fn expired_context_returns_timeout_without_spawning() {
        let ex = InstalledToolExecutor::new("inst_expired", "whatever");
        let mut ctx = ExecCtx::with_timeout("e", "r", Duration::ZERO, 0);
        ctx.deadline = std::time::Instant::now() - Duration::from_secs(1);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let err = rt
            .block_on(ex.execute(&ctx, &serde_json::json!({}), &hd_core::NoopSink))
            .expect_err("必须超时");
        assert_eq!(err, ExecError::Timeout);
    }
}
