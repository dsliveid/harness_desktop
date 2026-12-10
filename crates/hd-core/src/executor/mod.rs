//! 执行器抽象（设计文档 §16.1）。
//!
//! 这是「执行面」唯一的对外接口：router 拿到的是 `Arc<dyn Executor>`
//! （实际永远是 [`crate::security::guard::Guarded`]），executor 只能看到
//! 本次派发的 [`ExecCtx`]、参数 JSON 和一个进度出口，**看不到任何连接/令牌/数据库**。
//!
//! 关键取舍：
//! - `deadline` 用 [`std::time::Instant`] 而不是 `SystemTime`：调度时限必须走单调时钟，
//!   否则用户改系统时间（或 NTP 校正）会让「已超时」凭空变回「还没超时」。
//! - `tool_name` 返回 `&'static str`：工具名是编译期常量，避免运行期拼串被注入。
//! - [`Limits`] 只能由 executor 声明**上限**，真正生效的时限是它与 ctx.deadline 的较小值，
//!   由 router 取小（executor 无权给自己放宽）。

pub mod fs;
pub mod fs_delete;
pub mod fs_edit;
pub mod fs_glob;
pub mod fs_grep;
pub mod fs_outline;
pub mod fs_read;
pub mod fs_util;
pub mod fs_write;

use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// 执行上下文：由 router 从 `TaskDispatchPayload` 构造，**executor 不可伪造**。
#[derive(Debug, Clone)]
pub struct ExecCtx {
    /// 服务端下发的 tool_event_id，审计与 result 回执都要带它做关联。
    pub tool_event_id: String,
    /// 所属 run，用于把同一轮执行的多个工具事件串起来。
    pub run_id: String,
    /// 本地单调时钟上的硬截止时间（已从服务端的墙钟时限换算过来）。
    pub deadline: Instant,
    /// 重试次数（首次为 0）。重试要能被 executor 感知，才能做「幂等工具直接重放」的判断。
    pub attempt: i32,
    /// 会话 ID（2026-12 增量）：端侧资产中台按它做**会话隔离域**分区。
    ///
    /// ## 为什么放在 ExecCtx 而不是新增一个 trait 方法
    ///
    /// 会话属于「这次执行的归属」，与 `run_id` 同层；放 trait 上会让
    /// 5 个不关心会话的 executor（click/type/scroll/...）也被迫实现它。
    ///
    /// ## 语义
    ///
    /// 纯**分区键**，不是授权 —— 不参与 `Policy` 任何归属判定。
    /// 旧服务端不下发时为**空串**，需要它的 executor 自行回落
    /// （`browser_screenshot` 回落 `adhoc-<run_id>`）。
    pub session_id: String,
}

impl ExecCtx {
    /// 以「从现在起 timeout」构造上下文，测试与本地调试用。
    ///
    /// `session_id` 刻意**不在签名里**（既有 30+ 调用点会全部被迫改动，
    /// 而其中绝大多数根本不关心会话）：默认空串，需要的人用
    /// [`ExecCtx::with_session_id`] 补。
    pub fn with_timeout(
        tool_event_id: impl Into<String>,
        run_id: impl Into<String>,
        timeout: Duration,
        attempt: i32,
    ) -> Self {
        Self {
            tool_event_id: tool_event_id.into(),
            run_id: run_id.into(),
            deadline: Instant::now() + timeout,
            attempt,
            session_id: String::new(),
        }
    }

    /// 填入会话 ID（消费 `self`，便于 `let ctx = ExecCtx::with_timeout(..).with_session_id(..)`）。
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = session_id.into();
        self
    }

    /// 距截止还剩多久；已过期返回 `Duration::ZERO`（而不是 panic 或负数）。
    pub fn remaining(&self) -> Duration {
        self.deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO)
    }

    /// 是否已过期。长耗时 executor 应在关键阶段之间自查，主动提前退出而不是硬撑到被砍。
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.deadline
    }
}

/// 工具自带的上限声明。默认值刻意保守：宁可早失败，也不要卡住 Runner 的心跳。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// 单次执行超时上限。
    pub timeout: Duration,
    /// 结果与流式输出的总字节上限（router 据此截断，避免一条巨大的 stdout 撑爆 WS 帧）。
    pub max_output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // 30s：比服务端默认工具超时更短，端侧先失败才能及时上报而不是静默挂住
            timeout: Duration::from_secs(30),
            // 1MB：单帧上限的保守取值，超过就该分流/截断而不是硬塞进一帧
            max_output_bytes: 1024 * 1024,
        }
    }
}

/// 流式输出出口（stdout 边产边发）。用 `&dyn` 而非泛型，避免把 sink 类型泄漏进 trait 签名。
pub trait ProgressSink: Send + Sync {
    /// 追加一段输出。实现方自行保证不阻塞（可能是被限流的 channel send）。
    fn chunk(&self, s: &str);
}

/// 什么都不做的 sink：非流式工具、单测、以及「还没接上流式通道」的阶段都用它。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSink;

impl ProgressSink for NoopSink {
    fn chunk(&self, _s: &str) {}
}

/// 端侧结果的来源可信度。
///
/// 🔴 **不变量 4：端侧结果恒不可信。** 这里刻意**只提供 `Untrusted` 一个变体**：
/// 想让结果变可信，必须先在类型里存在 `Trusted`，而它不存在——
/// 于是「误标可信」从「代码评审要盯住的纪律」降级成「编译器直接拒绝」。
/// 任何「为了对称而补一个 Trusted」的改动都等于拆掉不变量，禁止。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceTrust {
    #[default]
    #[serde(rename = "untrusted")]
    Untrusted,
}

impl SourceTrust {
    /// 线格式字面量，需与服务端 `model.Capability` 同侧的可信度取值保持一致。
    pub fn as_str(self) -> &'static str {
        match self {
            SourceTrust::Untrusted => "untrusted",
        }
    }
}

/// 一次执行的产物。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecOutput {
    pub result: serde_json::Value,
    /// 恒为 `Untrusted`，字段保留是为了让线格式显式带上它（服务端要看到这个声明）。
    pub source_trust: SourceTrust,
}

impl ExecOutput {
    /// 唯一推荐的构造方式：强制 Untrusted，调用方连「填别的值」的机会都没有。
    pub fn untrusted(result: serde_json::Value) -> Self {
        Self {
            result,
            source_trust: SourceTrust::Untrusted,
        }
    }
}

impl From<serde_json::Value> for ExecOutput {
    fn from(result: serde_json::Value) -> Self {
        Self::untrusted(result)
    }
}

/// 路径被拒的**具体原因**（方案 B，2026-12）。
///
/// ## 为什么必须分档
///
/// 改造前四种完全不同的原因共用一句「该目录不在允许的范围内」，实测导致了一次
/// **误判排查**：真实原因是「传了相对路径」（闸 2），文案却把人引向「去查白名单
/// 配置 / fs_roots」，查了半天也查不出问题。
///
/// ## 铁律：分档只影响**人读文案**，不改变任何跨端契约
///
/// [`ExecError::apperr_code`] 对本枚举的**全部**取值一律返回 `fs.path_denied`，
/// [`ExecError::kind`] 一律返回 `path_denied`。前端的分档逻辑（如
/// `isRetryableFsError`、目录选择器的 5 档 `FsErrorHint`）以 **code** 为判据，
/// 因此本枚举新增取值（如 2026-12 的 [`DenyReason::RecursiveTooBroad`]）**不会**
/// 让任何前端分支漂移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// 原始输入含 `..` 段（穿越意图，必须在归一之前拒绝）。
    DotDot,
    /// 是相对路径，且没有任何白名单根可供拼接（无法确定它的真实位置）。
    NotAbsolute,
    /// 白名单为空（fail-closed：拒绝一切路径访问）。
    EmptyRoots,
    /// 归一后的真实路径不落在任何白名单根内（真正的「越界」）。
    OutsideRoots,
    /// 未指定起始目录且默认基准就是**文件系统根层级**（盘符根），递归扫描范围过大。
    ///
    /// 与 [`Self::OutsideRoots`] 同档（`fs.path_denied` / `path_denied`）：它不是越权，
    /// 而是「这次检索注定跑不完」。给可行动文案（指定起始目录），
    /// 而不是让它跑满 30s 再报一条不可解释的 `timeout`。
    RecursiveTooBroad,
}

impl DenyReason {
    /// 人读文案（**不含**路径本身，路径由 `ExecError` 的 Display 统一拼接）。
    ///
    /// ⚠️ `OutsideRoots` 的文案必须与改造前逐字一致：`hd-runner/src/router.rs:615`
    /// 有既有断言 `out.error.contains("不在允许的范围内")`，改动它会打破跨端可读性约定。
    pub fn text(self) -> &'static str {
        match self {
            DenyReason::DotDot => "路径不允许包含上级目录引用（..）",
            DenyReason::NotAbsolute => "必须提供绝对路径（设备未配置可拼接的工作区根）",
            DenyReason::EmptyRoots => "设备未配置任何工作区根目录，拒绝一切路径访问",
            DenyReason::OutsideRoots => "该目录不在允许的范围内",
            // 文案必须**可行动**：告诉模型下一步怎么做，而不是解释我们为什么拒绝。
            DenyReason::RecursiveTooBroad => {
                "未指定起始目录且默认基准为文件系统根，递归扫描范围过大已拒绝；请在参数中指定起始目录后重试"
            }
        }
    }

    /// 稳定分类名，供日志与审计使用（不随中文文案调整变化）。
    pub fn kind(self) -> &'static str {
        match self {
            DenyReason::DotDot => "dotdot",
            DenyReason::NotAbsolute => "not_absolute",
            DenyReason::EmptyRoots => "empty_roots",
            DenyReason::OutsideRoots => "outside_roots",
            DenyReason::RecursiveTooBroad => "recursive_too_broad",
        }
    }
}

impl std::fmt::Display for DenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}

/// 执行失败原因。
///
/// 文案与错误码对齐服务端 `harness_go/internal/apperr/apperr.go:82-84` 的
/// `fs.path_denied` / `fs.path_not_found`（**用手写字面量而不是依赖 hd-protocol**：
/// hd-core 是被 hd-protocol 之外的所有层引用的叶子，反向依赖会成环）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExecError {
    /// 路径越界/含穿越段/不在白名单：一律按「拒绝」处理，不回显系统细节。
    ///
    /// `reason` 只决定**前半句文案**（见 [`DenyReason::text`]）；拼出来的完整文案形如
    /// 「该目录不在允许的范围内：C:\x」（`OutsideRoots`）或
    /// 「路径不允许包含上级目录引用（..）：../x」（`DotDot`）。
    #[error("{reason}：{path}")]
    PathDenied { path: String, reason: DenyReason },

    /// 路径不存在（404 语义）。与 PathDenied 分开，前端才能区分「没权限」和「打错了」。
    #[error("目录不存在：{path}")]
    PathNotFound { path: String },

    /// 超出 deadline 或自带 limits。
    #[error("执行超时")]
    Timeout,

    /// 底层 IO 错误（已转成文本，不把 OS 错误结构泄漏到上层）。
    #[error("IO 错误：{0}")]
    Io(String),

    /// 参数不合法（缺字段、类型不对）。必须在触达文件系统之前就拒绝。
    #[error("参数不合法：{0}")]
    BadArgs(String),

    /// 工具/能力未授权（不在 exec_allowlist、或端侧未声明该能力）。
    #[error("不允许执行：{0}")]
    NotAllowed(String),
}

impl ExecError {
    /// 映射到服务端 `apperr` 错误码；仅路径类有确定的跨端码，其余返回 `None`
    /// （端侧内部错误不该被伪装成服务端已定义的错误码，否则前端会按错误码做出错误决策）。
    pub fn apperr_code(&self) -> Option<&'static str> {
        match self {
            // 出处：harness_go/internal/apperr/apperr.go:82
            ExecError::PathDenied { .. } => Some("fs.path_denied"),
            // 出处：harness_go/internal/apperr/apperr.go:84
            ExecError::PathNotFound { .. } => Some("fs.path_not_found"),
            _ => None,
        }
    }

    /// 供审计与日志使用的稳定分类名（不随文案变化）。
    pub fn kind(&self) -> &'static str {
        match self {
            ExecError::PathDenied { .. } => "path_denied",
            ExecError::PathNotFound { .. } => "path_not_found",
            ExecError::Timeout => "timeout",
            ExecError::Io(_) => "io",
            ExecError::BadArgs(_) => "bad_args",
            ExecError::NotAllowed(_) => "not_allowed",
        }
    }
}

/// `Guarded` 预校验路径参数时该用哪一道闸门。
///
/// ## 为什么是「预校验专用」的区分，而不是直接选两个 Policy 方法
///
/// `Guarded` 的预校验发生在 [`Executor::execute`] **之前**，其契约是
/// 「**只判 Err，绝不动盘**」——这是「先校验、后执行」与「边做边查」的分界线。
/// 因此它**不能**调用 `check_path_for_write_creating_parents`（那个方法会
/// `create_dir_all`，属于副作用）。本枚举的两种取值都保证零副作用：
///
/// - [`PathGate::Existing`]：`check_path_input`（目标必须已存在）——
///   read_file / list_dir / edit_file / glob / grep 的正确语义；
/// - [`PathGate::WriteTarget`]：写入目标的**只读归属校验**（末级允许不存在）——
///   `write_file` 的正确语义。内部只做「最近存在祖先必须在白名单内」，
///   绝不建目录；真正的建目录仍由 inner 的写闸门在自己过完闸后执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathGate {
    /// 目标必须已存在（读/编辑/检索类工具）。
    Existing,
    /// 写入目标：末级允许不存在，但最近存在的祖先必须在白名单根内。
    WriteTarget,
}

/// 执行器。实现者只关心「怎么做」，不关心「准不准做」（那是 [`crate::security::guard::Guarded`] 的事）。
#[async_trait]
pub trait Executor: Send + Sync {
    /// 工具名，需与服务端 dispatch 的工具名逐字一致（如 `list_dir` / `read_file`）。
    /// 服务端真源：`harness_go/internal/plugins/fs/manifest.json` 的 `tools[].name`。
    /// 🔴 严禁在此建立别名（`fs.list` → `list_dir` 之类的兼容映射一律禁止）。
    fn tool_name(&self) -> &'static str;

    /// 声明默认超时与最大输出；router 会与 deadline 取小值。
    fn limits(&self) -> Limits {
        Limits::default()
    }

    /// 预校验该用哪种路径闸门（见 [`crate::security::guard::Guarded`] 的「② 参数路径闸」）。
    ///
    /// ## 为什么需要这个区分（2026-12 实测事故，勿删）
    ///
    /// `Guarded` 会在调用 [`Self::execute`] **之前**先对参数里的路径做一次预校验，
    /// 契约是「任何一道闸失败就整体拒绝，inner 根本不会被调用」。默认取
    /// [`PathGate::Existing`]：目标必须**已存在** —— 这对 read_file / list_dir /
    /// edit_file / glob / grep 都是正确语义。
    ///
    /// 但 `write_file` 的语义是「创建**或**覆盖」，末级**天然允许不存在**。
    /// 修复前本层一律用 `check_path_input`（要求存在），于是：
    ///
    /// - 空工作区首次写 `.harness/todo.json` → 预校验直接 `path_not_found`；
    /// - 新建 `build.sh` / `run.sh` 到项目根 → 同样死在预校验；
    ///
    /// 报错路径还是**完整文件名**（因为闸门取的是末级），而 inner 的写闸门只可能
    /// 报 parent —— 这个「报错粒度不一致」正是缺陷藏在预校验层而非执行层的指纹。
    /// 结论：写入类工具必须显式覆写本方法返回 [`PathGate::WriteTarget`]。
    fn path_gate(&self) -> PathGate {
        PathGate::Existing
    }

    /// 执行。实现时**必须**在触达 IO 前校验参数，失败立刻返回，不要「先做了再说」。
    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &serde_json::Value,
        sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_trust_serializes_as_untrusted_literal() {
        let s = serde_json::to_string(&SourceTrust::Untrusted).expect("serialize");
        assert_eq!(s, "\"untrusted\"");
        let back: SourceTrust = serde_json::from_str("\"untrusted\"").expect("deserialize");
        assert_eq!(back, SourceTrust::Untrusted);
    }

    #[test]
    fn source_trust_rejects_trusted_literal() {
        // 编译期没有 Trusted 变体，运行期也无法从线格式「诱惑」出一个可信值
        let err = serde_json::from_str::<SourceTrust>("\"trusted\"").unwrap_err();
        assert!(err.to_string().contains("unknown variant"), "{err}");
    }

    #[test]
    fn exec_output_is_always_untrusted() {
        let out = ExecOutput::untrusted(serde_json::json!({ "a": 1 }));
        assert_eq!(out.source_trust, SourceTrust::Untrusted);
        // 序列化后字节层面也必须带 untrusted
        let s = serde_json::to_string(&out).expect("serialize");
        assert!(s.contains("\"source_trust\":\"untrusted\""), "{s}");
    }

    #[test]
    fn limits_default_is_conservative() {
        let l = Limits::default();
        assert_eq!(l.timeout, Duration::from_secs(30));
        assert_eq!(l.max_output_bytes, 1024 * 1024);
        assert!(l.timeout <= Duration::from_secs(60), "默认超时不该超过 60s");
    }

    #[test]
    fn exec_ctx_remaining_and_expiry() {
        let ctx = ExecCtx::with_timeout("evt-1", "run-1", Duration::from_millis(50), 0);
        assert!(!ctx.is_expired());
        assert!(ctx.remaining() <= Duration::from_millis(50));
        // 已经过期的 ctx 不能 panic，remaining 收敛到 0
        let past = ExecCtx {
            deadline: Instant::now() - Duration::from_secs(1),
            ..ctx
        };
        assert!(past.is_expired());
        assert_eq!(past.remaining(), Duration::ZERO);
    }

    #[test]
    fn exec_error_maps_only_path_codes() {
        // 方案 B 的跨端契约不变量：**所有 reason 必须映射到同一个错误码**。
        // 一旦有人在这里按 reason 分支返回不同 code，前端的分档逻辑就会漂移
        // （目录选择器按 code 判是否可重试、是否提示升级桌面端）。
        for reason in [
            DenyReason::DotDot,
            DenyReason::NotAbsolute,
            DenyReason::EmptyRoots,
            DenyReason::OutsideRoots,
            DenyReason::RecursiveTooBroad,
        ] {
            let e = ExecError::PathDenied {
                path: "x".into(),
                reason,
            };
            assert_eq!(
                e.apperr_code(),
                Some("fs.path_denied"),
                "reason={reason:?} 必须仍映射到 fs.path_denied"
            );
            // kind() 是日志/审计用的稳定分类名，同样不得因分档而变化。
            assert_eq!(e.kind(), "path_denied", "reason={reason:?} 的 kind 不得变化");
            // 文案必须带上路径，且各档互不相同（这正是本次改造的目的）。
            let text = e.to_string();
            assert!(text.contains('x'), "文案必须含路径：{text}");
        }
        // 各档文案必须彼此可区分，否则「分档」等于没做。
        let texts: Vec<String> = [
            DenyReason::DotDot,
            DenyReason::NotAbsolute,
            DenyReason::EmptyRoots,
            DenyReason::OutsideRoots,
            DenyReason::RecursiveTooBroad,
        ]
        .iter()
        .map(|r| {
            ExecError::PathDenied {
                path: "p".into(),
                reason: *r,
            }
            .to_string()
        })
        .collect();
        for i in 0..texts.len() {
            for j in (i + 1)..texts.len() {
                assert_ne!(texts[i], texts[j], "两档拒绝文案不得相同：{texts:?}");
            }
        }
        // OutsideRoots 的文案必须与改造前逐字一致 —— hd-runner/router.rs 有
        // `contains("不在允许的范围内")` 的既有断言。
        assert!(texts[3].contains("不在允许的范围内"), "{}", texts[3]);

        assert_eq!(
            ExecError::PathNotFound { path: "x".into() }.apperr_code(),
            Some("fs.path_not_found")
        );
        assert_eq!(ExecError::Timeout.apperr_code(), None);
        assert_eq!(ExecError::Io("e".into()).kind(), "io");
    }

    #[test]
    fn noop_sink_accepts_chunks() {
        let sink = NoopSink;
        sink.chunk("whatever");
    }
}
