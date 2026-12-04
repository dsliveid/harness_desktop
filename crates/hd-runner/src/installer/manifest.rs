//! 制品 manifest 与安装结果的数据模型（逐字段对齐
//! `harness_go/docs/系统内置工具可安装性与多端协同.md` §4.1 的示例）。
//!
//! ## 为什么把模型单独一层
//!
//! 「服务端下发的 manifest」是**跨端契约**：服务端 P1-2 打包、客户端 P2 安装器消费的是
//! 同一份字段集合。把它与验签/落盘/注册混在一个文件里，任何一方加字段都容易只改一半。
//! 本文件只做两件事：**反序列化容错**（缺可选字段不报错）与**枚举字面量对齐**。
//!
//! ## `deny_unknown_fields` 刻意**不启用**
//!
//! 服务端在本模块落地后仍会继续给 manifest 加字段（如 P4 的差量清单）。客户端若拒绝
//! 未知字段，服务端每加一个字段就要等所有客户端升级完才能发布 —— 那是发布死锁。
//! 因此**未知字段一律忽略**，只在语义字段上做严格校验（签名、摘要、依赖）。

use serde::{Deserialize, Serialize};

/// `signature` 字段的算法前缀（`ed25519:<hex>`，见文档 §4.1）。
pub const SIGNATURE_PREFIX: &str = "ed25519:";

/// `content_hash` 字段的算法前缀（`sha256:<hex>`）。
pub const HASH_PREFIX: &str = "sha256:";

/// 制品类型。服务端 `artifacts.kind` 的取值范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// 可执行工具（注册进本地 Router）。
    Tool,
    /// 技能 / SOP（当前只落盘 + 记入清单，不注册 Router）。
    Skill,
    /// MCP Server（当前只落盘 + 记入清单，不注册 Router）。
    Mcp,
}

impl ArtifactKind {
    /// 稳定短名（用于目录名、日志与注册表键）。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ArtifactKind::Tool => "tool",
            ArtifactKind::Skill => "skill",
            ArtifactKind::Mcp => "mcp",
        }
    }

    /// 从字符串解析（大小写不敏感）。未知取值返回 `None` 而不是猜一个默认值 ——
    /// 猜错会把「技能」当「工具」注册进 Router，属于静默错装。
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tool" => Some(ArtifactKind::Tool),
            "skill" => Some(ArtifactKind::Skill),
            "mcp" => Some(ArtifactKind::Mcp),
            _ => None,
        }
    }
}

/// 安装动作的风险等级（文档 §2.6：审批不可绕过）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// 只读：自动放行。
    Readonly,
    /// 写文件：需确认。
    Write,
    /// 执行命令：需确认。
    Command,
    /// 危险：逐次确认。
    Danger,
}

impl RiskLevel {
    /// 是否需要用户确认才能安装（`readonly` 是唯一免确认的等级）。
    #[must_use]
    pub fn needs_confirmation(self) -> bool {
        !matches!(self, RiskLevel::Readonly)
    }

    /// 是否属于「逐次确认」的最高危等级。
    #[must_use]
    pub fn is_danger(self) -> bool {
        matches!(self, RiskLevel::Danger)
    }

    /// 稳定短名（日志/回执用）。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Readonly => "readonly",
            RiskLevel::Write => "write",
            RiskLevel::Command => "command",
            RiskLevel::Danger => "danger",
        }
    }
}

/// 安装模式（文档 §2.3：可安装必须给出 `随包内置` / `按需下发`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallMode {
    /// 随包内置（安装包已带，安装时只需注册）。
    Bundled,
    /// 按需下发（本安装器的主要场景）。
    #[default]
    OnDemand,
}

/// 制品 manifest（文档 §4.1）。
///
/// 字段 **只许增不许改语义**：这是跨端契约。改名必须同步服务端 `internal/market`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    /// 服务端制品主键。本地文件系统来源可以留空串（离线导入场景）。
    #[serde(default)]
    pub id: String,
    /// 制品类型。
    pub kind: ArtifactKind,
    /// 制品名（工具名，如 `read_file`）。注册进 Router 后即是 dispatch 的工具名。
    pub name: String,
    /// 语义化版本。
    pub version: String,
    /// 风险等级。
    pub risk: RiskLevel,
    /// 安装模式。
    #[serde(default)]
    pub install_mode: InstallMode,
    /// 客户端依赖清单（`fs` / `shell` / `node>=18` / `chromium` / `model:vision` …）。
    #[serde(default)]
    pub deps: Vec<String>,
    /// 入口文件相对路径（相对制品根目录），如 `bin/harness-tool-readfile`。
    #[serde(default)]
    pub entrypoint: String,
    /// 制品内容摘要，形如 `sha256:<64 hex>`。
    pub content_hash: String,
    /// ed25519 签名（`ed25519:<hex>`）。🔴 **缺失即拒绝安装**（文档 §2.6）。
    #[serde(default)]
    pub signature: Option<String>,
    /// 签名密钥 ID（多密钥轮换时用来选公钥）；缺省时用默认公钥。
    #[serde(default)]
    pub signature_key_id: Option<String>,
    /// 客户端最低版本（低于则 `blocked`，不得硬装）。
    #[serde(default)]
    pub min_host_version: Option<String>,
    /// 来源（`builtin` / `market` / `extension`），仅用于回执与排障。
    #[serde(default)]
    pub origin: Option<String>,
    /// 人类可读描述（UI 用）。
    #[serde(default)]
    pub description: Option<String>,
}

impl ArtifactManifest {
    /// 幂等键 `(kind, name)`。文档 §2.5 明确以它 + `content_hash` 判重。
    #[must_use]
    pub fn key(&self) -> (ArtifactKind, &str) {
        (self.kind, self.name.as_str())
    }
}

/// 一次安装请求：manifest + 下载地址。
///
/// `download_url` 的语义由 [`crate::installer::source::ArtifactSource`] 的实现决定：
/// - HTTP 实现：服务端返回的相对路径（`/api/v1/artifacts/{id}/download`）；
/// - 文件系统实现（开发/测试）：相对 `root` 的文件路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallRequest {
    /// 制品清单。
    pub manifest: ArtifactManifest,
    /// 下载地址（可为 `null`，此时实现方按 `manifest.id` 自行拼）。
    #[serde(default)]
    pub download_url: Option<String>,
    /// 清单阶段就已判定「这一条不能装」的可读原因。
    ///
    /// 语义（🔴 铁律，不得放宽）：`Some(reason)` ⇒ 安装器**必须**直接返回
    /// [`InstallStatus::Blocked`] 并原样带上原因，**不得**下载、验签、落盘、注册。
    ///
    /// 为什么需要这个字段：清单里有「单条脏数据」（如 `risk` 为空）时，若整体报错，
    /// 一条坏制品就能让整批 0 安装；若静默丢弃，UI 就看不到「哪一条因为什么被拦」。
    /// 降级成「带原因的请求」是唯一同时满足「不放大故障」与「不静默」的做法，
    /// 而它天然是 fail-closed 的：被拦的条目走不到任何 IO。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
}

impl InstallRequest {
    /// 便捷构造。
    #[must_use]
    pub fn new(manifest: ArtifactManifest, download_url: Option<String>) -> Self {
        Self {
            manifest,
            download_url,
            blocked_reason: None,
        }
    }

    /// 标记「清单阶段已判定不可安装」，附带可读原因。
    ///
    /// 只用于**降级**：调用方不得用它来放行任何东西。
    #[must_use]
    pub fn blocked(mut self, reason: impl Into<String>) -> Self {
        self.blocked_reason = Some(reason.into());
        self
    }

    /// 是否已在清单阶段被拦下（`true` ⇒ 安装器必须直接返回 Blocked，不做任何 IO）。
    #[must_use]
    pub fn is_blocked(&self) -> bool {
        self.blocked_reason.is_some()
    }
}

/// 安装状态机（文档 §4.3 的 `device_artifacts.state`）。
///
/// ```text
///   queued ──(上线/立即安装)──► installing ──┬──► installed
///      ▲                                    ├──► blocked（依赖缺失/待审批）
///      └──────(离线，保留队列)───────────────┴──► failed（验签/摘要/IO 失败）
/// ```
///
/// 🔴 `blocked` 与 `failed` 必须区分：`blocked` 是「条件不具备、补上就能装」
/// （依赖缺失、待用户确认、客户端版本过低），`failed` 是「制品本身不可信或损坏」，
/// 重试无意义。两者混用会让 UI 给用户错误的重试建议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallStatus {
    /// 已入队（离线/未审批），尚未下载。
    Queued,
    /// 安装中（本实现在同步流程里只用于事件标注，落盘是瞬时的）。
    Installing,
    /// 安装成功并已注册。
    Installed,
    /// 条件不具备（依赖缺失 / 待确认 / 客户端过旧）。
    Blocked,
    /// 失败（验签不过 / 摘要不符 / IO 错误）。
    Failed,
}

impl InstallStatus {
    /// 终态且可用。
    #[must_use]
    pub fn is_installed(self) -> bool {
        matches!(self, InstallStatus::Installed)
    }

    /// 稳定短名。
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            InstallStatus::Queued => "queued",
            InstallStatus::Installing => "installing",
            InstallStatus::Installed => "installed",
            InstallStatus::Blocked => "blocked",
            InstallStatus::Failed => "failed",
        }
    }
}

/// 单项安装结果（批量安装时逐项返回，**不整体回滚**）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallResult {
    /// 制品类型。
    pub kind: ArtifactKind,
    /// 制品名。
    pub name: String,
    /// 版本。
    pub version: String,
    /// 终态。
    pub status: InstallStatus,
    /// 人类可读原因/修复建议（成功时为 `None`）。
    pub reason: Option<String>,
    /// `blocked` 时缺失的依赖项（供服务端落库与 UI 展示）。
    #[serde(default)]
    pub missing_deps: Vec<String>,
    /// 是否因幂等命中而跳过（`true` = no-op，没有发生任何写盘）。
    #[serde(default)]
    pub from_cache: bool,
    /// 安装后入口文件的绝对路径（成功时填充，排障用）。
    #[serde(default)]
    pub installed_path: Option<String>,
}

impl InstallResult {
    /// 以某个终态构造结果。
    #[must_use]
    pub fn new(m: &ArtifactManifest, status: InstallStatus, reason: Option<String>) -> Self {
        Self {
            kind: m.kind,
            name: m.name.clone(),
            version: m.version.clone(),
            status,
            reason,
            missing_deps: Vec::new(),
            from_cache: false,
            installed_path: None,
        }
    }

    /// 追加缺失依赖。
    #[must_use]
    pub fn with_missing_deps(mut self, deps: Vec<String>) -> Self {
        self.missing_deps = deps;
        self
    }

    /// 标记幂等命中。
    #[must_use]
    pub fn cached(mut self) -> Self {
        self.from_cache = true;
        self
    }

    /// 标记安装路径。
    #[must_use]
    pub fn at(mut self, path: impl Into<String>) -> Self {
        self.installed_path = Some(path.into());
        self
    }

    /// 是否安装成功。
    #[must_use]
    pub fn ok(&self) -> bool {
        self.status.is_installed()
    }
}

/// 安装器错误。
///
/// 刻意不引入 `thiserror`：本 crate 目前没有该直接依赖，为一个枚举加依赖会平白
/// 拉长编译链（hd-runner 是端侧分发包，体积是硬指标）。手写 `Display` 足够。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// 签名缺失（🔴 铁律：缺失即拒绝，绝不降级放行）。
    MissingSignature,
    /// 签名非法 / 密钥不匹配。
    BadSignature(String),
    /// 包内缺少 `DIGESTS`（签名载荷本身缺失 → 信任根不成立，一律拒绝）。
    ///
    /// 真源：`harness_go/internal/market/format.go:55`（`DigestsFile = "DIGESTS"`）；
    /// 服务端 `Parse` 对「有 SIGNATURE 却无 DIGESTS」同样硬拒（同文件 `:140-143`）。
    MissingDigests,
    /// `DIGESTS` 格式非法，或与实际包内文件内容不一致（完整性校验失败）。
    BadDigests(String),
    /// 制品字节不是合法 zip 包 / 含越界条目名（解不出信任根）。
    BadPackage(String),
    /// 签名密钥 ID 未在本地信任库中登记。
    UnknownSigningKey(String),
    /// `content_hash` 与下载内容不一致（制品被篡改或传输损坏）。
    HashMismatch {
        /// manifest 声明值。
        expected: String,
        /// 实际计算值。
        actual: String,
    },
    /// 制品名为空 / 含路径穿越 / 含非法字符。
    UnsafeName(String),
    /// 入口路径越界（绝对路径或含 `..`）。
    UnsafePath(String),
    /// manifest 自身不合法（缺字段、枚举未知）。
    BadManifest(String),
    /// 制品种类不支持注册进 Router。
    UnsupportedKind(String),
    /// 数据来源错误（网络/文件读取）。
    Source(String),
    /// 服务端返回非 2xx。
    ///
    /// 携带**状态码 + 服务端 `error.code` + 服务端 message**：服务端错误体形状见
    /// `harness_go/internal/apperr/apperr.go:216-226`（`{"error":{"code","message",…}}`），
    /// 由 `api/middleware.go:228` 的 `writeError` 写出。禁止把它折叠成一个笼统字符串，
    /// 否则 `device.not_found`（该换 device_id）与 `unavailable`（等接线）无法区分。
    HttpStatus {
        /// HTTP 状态码。
        status: u16,
        /// 服务端错误码（无错误体时为 `unknown`）。
        code: String,
        /// 服务端错误消息（无错误体时为本地拼的说明）。
        message: String,
    },
    /// 本地落盘/注册表 IO 错误。
    Io(String),
}

impl InstallError {
    /// 稳定分类名（不随文案变化，便于回执与统计）。
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            InstallError::MissingSignature => "missing_signature",
            InstallError::BadSignature(_) => "bad_signature",
            InstallError::MissingDigests => "missing_digests",
            InstallError::BadDigests(_) => "bad_digests",
            InstallError::BadPackage(_) => "bad_package",
            InstallError::UnknownSigningKey(_) => "unknown_signing_key",
            InstallError::HashMismatch { .. } => "hash_mismatch",
            InstallError::UnsafeName(_) => "unsafe_name",
            InstallError::UnsafePath(_) => "unsafe_path",
            InstallError::BadManifest(_) => "bad_manifest",
            InstallError::UnsupportedKind(_) => "unsupported_kind",
            InstallError::Source(_) => "source",
            InstallError::HttpStatus { .. } => "http_status",
            InstallError::Io(_) => "io",
        }
    }

    /// 该错误是否「重试也修不好」（用于队列策略：`failed` 不入队）。
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            InstallError::MissingSignature
                | InstallError::BadSignature(_)
                | InstallError::MissingDigests
                | InstallError::BadDigests(_)
                | InstallError::BadPackage(_)
                | InstallError::UnknownSigningKey(_)
                | InstallError::HashMismatch { .. }
                | InstallError::UnsafeName(_)
                | InstallError::UnsafePath(_)
                | InstallError::BadManifest(_)
        )
    }
}

impl std::fmt::Display for InstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstallError::MissingSignature => {
                write!(f, "制品缺少签名，已拒绝安装（未签名的制品一律不可信）")
            }
            InstallError::BadSignature(m) => write!(f, "制品签名校验失败：{m}"),
            InstallError::MissingDigests => {
                write!(f, "制品包内缺少 DIGESTS，无法验证签名载荷，已拒绝安装")
            }
            InstallError::BadDigests(m) => write!(f, "制品包 DIGESTS 校验失败：{m}"),
            InstallError::BadPackage(m) => write!(f, "制品包结构非法：{m}"),
            InstallError::UnknownSigningKey(k) => {
                write!(f, "签名密钥未登记在本机信任库：{k}")
            }
            InstallError::HashMismatch { expected, actual } => write!(
                f,
                "制品内容摘要不匹配（期望 {expected}，实际 {actual}），已拒绝安装"
            ),
            InstallError::UnsafeName(n) => write!(f, "制品名不合法：{n}"),
            InstallError::UnsafePath(p) => write!(f, "制品路径越界：{p}"),
            InstallError::BadManifest(m) => write!(f, "制品清单不合法：{m}"),
            InstallError::UnsupportedKind(k) => write!(f, "该制品种类不可注册为本地工具：{k}"),
            InstallError::Source(m) => write!(f, "制品获取失败：{m}"),
            InstallError::HttpStatus {
                status,
                code,
                message,
            } => write!(f, "服务端返回 HTTP {status}（code={code}）：{message}"),
            InstallError::Io(m) => write!(f, "本地落盘失败：{m}"),
        }
    }
}

impl std::error::Error for InstallError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_deserializes_doc_example() {
        // 文档 §4.1 的示例必须能原样解析（跨端契约的第一道闸）。
        let raw = r#"{
            "kind": "tool",
            "name": "read_file",
            "version": "1.0.0",
            "risk": "readonly",
            "install_mode": "bundled",
            "deps": ["fs"],
            "entrypoint": "bin/harness-tool-readfile",
            "content_hash": "sha256:aa",
            "signature": "ed25519:bb",
            "min_host_version": "0.9.0"
        }"#;
        let m: ArtifactManifest = serde_json::from_str(raw).expect("doc example");
        assert_eq!(m.kind, ArtifactKind::Tool);
        assert_eq!(m.risk, RiskLevel::Readonly);
        assert_eq!(m.install_mode, InstallMode::Bundled);
        assert_eq!(m.deps, vec!["fs".to_string()]);
        assert_eq!(m.signature.as_deref(), Some("ed25519:bb"));
        assert_eq!(m.min_host_version.as_deref(), Some("0.9.0"));
        // id/origin/description 缺省不报错
        assert_eq!(m.id, "");
        assert!(m.origin.is_none());
    }

    #[test]
    fn unknown_fields_are_ignored_for_forward_compat() {
        let raw = r#"{"kind":"tool","name":"x","version":"1","risk":"write",
                      "content_hash":"sha256:00","future_field":123}"#;
        let m: ArtifactManifest = serde_json::from_str(raw).expect("forward compat");
        assert_eq!(m.name, "x");
        // install_mode 默认按需下发
        assert_eq!(m.install_mode, InstallMode::OnDemand);
        assert!(m.deps.is_empty());
    }

    #[test]
    fn risk_levels_map_to_approval_semantics() {
        assert!(!RiskLevel::Readonly.needs_confirmation());
        assert!(RiskLevel::Write.needs_confirmation());
        assert!(RiskLevel::Command.needs_confirmation());
        assert!(RiskLevel::Danger.needs_confirmation());
        assert!(RiskLevel::Danger.is_danger());
        assert!(!RiskLevel::Write.is_danger());
    }

    #[test]
    fn status_literals_match_doc() {
        assert_eq!(InstallStatus::Queued.as_str(), "queued");
        assert_eq!(InstallStatus::Installing.as_str(), "installing");
        assert_eq!(InstallStatus::Installed.as_str(), "installed");
        assert_eq!(InstallStatus::Blocked.as_str(), "blocked");
        assert_eq!(InstallStatus::Failed.as_str(), "failed");
        let s = serde_json::to_string(&InstallStatus::Blocked).expect("ser");
        assert_eq!(s, "\"blocked\"");
    }

    #[test]
    fn fatal_errors_are_classified() {
        assert!(InstallError::MissingSignature.is_fatal());
        assert!(InstallError::MissingDigests.is_fatal());
        assert!(InstallError::BadDigests("x".into()).is_fatal());
        assert!(InstallError::BadPackage("x".into()).is_fatal());
        assert_eq!(InstallError::MissingDigests.kind(), "missing_digests");
        assert_eq!(InstallError::BadDigests("x".into()).kind(), "bad_digests");
        assert_eq!(InstallError::BadPackage("x".into()).kind(), "bad_package");
        assert!(InstallError::BadSignature("x".into()).is_fatal());
        assert!(InstallError::HashMismatch {
            expected: "a".into(),
            actual: "b".into()
        }
        .is_fatal());
        assert!(!InstallError::Io("x".into()).is_fatal());
        assert_eq!(InstallError::Source("x".into()).kind(), "source");
    }
}
