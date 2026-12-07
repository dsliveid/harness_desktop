//! 工具包安装器（文档 §4.2 / §5）。
//!
//! # 一句话职责
//!
//! 把「服务端下发的制品 manifest + 字节流」变成「本机一个可被派发执行的工具」，
//! 并把结果（成功 / blocked / failed）连同**全量已装清单**回执出去。
//!
//! # 安装流水线（顺序不可调换）
//!
//! ```text
//! ① 幂等判定 (kind, name, content_hash) 命中 → 直接 no-op 返回 Installed(from_cache)
//! ② 路径安全校验（name / entrypoint 防穿越）
//! ③ 客户端版本门槛（min_host_version 不满足 → blocked）
//! ④ 依赖探测（deps 缺失 → blocked + 缺失项 + 修复建议）
//! ⑤ 审批（risk：readonly 自动放行 / write·command 需确认 / danger 逐次确认）
//! ⑥ 下载字节（ArtifactSource）
//! ⑦ 验签（**缺失即拒**）→ ⑧ content_hash 比对
//! ⑨ 落盘（按 <kind>/<name>/<version> 隔离）
//! ⑩ 写注册表（维护 previous_version，供回滚）
//! ⑪ 注册进 Router（唯一入口 Router::register，内部包 Guarded）
//! ⑫ 回执（全量清单，复用 capabilities::reportable_capabilities）
//! ```
//!
//! **为什么 ①②③④⑤ 排在下载之前**：能在本地判定失败的事，绝不先去拉网络。
//! 否则一次离线批量安装会先把几十个制品拉下来再逐个拒绝，白白消耗流量与时间，
//! 而 blocked 的语义本来是「条件不具备、根本还没到下载那一步」。
//!
//! # 状态机（文档 §4.3）
//!
//! ```mermaid
//! stateDiagram-v2
//!     [*] --> queued: enqueue（离线/待批量）
//!     [*] --> installing: install_one / install_batch（在线）
//!     queued --> installing: flush_queue(online=true)
//!     queued --> queued: flush_queue(online=false)（不下载，原样保留）
//!     installing --> installed: 验签+摘要+落盘+注册 全通过（或幂等命中）
//!     installing --> blocked: 依赖缺失 / 待确认 / 客户端版本过低
//!     installing --> failed: 验签失败 / 摘要不符 / IO 错误
//!     installed --> [*]
//!     blocked --> [*]: 修复后用新请求重试
//!     failed --> [*]: 制品不可信，重试无意义
//! ```
//!
//! `blocked` 与 `failed` 严格区分（见 [`InstallStatus`] 的注释）。
//!
//! # 客户端本地是真源
//!
//! 每次安装/卸载/回滚之后都应调用 [`Installer::receipt`] 取**全量**已装清单并上报。
//! 该函数不自己拼清单，而是转调 [`crate::capabilities::reportable_capabilities`] ——
//! 与 `hello` / 配对请求共用同一个构造（交接书铁律：不得另建一套清单构造）。

pub mod executor;
pub mod manifest;
pub mod source;
pub mod store;
pub mod verify;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

pub use executor::{
    apply_registration, apply_registration_with_report, InstalledToolExecutor, RegistrationOutcome,
};
pub use manifest::{
    ArtifactKind, ArtifactManifest, InstallError, InstallMode, InstallRequest, InstallResult,
    InstallStatus, RiskLevel,
};
pub use source::{
    ArtifactSource, ArtifactsResponse, FsArtifactSource, HttpArtifactSource, HttpResponse,
    HttpTransport, ReqwestTransport, ServerArtifactItem, DEFAULT_HTTP_TIMEOUT, UNKNOWN_ERROR_CODE,
};
pub use store::{InstalledRecord, InstallerStore};
pub use verify::{
    compare_versions, satisfies_min_version, signing_payload, ContentHasher, Ed25519Verifier,
    Sha256Hasher, SignatureVerifier,
};

use hd_protocol::payload::Capability;

/// 审批结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// 放行。
    Granted,
    /// 需要用户确认（安装器把状态置为 `blocked`，`reason` 里带确认提示）。
    NeedsConfirmation(String),
    /// 用户明确拒绝。
    Denied(String),
    /// 审批通道不可用 / 状态未知（**fail-closed**：绝不放行）。
    ///
    /// 存在的意义：`ApprovalGate` 是宿主注入的，真实实现可能是「弹通知等回调」。
    /// 若它在 UI 未就绪、托盘图标被关、IPC 断开时**没有**这个显式出口，
    /// 实现者只能二选一 —— 返回 `Granted`（危险）或返回 `Denied`
    /// （语义错误：用户并没有拒绝任何东西）。两者都会误导用户。
    ///
    /// 安装器对此的处理与「超时」一致：服务端 `internal/approval/gate.go:227-255`
    /// 的 `Await` 对「通道已关闭 / 结果为 `` 空 / 超时 / ctx 取消」一律返回 `Deny`。
    Unavailable(String),
}

/// 会话访问模式（镜像服务端 `internal/approval/gate.go:33-41`）。
///
/// 服务端判定真源：`internal/approval/gate.go:121-150` 的 `Gate.Evaluate`。
/// 端侧只镜像「风险级 × 访问模式」这一段，**不自己另定分档**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessMode {
    /// 每次确认（服务端 `ModeConfirm`，亦是默认值）。
    ///
    /// `gate.go:147-148`：`default: // ModeConfirm 或未知模式一律按最严格处理`。
    #[default]
    Confirm,
    /// 完全放行（**danger 除外**）。
    ///
    /// `gate.go:142-146`：`ModeFull` 下 `RiskDanger` 仍 `NeedApproval`
    /// （理由「高危操作必须逐次确认（不可永久放行）」），其余自动放行。
    Full,
}

/// 审批钩子（UI/托盘交互由宿主注入）。
///
/// 安装器只调用它，**不自己决定风险策略** —— 「readonly 自动放行 / write·command
/// 需确认 / danger 逐次确认」这条策略在 [`RiskApprovalGate`] 里，宿主可以替换成
/// 「弹出系统通知后回调」的实现，但**不得**返回 `Granted` 跳过确认（见其实现注释），
/// 也无法判断时**必须**返回 [`ApprovalDecision::Unavailable`] 而不是默默放行。
pub trait ApprovalGate: Send + Sync {
    /// 对一次安装请求作出审批决定。
    fn approve(&self, manifest: &ArtifactManifest) -> ApprovalDecision;
}

/// 按 `risk` × 访问模式分档的审批闸门（镜像服务端 `internal/approval/gate.go`）。
///
/// ## 分档规则（真源：`internal/approval/gate.go:121-150` 的 `Gate.Evaluate`）
///
/// | risk | [`AccessMode::Confirm`]（默认） | [`AccessMode::Full`] |
/// | --- | --- | --- |
/// | `readonly` | **自动放行** | **自动放行** |
/// | `write` | 需确认 | 自动放行 |
/// | `command` | 需确认 | 自动放行 |
/// | `danger` | 需确认 | **仍需逐次确认**（不可永久放行） |
///
/// 对应服务端原文：
/// - `gate.go:125-128`「① 只读工具永不打扰用户」→ `AllowOnce`；
/// - `gate.go:142-146`「`ModeFull` 下 danger 仍 `NeedApproval`，其余自动放行」；
/// - `gate.go:147-148`「`ModeConfirm` 或**未知模式**一律按最严格处理」。
///
/// 🔴 这个实现**永远不会**在 `Confirm` 模式下对非 readonly 返回 `Granted`，
/// 也永远不会对 `danger` 返回 `Granted`（即便 `Full` 模式）。宿主要接真实 UI 时，
/// 应实现自己的 [`ApprovalGate`]（例如弹出确认框并等待回调），而不是来这里改判。
#[derive(Debug, Clone, Copy, Default)]
pub struct RiskApprovalGate {
    /// 访问模式。
    access_mode: AccessMode,
}

impl RiskApprovalGate {
    /// 以「每次确认」模式构造（服务端默认档，最严格）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 切换访问模式（`Full` 下 write/command 免确认，但 danger 依然逐次确认）。
    #[must_use]
    pub fn with_access_mode(mut self, access_mode: AccessMode) -> Self {
        self.access_mode = access_mode;
        self
    }

    /// 当前访问模式。
    #[must_use]
    pub fn access_mode(&self) -> AccessMode {
        self.access_mode
    }

    /// 纯判定函数（不涉及 UI）：返回 `None` 表示「需要人工确认」。
    ///
    /// 抽成自由函数便于单测逐档断言，也避免 `approve` 里混进文案拼接。
    fn auto_verdict(&self, risk: RiskLevel) -> Option<&'static str> {
        // ① 只读工具永不打扰用户（gate.go:125-128）
        if risk == RiskLevel::Readonly {
            return Some("只读工具自动放行");
        }
        // ② 访问模式（gate.go:141-149）
        match self.access_mode {
            // danger 必须逐次确认，Full 也不能永久放行（gate.go:143-145）
            AccessMode::Full if risk.is_danger() => None,
            AccessMode::Full => Some("完全访问模式自动放行"),
            // ModeConfirm 与任何未知模式：一律按最严格处理（gate.go:147-148）
            AccessMode::Confirm => None,
        }
    }
}

impl ApprovalGate for RiskApprovalGate {
    fn approve(&self, manifest: &ArtifactManifest) -> ApprovalDecision {
        if self.auto_verdict(manifest.risk).is_some() {
            return ApprovalDecision::Granted;
        }
        // 需要人工确认：文案按风险级分档，`danger` 明确「每次都要确认」。
        let msg = match manifest.risk {
            RiskLevel::Readonly => unreachable!("readonly 已在 auto_verdict 放行"),
            RiskLevel::Write => format!(
                "安装「{}」会获得写入本机文件的能力，需要你确认后才能安装。",
                manifest.name
            ),
            RiskLevel::Command => format!(
                "安装「{}」会获得执行本机命令的能力，需要你确认后才能安装。",
                manifest.name
            ),
            RiskLevel::Danger => format!(
                "「{}」被标记为高危，每次安装都需要单独确认。",
                manifest.name
            ),
        };
        ApprovalDecision::NeedsConfirmation(msg)
    }
}

/// 审批通道尚未就绪时的**安全替身**（fail-closed）。
///
/// 宿主在「托盘 UI 还没起来 / IPC 未连上脚本」的阶段应注入它，而不是注入
/// 一个恒 `Granted` 的实现：后者会把「用户根本没见过确认框」变成「静默装上了
/// 一个获得写文件/执行命令能力的工具」。
#[derive(Debug, Clone, Default)]
pub struct UnavailableApprovalGate {
    /// 不可用原因（写进 `blocked` 的 reason，便于用户/排障者判断该等什么）。
    reason: String,
}

impl UnavailableApprovalGate {
    /// 以默认原因构造。
    #[must_use]
    pub fn new() -> Self {
        Self {
            reason: "审批 UI 尚未就绪".to_string(),
        }
    }

    /// 指定不可用原因。
    #[must_use]
    pub fn with_reason(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl ApprovalGate for UnavailableApprovalGate {
    fn approve(&self, manifest: &ArtifactManifest) -> ApprovalDecision {
        // 唯一例外：readonly 与服务端语义一致地自动放行（gate.go:125-128，
        // 「只读工具永不打扰用户」）—— 它与审批通道是否可用无关。
        if manifest.risk == RiskLevel::Readonly {
            return ApprovalDecision::Granted;
        }
        ApprovalDecision::Unavailable(format!(
            "无法获取「{}」的安装授权（{}）。为避免静默放行，本次安装已暂停，请稍后重试。",
            manifest.name,
            if self.reason.trim().is_empty() {
                "审批通道不可用"
            } else {
                self.reason.as_str()
            }
        ))
    }
}

/// 依赖探测器：判断本机是否满足制品声明的 `deps`。
///
/// 默认实现 [`PermissiveDepProbe`] 只「已知即可」，未知依赖**按缺失处理**
/// （fail-closed：宁可 blocked 也不要在运行期崩）。
pub trait DepProbe: Send + Sync {
    /// 返回 `(满足的, 缺失的)`。
    fn probe(&self, deps: &[String]) -> (Vec<String>, Vec<String>);
}

/// 内置依赖探测实现。
///
/// 已知且**无条件满足**的依赖只有 Capability 契约里的纯软件端口（`fs` / `shell` /
/// `net` / `model` / `store`）—— 它们的可用性由运行期策略决定，不由安装期探测决定。
/// 其余（`node>=18` / `chromium` …）当前**一律判为缺失**，因为本仓没有可靠的版本探测
/// 设施，假装能探测会得到「装上了但跑不起来」的 §2.4 事故。
///
/// 接入方式：宿主应实现自己的 [`DepProbe`]（例如调用 `node --version` 并比对），
/// 再把实例注入 [`InstallerOptions::dep_probe`]。
#[derive(Debug, Clone, Copy, Default)]
pub struct PermissiveDepProbe;

/// 安装期无条件满足的 Capability 契约端口（文档 §2.2 六类端口中的纯软件部分）。
const ALWAYS_AVAILABLE_PORTS: &[&str] = &["fs", "shell", "net", "model", "store"];

impl DepProbe for PermissiveDepProbe {
    fn probe(&self, deps: &[String]) -> (Vec<String>, Vec<String>) {
        let mut ok = Vec::new();
        let mut missing = Vec::new();
        for dep in deps {
            let d = dep.trim();
            if d.is_empty() {
                continue;
            }
            if ALWAYS_AVAILABLE_PORTS.contains(&d) {
                ok.push(d.to_string());
            } else {
                missing.push(d.to_string());
            }
        }
        (ok, missing)
    }
}

/// 安装器装配参数。
pub struct InstallerOptions {
    /// 本地能力目录（`tools/` 与 `installer/` 都在它下面）。
    pub cap_dir: PathBuf,
    /// 验签器。必须装配真实信任库（空信任库 = 全部拒绝）。
    pub verifier: Box<dyn SignatureVerifier>,
    /// 摘要器。
    pub hasher: Box<dyn ContentHasher>,
    /// 审批闸门。
    pub approval: Box<dyn ApprovalGate>,
    /// 依赖探测器。
    pub dep_probe: Box<dyn DepProbe>,
    /// 本客户端版本（用于 `min_host_version`）。空串表示「未知」→ 有门槛即 blocked。
    pub host_version: String,
}

impl std::fmt::Debug for InstallerOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallerOptions")
            .field("cap_dir", &self.cap_dir)
            .field("host_version", &self.host_version)
            .finish_non_exhaustive()
    }
}

impl InstallerOptions {
    /// 生产默认：真实 ed25519 验签（空信任库，需外部注入密钥）+ sha256 + 按风险审批
    /// + 内置依赖探测。
    #[must_use]
    pub fn new(cap_dir: impl Into<PathBuf>) -> Self {
        Self {
            cap_dir: cap_dir.into(),
            verifier: Box::new(Ed25519Verifier::empty()),
            hasher: Box::new(Sha256Hasher),
            approval: Box::new(RiskApprovalGate::new()),
            dep_probe: Box::new(PermissiveDepProbe),
            host_version: String::new(),
        }
    }

    /// 替换验签器（注入信任库）。
    #[must_use]
    pub fn with_verifier(mut self, verifier: Box<dyn SignatureVerifier>) -> Self {
        self.verifier = verifier;
        self
    }

    /// 替换审批闸门（接真实 UI）。
    #[must_use]
    pub fn with_approval(mut self, approval: Box<dyn ApprovalGate>) -> Self {
        self.approval = approval;
        self
    }

    /// 替换依赖探测器。
    #[must_use]
    pub fn with_dep_probe(mut self, probe: Box<dyn DepProbe>) -> Self {
        self.dep_probe = probe;
        self
    }

    /// 设置本客户端版本。
    #[must_use]
    pub fn with_host_version(mut self, version: impl Into<String>) -> Self {
        self.host_version = version.into();
        self
    }
}

/// 安装回执：**全量**已装清单（不是增量）。
///
/// 字段刻意只放 `Capability` 列表：与 `hello` / 配对请求共用同一线格式，服务端
/// `device_service.go` 的投影逻辑无需第二套解析。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstallReceipt {
    /// 全量清单（协议能力 + `plugin:tool:` 已装工具）。
    pub items: Vec<Capability>,
}

/// 安装器主体。
///
/// 生命周期：宿主启动时 [`Installer::open`] 一次，此后复用。**不是**每次安装新建 ——
/// 注册表缓存与队列都在里面。
pub struct Installer {
    opts: InstallerOptions,
    store: InstallerStore,
}

impl std::fmt::Debug for Installer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Installer")
            .field("cap_dir", &self.opts.cap_dir)
            .field("records", &self.store.records().len())
            .finish_non_exhaustive()
    }
}

impl Installer {
    /// 打开（或初始化）能力目录下的安装器。
    pub fn open(opts: InstallerOptions) -> Result<Self, InstallError> {
        let store = InstallerStore::open(opts.cap_dir.clone())?;
        Ok(Self { opts, store })
    }

    /// 本地能力目录。
    #[must_use]
    pub fn cap_dir(&self) -> &Path {
        self.store.cap_dir()
    }

    /// 已装记录（全量）。
    #[must_use]
    pub fn installed(&self) -> Vec<InstalledRecord> {
        self.store.records()
    }

    /// 把已装工具注册进 `router`（安装前后都该调一次；宿主重建 Router 后也要重调）。
    pub fn register_into(&self, router: &mut crate::router::Router) -> usize {
        apply_registration(router, self.cap_dir(), &self.store.records())
    }

    /// 生成回执：**全量**清单，直接复用 `capabilities::reportable_capabilities`。
    ///
    /// 传 `router` 而不是在这里拼清单，是因为清单的唯一真源是
    /// [`crate::router::Router::tool_names`]（`capabilities.rs` 的模块注释）。
    /// 若在安装器里另建一份「已装工具表」，两者必然漂移。
    #[must_use]
    pub fn receipt(&self, router: &crate::router::Router) -> InstallReceipt {
        InstallReceipt {
            items: crate::capabilities::reportable_capabilities(router),
        }
    }

    /// 不依赖 Router 的回执（配对前 / Router 未起时的场景）。
    ///
    /// 直接转调 [`crate::capabilities::local_report`]（交接书要求「必须复用它」）。
    #[must_use]
    pub fn local_receipt() -> InstallReceipt {
        InstallReceipt {
            items: crate::capabilities::local_report(),
        }
    }

    /// 安装单个制品（完整流水线，见模块注释的 ①~⑫）。
    ///
    /// 幂等：同 `(kind, name, content_hash)` 重复安装 → [`InstallStatus::Installed`]
    /// 且 `from_cache = true`，**不发生任何写盘**。
    pub fn install_one(
        &mut self,
        source: &dyn ArtifactSource,
        request: &InstallRequest,
    ) -> InstallResult {
        let m = request.manifest.clone();

        // ⓪ 清单阶段已被拦下（单条降级）：直接 Blocked 并原样带上原因，绝不做任何 IO。
        //    🔴 顺序刻意放在幂等判定之前：被拦的条目连「已在本地」都不该被当成成功，
        //    否则服务端会看到「blocked 的制品显示已安装」，掩盖真正的清单问题。
        if let Some(reason) = request.blocked_reason.as_deref() {
            return InstallResult::new(&m, InstallStatus::Blocked, Some(reason.to_string()));
        }

        // ① 幂等判定：同键同 hash 直接 no-op（文档 §2.5）。
        if let Some(existing) = self.store.get(m.kind, &m.name) {
            if existing.content_hash == m.content_hash {
                return InstallResult::new(&m, InstallStatus::Installed, None)
                    .cached()
                    .at(existing.dir.clone());
            }
        }

        // ② 路径安全（先于一切 IO）。
        if let Err(e) = verify::validate_paths(&m) {
            return fail(&m, e);
        }

        // ③ 客户端版本门槛。
        if !satisfies_min_version(&self.opts.host_version, m.min_host_version.as_deref()) {
            return InstallResult::new(
                &m,
                InstallStatus::Blocked,
                Some(format!(
                    "本客户端版本 {} 低于该制品要求的最低版本 {}，请先升级客户端。",
                    if self.opts.host_version.trim().is_empty() {
                        "（未知）"
                    } else {
                        self.opts.host_version.as_str()
                    },
                    m.min_host_version.as_deref().unwrap_or("")
                )),
            );
        }

        // ④ 依赖探测：缺失即 blocked + 修复建议（文档 §2.4 铁律）。
        let (_satisfied, missing) = self.opts.dep_probe.probe(&m.deps);
        if !missing.is_empty() {
            return InstallResult::new(
                &m,
                InstallStatus::Blocked,
                Some(format!(
                    "缺少依赖：{}。请先安装/启用后重试（不会先装上再在运行期崩溃）。",
                    missing.join("、")
                )),
            )
            .with_missing_deps(missing);
        }

        // ⑤ 审批（risk × 访问模式，见 RiskApprovalGate）。
        match self.opts.approval.approve(&m) {
            ApprovalDecision::Granted => {}
            ApprovalDecision::NeedsConfirmation(msg) => {
                return InstallResult::new(&m, InstallStatus::Blocked, Some(msg));
            }
            ApprovalDecision::Unavailable(msg) => {
                // 🔴 fail-closed 且**不放行**：用 Blocked 而非 Failed ——
                // 用户没有拒绝任何东西（拒绝是 Failed），只是审批通道暂时不可用，
                // 等 UI 就绪后重试即可装上。标成 Failed 会让上层误判「制品不可信」。
                return InstallResult::new(&m, InstallStatus::Blocked, Some(msg));
            }
            ApprovalDecision::Denied(msg) => {
                return InstallResult::new(&m, InstallStatus::Failed, Some(msg));
            }
        }

        // ⑥ 下载。
        let bytes = match source.download(request) {
            Ok(b) => b,
            Err(e) => return fail(&m, e),
        };

        // ⑦⑧ 验签 + 摘要（顺序固定，见 verify.rs）。
        if let Err(e) = verify::verify_artifact(
            &m,
            &bytes,
            self.opts.verifier.as_ref(),
            self.opts.hasher.as_ref(),
        ) {
            return fail(&m, e);
        }

        // ⑨ 落盘。
        let target = match self.store.materialize(request, &bytes) {
            Ok(p) => p,
            Err(e) => return fail(&m, e),
        };

        // ⑩ 注册表（维护 previous_version）。
        let record = InstalledRecord {
            kind: m.kind,
            name: m.name.clone(),
            version: m.version.clone(),
            content_hash: m.content_hash.clone(),
            risk: m.risk,
            dir: InstallerStore::relative_dir(m.kind, &m.name, &m.version),
            entrypoint: m.entrypoint.clone(),
            previous_version: None,
            previous_content_hash: None,
            installed_at: now_ms(),
            artifact_id: m.id.clone(),
        };
        if let Err(e) = self.store.upsert(record) {
            // 注册表写失败必须显式失败：否则制品在盘上但「本地真源」没记，回执会漏。
            let _ = std::fs::remove_file(&target);
            return fail(&m, e);
        }

        // ⑪ 注册进 Router 由宿主调用 register_into（installer 不持有 Router）。
        //    但安装成功即可从「已装记录」派生出正确的全量清单。
        InstallResult::new(&m, InstallStatus::Installed, None).at(target.to_string_lossy())
    }

    /// 批量安装：逐个独立处理，**逐项返回结果**。
    ///
    /// 语义（文档 §4.2 第 5 条 + 交接书要求）：
    /// - 一项失败**不会**回滚已成功的项（否则一次批量就是全有全无，用户无从拆分）；
    /// - 也不静默跳过：每一项都必有一条 [`InstallResult`]，顺序与输入一致。
    pub fn install_batch(
        &mut self,
        source: &dyn ArtifactSource,
        requests: &[InstallRequest],
    ) -> Vec<InstallResult> {
        requests
            .iter()
            .map(|req| self.install_one(source, req))
            .collect()
    }

    /// 从来源拉取待安装清单并批量安装。
    pub fn sync_from_source(&mut self, source: &dyn ArtifactSource) -> Vec<InstallResult> {
        match source.list_pending() {
            Ok(list) => self.install_batch(source, &list),
            Err(e) => {
                // 拉清单失败是「一次」失败而不是 N 次；返回单条失败结果，让上层可展示。
                let mut r = InstallResult::new(
                    &ArtifactManifest {
                        id: String::new(),
                        kind: ArtifactKind::Tool,
                        name: "<list_pending>".to_string(),
                        version: String::new(),
                        risk: RiskLevel::Readonly,
                        install_mode: Default::default(),
                        deps: Vec::new(),
                        entrypoint: String::new(),
                        content_hash: String::new(),
                        signature: None,
                        signature_key_id: None,
                        min_host_version: None,
                        origin: None,
                        description: None,
                    },
                    InstallStatus::Failed,
                    Some(e.to_string()),
                );
                r.from_cache = false;
                vec![r]
            }
        }
    }

    /// 把请求放进离线队列（**不下载**，文档 §4.2 第 4 条）。
    ///
    /// 队列以 `(kind, name)` 去重：后入队的同键请求覆盖前面的（版本更高的情况）。
    /// 这样「排队 10 次只装最后一次」不会积累成一串无效下载。
    pub fn enqueue(&mut self, request: &InstallRequest) -> InstallResult {
        let m = &request.manifest;
        if let Err(e) = verify::validate_paths(m) {
            return fail(m, e);
        }

        // 已装且 hash 相同 → 直接 no-op，不进队列（队列里放一条永远不会执行的任务纯属噪音）。
        if let Some(existing) = self.store.get(m.kind, &m.name) {
            if existing.content_hash == m.content_hash {
                return InstallResult::new(m, InstallStatus::Installed, None)
                    .cached()
                    .at(existing.dir.clone());
            }
        }

        let mut queue = self.store.load_queue().unwrap_or_default();
        queue.retain(|q| (q.manifest.kind, q.manifest.name.as_str()) != (m.kind, m.name.as_str()));
        queue.push(request.clone());
        if let Err(e) = self.store.save_queue(&queue) {
            return fail(m, e);
        }
        InstallResult::new(
            m,
            InstallStatus::Queued,
            Some("已进入待安装队列，联网后会自动安装。".to_string()),
        )
    }

    /// 当前队列内容。
    #[must_use]
    pub fn pending_queue(&self) -> Vec<InstallRequest> {
        self.store.load_queue().unwrap_or_default()
    }

    /// 处理离线队列。
    ///
    /// - `online == false` → **不尝试任何下载**，原样返回 `Queued` 结果（保持队列不变）。
    ///   这是 §4.2「客户端不在线时进入待安装队列」的直接实现，也是单测⑥的断言点；
    /// - `online == true` → 逐个安装：
    ///   - `Installed`（含幂等 no-op）→ 出队；
    ///   - `Blocked` → **保留在队列**（条件修好后还能自动装，例如用户批准后）；
    ///   - `Failed` → 出队（制品不可信/损坏，重试无意义，留在队列只会每次上线都失败一遍）。
    pub fn flush_queue(&mut self, source: &dyn ArtifactSource, online: bool) -> Vec<InstallResult> {
        let queue = self.store.load_queue().unwrap_or_default();
        if queue.is_empty() {
            return Vec::new();
        }
        if !online {
            return queue
                .iter()
                .map(|q| {
                    InstallResult::new(
                        &q.manifest,
                        InstallStatus::Queued,
                        Some("当前离线，待联网后安装。".to_string()),
                    )
                })
                .collect();
        }

        let mut remaining: Vec<InstallRequest> = Vec::new();
        let mut results: Vec<InstallResult> = Vec::new();
        for req in &queue {
            let result = self.install_one(source, req);
            match result.status {
                InstallStatus::Installed => {} // 出队
                InstallStatus::Blocked => remaining.push(req.clone()),
                _ => {} // Failed → 出队
            }
            results.push(result);
        }
        // 队列写入失败不回滚已安装的项（那些已经落盘并记账），但要留痕。
        if let Err(e) = self.store.save_queue(&remaining) {
            tracing::warn!(error = %e, "写回离线队列失败，队列可能与实际不一致");
        }
        results
    }

    /// 卸载：移除注册项 + 回收制品目录，返回结果。
    ///
    /// 🔴 只回收制品与注册项，**不触碰工作区数据**（文档 §2.8）。
    /// 注意：`Router` 没有 `unregister`，调用方需重建 Router 并重新
    /// [`Self::register_into`]，`tool_names()` 才会反映卸载结果。
    pub fn uninstall(&mut self, kind: ArtifactKind, name: &str) -> InstallResult {
        let placeholder = placeholder_manifest(kind, name);
        match self.store.uninstall(kind, name) {
            Ok(rec) => InstallResult::new(
                &placeholder,
                InstallStatus::Installed,
                Some(format!("已卸载 {} v{}", rec.name, rec.version)),
            ),
            Err(e) => fail(&placeholder, e),
        }
    }

    /// 回滚到上一版本（只挪注册表指针，不重新下载、不删目录）。
    pub fn rollback(&mut self, kind: ArtifactKind, name: &str) -> InstallResult {
        let placeholder = placeholder_manifest(kind, name);
        match self.store.rollback(kind, name) {
            Ok(rec) => InstallResult::new(
                &placeholder,
                InstallStatus::Installed,
                Some(format!("已回滚到 v{}", rec.version)),
            )
            .at(rec.dir),
            Err(e) => fail(&placeholder, e),
        }
    }

    /// 判定某制品是否需要安装/升级（P4 差量清单的端侧半边）。
    ///
    /// `None` / hash 不同 → 需要；hash 相同 → 不需要。
    #[must_use]
    pub fn needs_install(&self, manifest: &ArtifactManifest) -> bool {
        self.store
            .needs_upgrade(manifest.kind, &manifest.name, &manifest.content_hash)
    }

    /// 从一批清单中筛出本机缺失/过期的部分（差量），供 P4 使用。
    #[must_use]
    pub fn diff(&self, manifests: &[ArtifactManifest]) -> Vec<ArtifactManifest> {
        manifests
            .iter()
            .filter(|m| self.needs_install(m))
            .cloned()
            .collect()
    }
}

/// 由失败原因构造 [`InstallResult`]。
///
/// `is_fatal` 只影响文案（fatal 时提示「不要重试」），状态统一为
/// [`InstallStatus::Failed`]：`blocked` 专指「条件不具备」，由调用点显式构造。
fn fail(m: &ArtifactManifest, e: InstallError) -> InstallResult {
    let reason = if e.is_fatal() {
        format!("{e}（该失败无法通过重试修复，请更新制品后重新下发）")
    } else {
        e.to_string()
    };
    InstallResult::new(m, InstallStatus::Failed, Some(reason))
}

/// 为「无实体清单」的操作（卸载/回滚）构造占位 manifest。
fn placeholder_manifest(kind: ArtifactKind, name: &str) -> ArtifactManifest {
    ArtifactManifest {
        id: String::new(),
        kind,
        name: name.to_string(),
        version: String::new(),
        risk: RiskLevel::Readonly,
        install_mode: InstallMode::OnDemand,
        deps: Vec::new(),
        entrypoint: String::new(),
        content_hash: String::new(),
        signature: None,
        signature_key_id: None,
        min_host_version: None,
        origin: None,
        description: None,
    }
}

/// Unix 毫秒时间戳（失败返回 0，绝不让「取时间失败」打断安装）。
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 生产装配：默认能力目录 + 「内置工具 + 已装工具」的 Router 构造
// ---------------------------------------------------------------------------

/// 本机能力目录的环境变量覆盖（测试与便携部署用）。
pub const CAP_DIR_ENV: &str = "HD_CAPABILITIES_DIR";

/// 解析默认能力目录。
///
/// 与 `hd-host` 的档案/日志同根（`%APPDATA%\harness_desktop\...`）：用户排障时
/// 「配对档案、日志、已装工具」在同一处，不必猜路径。
///
/// - 优先 [`CAP_DIR_ENV`]（测试与便携部署）；
/// - Windows：`%APPDATA%\harness_desktop\capabilities`；
/// - 其他：`$XDG_DATA_HOME/harness_desktop/capabilities`，回退 `~/.local/share/...`；
/// - 全都取不到时回退到进程当前目录下的 `capabilities`（**不失败**：
///   安装器打不开能力目录不该阻止 Runner 启动，内置工具必须还能用）。
#[must_use]
pub fn default_cap_dir() -> PathBuf {
    if let Ok(dir) = std::env::var(CAP_DIR_ENV) {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata)
                .join("harness_desktop")
                .join("capabilities");
        }
    }
    if let Ok(data) = std::env::var("XDG_DATA_HOME") {
        if !data.trim().is_empty() {
            return PathBuf::from(data)
                .join("harness_desktop")
                .join("capabilities");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("harness_desktop")
                .join("capabilities");
        }
    }
    PathBuf::from("capabilities")
}

/// 构造「内置工具 + 已装工具」的 Router（生产装配入口）。
///
/// ## 为什么单独一个函数而不是改 [`crate::cli::build_tool_router`]
///
/// `build_tool_router` 被 [`crate::capabilities::local_report`] 直接调用，
/// 而后者是配对上报的唯一入口。若让它隐式读本机能力目录，`local_report` 与
/// 所有依赖它的单测就会变成「依赖跑测试那台机器上装了什么」——
/// 那类测试是环境敏感的定时炸弹。
///
/// 因此本函数**显式**接收 `cap_dir`：生产路径明确传 [`default_cap_dir`]，
/// 单测传临时目录。
///
/// 返回 `(Router, 已装工具注册数)`。能力目录打不开时**不失败**（只告警并返回 0）：
/// 内置 `fs.list` 必须始终可用，否则一次磁盘权限问题就会让设备彻底不可用。
pub fn build_router_with_installed_tools(
    roots: Vec<PathBuf>,
    cap_dir: &Path,
) -> (crate::router::Router, usize) {
    build_router_with_installed_tools_and_base(roots, cap_dir, None)
}

/// 同上，额外指定「递归检索工具的默认起点」（阶段 C，2026-12）。
///
/// 保留旧签名而不是加参数的理由与 [`crate::cli::build_tool_router_with_base`] 相同：
/// 既有调用点（含 `reload_policy` 之外的多处宿主装配与单测）默认就是「不设 base」。
/// `reload_policy` 是新字段的唯一消费者 —— 宿主不传即维持旧行为。
pub fn build_router_with_installed_tools_and_base(
    roots: Vec<PathBuf>,
    cap_dir: &Path,
    base: Option<PathBuf>,
) -> (crate::router::Router, usize) {
    let mut router = crate::cli::build_tool_router_with_base(roots, base);
    match InstallerStore::open(cap_dir) {
        Ok(store) => {
            let records = store.records();
            let registered = apply_registration(&mut router, cap_dir, &records);
            (router, registered)
        }
        Err(e) => {
            tracing::warn!(
                cap_dir = %cap_dir.display(),
                error = %e,
                "能力目录不可用，已装工具本次不注册（内置工具不受影响）"
            );
            (router, 0)
        }
    }
}

/// 不依赖运行中 Router 的「含已装工具」全量清单（配对/重配对场景）。
///
/// 与 [`crate::capabilities::local_report`] 的区别只有一个：它把**已装工具**也
/// 注册进临时 Router，从而出现在清单里。服务端只是投影，重配对换了 device_id 后
/// 只能靠这份清单重建 —— 若这里漏掉已装工具，投影就会退化成「只认识内置 fs.list」。
///
/// 🔴 不改动 `local_report()` 本身（交接书禁止），本函数是它的**超集版本**，
/// 由宿主在「已可能装过工具」的上下文中优先使用。
#[must_use]
pub fn local_report_with_installed(cap_dir: &Path) -> Vec<Capability> {
    let (router, _) = build_router_with_installed_tools(Vec::new(), cap_dir);
    crate::capabilities::reportable_capabilities(&router)
}
