//! 制品来源抽象（文档 §4.2 第 1~2 步：拉取清单 + 下载制品）。
//!
//! ## 为什么要抽象
//!
//! 服务端的 `artifacts` 表与下载端点（`GET /api/v1/artifacts`、
//! `GET /api/v1/artifacts/{id}/download`）由另一条并行工作流开发。若安装器直接
//! 调 HTTP，那么在端点就绪前它一行都跑不起来、一个单测都写不了 ——
//! 于是「验签/摘要/审批/落盘/注册/回执」这些**真正有风险**的逻辑会全部缺少覆盖。
//!
//! 因此把网络层压成一个两方法的 trait：安装流程只认 [`ArtifactSource`]，
//! 生产接 [`HttpArtifactSource`]，开发与单测接 [`FsArtifactSource`]（自带
//! 制品目录，完全不触网）。
//!
//! ## 为什么是同步 trait
//!
//! 安装是**串行、低频、需要原子落盘**的动作（一次批量最多几十个制品）。
//! 若做成 `async`，本 trait 会立刻被 `async_trait` 宏与 `Send` 约束传染，
//! 单测要拖 runtime，`&mut self` 的编排逻辑也会被借用检查搅乱。真实 HTTP 实现
//! 只需在内部用 `tokio::task::block_in_place` / 独立 runtime 包一层阻塞调用即可。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::installer::manifest::{ArtifactKind, InstallError, InstallRequest, RiskLevel};

/// 制品来源端口。
///
/// 契约：
/// - [`Self::list_pending`] 返回**服务端认为该设备应装/应升级**的请求列表
///   （服务端已按能力与 `deps` 筛选，客户端仍会在安装时二次校验，绝不盲信）；
/// - [`Self::download`] 返回制品**原始字节**，由安装器负责验签与摘要校验。
///   **实现方不得自行跳过校验**，也不得偷偷解压后返回别的形状 —— 摘要的对象
///   必须是这两个端点原始返回的字节，否则 `content_hash` 的语义就变了。
pub trait ArtifactSource: Send + Sync {
    /// 拉取待安装清单。
    fn list_pending(&self) -> Result<Vec<InstallRequest>, InstallError>;

    /// 下载制品字节。
    fn download(&self, request: &InstallRequest) -> Result<Vec<u8>, InstallError>;
}

/// 本地文件系统制品来源（开发/测试/离线导入）。
///
/// 目录约定：
/// ```text
/// <root>/index.json          -> [InstallRequest, ...]（可直接是服务端响应体）
/// <root>/<download_url>      -> 制品字节
/// ```
///
/// `index.json` 缺失视为「暂无待安装」，返回空列表而不是报错 —— 这与服务端
/// 「设备已是最新」的语义一致，避免把正常状态误报成故障。
#[derive(Debug, Clone)]
pub struct FsArtifactSource {
    /// 制品根目录。
    root: PathBuf,
}

impl FsArtifactSource {
    /// 以目录为根构造。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// 制品根目录。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 解析 `download_url` 到本地路径，并**拒绝越界**（防 `../` 读走任意文件）。
    fn resolve(&self, request: &InstallRequest) -> Result<PathBuf, InstallError> {
        let rel = request
            .download_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                // 无 url 时回退到 `<id>.bin`（服务端按 id 下载的语义）
                let id = request.manifest.id.trim();
                (!id.is_empty()).then(|| format!("{id}.bin"))
            })
            .ok_or_else(|| {
                InstallError::Source("install request 既无 download_url 也无 id".to_string())
            })?;

        let rel_path_owned = rel.replace('\\', "/");
        let rel_path = Path::new(&rel_path_owned);
        if rel_path.is_absolute() {
            return Err(InstallError::UnsafePath(rel.to_string()));
        }
        if rel_path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(InstallError::UnsafePath(rel.to_string()));
        }
        Ok(self.root.join(rel_path))
    }
}

impl ArtifactSource for FsArtifactSource {
    fn list_pending(&self) -> Result<Vec<InstallRequest>, InstallError> {
        let index = self.root.join("index.json");
        if !index.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&index)
            .map_err(|e| InstallError::Source(format!("读取 {} 失败：{e}", index.display())))?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&raw)
            .map_err(|e| InstallError::Source(format!("index.json 解析失败：{e}")))
    }

    fn download(&self, request: &InstallRequest) -> Result<Vec<u8>, InstallError> {
        let path = self.resolve(request)?;
        std::fs::read(&path)
            .map_err(|e| InstallError::Source(format!("读取制品 {} 失败：{e}", path.display())))
    }
}

/// 真实服务端制品来源（B3 接线完成：`GET /api/v1/artifacts` + 二进制下载）。
///
/// ## 接入点（服务端契约真源）
///
/// | 方法 | 端点 | 依据 |
/// | --- | --- | --- |
/// | `list_pending` | `GET {base}/api/v1/artifacts?device_id=…` | `harness_go/internal/api/artifact_handler.go:132-182` |
/// | `download` | `GET {base}{download_path}` | `harness_go/internal/api/artifact_handler.go:206-255`（返回 **pkg.zip 字节流**，`Content-Type: application/zip`） |
///
/// 两处都必须带上设备鉴权头（`Authorization: Bearer <device_token>`），token 从
/// `ipc::redact_token` 覆盖的同一来源取，**禁止**把 token 写进日志。
///
/// ## 三条不可让步的实现约束
///
/// 1. **字段逐字对齐**：响应体的形状见 `artifact_handler.go:74-107` 的
///    `artifactItemResp` / `artifactsResp` 两个结构体的 `json` tag。本模块的
///    [`ServerArtifactItem`] 与之逐字对应，**不猜字段名**。
/// 2. **非 2xx 必须报错**：错误体形状为 `{"error":{"code","message",…}}`
///    （`internal/apperr/apperr.go:216-226`，由 `api/middleware.go:228` 的 `writeError`
///    写出），解析出的 `code` 会进 [`InstallError::HttpStatus`] —— 静默返回空 `Vec`
///    会让「服务端 503 未接线」被误判成「没有待安装制品」。
/// 3. **超时必须有上限**：见 [`DEFAULT_HTTP_TIMEOUT`]。同步 trait 里无限阻塞会卡死
///    整个 Runner 的调度线程。
#[derive(Clone)]
pub struct HttpArtifactSource {
    /// 服务端基址，如 `https://harness.example.com`（不含尾斜杠）。
    base: String,
    /// 设备令牌（`Bearer`）。刻意不派生 `Debug` 打印内容。
    device_token: String,
    /// 设备 ID（差量判定用，可空）。
    device_id: String,
    /// HTTP 传输层（可替身，单测注入本地假服务）。
    transport: Arc<dyn HttpTransport>,
}

/// 默认 HTTP 超时上限。
///
/// 30s 的取法：制品清单响应通常是几十 KB 的 JSON，跨公网也远小于 1s；给 30s 只为容忍
/// 弱网重传。**不设**超时会让一次半开连接（NAT 超时/服务端挂死）永久占住安装线程。
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

impl std::fmt::Debug for HttpArtifactSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 令牌与 device_id 都不进 Debug：它们会随 tracing 落到日志文件。
        f.debug_struct("HttpArtifactSource")
            .field("base", &self.base)
            .field("device_token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl HttpArtifactSource {
    /// 构造。
    #[must_use]
    pub fn new(base: impl Into<String>, device_token: impl Into<String>) -> Self {
        Self {
            base: base.into().trim_end_matches('/').to_string(),
            device_token: device_token.into(),
            device_id: String::new(),
            transport: default_transport(),
        }
    }

    /// 设置设备 ID（追加 `?device_id=`，让服务端做差量判定）。
    ///
    /// **不设就拉不到可安装清单**：服务端在 `device_id` 为空时 `checked=false`、
    /// `action` 恒为空串（`artifact_handler.go:156-163`），客户端无从判断该装哪一条，
    /// 此时 [`ArtifactSource::list_pending`] 会显式报错而不是把整个目录都当待安装。
    #[must_use]
    pub fn with_device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = device_id.into().trim().to_string();
        self
    }

    /// 替换 HTTP 传输层（单测注入假 HTTP，不触网）。
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    /// 设备 ID（空串表示未设置）。
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// 服务端基址。
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// 待安装清单端点（相对路径）。
    #[must_use]
    pub fn list_endpoint(&self) -> String {
        format!("{}/api/v1/artifacts", self.base)
    }

    /// 制品下载端点（`download_url` 可为相对路径）。
    #[must_use]
    pub fn download_endpoint(&self, download_url: Option<&str>, id: &str) -> String {
        match download_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(url) if url.starts_with("http://") || url.starts_with("https://") => {
                url.to_string()
            }
            Some(url) => format!("{}{}", self.base, ensure_leading_slash(url)),
            None => format!("{}/api/v1/artifacts/{id}/download", self.base),
        }
    }

    /// 设备鉴权头（调用方负责附加到 HTTP 请求，且**不得**记入日志）。
    #[must_use]
    pub fn auth_header(&self) -> String {
        format!("Bearer {}", self.device_token)
    }
}

fn ensure_leading_slash(url: &str) -> String {
    if url.starts_with('/') {
        url.to_string()
    } else {
        format!("/{url}")
    }
}

impl ArtifactSource for HttpArtifactSource {
    /// 拉取待安装清单。
    ///
    /// ## 端点与字段依据（逐字对齐，不猜）
    ///
    /// 请求：`GET {base}/api/v1/artifacts?device_id=<id>`，`Authorization: Bearer <tok>`
    /// （`artifact_handler.go:140-146` 从 query 取 `device_id`）。
    ///
    /// 响应外框（`artifact_handler.go:100-107` 的 `artifactsResp`）：
    /// ```json
    /// {"device_id":"…","checked":true,"kind":"","items":[ … ]}
    /// ```
    ///
    /// 单条（`artifact_handler.go:74-97` 的 `artifactItemResp`，字段名按 `json` tag）：
    /// `id / kind / name / version / risk / deps / origin / install_mode / entrypoint /
    /// content_hash / signature / min_host_version / action / action_known / reason /
    /// download_path`。
    ///
    /// ## 只返回「该装」的条目
    ///
    /// 服务端 `action` 的取值域是 `install / upgrade / skip / blocked`
    /// （`internal/service/artifact_plan.go` 的 `ActionInstall` 等常量，见
    /// `artifact_catalog_service.go:39` 的注释）。映射：
    ///
    /// | action | 处理 |
    /// | --- | --- |
    /// | `install` / `upgrade` | 生成 [`InstallRequest`]，`download_url` 取 `download_path` |
    /// | `skip` | 跳过（已是最新，不该重复下载） |
    /// | `blocked` | 跳过下载，**但保留为一条 `Blocked` 语义的请求**交给安装器二次判定 |
    ///
    /// `blocked` 仍返回（而不是丢弃）：安装器的 ③④⑤ 步会再判一次并给出可读 reason，
    /// 若在这里悄悄丢掉，UI 就只剩「服务端没下发」而看不到「缺哪个依赖」。
    ///
    /// ⚠️ `checked=false`（未按设备判定）一律报错：此时 `action` 恒为空，
    /// 把整个目录当待安装会把「全部制品」装一遍，属于静默错装。
    fn list_pending(&self) -> Result<Vec<InstallRequest>, InstallError> {
        let device_id = self.device_id.trim();
        if device_id.is_empty() {
            return Err(InstallError::Source(
                "HttpArtifactSource 未设置 device_id：服务端在 device_id 为空时不做差量判定\
                 （artifact_handler.go:156-163），无法得知该装哪些制品。请用 with_device_id() 设置。"
                    .to_string(),
            ));
        }

        let url = format!(
            "{}?device_id={}",
            self.list_endpoint(),
            urlencode(device_id)
        );
        let resp = self.transport.get(&url, &self.auth_header())?;
        let body = resp.expect_success("GET /api/v1/artifacts")?;

        let parsed: ArtifactsResponse = serde_json::from_slice(&body).map_err(|e| {
            InstallError::Source(format!(
                "GET /api/v1/artifacts 响应不是预期的 JSON 形状：{e}"
            ))
        })?;

        if !parsed.checked {
            return Err(InstallError::Source(format!(
                "服务端未做设备差量判定（checked=false，device_id={device_id}）：\
                 拒绝把整个制品目录当成待安装清单"
            )));
        }

        let mut out = Vec::new();
        for item in parsed.items {
            let action = item.action.trim();
            if action == "skip" {
                continue;
            }
            if !matches!(action, "install" | "upgrade" | "blocked") {
                // 🔴 未知 action 属**响应级**错误（整个响应口径不可信），继续整体报错。
                //    与「单条 manifest 脏」不同：前者说明服务端契约变了，后者只是某一条数据脏。
                //    不猜，直接报回让上层可见。
                return Err(InstallError::Source(format!(
                    "制品 {} 的 action 取值未知：{:?}（已知 install/upgrade/skip/blocked）",
                    item.name, action
                )));
            }
            // 🔴 逐条降级（纵深防御）：单条 manifest 解析失败不得炸掉整批。
            //    该条降级成「risk 最严 + blocked_reason」的请求交给安装器二次判定，
            //    `InstallScheduler::install_one` 见到 `blocked_reason` 直接返回 Blocked 并带上
            //    这里的可读原因 —— 既不静默丢弃（UI 能看到「哪一条因为什么被拦」），
            //    也不放宽安全（不发下载、不验签捷径、不注册，且 risk 被抬到 Danger）。
            //
            //    `into_install_request` 消耗 `self`，而降级路径还要读原始字段，
            //    故先留一份副本：单批只有几十条，克隆成本远小于「一条脏数据炸整批」。
            let original = item.clone();
            match item.into_install_request() {
                Ok(req) => out.push(req),
                Err(e) => {
                    tracing::warn!(
                        artifact_id = %original.id,
                        artifact = %original.name,
                        error = %e,
                        "单条制品清单解析失败：降级为 blocked 并继续处理其余条目"
                    );
                    out.push(original.degraded_request(&e));
                }
            }
        }
        Ok(out)
    }

    /// 下载制品字节。
    ///
    /// 端点：`GET {base}{download_path}`（`artifact_handler.go:206-255`，
    /// `Content-Type: application/zip`，实际为 `pkg.zip` 字节流）。
    /// 返回的字节**原样透传**给安装器做验签 + 摘要，绝不在此解压/转码 ——
    /// 否则 `content_hash` 的对象就变了。
    fn download(&self, request: &InstallRequest) -> Result<Vec<u8>, InstallError> {
        let url = self.download_endpoint(
            request.download_url.as_deref(),
            request.manifest.id.as_str(),
        );
        let resp = self.transport.get(&url, &self.auth_header())?;
        resp.expect_success(&format!("GET {url}"))
    }
}

// ---------------------------------------------------------------------------
// 服务端响应契约（逐字对齐 artifact_handler.go，禁止猜字段名）
// ---------------------------------------------------------------------------

/// `GET /api/v1/artifacts` 响应外框。
///
/// 对应 `harness_go/internal/api/artifact_handler.go:100-107` 的 `artifactsResp`。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ArtifactsResponse {
    /// 本次差量判定所用设备（空 = 未按设备判定）。
    #[serde(default)]
    pub device_id: String,
    /// 是否做过设备差量判定（false 时 `action` 恒为空）。
    #[serde(default)]
    pub checked: bool,
    /// 本次 kind 过滤值（空 = 不过滤）。
    #[serde(default)]
    pub kind: String,
    /// 目录行列表。
    #[serde(default)]
    pub items: Vec<ServerArtifactItem>,
}

/// 单条制品目录行 + 差量结论。
///
/// 字段名与 `harness_go/internal/api/artifact_handler.go:74-97` 的 `artifactItemResp`
/// **逐字对应**（按 `json` tag）。`serde(default)` 是刻意加的：服务端大量字段带
/// `omitempty`（如 `deps` / `entrypoint` / `content_hash` / `signature`），
/// 缺省必须能反序列化成功，否则一次「空 deps」就会让整批清单解析失败。
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ServerArtifactItem {
    /// 制品主键。
    #[serde(default)]
    pub id: String,
    /// 制品类型（服务端取值域：`builtin / mcp / http / package / wasm / skill`，
    /// 见 `harness_go/internal/model/artifact.go:30-31`）。
    #[serde(default)]
    pub kind: String,
    /// 制品名（工具名）。
    #[serde(default)]
    pub name: String,
    /// 语义化版本。
    #[serde(default)]
    pub version: String,
    /// 风险等级（`readonly / write / command / danger`，
    /// 见 `harness_go/internal/model/model.go:97-102`）。
    #[serde(default)]
    pub risk: String,
    /// 客户端依赖标签。
    #[serde(default)]
    pub deps: Vec<String>,
    /// 来源（`builtin / market / extension`）。
    #[serde(default)]
    pub origin: String,
    /// 安装方式（服务端为中文文案：`随包内置` / `按需下发`，
    /// 见 `harness_go/internal/model/artifact.go:38-39`）。
    #[serde(default)]
    pub install_mode: String,
    /// 入口文件相对路径。
    #[serde(default)]
    pub entrypoint: String,
    /// 制品摘要（`sha256:<hex>`）。
    #[serde(default)]
    pub content_hash: String,
    /// ed25519 签名（`ed25519:<hex>`）。
    #[serde(default)]
    pub signature: String,
    /// 客户端最低版本。
    #[serde(default)]
    pub min_host_version: String,
    /// 该设备应执行的动作：`install / upgrade / skip / blocked`（未判定时为空串）。
    #[serde(default)]
    pub action: String,
    /// 是否做过设备差量判定。
    #[serde(default)]
    pub action_known: bool,
    /// 可读原因（`blocked` 必有）。
    #[serde(default)]
    pub reason: String,
    /// 下载端点相对路径（`/api/v1/artifacts/{id}/download`，
    /// 见 `artifact_handler.go:273-279` 的 `artifactDownloadPath`）。
    #[serde(default)]
    pub download_path: String,
}

impl ServerArtifactItem {
    /// 转成端侧 [`InstallRequest`]。
    ///
    /// ## 为什么要做两处取值域翻译（**服务端与端侧词汇表不同源**）
    ///
    /// 1. `kind`：服务端实际值是 `package`（工具包）/ `skill` / `mcp` 等
    ///    （`internal/model/artifact.go:30-31` 明确「对齐 toolapi.Kind 词汇表
    ///    builtin / mcp / http / package / wasm，并额外允许 skill」）；端侧
    ///    [`ArtifactKind`] 只有 `tool / skill / mcp`。**`package` 必须映射到 `Tool`** ——
    ///    它字面不是 `tool`，若原样丢给 `ArtifactKind::parse` 会一律解析失败，
    ///    表现为「服务端有制品但客户端一个都装不上」。
    ///    无法识别的取值**显式报错**而不是默认成 `Tool`：把技能当工具注册进 Router
    ///    属于静默错装。
    /// 2. `install_mode`：服务端存的是中文文案 `随包内置` / `按需下发`，端侧枚举是
    ///    `bundled` / `on_demand`。不可识别时回落到默认（`OnDemand`）并**不报错** ——
    ///    该字段只影响展示与「是否随包」，把它当致命错误会让一条文案差异炸掉整批安装。
    pub fn into_install_request(self) -> Result<InstallRequest, InstallError> {
        let kind = map_server_kind(&self.kind).ok_or_else(|| {
            InstallError::BadManifest(format!(
                "制品 {} 的 kind 无法映射到端侧枚举：{:?}（服务端取值域 package/skill/mcp 等）",
                self.name, self.kind
            ))
        })?;

        let risk = parse_risk(&self.risk).ok_or_else(|| {
            InstallError::BadManifest(format!(
                "制品 {} 的 risk 取值未知：{:?}（应 readonly/write/command/danger）",
                self.name, self.risk
            ))
        })?;

        let manifest = crate::installer::manifest::ArtifactManifest {
            id: self.id,
            kind,
            name: self.name,
            version: self.version,
            risk,
            install_mode: map_install_mode(&self.install_mode),
            deps: self.deps,
            entrypoint: self.entrypoint,
            content_hash: self.content_hash,
            // 空串归一成 None：安装器对 None 走 MissingSignature（缺失即拒），
            // 对 Some("") 会走验签失败路径，语义上前者更准确。
            signature: non_empty(self.signature),
            signature_key_id: None,
            min_host_version: non_empty(self.min_host_version),
            origin: non_empty(self.origin),
            description: non_empty(self.reason),
        };
        // download_path 为空时回退到「按 id 拼端点」（download_endpoint 的 None 分支）。
        let download_url = non_empty(self.download_path);
        Ok(InstallRequest::new(manifest, download_url))
    }

    /// 把一条**解析失败**的清单行降级成「已拦截」的请求（纵深防御）。
    ///
    /// ## 为什么不是丢掉这一条
    ///
    /// 静默丢弃会让 UI 只看到「服务端没下发」，用户无从得知「哪一条因为什么被拦下」，
    /// 违反项目一贯的诚实边界原则。而降级成带 `blocked_reason` 的请求后，安装器会在
    /// 第 ⓪ 步就返回 [`crate::installer::manifest::InstallStatus::Blocked`] 并原样
    /// 带上原因 —— 「不装」但「看得见」。
    ///
    /// ## 🔴 安全上只能更严，不能更松
    ///
    /// - `risk` 一律抬到 [`RiskLevel::Danger`]：解析失败意味着「风险未知」，
    ///   **绝不**猜成 `Readonly` 放行（那才是真正的安全漏洞）；
    /// - `download_url` 一律清空：被拦的条目不该有任何下载路径可用于绕过；
    /// - `signature` 一并丢掉：即便将来有人给被拦条目加上旁路，也不存在可用签名材料。
    ///
    /// `kind` 只有在能映射时才采用原值（保证回执里类型正确），否则保守填 `Tool`。
    ///
    /// 可见性 `pub(crate)`：仅供 `list_pending` 与同 crate 的回归测试调用，
    /// **不是**给宿主的公开 API —— 外部不该有能力自行「造一条被拦请求」。
    pub(crate) fn degraded_request(&self, error: &InstallError) -> InstallRequest {
        let kind = map_server_kind(&self.kind).unwrap_or(ArtifactKind::Tool);
        let manifest = crate::installer::manifest::ArtifactManifest {
            id: self.id.clone(),
            kind,
            name: if self.name.trim().is_empty() {
                self.id.clone()
            } else {
                self.name.clone()
            },
            version: self.version.clone(),
            risk: RiskLevel::Danger,
            install_mode: map_install_mode(&self.install_mode),
            deps: Vec::new(),
            entrypoint: String::new(),
            content_hash: self.content_hash.clone(),
            signature: None,
            signature_key_id: None,
            min_host_version: None,
            origin: non_empty(self.origin.clone()),
            description: Some(format!("清单解析失败，已拦截：{error}")),
        };
        InstallRequest::new(manifest, None).blocked(format!(
            "制品清单不合法，已拦截该条目（不影响其他制品的安装）：{error}"
        ))
    }
}

/// 服务端 `kind` → 端侧 [`ArtifactKind`]。
///
/// 映射表依据 `harness_go/internal/model/artifact.go:30-31` 的取值域注释与
/// `api/artifact_handler_test.go:132-144` 的实测样例（`package` / `skill`）。
fn map_server_kind(kind: &str) -> Option<ArtifactKind> {
    match kind.trim().to_ascii_lowercase().as_str() {
        // 工具包在服务端叫 package（toolapi.Kind 词汇表），端侧一律按 Tool 处理。
        "package" | "tool" | "builtin" | "http" | "wasm" => Some(ArtifactKind::Tool),
        "skill" => Some(ArtifactKind::Skill),
        "mcp" => Some(ArtifactKind::Mcp),
        _ => None,
    }
}

/// 服务端 `risk` → 端侧 [`RiskLevel`]。
///
/// 取值域见 `harness_go/internal/model/model.go:97-102`（`readonly/write/command/danger`）。
fn parse_risk(risk: &str) -> Option<RiskLevel> {
    match risk.trim().to_ascii_lowercase().as_str() {
        "readonly" => Some(RiskLevel::Readonly),
        "write" => Some(RiskLevel::Write),
        "command" => Some(RiskLevel::Command),
        "danger" => Some(RiskLevel::Danger),
        _ => None,
    }
}

/// 服务端 `install_mode`（中文文案）→ 端侧枚举。
fn map_install_mode(mode: &str) -> crate::installer::manifest::InstallMode {
    use crate::installer::manifest::InstallMode;
    match mode.trim() {
        "随包内置" | "bundled" => InstallMode::Bundled,
        // 含空串与任何未知取值：默认按需下发（不阻断安装）。
        _ => InstallMode::OnDemand,
    }
}

fn non_empty(s: String) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// 最小化的 query 值编码（只保 RFC 3986 unreserved，其余 %XX）。
///
/// 不引 `url`/`percent-encoding`：`hd-runner` 是端侧分发包，为一个 device_id 编码
/// 拉一个 crate 不划算；device_id 的取值域（UUID/短串）也不需要完整 URL 语义。
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// HTTP 传输层（可替身：单测注入本地假服务，不触网）
// ---------------------------------------------------------------------------

/// 一次 HTTP 响应（状态码 + 原始字节）。
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP 状态码。
    pub status: u16,
    /// 响应体原始字节（**不解析**，由调用方决定是 JSON 还是 zip）。
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// 断言 2xx 并取出响应体；非 2xx 一律构造 [`InstallError::HttpStatus`]。
    ///
    /// 🔴 绝不静默返回空 `Vec`：那会把「服务端 503 未接线」「404 制品不存在」
    /// 通通变成「制品是空的」，安装器随后只会报一个误导性的 `hash_mismatch`。
    pub fn expect_success(self, what: &str) -> Result<Vec<u8>, InstallError> {
        if (200..300).contains(&self.status) {
            return Ok(self.body);
        }
        let (code, message) = parse_error_body(&self.body);
        Err(InstallError::HttpStatus {
            status: self.status,
            code,
            message: format!("{what} 失败：{message}"),
        })
    }
}

/// 从服务端错误体里取 `error.code` / `error.message`。
///
/// 形状见 `harness_go/internal/apperr/apperr.go:216-226`：
/// `{"error":{"code":"not_found","message":"…","trace_id":"…"}}`，由
/// `api/middleware.go:228` 的 `writeError` → `writeJSON` 写出。
///
/// 解析失败（例如反代返回 HTML 502 页）时返回 `("unknown", <原文片段>)`，
/// 不吞掉原文 —— 排障时「502 页长什么样」比一句「HTTP 502」有用得多。
fn parse_error_body(body: &[u8]) -> (String, String) {
    #[derive(serde::Deserialize)]
    struct Body {
        error: Info,
    }
    #[derive(serde::Deserialize)]
    struct Info {
        #[serde(default)]
        code: String,
        #[serde(default)]
        message: String,
    }
    match serde_json::from_slice::<Body>(body) {
        Ok(b) => {
            let code = non_empty(b.error.code).unwrap_or_else(|| UNKNOWN_ERROR_CODE.to_string());
            let message =
                non_empty(b.error.message).unwrap_or_else(|| "(服务端未提供 message)".into());
            (code, message)
        }
        Err(_) => {
            let text = String::from_utf8_lossy(body);
            let snippet: String = text.chars().take(200).collect();
            (
                UNKNOWN_ERROR_CODE.to_string(),
                if snippet.trim().is_empty() {
                    "(响应体为空)".to_string()
                } else {
                    snippet
                },
            )
        }
    }
}

/// 无法从响应体解析出 `error.code` 时的占位码。
pub const UNKNOWN_ERROR_CODE: &str = "unknown";

/// HTTP 传输端口（`HttpArtifactSource` 的唯一网络出口）。
///
/// 抽出来是为了单测**不依赖真实网络**：注入一个本地 `TcpListener` 起的假服务，
/// 或一个纯内存实现，即可验证 JSON 解析与错误分档。
pub trait HttpTransport: Send + Sync {
    /// 发起 GET，返回状态码与原始响应体。传输层错误（DNS/连接/超时）转 [`InstallError::Source`]。
    fn get(&self, url: &str, authorization: &str) -> Result<HttpResponse, InstallError>;
}

/// 生产传输层（`reqwest` 阻塞客户端）。
///
/// 为什么用阻塞客户端：`ArtifactSource` 是同步 trait（见本文件顶部注释）。
/// `reqwest::blocking::Client` 自带后台 runtime，`&mut self` 的安装编排不受影响。
pub struct ReqwestTransport {
    client: reqwest::blocking::Client,
}

impl std::fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestTransport")
            .field("timeout", &DEFAULT_HTTP_TIMEOUT)
            .finish_non_exhaustive()
    }
}

impl ReqwestTransport {
    /// 以默认超时构造。
    pub fn new() -> Result<Self, InstallError> {
        Self::with_timeout(DEFAULT_HTTP_TIMEOUT)
    }

    /// 以指定超时构造（单测可传极小值验证超时路径）。
    pub fn with_timeout(timeout: Duration) -> Result<Self, InstallError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(timeout)
            // 不允许无限重定向：制品下载是字节流，跟随到陌生主机等于把令牌送到别处。
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| InstallError::Source(format!("构造 HTTP 客户端失败：{e}")))?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn get(&self, url: &str, authorization: &str) -> Result<HttpResponse, InstallError> {
        let resp = self
            .client
            .get(url)
            // 🔴 令牌只进请求头：URL 会进 reqwest 的调试日志与反向代理访问日志。
            .header(reqwest::header::AUTHORIZATION, authorization)
            .send()
            .map_err(|e| {
                // 刻意只带错误链，不带 URL query（可能含 device_id）与令牌。
                InstallError::Source(format!("HTTP 请求失败：{e}"))
            })?;
        let status = resp.status().as_u16();
        let body = resp.bytes().map_err(|e| {
            InstallError::Source(format!("读取 HTTP 响应体失败（status={status}）：{e}"))
        })?;
        Ok(HttpResponse {
            status,
            body: body.to_vec(),
        })
    }
}

/// 默认传输层。构造失败（TLS 后端缺失等）时回退到一个「总是报错」的占位实现，
/// 让 `HttpArtifactSource::new` 保持不可失败（既有调用点与单测都用它）。
fn default_transport() -> Arc<dyn HttpTransport> {
    match ReqwestTransport::new() {
        Ok(t) => Arc::new(t),
        Err(e) => {
            tracing::warn!(error = %e, "HTTP 传输层构造失败，制品下载将不可用");
            Arc::new(UnavailableTransport {
                reason: e.to_string(),
            })
        }
    }
}

/// 传输层构造失败时的兜底实现：每次请求都以明确原因失败（fail-closed，绝不静默成功）。
#[derive(Debug)]
struct UnavailableTransport {
    reason: String,
}

impl HttpTransport for UnavailableTransport {
    fn get(&self, url: &str, _authorization: &str) -> Result<HttpResponse, InstallError> {
        Err(InstallError::Source(format!(
            "HTTP 传输层不可用（{}），无法访问 {url}",
            self.reason
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::manifest::{ArtifactKind, ArtifactManifest, RiskLevel};

    fn request(url: Option<&str>) -> InstallRequest {
        InstallRequest::new(
            ArtifactManifest {
                id: "art-1".into(),
                kind: ArtifactKind::Tool,
                name: "read_file".into(),
                version: "1.0.0".into(),
                risk: RiskLevel::Readonly,
                install_mode: Default::default(),
                deps: vec![],
                entrypoint: "bin/read_file".into(),
                content_hash: "sha256:00".into(),
                signature: Some("ed25519:aa".into()),
                signature_key_id: None,
                min_host_version: None,
                origin: None,
                description: None,
            },
            url.map(str::to_string),
        )
    }

    #[test]
    fn missing_index_means_nothing_pending() {
        let dir = tempfile::tempdir().expect("tmp");
        let src = FsArtifactSource::new(dir.path());
        assert!(src.list_pending().expect("ok").is_empty());
    }

    #[test]
    fn index_and_artifact_are_read_from_disk() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::to_string(&vec![request(Some("art-1.bin"))]).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.path().join("art-1.bin"), b"payload").unwrap();

        let src = FsArtifactSource::new(dir.path());
        let list = src.list_pending().expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(src.download(&list[0]).expect("download"), b"payload");
    }

    #[test]
    fn download_falls_back_to_id_when_url_absent() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("art-1.bin"), b"by-id").unwrap();
        let src = FsArtifactSource::new(dir.path());
        assert_eq!(src.download(&request(None)).expect("download"), b"by-id");
    }

    #[test]
    fn path_traversal_in_download_url_is_rejected() {
        let dir = tempfile::tempdir().expect("tmp");
        let src = FsArtifactSource::new(dir.path());
        for bad in [
            "../secret",
            "a/../../b",
            "/etc/passwd",
            "C:/Windows/win.ini",
        ] {
            let err = src.download(&request(Some(bad))).expect_err("必须拒绝");
            assert!(matches!(err, InstallError::UnsafePath(_)), "{bad}: {err:?}");
        }
    }

    #[test]
    fn http_source_builds_doc_endpoints_without_network() {
        let src = HttpArtifactSource::new("https://h.example.com/", "tok");
        assert_eq!(
            src.list_endpoint(),
            "https://h.example.com/api/v1/artifacts"
        );
        assert_eq!(
            src.download_endpoint(Some("/dl/a1"), "a1"),
            "https://h.example.com/dl/a1"
        );
        assert_eq!(
            src.download_endpoint(Some("dl/a1"), "a1"),
            "https://h.example.com/dl/a1"
        );
        assert_eq!(
            src.download_endpoint(None, "a1"),
            "https://h.example.com/api/v1/artifacts/a1/download"
        );
        // 绝对 URL 原样使用（对象存储直链场景）
        assert_eq!(
            src.download_endpoint(Some("https://cdn.example/x.bin"), "a1"),
            "https://cdn.example/x.bin"
        );
        assert_eq!(src.auth_header(), "Bearer tok");
        // 未设置 device_id 时必须显式报错，而不是静默返回空清单
        let err = src.list_pending().expect_err("未设 device_id 应报错");
        assert!(err.to_string().contains("device_id"), "{err}");
    }

    // -----------------------------------------------------------------------
    // 本地 HTTP 服务（127.0.0.1 随机端口，真实回环，**不依赖外部网络**）
    // -----------------------------------------------------------------------

    /// 本地假服务：每接受一个连接，交给 handler 决定响应。
    ///
    /// 用真实 TCP 回环而不是「纯内存 transport 替身」，是为了顺带把
    /// 「请求行 / Authorization 头是否真的发出去了」一起验掉。
    struct LocalServer {
        base: String,
        seen: Arc<std::sync::Mutex<Vec<SeenRequest>>>,
    }

    #[derive(Debug, Clone)]
    struct SeenRequest {
        line: String,
        authorization: Option<String>,
    }

    impl LocalServer {
        fn start<F>(connections: usize, handler: F) -> Self
        where
            F: Fn(&str) -> (u16, Vec<u8>) + Send + Sync + 'static,
        {
            use std::io::{Read, Write};
            use std::net::TcpListener;

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let base = format!("http://{}", listener.local_addr().expect("addr"));
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen_in_thread = Arc::clone(&seen);
            let handler = std::sync::Arc::new(handler);

            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if seen_in_thread.lock().expect("lock").len() >= connections {
                        break;
                    }
                    let mut stream = match stream {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    // 读到请求头结束（\r\n\r\n）即可，GET 没有 body。
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    loop {
                        match stream.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).to_string();
                    let line = head.lines().next().unwrap_or("").to_string();
                    let authorization = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_string())
                    });
                    seen_in_thread.lock().expect("lock").push(SeenRequest {
                        line: line.clone(),
                        authorization,
                    });

                    let (status, body) = handler(&line);
                    let reason = match status {
                        200 => "OK",
                        403 => "Forbidden",
                        404 => "Not Found",
                        503 => "Service Unavailable",
                        _ => "Status",
                    };
                    let mut resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&body);
                    let _ = stream.write_all(&resp);
                    let _ = stream.flush();
                }
            });

            Self { base, seen }
        }

        fn base(&self) -> &str {
            &self.base
        }

        fn seen(&self) -> Vec<SeenRequest> {
            self.seen.lock().expect("lock").clone()
        }
    }

    /// 服务端 `artifactItemResp` 的真实形状（字段名抄自
    /// `harness_go/internal/api/artifact_handler.go:74-97` 的 json tag）。
    fn server_item_json(action: &str) -> String {
        format!(
            r#"{{
                "id": "art-1",
                "kind": "package",
                "name": "read_file",
                "version": "1.0.0",
                "risk": "readonly",
                "deps": ["fs"],
                "origin": "market",
                "install_mode": "按需下发",
                "entrypoint": "bin/read_file",
                "content_hash": "sha256:aa",
                "signature": "ed25519:bb",
                "min_host_version": "0.9.0",
                "action": "{action}",
                "action_known": true,
                "reason": "",
                "download_path": "/api/v1/artifacts/art-1/download"
            }}"#
        )
    }

    #[test]
    fn list_pending_parses_server_json_and_maps_fields() {
        let body = format!(
            r#"{{"device_id":"dev-1","checked":true,"kind":"","items":[{}]}}"#,
            server_item_json("install")
        );
        let server = LocalServer::start(1, move |_| (200, body.clone().into_bytes()));
        let src = HttpArtifactSource::new(server.base(), "tok").with_device_id("dev-1");

        let list = src.list_pending().expect("解析应成功");
        assert_eq!(list.len(), 1, "install 动作应产生一条待安装");
        let req = &list[0];
        let m = &req.manifest;
        assert_eq!(m.id, "art-1");
        // 服务端 kind=package → 端侧 Tool（词汇表不同源，必须翻译）
        assert_eq!(m.kind, ArtifactKind::Tool);
        assert_eq!(m.name, "read_file");
        assert_eq!(m.version, "1.0.0");
        assert_eq!(m.risk, RiskLevel::Readonly);
        assert_eq!(m.deps, vec!["fs".to_string()]);
        assert_eq!(m.entrypoint, "bin/read_file");
        assert_eq!(m.content_hash, "sha256:aa");
        assert_eq!(m.signature.as_deref(), Some("ed25519:bb"));
        assert_eq!(m.min_host_version.as_deref(), Some("0.9.0"));
        assert_eq!(m.origin.as_deref(), Some("market"));
        // 中文 install_mode → OnDemand
        assert_eq!(
            m.install_mode,
            crate::installer::manifest::InstallMode::OnDemand
        );
        // download_url 取下载端点相对路径
        assert_eq!(
            req.download_url.as_deref(),
            Some("/api/v1/artifacts/art-1/download")
        );

        // 请求行与鉴权头都真的发出去了
        let seen = server.seen();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0]
                .line
                .starts_with("GET /api/v1/artifacts?device_id=dev-1 "),
            "{:?}",
            seen[0].line
        );
        assert_eq!(seen[0].authorization.as_deref(), Some("Bearer tok"));
    }

    #[test]
    fn list_pending_skips_skip_action_and_keeps_blocked() {
        let items = format!(
            "{},{},{}",
            server_item_json("skip"),
            server_item_json("blocked"),
            server_item_json("upgrade")
        );
        let body = format!(r#"{{"device_id":"d","checked":true,"items":[{items}]}}"#);
        let server = LocalServer::start(1, move |_| (200, body.clone().into_bytes()));
        let src = HttpArtifactSource::new(server.base(), "tok").with_device_id("d");

        let list = src.list_pending().expect("解析应成功");
        // skip 被丢弃；blocked 保留（交由安装器二次判定并给出可读 reason）；upgrade 保留
        assert_eq!(list.len(), 2, "{list:?}");
        assert_eq!(list[0].manifest.risk, RiskLevel::Readonly);
    }

    #[test]
    fn list_pending_rejects_unknown_action_and_unchecked_response() {
        let unknown = format!(
            r#"{{"checked":true,"items":[{}]}}"#,
            server_item_json("teleport")
        );
        let server = LocalServer::start(1, move |_| (200, unknown.clone().into_bytes()));
        let src = HttpArtifactSource::new(server.base(), "tok").with_device_id("d");
        let err = src.list_pending().expect_err("未知 action 必须报错");
        assert!(err.to_string().contains("action"), "{err}");

        // checked=false：拒绝把整个目录当待安装
        let server = LocalServer::start(1, |_| {
            (
                200,
                br#"{"device_id":"","checked":false,"items":[]}"#.to_vec(),
            )
        });
        let src = HttpArtifactSource::new(server.base(), "tok").with_device_id("d");
        let err = src.list_pending().expect_err("checked=false 必须报错");
        assert!(err.to_string().contains("checked=false"), "{err}");
    }

    /// 单条脏数据（未知 kind / 空 risk）必须**降级为 blocked**，而不是炸掉整批。
    ///
    /// 这是 P0 回归断言：服务端只要有一条制品 `risk` 为空，此前 `?` 会把整个
    /// `list_pending` 变成 Err ⇒ 整批 0 安装。修法要求「该条 blocked + 其余照装」。
    #[test]
    fn list_pending_degrades_bad_items_instead_of_failing_the_whole_batch() {
        // 直接按字段构造而非字符串替换：替换易被空白差异打穿，测试意图也更清晰。
        let item_json = |id: &str, kind: &str, name: &str, risk: &str| {
            format!(
                r#"{{"id":"{id}","kind":"{kind}","name":"{name}","version":"1.0.0",
                    "risk":"{risk}","deps":[],"origin":"market","install_mode":"按需下发",
                    "entrypoint":"bin/x","content_hash":"sha256:aa","signature":"ed25519:bb",
                    "action":"install","action_known":true,"reason":"",
                    "download_path":"/api/v1/artifacts/{id}/download"}}"#
            )
        };
        // ① 未知 kind：无法映射到端侧枚举
        let unknown_kind = item_json("art-bad-kind", "quantum", "bad_kind_tool", "readonly");
        // ② risk 为空串：不能猜成 readonly
        let empty_risk = item_json("art-bad-risk", "package", "bad_risk_tool", "");
        // ③ 正常条目（作为「其余条目照装」的对照）
        let good = server_item_json("install");

        let items = format!("{unknown_kind},{empty_risk},{good}");
        let body = format!(r#"{{"device_id":"d","checked":true,"items":[{items}]}}"#);
        let server = LocalServer::start(1, move |_| (200, body.clone().into_bytes()));
        let src = HttpArtifactSource::new(server.base(), "tok").with_device_id("d");

        let list = src.list_pending().expect("单条脏数据不得让整批返回 Err");
        assert_eq!(list.len(), 3, "三条都要返回，一条都不能静默丢弃");

        // ① 未知 kind → blocked，且**未**被猜成可安装
        assert!(list[0].is_blocked(), "{:?}", list[0]);
        let reason0 = list[0].blocked_reason.clone().unwrap_or_default();
        assert!(reason0.contains("kind"), "{reason0}");
        assert_eq!(list[0].manifest.name, "bad_kind_tool");
        // 🔴 安全不许放宽：未知风险等级被抬到 Danger，绝不猜 readonly
        assert_eq!(list[0].manifest.risk, RiskLevel::Danger);
        assert!(list[0].download_url.is_none(), "被拦条目不得携带下载路径");

        // ② risk="" → blocked，理由里点名 risk
        assert!(list[1].is_blocked(), "{:?}", list[1]);
        let reason1 = list[1].blocked_reason.clone().unwrap_or_default();
        assert!(reason1.contains("risk"), "{reason1}");
        assert_eq!(list[1].manifest.risk, RiskLevel::Danger);
        assert!(list[1].download_url.is_none());

        // ③ 正常条目完全不受影响（这是「一个脏制品不炸整批」的核心断言）
        assert!(!list[2].is_blocked());
        assert_eq!(list[2].manifest.name, "read_file");
        assert_eq!(list[2].manifest.risk, RiskLevel::Readonly);
        assert_eq!(
            list[2].download_url.as_deref(),
            Some("/api/v1/artifacts/art-1/download")
        );
    }

    /// `kind="skill"` 必须映射成 [`ArtifactKind::Skill`]（防「技能当工具」回归）。
    #[test]
    fn list_pending_maps_skill_kind_to_skill() {
        let item = server_item_json("install")
            .replace(r#""kind": "package""#, r#""kind": "skill""#)
            .replace(r#""name": "read_file""#, r#""name": "pdf_skill""#);
        let body = format!(r#"{{"device_id":"d","checked":true,"items":[{item}]}}"#);
        let server = LocalServer::start(1, move |_| (200, body.clone().into_bytes()));
        let src = HttpArtifactSource::new(server.base(), "tok").with_device_id("d");

        let list = src.list_pending().expect("应解析成功");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].manifest.kind, ArtifactKind::Skill);
        assert!(!list[0].is_blocked(), "skill 是合法 kind，不该被降级拦截");
    }

    #[test]
    fn non_2xx_carries_status_and_server_error_code() {
        // 服务端错误体形状：internal/apperr/apperr.go:216-226 的 {"error":{code,message}}
        let body = r#"{"error":{"code":"not_found","message":"设备不存在","trace_id":"t1"}}"#;
        let server = LocalServer::start(1, move |_| (404, body.as_bytes().to_vec()));
        let src = HttpArtifactSource::new(server.base(), "tok").with_device_id("d");

        let err = src.list_pending().expect_err("404 必须报错");
        match err {
            InstallError::HttpStatus {
                status,
                code,
                message,
            } => {
                assert_eq!(status, 404);
                assert_eq!(code, "not_found");
                assert!(message.contains("设备不存在"), "{message}");
            }
            other => panic!("应构造 HttpStatus，实际 {other:?}"),
        }
        assert_eq!(
            InstallError::HttpStatus {
                status: 404,
                code: "not_found".into(),
                message: "m".into()
            }
            .kind(),
            "http_status"
        );
    }

    #[test]
    fn download_returns_raw_bytes_and_rejects_non_2xx() {
        let zip = b"PK\x03\x04fake-zip-bytes".to_vec();
        let zip_ok = zip.clone();
        let server = LocalServer::start(1, move |_| (200, zip_ok.clone()));
        let src = HttpArtifactSource::new(server.base(), "tok");
        let got = src.download(&request(None)).expect("下载应成功");
        assert_eq!(got, zip, "必须原样返回字节，不得解压/转码");
        // download_url 为 None → 按 id 走 /api/v1/artifacts/{id}/download
        assert!(
            server.seen()[0]
                .line
                .contains("/api/v1/artifacts/art-1/download "),
            "{:?}",
            server.seen()[0].line
        );

        // 非 2xx：禁止静默返回空 Vec，必须带状态码与服务端 code
        let server = LocalServer::start(1, |_| {
            let body = r#"{"error":{"code":"unavailable","message":"制品存储子系统未接线"}}"#;
            (503, body.as_bytes().to_vec())
        });
        let src = HttpArtifactSource::new(server.base(), "tok");
        let err = src
            .download(&request(Some("/api/v1/artifacts/art-1/download")))
            .expect_err("503 必须报错");
        match err {
            InstallError::HttpStatus { status, code, .. } => {
                assert_eq!(status, 503);
                assert_eq!(code, "unavailable");
            }
            other => panic!("应构造 HttpStatus，实际 {other:?}"),
        }
    }

    #[test]
    fn error_body_that_is_not_json_is_not_swallowed() {
        // 反代 502 HTML 页也必须有可读信息，而不是一句「HTTP 502」
        let (code, message) = parse_error_body(b"<html>Bad Gateway</html>");
        assert_eq!(code, UNKNOWN_ERROR_CODE);
        assert!(message.contains("Bad Gateway"), "{message}");
    }

    #[test]
    fn transport_error_is_source_error_without_leaking_token() {
        struct Failing;
        impl HttpTransport for Failing {
            fn get(&self, _url: &str, _auth: &str) -> Result<HttpResponse, InstallError> {
                Err(InstallError::Source("连接被拒绝".into()))
            }
        }
        let src = HttpArtifactSource::new("http://127.0.0.1:1", "secret-token")
            .with_device_id("d")
            .with_transport(Arc::new(Failing));
        let err = src.list_pending().expect_err("传输失败应报错");
        assert!(matches!(err, InstallError::Source(_)), "{err:?}");
        assert!(!err.to_string().contains("secret-token"), "{err}");
    }

    #[test]
    fn debug_never_prints_device_token() {
        let src = HttpArtifactSource::new("https://h.example.com", "super-secret");
        let printed = format!("{src:?}");
        assert!(!printed.contains("super-secret"), "{printed}");
        assert!(printed.contains("<redacted>"), "{printed}");
    }
}
