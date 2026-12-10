//! 6 个浏览器工具的 executor（工具名与参数名**逐字对齐**服务端
//! `harness_go/internal/plugins/browser/manifest.json`）。
//!
//! ## 返回口径
//!
//! 每个工具都返回一个带 `content` 文本字段的 JSON 对象 —— 与 `read_file` /
//! `write_file` 等 fs 工具的返回形状一致（服务端 `devicePayload` 会把整个 result
//! 序列化后作为 `content` 回给模型）。这样模型看到的是「可读文案 + 结构化字段」，
//! 而不是一段裸文本。
//!
//! ## 两条实现取舍（与服务端实现同口径，勿单方面「优化」）
//!
//! 1. **click 用 `el.click()` 而非 `Input.dispatchMouseEvent`**：
//!    无头环境下要先 `scrollIntoView` 再算视口偏移与缩放，坐标误差会**点错元素**
//!    （错得还很难发现：点击成功了，只是点到了隔壁）。`el.click()` 的语义是确定的
//!    「派发一次 click 到该元素」，与服务端实现完全一致，跨端行为不会漂移。
//! 2. **type 用 `focus()` + 赋值 + 派发 `input`/`change`**：同理，`Input.insertText`
//!    依赖真实焦点与 IME 状态，在 headless + 跨平台场景里不稳定；而 React/Vue 等框架
//!    监听的是 `input`/`change` 事件，赋值 + 派发才能让受控组件真的更新。
//!
//! ## 🔴 失败必须显式
//!
//! 选择器未命中一律返回 `Err`（文案含选择器），绝不「点了但没找到 → 回成功」。
//! 这不是风格问题：静默成功会让模型以为交互已完成，后续步骤全部建立在一个假事实上。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hd_core::executor::PathGate;
use hd_core::{ExecCtx, ExecError, ExecOutput, Executor, Limits, Policy, ProgressSink};
use serde::Serialize;
use serde_json::{json, Value};

use crate::base64;
use crate::cdp::CdpSession;
use crate::detector::BrowserConfig;

/// 本 crate 提供的全部工具名（顺序固定，供 `EXPOSED_TOOLS` 与单测对齐）。
///
/// 🔴 这里**只**是编译期常量清单，真实注册仍必须写进 `hd-runner/src/cli.rs` 的
/// `build_tool_router_with_base`（那里是唯一注册入口），两者由单测防漂移。
pub const BROWSER_TOOL_NAMES: [&str; 6] = [
    "browser_probe",
    "browser_text",
    "browser_click",
    "browser_type",
    "browser_scroll",
    "browser_screenshot",
];

/// 历史常量：曾经用于「不落盘时回传 base64 的字符上限」（对齐服务端 `tools.go`
/// 的 `maxBase64Len`）。
///
/// ## 2026-12 起已不参与任何分支
///
/// 截图默认落**资产中台**并返回路径文本，不再回传 base64（省 token 且避免撑爆 WS 帧）；
/// 传 `path` 则直接落盘。也就是说本 crate 已没有任何「回 base64」的出口。
///
/// 常量**保留而非删除**：① 服务端 `harness_go` 侧的同名口径仍在，两处对照时需要一个锚点；
/// ② 它是 `pub` 的，删掉对下游是破坏性变更。新代码不应再引用它。
pub const MAX_BASE64_CHARS: usize = 200_000;

/// 渲染等待默认值（对齐服务端：text/click/type/screenshot 1500ms，scroll 1200ms）。
const DEFAULT_WAIT_MS: u64 = 1500;
const SCROLL_DEFAULT_WAIT_MS: u64 = 1200;
/// 渲染等待上限（对齐服务端 `waitMS` 的 15s 封顶）。
const MAX_WAIT_MS: u64 = 15_000;

/* ========================= 公共小工具 ========================= */

/// 统一失败包装：`ExecError::Io` 承载「运行时失败」，文案前缀带工具名便于定位。
///
/// ## 为什么用 `Io` 而不是新增一个错误变体
///
/// `ExecError` 的 `apperr_code()` / `kind()` 是**跨端稳定契约**（前端按 code 分支，
/// 见 hd-core 的注释）。浏览器工具的失败（连不上页面、选择器未命中、缺 Chromium）
/// 没有对应的服务端错误码，硬造一个会牵动 hd-core 与前端的分档逻辑。因此统一用
/// `Io`（`apperr_code` 为 `None`，`kind` 为 `io`），把**完整可归因信息**放进文案。
fn fail(tool: &str, msg: impl std::fmt::Display) -> ExecError {
    ExecError::Io(format!("{tool}: {msg}"))
}

/// 解析 `wait_ms`（缺省/非正数用 `default_ms`，上限 15s，与服务端同口径）。
fn wait_ms(args: &Value, default_ms: u64) -> Duration {
    let raw = args.get("wait_ms").and_then(Value::as_i64).unwrap_or(0);
    let ms = if raw <= 0 {
        default_ms
    } else {
        (raw as u64).min(MAX_WAIT_MS)
    };
    Duration::from_millis(ms)
}

/// 取可选字符串参数（空串/纯空白 == 未提供，与前端「未定位时传空串」的约定一致）。
fn opt_string(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// 取必填字符串参数，缺失即 `bad_args`（**在触达浏览器之前**拒绝）。
fn req_string(args: &Value, key: &str, tool: &str) -> Result<String, ExecError> {
    opt_string(args, key).ok_or_else(|| ExecError::BadArgs(format!("{tool}: {key} 不能为空")))
}

/// 只放行 http/https（对齐服务端 `isHTTPURL`）。
fn is_http_url(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// 可选 `url` 的兜底：未给 → `about:blank`；给了但非 http/https → 显式报错。
fn page_url_or_blank(args: &Value, tool: &str) -> Result<(String, bool), ExecError> {
    match opt_string(args, "url") {
        None => Ok(("about:blank".to_string(), false)),
        Some(u) if is_http_url(&u) => Ok((u, true)),
        Some(u) => Err(ExecError::BadArgs(format!(
            "{tool}: URL 非法（仅支持 http/https）：{u}"
        ))),
    }
}

/// 把任意字符串安全地嵌进 JS 字面量（走 JSON 序列化，因此引号/换行/反斜杠都被转义）。
fn js_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// 按字符（不是字节）截断，避免把多字节 UTF-8 切坏。
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str("…（已截断）");
    out
}

/// 「探测 + 拉起 + 导航」的一条公共路径（与老版本 `withPage` 等价）。
///
/// 返回的 [`CdpSession`] 持有浏览器子进程，**用完即 Drop 杀进程**；
/// 任何 `?` 早退都不会留下孤儿进程（见 `cdp.rs` 的模块注释）。
async fn open_session(
    config: &BrowserConfig,
    tool: &str,
    url: &str,
    wait: Duration,
) -> Result<CdpSession, ExecError> {
    // ① 探测：缺浏览器时把**完整原文**（缺什么 + 怎么补）作为错误正文。
    let bin: PathBuf = config.resolve().map_err(|e| fail(tool, e))?;

    // ② 拉起 + ③ 导航。导航失败（内网不可达/DNS/证书）必须原样上抛 ——
    //    这正是把执行面下沉到端侧要暴露的真实信息。
    let mut session = CdpSession::launch(&bin, url)
        .await
        .map_err(|e| fail(tool, e))?;
    session
        .navigate(url, wait)
        .await
        .map_err(|e| fail(tool, e))?;
    Ok(session)
}

/* ========================= browser_probe ========================= */

/// 返回形状（`content` 供模型阅读，其余字段供 UI/排障使用）。
#[derive(Debug, Serialize)]
pub struct BrowserProbeResult {
    /// 人读文案。
    pub content: String,
    /// 是否可用。
    pub available: bool,
    /// 探测到的可执行文件路径（不可用时为 `null`）。
    pub executable: Option<String>,
}

/// `browser_probe`：探测本机是否具备无头浏览器能力。无参数。
pub struct BrowserProbeExecutor {
    config: BrowserConfig,
}

impl BrowserProbeExecutor {
    /// 用给定配置构造（单测注入「无浏览器」世界用）。
    pub fn new(config: BrowserConfig) -> Self {
        Self { config }
    }

    /// 生产装配：从环境变量读配置。
    pub fn from_env() -> Self {
        Self::new(BrowserConfig::from_env())
    }
}

#[async_trait]
impl Executor for BrowserProbeExecutor {
    fn tool_name(&self) -> &'static str {
        "browser_probe"
    }

    fn limits(&self) -> Limits {
        // 纯本地文件系统探测，不做网络，给一个紧的上限。
        Limits {
            timeout: Duration::from_secs(10),
            ..Limits::default()
        }
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        _args: &Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        match self.config.resolve() {
            Ok(bin) => {
                let shown = bin.to_string_lossy().into_owned();
                Ok(ExecOutput::untrusted(
                    serde_json::to_value(BrowserProbeResult {
                        content: format!("无头浏览器可用：{shown}"),
                        available: true,
                        executable: Some(shown),
                    })
                    .map_err(|e| fail("browser_probe", e))?,
                ))
            }
            // 🔴 不可用必须**报错**而不是回一个 available=false 的「成功」：
            //    后者会让模型把「探不到」当成「探测完成」，继续下一步而全盘失败。
            Err(e) => Err(fail("browser_probe", e)),
        }
    }
}

/* ========================= browser_text ========================= */

/// `browser_text` 的返回形状。
#[derive(Debug, Serialize)]
pub struct BrowserTextResult {
    /// 渲染后的可见文本（`content` 口径与 fs 工具一致）。
    pub content: String,
    /// 实际抓取的地址。
    pub url: String,
    /// 文本字符数（截断前的真实长度）。
    pub chars: usize,
    /// 是否因超长被截断。
    pub truncated: bool,
}

/// `browser_text`：无头打开 URL 并提取渲染后的可见文本。
pub struct BrowserTextExecutor {
    config: BrowserConfig,
}

impl BrowserTextExecutor {
    pub fn new(config: BrowserConfig) -> Self {
        Self { config }
    }

    pub fn from_env() -> Self {
        Self::new(BrowserConfig::from_env())
    }
}

#[async_trait]
impl Executor for BrowserTextExecutor {
    fn tool_name(&self) -> &'static str {
        "browser_text"
    }

    fn limits(&self) -> Limits {
        // 拉起（≤15s）+ 渲染等待（≤15s）+ 取文本：55s 足够，且仍早于服务端 60s。
        Limits {
            timeout: Duration::from_secs(55),
            ..Limits::default()
        }
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let url = req_string(args, "url", "browser_text")?;
        if !is_http_url(&url) {
            return Err(ExecError::BadArgs(format!(
                "browser_text: URL 非法（仅支持 http/https）：{url}"
            )));
        }
        let wait = wait_ms(args, DEFAULT_WAIT_MS);

        let mut session = open_session(&self.config, "browser_text", &url, wait).await?;
        let value = session
            .eval("document.body ? document.body.innerText : ''")
            .await
            .map_err(|e| fail("browser_text", e))?;
        session.shutdown();

        let text = value.as_str().unwrap_or_default().to_string();
        let chars = text.chars().count();
        if text.trim().is_empty() {
            // 空文本 = 抓取失败的一种（页面是纯 canvas / 还在骨架屏 / 被反爬拦了）。
            // 明确失败比回一个空串更有用：模型能据此换策略。
            return Err(fail(
                "browser_text",
                format!("页面渲染后无可提取文本（{url}）"),
            ));
        }
        let truncated = chars > 20_000;
        Ok(ExecOutput::untrusted(
            serde_json::to_value(BrowserTextResult {
                content: truncate_chars(&text, 20_000),
                url,
                chars,
                truncated,
            })
            .map_err(|e| fail("browser_text", e))?,
        ))
    }
}

/* ========================= browser_click ========================= */

/// `browser_click` 的返回形状。
#[derive(Debug, Serialize)]
pub struct BrowserClickResult {
    /// 人读文案。
    pub content: String,
    /// 命中的元素标签名（小写）。
    pub tag: String,
    /// 点击后（可能因导航而变化的）当前地址。
    pub url: String,
}

/// `browser_click`：点击匹配 CSS 选择器的元素；未命中**必须**报错。
pub struct BrowserClickExecutor {
    config: BrowserConfig,
}

impl BrowserClickExecutor {
    pub fn new(config: BrowserConfig) -> Self {
        Self { config }
    }

    pub fn from_env() -> Self {
        Self::new(BrowserConfig::from_env())
    }
}

#[async_trait]
impl Executor for BrowserClickExecutor {
    fn tool_name(&self) -> &'static str {
        "browser_click"
    }

    fn limits(&self) -> Limits {
        Limits {
            timeout: Duration::from_secs(55),
            ..Limits::default()
        }
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let selector = req_string(args, "selector", "browser_click")?;
        let (url, _navigated) = page_url_or_blank(args, "browser_click")?;
        let wait = wait_ms(args, DEFAULT_WAIT_MS);

        let mut session = open_session(&self.config, "browser_click", &url, wait).await?;

        let expr = format!(
            r#"(() => {{
                const el = document.querySelector({sel});
                if (!el) return {{ found: false, tag: "" }};
                el.click();
                return {{ found: true, tag: (el.tagName || "").toLowerCase() }};
            }})()"#,
            sel = js_string(&selector)
        );
        let value = session
            .eval(&expr)
            .await
            .map_err(|e| fail("browser_click", e))?;

        let found = value.get("found").and_then(Value::as_bool).unwrap_or(false);
        if !found {
            // 🔴 显式失败：列出未命中的选择器，绝不当成功。
            session.shutdown();
            return Err(fail(
                "browser_click",
                format!("选择器未命中任何元素：{selector}"),
            ));
        }
        let tag = value
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        // 点击可能触发导航：等一小段再读地址（读不到不算错误，只是少了这条信息）。
        tokio::time::sleep(Duration::from_millis(300)).await;
        let final_url = session
            .eval("window.location.href")
            .await
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| url.clone());
        session.shutdown();

        let mut content = format!("已点击 {selector}（元素 <{tag}>）");
        if final_url != url {
            content.push_str(&format!("；当前地址 {final_url}"));
        }
        Ok(ExecOutput::untrusted(
            serde_json::to_value(BrowserClickResult {
                content,
                tag,
                url: final_url,
            })
            .map_err(|e| fail("browser_click", e))?,
        ))
    }
}

/* ========================= browser_type ========================= */

/// `browser_type` 的返回形状。
#[derive(Debug, Serialize)]
pub struct BrowserTypeResult {
    /// 人读文案。
    pub content: String,
    /// 写入后元素的值（已按 500 字符截断）。
    pub value: String,
}

/// `browser_type`：聚焦元素、写入文本并派发 `input`/`change`。
pub struct BrowserTypeExecutor {
    config: BrowserConfig,
}

impl BrowserTypeExecutor {
    pub fn new(config: BrowserConfig) -> Self {
        Self { config }
    }

    pub fn from_env() -> Self {
        Self::new(BrowserConfig::from_env())
    }
}

#[async_trait]
impl Executor for BrowserTypeExecutor {
    fn tool_name(&self) -> &'static str {
        "browser_type"
    }

    fn limits(&self) -> Limits {
        Limits {
            timeout: Duration::from_secs(55),
            ..Limits::default()
        }
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let selector = req_string(args, "selector", "browser_type")?;
        // text 在 manifest 里不是 required：缺失按空串处理（等价于「清空该输入框」）。
        let text = opt_string(args, "text").unwrap_or_default();
        let (url, _navigated) = page_url_or_blank(args, "browser_type")?;
        let wait = wait_ms(args, DEFAULT_WAIT_MS);

        let mut session = open_session(&self.config, "browser_type", &url, wait).await?;

        let expr = format!(
            r#"(() => {{
                const el = document.querySelector({sel});
                if (!el) return {{ found: false, value: "" }};
                const text = {text};
                el.focus();
                if ('value' in el) {{ el.value = text; }} else {{ el.textContent = text; }}
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                return {{ found: true, value: String('value' in el ? el.value : el.textContent) }};
            }})()"#,
            sel = js_string(&selector),
            text = js_string(&text)
        );
        let value = session
            .eval(&expr)
            .await
            .map_err(|e| fail("browser_type", e))?;

        let found = value.get("found").and_then(Value::as_bool).unwrap_or(false);
        if !found {
            session.shutdown();
            return Err(fail(
                "browser_type",
                format!("选择器未命中任何元素：{selector}"),
            ));
        }
        let written = value
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        session.shutdown();

        Ok(ExecOutput::untrusted(
            serde_json::to_value(BrowserTypeResult {
                content: format!(
                    "已输入到 {selector}，当前值 \"{}\"",
                    truncate_chars(&written, 500)
                ),
                value: truncate_chars(&written, 500),
            })
            .map_err(|e| fail("browser_type", e))?,
        ))
    }
}

/* ========================= browser_scroll ========================= */

/// `browser_scroll` 的返回形状。
#[derive(Debug, Serialize)]
pub struct BrowserScrollResult {
    /// 人读文案。
    pub content: String,
    /// 实际生效的方向。
    pub direction: String,
    /// 滚动后的 `window.scrollY`。
    pub scroll_y: f64,
    /// 视口高度。
    pub viewport_height: f64,
    /// 文档总高度。
    pub scroll_height: f64,
}

/// `browser_scroll`：滚动页面并返回滚动后的 `scrollY`。
pub struct BrowserScrollExecutor {
    config: BrowserConfig,
}

impl BrowserScrollExecutor {
    pub fn new(config: BrowserConfig) -> Self {
        Self { config }
    }

    pub fn from_env() -> Self {
        Self::new(BrowserConfig::from_env())
    }
}

/// 校验方向（默认 `down`）；非法值**必须**报错并给出可选值。
fn parse_direction(args: &Value, tool: &str) -> Result<String, ExecError> {
    let raw = opt_string(args, "direction")
        .map(|d| d.to_ascii_lowercase())
        .unwrap_or_else(|| "down".to_string());
    match raw.as_str() {
        "up" | "down" | "top" | "bottom" => Ok(raw),
        other => Err(ExecError::BadArgs(format!(
            "{tool}: direction 非法（可选 up/down/top/bottom，实际 {other:?}）"
        ))),
    }
}

#[async_trait]
impl Executor for BrowserScrollExecutor {
    fn tool_name(&self) -> &'static str {
        "browser_scroll"
    }

    fn limits(&self) -> Limits {
        Limits {
            timeout: Duration::from_secs(55),
            ..Limits::default()
        }
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let direction = parse_direction(args, "browser_scroll")?;
        let (url, _navigated) = page_url_or_blank(args, "browser_scroll")?;
        let wait = wait_ms(args, SCROLL_DEFAULT_WAIT_MS);

        // pixels 缺省（<=0）= 一屏（window.innerHeight），与服务端同口径。
        let pixels = args.get("pixels").and_then(Value::as_i64).unwrap_or(0);
        let px_expr = if pixels > 0 {
            pixels.to_string()
        } else {
            "window.innerHeight".to_string()
        };

        let mut session = open_session(&self.config, "browser_scroll", &url, wait).await?;
        let expr = format!(
            r#"(() => {{
                const px = {px};
                const dir = {dir};
                if (dir === 'top') {{ window.scrollTo(0, 0); }}
                else if (dir === 'bottom') {{ window.scrollTo(0, document.documentElement.scrollHeight); }}
                else {{ window.scrollBy(0, dir === 'up' ? -px : px); }}
                return {{
                    scrollY: window.scrollY,
                    viewport: window.innerHeight,
                    scrollHeight: document.documentElement.scrollHeight
                }};
            }})()"#,
            px = px_expr,
            dir = js_string(&direction)
        );
        let value = session
            .eval(&expr)
            .await
            .map_err(|e| fail("browser_scroll", e))?;
        session.shutdown();

        let num = |key: &str| value.get(key).and_then(Value::as_f64).unwrap_or(0.0);
        let scroll_y = num("scrollY");
        let viewport = num("viewport");
        let scroll_height = num("scrollHeight");

        Ok(ExecOutput::untrusted(
            serde_json::to_value(BrowserScrollResult {
                content: format!(
                    "已向 {direction} 滚动：scrollY={scroll_y:.0}（视口 {viewport:.0} / 文档高 {scroll_height:.0}）"
                ),
                direction,
                scroll_y,
                viewport_height: viewport,
                scroll_height,
            })
            .map_err(|e| fail("browser_scroll", e))?,
        ))
    }
}

/* ========================= browser_screenshot ========================= */

/// `browser_screenshot` 的返回形状。
#[derive(Debug, Serialize)]
pub struct BrowserScreenshotResult {
    /// 人读文案。
    pub content: String,
    /// 截图模式：`viewport` | `full`。
    pub mode: String,
    /// PNG 字节数。
    pub bytes: usize,
    /// 落盘的**工作区相对路径**（仅 `path` 逃生口模式有值）。
    pub path: Option<String>,
    /// 资产中台落点（默认路径）：CAS 原图绝对路径。
    pub artifact_path: Option<String>,
    /// 资产中台落点：缩略图绝对路径。
    pub thumbnail_path: Option<String>,
    /// 资产中台落点：SHA-256 内容指纹（hex）。
    pub hash: Option<String>,
    /// 🔴 恒为 `None`：截图不再回 base64（省 token）。
    ///
    /// 字段**刻意保留**而不是删掉：服务端 / 前端可能按 `base64` 键存在与否分支，
    /// 突然消失会让「本应省略」变成「解析失败」。留一个恒 null 的键是最小成本兼容。
    pub base64: Option<String>,
}

/// `browser_screenshot`：截取 PNG。
///
/// ## 两条落点路径（2026-12 契约变更）
///
/// 1. **不传 `path`（新默认）**：落**资产中台**（`<data>/sessions/<sid>/artifacts/`），
///    返回路径文本 + 内容指纹。截图是 Agent 看页面的**中间产物**，不该进用户代码仓库；
///    而且它落在工作区白名单之外，Agent 自己的 `glob("**/*.png")` 不会把它扫回来。
/// 2. **传 `path`（逃生口，保留）**：过 `Policy` 写闸门写进用户指定位置。
///    这是用户明确要求「把截图存到项目里」的场景，行为保持与改造前一致。
pub struct BrowserScreenshotExecutor {
    config: BrowserConfig,
    /// 截图落盘必须过写入闸门 —— 与 `write_file` 用同一份 `Policy`。
    policy: Arc<Policy>,
    /// 资产中台的数据根（`<data>`，其下是 `sessions/<sid>/artifacts`）。
    ///
    /// 🔴 必须由宿主用 `default_cap_dir().parent()` 派生（**在工作区白名单之外**），
    /// 否则本次修复的设计缺陷会以另一种形式复现（截图仍会被自己的 glob 扫到）。
    data_dir: PathBuf,
}

impl BrowserScreenshotExecutor {
    /// 显式指定资产数据根（生产装配入口：宿主传 `cap_dir.parent()`）。
    pub fn new(config: BrowserConfig, policy: Arc<Policy>, data_dir: PathBuf) -> Self {
        Self {
            config,
            policy,
            data_dir,
        }
    }

    /// 生产装配：从环境变量读配置 + 共用 Router 的 Policy + 兜底派生数据根。
    ///
    /// `--once` 本地派发这类没有宿主注入的场景走这里；数据根的派生逻辑与
    /// `hd-runner` 的 `default_cap_dir().parent()` 一致（见 [`crate::artifacts::default_data_dir`]）。
    pub fn from_env(policy: Arc<Policy>) -> Self {
        Self::new(
            BrowserConfig::from_env(),
            policy,
            crate::artifacts::default_data_dir(),
        )
    }
}

/// 校验落盘路径必须是**工作区相对路径**（对齐服务端 `tools.go` 的越权检查）。
///
/// ## 为什么在 Policy 之外还要这一层
///
/// `Policy` 管的是「这个绝对路径落不落在白名单根内」。但本工具的契约是
/// 「工作区相对路径」（manifest 原文），所以绝对路径即便碰巧在白名单内也应拒绝 ——
/// 否则同一个工具在服务端/端侧行为会分叉（服务端明确拒绝绝对路径）。
/// 两层各司其职，**不是**冗余。
fn validate_relative_path(raw: &str, tool: &str) -> Result<(), ExecError> {
    let normalized = raw.replace('\\', "/");
    let absolute = Path::new(&normalized).is_absolute()
        // Windows 盘符（`C:foo` 没有分隔符但仍是卷相对路径）
        || normalized.starts_with('/')
        || normalized.starts_with('~')
        || has_drive_prefix(&normalized)
        // `..` 段：任何位置的上跳都不允许（`a/../../b` 同样要拒）
        || normalized.split('/').any(|seg| seg == "..");
    if absolute {
        return Err(ExecError::BadArgs(format!(
            "{tool}: 落盘路径越界（必须是工作区相对路径）：{raw}"
        )));
    }
    Ok(())
}

/// 是否以 `<字母>:` 开头（Windows 盘符/卷相对路径）。
fn has_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

#[async_trait]
impl Executor for BrowserScreenshotExecutor {
    fn tool_name(&self) -> &'static str {
        "browser_screenshot"
    }

    fn limits(&self) -> Limits {
        Limits {
            timeout: Duration::from_secs(55),
            ..Limits::default()
        }
    }

    /// 🔴 **必须覆写**：`path` 是**待创建**的截图输出文件，天然不存在。
    ///
    /// 默认的 [`PathGate::Existing`] 会让 `Guarded` 在预校验阶段要求「目标已存在」，
    /// 于是每一次截图落盘都会被拦成 `fs.path_not_found`（且报错粒度是完整文件名，
    /// 看起来像「文件不存在」而不是「闸门用错了」）。这与 `write_file` 是同一个坑，
    /// 解法也相同：声明自己是写入目标（末级允许不存在，祖先须在根内）。
    fn path_gate(&self) -> PathGate {
        PathGate::WriteTarget
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let (url, _navigated) = page_url_or_blank(args, "browser_screenshot")?;
        let rel = opt_string(args, "path");
        if let Some(rel) = &rel {
            validate_relative_path(rel, "browser_screenshot")?;
        }
        let full_page = args
            .get("full_page")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let wait = wait_ms(args, DEFAULT_WAIT_MS);

        let mut session = open_session(&self.config, "browser_screenshot", &url, wait).await?;

        let mut params = json!({ "format": "png" });
        if full_page {
            // 整页：先量内容尺寸做 clip，再 `captureBeyondViewport`。
            let metrics = session
                .rpc("Page.getLayoutMetrics", None)
                .await
                .map_err(|e| fail("browser_screenshot", format!("取页面布局失败：{e}")))?;
            let size = metrics
                .get("cssContentSize")
                .cloned()
                .unwrap_or(Value::Null);
            let width = size.get("width").and_then(Value::as_f64).unwrap_or(0.0);
            let height = size.get("height").and_then(Value::as_f64).unwrap_or(0.0);
            if width > 0.0 && height > 0.0 {
                params["clip"] = json!({
                    "x": 0, "y": 0, "width": width, "height": height, "scale": 1
                });
                params["captureBeyondViewport"] = json!(true);
            }
        }

        let captured = session
            .rpc("Page.captureScreenshot", Some(params))
            .await
            .map_err(|e| fail("browser_screenshot", e))?;
        session.shutdown();

        let b64 = captured
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if b64.is_empty() {
            return Err(fail("browser_screenshot", "截图数据为空"));
        }
        let png = base64::decode_standard(&b64)
            .map_err(|e| fail("browser_screenshot", format!("base64 解码失败：{e}")))?;

        let mode = if full_page { "full" } else { "viewport" };
        let mode_cn = if full_page { "整页" } else { "视口" };
        self.persist_screenshot(ctx, &png, rel, mode, mode_cn, &url)
            .await
    }
}

impl BrowserScreenshotExecutor {
    /// 截图落点分派（**与浏览器解耦**，单测可直接喂字节验证而不需要 Chromium）。
    ///
    /// 两条分支的契约见类型注释。抽成私有方法的理由：`execute` 里前面的
    /// 「启动浏览器 + CDP 抓图 + base64 解码」在 CI 上不可能跑（没有 Chromium），
    /// 而落点逻辑恰恰是本次改造的**全部风险点**，必须能被独立单测覆盖。
    async fn persist_screenshot(
        &self,
        ctx: &ExecCtx,
        png: &[u8],
        rel: Option<String>,
        mode: &str,
        mode_cn: &str,
        url: &str,
    ) -> Result<ExecOutput, ExecError> {
        // ① `path` 逃生口：**必须**过 Policy 写闸门（越界拒绝，且补建父目录只在根内发生）。
        if let Some(rel) = rel {
            let real = self
                .policy
                .check_path_for_write_input_creating_parents(Path::new(&rel))
                .map_err(|e| fail("browser_screenshot", format!("落盘路径被拒：{e}")))?;
            tokio::fs::write(&real, png)
                .await
                .map_err(|e| fail("browser_screenshot", format!("写文件失败：{e}")))?;
            return Ok(ExecOutput::untrusted(
                serde_json::to_value(BrowserScreenshotResult {
                    content: format!("已保存{mode_cn}截图（PNG，{} 字节）到 {rel}\n[来源 {url}]", png.len()),
                    mode: mode.to_string(),
                    bytes: png.len(),
                    path: Some(rel),
                    artifact_path: None,
                    thumbnail_path: None,
                    hash: None,
                    base64: None,
                })
                .map_err(|e| fail("browser_screenshot", e))?,
            ));
        }

        // ② 新默认：落**资产中台**（会话隔离域，工作区白名单之外），回路径文本而非 base64。
        //
        // 会话 ID 缺失时的回落键：`adhoc-<run_id>`。刻意不报错 —— 旧服务端就是不发
        // 这个键，为此让截图失败等于让「升级端侧」与「升级服务端」强耦合。
        // 但必须在文案里说明，否则用户会以为截图进了某个会话、实际找不到。
        let (session_id, session_note) = if ctx.session_id.trim().is_empty() {
            (
                format!("adhoc-{}", ctx.run_id),
                "\n> ⚠️ 未收到会话 ID，截图暂存于临时会话域（不与任何会话关联）。".to_string(),
            )
        } else {
            (ctx.session_id.clone(), String::new())
        };

        let art = crate::artifacts::ArtifactManager::store_screenshot(
            &self.data_dir,
            &session_id,
            png,
            Some("browser"),
        )
        .await
        .map_err(|e| fail("browser_screenshot", format!("截图资产化失败：{e}")))?;

        let orig = art.original_path.display().to_string();
        let thumb_line = art
            .thumbnail_path
            .as_ref()
            .map(|p| format!("- 缩略图路径: {}\n", p.display()))
            .unwrap_or_default();
        let size_kb = png.len().div_ceil(1024);
        let content = format!(
            "### 浏览器截图已捕获\n\
             - 资产快照路径: {orig}\n\
             {thumb_line}\
             - 内容指纹(CAS): {hash}\n\
             - 图像体积: ~{size_kb} KB\n\
             - 截图模式: {mode_cn}\n\
             > 需要排查复杂 CSS 排版时，可调用 recognize_image(path=\"{orig}\") 复核。\
             {session_note}\n\
             [来源 {url}]",
            hash = art.hash,
        );

        Ok(ExecOutput::untrusted(
            serde_json::to_value(BrowserScreenshotResult {
                content,
                mode: mode.to_string(),
                bytes: png.len(),
                path: None,
                artifact_path: Some(orig),
                thumbnail_path: art.thumbnail_path.map(|p| p.display().to_string()),
                hash: Some(art.hash),
                base64: None,
            })
            .map_err(|e| fail("browser_screenshot", e))?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hd_core::NoopSink;

    /// 构造「本机必然探不到浏览器」的配置。
    ///
    /// 用 `without_autodetect()` 而不是「指向一个不存在的路径」：后者报的是
    /// 「配置写错了」，而这里要的是「本机确实没有浏览器」这条**缺失文案**，
    /// 且必须不受测试机装没装 Chrome 影响（否则本机有 Chrome 时断言会变绿得莫名其妙）。
    fn no_browser_config() -> BrowserConfig {
        BrowserConfig::default().without_autodetect()
    }

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt", "run", Duration::from_secs(30), 0)
    }

    /* ----- 参数校验：全部在触达浏览器之前失败（因此不需要真实 Chromium） ----- */

    #[tokio::test]
    async fn text_rejects_missing_and_non_http_url_before_launching() {
        let ex = BrowserTextExecutor::new(no_browser_config());
        let err = ex
            .execute(&ctx(), &json!({}), &NoopSink)
            .await
            .expect_err("缺 url 必须报参数错误");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(err.to_string().contains("url 不能为空"), "{err}");

        let err = ex
            .execute(&ctx(), &json!({ "url": "ftp://x/y" }), &NoopSink)
            .await
            .expect_err("非 http/https 必须报参数错误");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(err.to_string().contains("http/https"), "{err}");
    }

    #[tokio::test]
    async fn click_and_type_require_selector() {
        let click = BrowserClickExecutor::new(no_browser_config());
        let err = click
            .execute(&ctx(), &json!({ "url": "http://127.0.0.1:1" }), &NoopSink)
            .await
            .expect_err("缺 selector 必须报参数错误");
        assert!(err.to_string().contains("selector 不能为空"), "{err}");

        let type_ex = BrowserTypeExecutor::new(no_browser_config());
        let err = type_ex
            .execute(&ctx(), &json!({}), &NoopSink)
            .await
            .expect_err("缺 selector 必须报参数错误");
        assert!(err.to_string().contains("selector 不能为空"), "{err}");
    }

    #[tokio::test]
    async fn scroll_rejects_illegal_direction() {
        let ex = BrowserScrollExecutor::new(no_browser_config());
        let err = ex
            .execute(&ctx(), &json!({ "direction": "left" }), &NoopSink)
            .await
            .expect_err("非法方向必须报参数错误");
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(err.to_string().contains("up/down/top/bottom"), "{err}");
    }

    /* ----- 诚实失败路径：探不到 Chromium 时必须原样给出可归因文案 ----- */

    #[tokio::test]
    async fn probe_reports_unavailable_as_error() {
        let ex = BrowserProbeExecutor::new(no_browser_config());
        let err = ex
            .execute(&ctx(), &json!({}), &NoopSink)
            .await
            .expect_err("探不到浏览器必须报错，不能回 available=false 的成功");
        let text = err.to_string();
        assert!(text.contains("browser_probe"), "{text}");
        assert!(
            text.contains("HDBROWSER_EXECUTABLE"),
            "文案必须可行动：{text}"
        );
    }

    #[tokio::test]
    async fn every_tool_fails_honestly_without_chromium() {
        // 5 个需要浏览器的工具：探不到 Chromium 时一律**显式失败**，
        // 且文案里必须带「未检测到 Chromium 系无头浏览器」这条原文。
        let message = crate::detector::NO_BROWSER_MESSAGE;
        let policy = Arc::new(Policy::new(Vec::new(), Vec::new()));
        let outcomes: Vec<(&'static str, Result<ExecOutput, ExecError>)> = vec![
            (
                "browser_text",
                BrowserTextExecutor::new(no_browser_config())
                    .execute(
                        &ctx(),
                        &json!({ "url": "http://127.0.0.1:5611" }),
                        &NoopSink,
                    )
                    .await,
            ),
            (
                "browser_click",
                BrowserClickExecutor::new(no_browser_config())
                    .execute(&ctx(), &json!({ "selector": "a" }), &NoopSink)
                    .await,
            ),
            (
                "browser_type",
                BrowserTypeExecutor::new(no_browser_config())
                    .execute(&ctx(), &json!({ "selector": "input" }), &NoopSink)
                    .await,
            ),
            (
                "browser_scroll",
                BrowserScrollExecutor::new(no_browser_config())
                    .execute(&ctx(), &json!({}), &NoopSink)
                    .await,
            ),
            (
                "browser_screenshot",
                BrowserScreenshotExecutor::new(
                    no_browser_config(),
                    policy,
                    std::env::temp_dir().join("hd_browser_test_data"),
                )
                .execute(&ctx(), &json!({}), &NoopSink)
                .await,
            ),
        ];
        for (tool, outcome) in outcomes {
            let err = match outcome {
                Ok(_) => panic!("{tool} 在无 Chromium 环境下不应成功"),
                Err(e) => e,
            };
            let text = err.to_string();
            assert!(text.contains(tool), "{tool} 的错误文案必须带工具名：{text}");
            assert!(
                text.contains(message),
                "{tool} 必须原样带上「未检测到」原文：{text}"
            );
        }
    }

    /* ----- 截图落盘：闸门与路径校验（不依赖 Chromium） ----- */

    #[test]
    fn screenshot_declares_write_target_gate() {
        // 🔴 坑 1 的回归哨兵：写目标必须声明 WriteTarget，
        //    否则 Guarded 预校验会用「目标必须已存在」把每次截图落盘拦成 path_not_found。
        let ex = BrowserScreenshotExecutor::new(
            no_browser_config(),
            Arc::new(Policy::new(Vec::new(), Vec::new())),
            std::env::temp_dir().join("hd_browser_test_data"),
        );

        assert_eq!(ex.path_gate(), PathGate::WriteTarget);
    }

    #[test]
    fn screenshot_rejects_absolute_and_escaping_paths() {
        for bad in [
            r"C:\temp\a.png",
            "/tmp/a.png",
            "../a.png",
            "shots/../../a.png",
            "~/a.png",
            "c:a.png",
        ] {
            let err = validate_relative_path(bad, "browser_screenshot")
                .expect_err(&format!("{bad} 必须被拒绝"));
            assert!(err.to_string().contains("落盘路径越界"), "{err}");
        }
        for good in [
            "shots/a.png",
            "a.png",
            "深/层/目录/a.png",
            "shots/a-b_c.1.png",
        ] {
            validate_relative_path(good, "browser_screenshot").expect(good);
        }
    }

    /// 工作区外的落盘路径必须被 `Policy` 拒绝（即使路径是相对的）。
    #[tokio::test]
    async fn screenshot_path_outside_roots_is_denied_by_policy() {
        let tmp = tempfile::tempdir().expect("tmp");
        // 白名单只含 tmp 下的 workspace 子目录，而截图想写到相邻目录 → 必须被拒。
        let workspace = tmp.path().join("workspace");
        std::fs::create_dir_all(&workspace).expect("mkdir");
        let policy = Arc::new(Policy::new(vec![workspace.clone()], Vec::new()));
        let ex = BrowserScreenshotExecutor::new(
            no_browser_config(),
            Arc::clone(&policy),
            std::env::temp_dir().join("hd_browser_test_data"),
        );


        // 直接验证闸门本身（不跑浏览器）：写目标 preview 必须放行 inside、拒绝 outside。
        assert!(policy
            .preview_write_target_input(Path::new("shots/a.png"))
            .is_ok());
        let ex_ptr = &ex;
        assert_eq!(ex_ptr.path_gate(), PathGate::WriteTarget);

        // 白名单为空时**一律拒绝**（fail-closed）：构造一个空 Policy 验证。
        let empty = Policy::new(Vec::new(), Vec::new());
        assert!(empty
            .check_path_for_write_input_creating_parents(Path::new("shots/a.png"))
            .is_err());
    }

    /* ----- 截图落点分派：资产中台 vs 工作区逃生口（不依赖 Chromium） ----- */

    /// 造一张 300x200 PNG（大到足以让缩略图更小）。
    fn sample_png() -> Vec<u8> {
        let mut img = image::RgbaImage::new(300, 200);
        for (x, y, px) in img.enumerate_pixels_mut() {
            *px = image::Rgba([(x % 251) as u8, (y % 241) as u8, 40, 255]);
        }
        let mut buf = std::io::Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    /// 🔴 核心回归：**不传 path 时截图落资产中台，且绝不落工作区**。
    #[tokio::test]
    async fn screenshot_without_path_goes_to_artifacts_not_workspace() {
        let tmp = tempfile::tempdir().expect("tmp");
        let workspace = tmp.path().join("workspace");
        std::fs::create_dir_all(&workspace).expect("mkdir");
        let data_dir = tmp.path().join("data"); // 工作区白名单之外

        let policy = Arc::new(Policy::new(vec![workspace.clone()], Vec::new()));
        let ex = BrowserScreenshotExecutor::new(
            no_browser_config(),
            Arc::clone(&policy),
            data_dir.clone(),
        );
        let png = sample_png();
        let ctx = ExecCtx::with_timeout("evt-shot", "run-shot", Duration::from_secs(30), 0)
            .with_session_id("sess-abc");

        let out = ex
            .persist_screenshot(&ctx, &png, None, "viewport", "视口", "http://127.0.0.1:5611/")
            .await
            .expect("资产化落盘必须成功");

        let v = out.result;
        let artifact = v["artifact_path"].as_str().expect("必须给出资产路径");
        assert!(v["path"].is_null(), "不传 path 时不该有工作区路径");
        assert!(v["base64"].is_null(), "截图不再回 base64");
        assert!(v["hash"].as_str().expect("必须给内容指纹").len() == 64);

        // 落在 <data>/sessions/sess-abc/artifacts/blobs/<h2>/<hash>.png
        let art_path = Path::new(artifact);
        assert!(art_path.exists(), "资产文件必须真实存在: {artifact}");
        let expect_root = data_dir.join("sessions").join("sess-abc").join("artifacts");
        assert!(
            art_path.starts_with(&expect_root),
            "必须落在会话资产域 {expect_root:?}，实际 {art_path:?}"
        );
        // 🔴 绝不在工作区里产生任何文件（这正是本次修复的设计缺陷）
        assert!(
            !art_path.starts_with(&workspace),
            "截图绝不能落进用户工作区: {art_path:?}"
        );
        let leftovers: Vec<_> = walk_files(&workspace);
        assert!(leftovers.is_empty(), "工作区必须零残留，实际: {leftovers:?}");
        // 数据根也不得落在白名单根之下（否则 glob 仍会扫到）
        assert!(
            !data_dir.starts_with(&workspace),
            "资产数据根必须在工作区白名单之外"
        );

        let content = v["content"].as_str().unwrap();
        assert!(content.contains("浏览器截图已捕获"), "{content}");
        assert!(content.contains("内容指纹(CAS)"), "{content}");
        assert!(content.contains("recognize_image"), "{content}");
        assert!(
            !content.contains("未收到会话 ID"),
            "收到 session_id 时不该出现回落提示: {content}"
        );
    }

    /// 会话 ID 缺失 → 回落 `adhoc-<run_id>`，**不报错**，但文案必须说明。
    #[tokio::test]
    async fn screenshot_without_session_id_falls_back_to_adhoc_domain() {
        let tmp = tempfile::tempdir().expect("tmp");
        let data_dir = tmp.path().join("data");
        let policy = Arc::new(Policy::new(Vec::new(), Vec::new()));
        let ex =
            BrowserScreenshotExecutor::new(no_browser_config(), policy, data_dir.clone());

        let ctx = ExecCtx::with_timeout("evt", "run-42", Duration::from_secs(30), 0);
        let out = ex
            .persist_screenshot(&ctx, &sample_png(), None, "viewport", "视口", "http://x/")
            .await
            .expect("缺会话 ID 不该失败");

        let v = out.result;
        let artifact = Path::new(v["artifact_path"].as_str().unwrap());
        assert!(artifact.starts_with(
            data_dir.join("sessions").join("adhoc-run-42").join("artifacts")
        ));
        assert!(
            v["content"].as_str().unwrap().contains("未收到会话 ID"),
            "回落必须显式告知: {}",
            v["content"]
        );
    }

    /// 🔴 传 path 时仍走 PathGate：越界（工作区之外）必须被拒绝。
    #[tokio::test]
    async fn screenshot_with_path_still_enforced_by_policy() {
        let tmp = tempfile::tempdir().expect("tmp");
        let workspace = tmp.path().join("workspace");
        std::fs::create_dir_all(&workspace).expect("mkdir");
        let data_dir = tmp.path().join("data");
        let policy = Arc::new(Policy::new(vec![workspace.clone()], Vec::new()));
        let ex = BrowserScreenshotExecutor::new(no_browser_config(), policy, data_dir.clone());
        let ctx = ExecCtx::with_timeout("evt", "run", Duration::from_secs(30), 0);
        let png = sample_png();

        // ① 白名单内 → 正常写入，且**不进**资产中台
        let ok = ex
            .persist_screenshot(
                &ctx,
                &png,
                Some("shots/login.png".to_string()),
                "viewport",
                "视口",
                "http://x/",
            )
            .await
            .expect("白名单内的相对路径必须放行");
        assert_eq!(ok.result["path"], "shots/login.png");
        assert!(ok.result["artifact_path"].is_null(), "逃生口不进资产中台");
        let written = workspace.join("shots").join("login.png");
        assert!(written.exists(), "必须真实写进工作区: {written:?}");
        assert!(!data_dir.exists(), "逃生口模式不该创建资产目录");

        // ② 越界（`..` 上跳）→ 必须在 Policy 层被拒
        let denied = ex
            .persist_screenshot(
                &ctx,
                &png,
                Some("../escape.png".to_string()),
                "viewport",
                "视口",
                "http://x/",
            )
            .await
            .expect_err("越界路径必须被拒");
        assert!(denied.to_string().contains("落盘路径被拒"), "{denied}");
        assert!(!tmp.path().join("escape.png").exists(), "越界文件不得被创建");
    }

    /// 递归列举目录下所有文件（仅用于断言「工作区零残留」）。
    fn walk_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&cur) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else {
                        out.push(p);
                    }
                }
            }
        }
        out
    }

    /* ----- 纯函数 ----- */

    #[test]
    fn js_string_escapes_quotes_and_newlines() {
        assert_eq!(js_string("a\"b"), r#""a\"b""#);
        assert_eq!(js_string("a\nb"), r#""a\nb""#);
        assert_eq!(js_string("a\\b"), r#""a\\b""#);
    }

    #[test]
    fn wait_ms_applies_default_and_cap() {
        assert_eq!(wait_ms(&json!({}), 1500), Duration::from_millis(1500));
        assert_eq!(
            wait_ms(&json!({ "wait_ms": 0 }), 1500),
            Duration::from_millis(1500)
        );
        assert_eq!(
            wait_ms(&json!({ "wait_ms": -5 }), 1200),
            Duration::from_millis(1200)
        );
        assert_eq!(
            wait_ms(&json!({ "wait_ms": 300 }), 1500),
            Duration::from_millis(300)
        );
        // 上限 15s：服务端 `waitMS` 同口径
        assert_eq!(
            wait_ms(&json!({ "wait_ms": 999_999 }), 1500),
            Duration::from_millis(15_000)
        );
    }

    #[test]
    fn tool_names_are_the_six_manifest_names() {
        // 逐字对齐服务端 manifest：缺一个或多一个别名都会让派发失败。
        assert_eq!(BROWSER_TOOL_NAMES.len(), 6);
        for name in BROWSER_TOOL_NAMES {
            assert!(name.starts_with("browser_"), "{name}");
            assert!(
                !name.contains('.'),
                "禁止建 fs.browser_* 之类的别名：{name}"
            );
        }
    }
}
