//! Chromium DevTools Protocol 的**最小客户端**（只覆盖本 crate 需要的 8 条命令）。
//!
//! ## 生命周期（这是本文件唯一值钱的约定）
//!
//! [`CdpSession::launch`] 一条路径完成「拉起 → 拿端点 → 开 page target → 连 page WS」，
//! 并把子进程所有权收进返回值。于是：
//!
//! - 会话活着 = 子进程活着 = 页面可用；
//! - [`CdpSession`] 的 `Drop` 会 `start_kill()`，**任何错误路径（含 `?` 早退、panic 展开）
//!   都不会留下孤儿 Chromium** —— 这是老版本 `withPage` 用 `defer Kill` 保证的性质，
//!   在 Rust 里由 Drop 天然获得，不必每处手写 finally。
//!
//! ## 为什么必须指定 `--user-data-dir`
//!
//! `--remote-debugging-port=0` 只有在浏览器**真正启动新实例**时才会把
//! `DevTools listening on ws://…` 打到 stderr。若复用用户已有的 Chrome profile，
//! 新进程会把命令转给既存实例后立刻退出，stderr 永远等不到那一行 —— 表现为
//! 「启动浏览器失败」，且与代码无关、只在用户开着 Chrome 的机器上复现。
//! 故这里强制使用一次性临时 profile，会话结束随 `TempDir` 一起删除。
//!
//! ## 为什么直连 page target 而不是 browser 端点
//!
//! browser 端点不支持 `Page` / `Runtime` 域（它们挂在 page session 上）。
//! 老版本走的就是「browser 端点 → `/json/new` → page 的 webSocketDebuggerUrl」，
//! 这里保持一致（`/json/new` 是唯一能稳定创建 target 的 HTTP 接口，
//! 且新版 Chromium 只接受 **PUT**）。

use std::path::Path;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// 等待浏览器把 ws 端点打到 stderr 的上限。
const ENDPOINT_WAIT: Duration = Duration::from_secs(15);
/// 单条 CDP 命令的应答上限（导航本身可能慢，但 30s 足够任何本地页面）。
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// `/json/new` 的重试上限：浏览器进程起来到 HTTP 端可用之间有几十到几百毫秒窗口。
const HTTP_WAIT: Duration = Duration::from_secs(10);

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// 一个已连上 page target 的 CDP 会话（持有浏览器子进程，Drop 即杀）。
pub struct CdpSession {
    child: Child,
    /// 一次性 profile 目录：Drop 时删除（失败仅忽略，绝不影响工具结果）。
    profile: Option<tempfile::TempDir>,
    ws: Ws,
    next_id: i64,
}

impl CdpSession {
    /// 拉起无头浏览器并连上它的一个 page target。
    ///
    /// `page_url` 只用于**创建 target 时的初始地址**，真正的导航由调用方
    /// 显式 `Page.navigate` —— 两处都设是为了让 `about:blank` 与真实 URL 都能工作。
    pub async fn launch(bin: &Path, page_url: &str) -> Result<Self, String> {
        // `--headless=new` 是 Chrome/Edge 109+ 的写法；更老的版本只认 `--headless`。
        // 两种都试一遍（每次失败都会把子进程杀掉），命中即返回。
        let mut last_err = String::new();
        for headless_arg in ["--headless=new", "--headless"] {
            match Self::launch_with(bin, page_url, headless_arg).await {
                Ok(session) => return Ok(session),
                Err(e) => {
                    tracing::warn!(
                        browser = %bin.display(),
                        arg = headless_arg,
                        error = %e,
                        "以该 headless 参数启动失败，尝试下一种"
                    );
                    last_err = e;
                }
            }
        }
        Err(format!(
            "启动无头浏览器失败（{}）：{last_err}",
            bin.display()
        ))
    }

    async fn launch_with(bin: &Path, page_url: &str, headless_arg: &str) -> Result<Self, String> {
        // 一次性 profile：见模块注释「为什么必须指定 --user-data-dir」。
        let profile = tempfile::Builder::new()
            .prefix("hd-browser-profile-")
            .tempdir()
            .map_err(|e| format!("创建浏览器临时 profile 失败：{e}"))?;

        let mut child = Command::new(bin)
            .arg(headless_arg)
            .args([
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
                "--mute-audio",
                "--disable-dev-shm-usage",
                "--remote-debugging-port=0",
            ])
            .arg(format!("--user-data-dir={}", profile.path().display()))
            .arg("about:blank")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("启动浏览器进程失败（{}）：{e}", bin.display()))?;

        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "无法接管浏览器 stderr（拿不到调试端点）".to_string())?;
        let mut lines = BufReader::new(stderr).lines();

        // ① 从 stderr 抓浏览器级 ws 端点（同时把端口带出来）。
        let deadline = Instant::now() + ENDPOINT_WAIT;
        let browser_ws: String = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = child.start_kill();
                return Err(
                    "读取调试端点超时（浏览器未在 15s 内输出 ws URL，可能被杀软拦截）".to_string(),
                );
            }
            match tokio::time::timeout(remaining, lines.next_line()).await {
                Ok(Ok(Some(line))) => {
                    if let Some(idx) = line.find("ws://") {
                        break line[idx..].trim().to_string();
                    }
                }
                Ok(Ok(None)) => {
                    let _ = child.start_kill();
                    return Err("浏览器进程提前退出（stderr 无 ws URL）".to_string());
                }
                Ok(Err(e)) => {
                    let _ = child.start_kill();
                    return Err(format!("读取浏览器 stderr 失败：{e}"));
                }
                Err(_) => {
                    let _ = child.start_kill();
                    return Err("读取调试端点超时（浏览器未在 15s 内输出 ws URL）".to_string());
                }
            }
        };

        // 端点已拿到：stderr 之后还会持续输出日志，必须有人 drain，
        // 否则管道写满后浏览器会在下一次写日志时阻塞（表现为随机卡死）。
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        let port = extract_port(&browser_ws)
            .ok_or_else(|| format!("无法从调试端点解析端口：{browser_ws}"))?;

        // ② 经 `/json/new` 开 page target（browser 端点不支持 Page 域）。
        let page_ws = match create_page_target(port, page_url).await {
            Ok(v) => v,
            Err(e) => {
                let _ = child.start_kill();
                return Err(e);
            }
        };

        // ③ 连接 page target。
        let ws = connect(&page_ws)
            .await
            .map_err(|e| format!("连接 CDP page target 失败（{page_ws}）：{e}"))?;

        let mut session = Self {
            child,
            profile: Some(profile),
            ws,
            next_id: 0,
        };
        session.rpc("Page.enable", None).await?;
        Ok(session)
    }

    /// 发一条 CDP 命令并等它的应答（**跳过所有事件帧**）。
    ///
    /// 串行语义：本客户端从不存在两条并发在飞的命令，因此「读到第一个 id 相同的
    /// 应答」即为本次结果（老版本同样的取舍，注释见 `harness_go/internal/plugins/browser/cdp.go`）。
    pub async fn rpc(&mut self, method: &str, params: Option<Value>) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;

        let mut req = json!({ "id": id, "method": method });
        if let Some(p) = params {
            req["params"] = p;
        }
        self.ws
            .send(Message::Text(req.to_string()))
            .await
            .map_err(|e| format!("CDP 发送失败（{method}）：{e}"))?;

        let deadline = Instant::now() + RPC_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!("CDP 应答超时（{method}）"));
            }
            // 极小的 timeout 会让 tokio 立刻返回 Elapsed，这里给 1ms 下限避免忙等。
            let budget = remaining.max(Duration::from_millis(1));
            let frame = match tokio::time::timeout(budget, self.ws.next()).await {
                Err(_) => return Err(format!("CDP 应答超时（{method}）")),
                Ok(None) => return Err(format!("CDP 连接已关闭（{method}）")),
                Ok(Some(Err(e))) => return Err(format!("CDP 读取失败（{method}）：{e}")),
                Ok(Some(Ok(msg))) => msg,
            };

            let text = match frame {
                Message::Text(t) => t.to_string(),
                Message::Close(_) => return Err(format!("CDP 连接已被对端关闭（{method}）")),
                // 二进制帧/心跳：与本协议无关，跳过。
                _ => continue,
            };

            let parsed: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                // 单个坏帧不该拖垮整个会话：协议上它是可跳过的。
                Err(e) => {
                    tracing::debug!(error = %e, "CDP 收到无法解析的帧，已跳过");
                    continue;
                }
            };

            // 事件帧（无 id）一律跳过 —— 它们才是绝大多数流量。
            let Some(resp_id) = parsed.get("id").and_then(Value::as_i64) else {
                continue;
            };
            if resp_id != id {
                continue;
            }
            if let Some(err) = parsed.get("error") {
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("未知错误");
                return Err(format!("CDP {method} 失败：{message}"));
            }
            return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// 执行 JS 并取回 `returnByValue` 的值；页面抛异常时返回**显式错误**。
    pub async fn eval(&mut self, expression: &str) -> Result<Value, String> {
        let result = self
            .rpc(
                "Runtime.evaluate",
                Some(json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                    // 页面 CSP 可能禁 eval；用户自己的内网页面常见严格 CSP，
                    // 不开这个开关会让「取文本」在合规页面上莫名失败。
                    "allowUnsafeEvalBlockedByCSP": true,
                })),
            )
            .await?;

        if let Some(exc) = result.get("exceptionDetails") {
            let text = exc
                .get("text")
                .and_then(Value::as_str)
                .or_else(|| {
                    exc.get("exception")
                        .and_then(|e| e.get("description"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("页面脚本异常");
            return Err(format!("页面脚本异常：{text}"));
        }

        Ok(result
            .get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// 导航到 `url` 并等待 `wait_ms` 渲染时间。
    ///
    /// 导航错误（DNS 失败/连接被拒/证书问题）**必须显式失败**：这正是本次下沉要暴露的
    /// 真实信息 —— 端侧连不上就该说「连不上」，而不是回一段空文本。
    pub async fn navigate(&mut self, url: &str, wait: Duration) -> Result<(), String> {
        let res = self
            .rpc("Page.navigate", Some(json!({ "url": url })))
            .await?;
        if let Some(err_text) = res.get("errorText").and_then(Value::as_str) {
            if !err_text.trim().is_empty() && err_text != "net::ERR_ABORTED" {
                return Err(format!("导航失败：{err_text}（{url}）"));
            }
        }
        // 固定等待而不是监听 Page.loadEventFired：内网 SPA 的首屏数据是加载后异步拉的，
        // 「load 事件已触发」并不等于「用户看到的文本已就绪」，wait_ms 才是可控旋钮
        // （与服务端实现同口径，`wait_ms` 默认 1500 上限 15s）。
        tokio::time::sleep(wait).await;
        Ok(())
    }

    /// 关闭会话：杀子进程（幂等，Drop 里也会做一次）。
    pub fn shutdown(&mut self) {
        let _ = self.child.start_kill();
        self.profile.take(); // 显式 drop 以尽早清理 profile 目录
    }
}

impl Drop for CdpSession {
    fn drop(&mut self) {
        // 🔴 **必须**在这里杀进程：所有错误路径（`?` 早退、panic 展开）都会走到 Drop，
        // 这是「绝不泄漏 Chromium 子进程」的唯一保证点。
        let _ = self.child.start_kill();
    }
}

/// 从 `ws://127.0.0.1:<port>/devtools/browser/<uuid>` 提取端口。
fn extract_port(browser_ws: &str) -> Option<u16> {
    let rest = browser_ws
        .strip_prefix("ws://")
        .or_else(|| browser_ws.strip_prefix("wss://"))?;
    let host = rest.split('/').next()?;
    let port_str = host.rsplit_once(':').map(|(_, p)| p).unwrap_or(host);
    port_str.parse::<u16>().ok()
}

/// 经 HTTP `/json/new` 创建 page target，返回它的 `webSocketDebuggerUrl`。
///
/// ## 两个必须踩准的细节
///
/// 1. **方法必须是 PUT**：新版 Chromium 对 `/json/new` 的 GET 请求直接回纯文本
///    `Using unsafe HTTP verb GET to invoke /json/new. This action supports only PUT verb.`
///    （老版本 Go 实现踩过，见 `browser.go:321` 的注释）；
/// 2. **必须重试**：浏览器进程已 spawn 成功 ≠ HTTP 端已监听，两者之间有几十毫秒窗口。
async fn create_page_target(port: u16, page_url: &str) -> Result<String, String> {
    let target = format!(
        "http://127.0.0.1:{port}/json/new?{}",
        escape_query(page_url)
    );
    // reqwest 的 blocking 客户端自带独立 runtime，必须放到阻塞线程池里跑，
    // 否则会与调用方（Runner 的 async runtime）的执行器互相卡住。
    tokio::task::spawn_blocking(move || {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy() // 本地回环绝不能走系统代理（用户常配全局代理）
            .build()
            .map_err(|e| format!("创建 HTTP 客户端失败：{e}"))?;

        let deadline = Instant::now() + HTTP_WAIT;
        // 刻意用「未初始化 + 每条分支都赋值」而不是 `String::new()`：
        // 空串初值永远不会被读，clippy/rustc 会报 unused_assignments。
        let mut last_err: String;
        loop {
            match client.put(&target).send() {
                Ok(resp) => {
                    let status = resp.status();
                    let body = resp.text().unwrap_or_default();
                    if !status.is_success() {
                        last_err = format!("/json/new 返回 {status}：{body}");
                    } else {
                        let parsed: Value = serde_json::from_str(&body)
                            .map_err(|e| format!("/json/new 响应无法解析：{e}"))?;
                        let ws = parsed
                            .get("webSocketDebuggerUrl")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        if ws.is_empty() {
                            return Err("/json/new 未返回 webSocketDebuggerUrl".to_string());
                        }
                        return Ok(ws);
                    }
                }
                Err(e) => last_err = format!("/json/new 请求失败：{e}"),
            }

            if Instant::now() >= deadline {
                return Err(format!("创建页面 target 失败：{last_err}"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    })
    .await
    .map_err(|e| format!("创建页面 target 的阻塞任务未完成：{e}"))?
}

/// 连接 page target 的 WebSocket。
async fn connect(page_ws: &str) -> Result<Ws, String> {
    let deadline = Instant::now() + HTTP_WAIT;
    loop {
        match tokio_tungstenite::connect_async(page_ws).await {
            Ok((ws, _resp)) => return Ok(ws),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e.to_string());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// URL 的百分号转义（只保留 unreserved 字符）。
///
/// 自己写而不是引 `urlencoding`：这里只需要把 `:/?&=#%` 这类字符转义，
/// 五行足够；引一个 crate 只为了 `encode` 一个字符串不划算。
fn escape_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_port_from_browser_endpoint() {
        assert_eq!(
            extract_port("ws://127.0.0.1:51234/devtools/browser/abc-def"),
            Some(51234)
        );
        // 没有路径、末尾无端口时不得 panic（返回 None 由调用方转成显式错误）
        assert_eq!(extract_port("ws://127.0.0.1:9222"), Some(9222));
        assert_eq!(extract_port("ws://127.0.0.1/devtools/browser/x"), None);
        assert_eq!(extract_port("不是 ws 端点"), None);
    }

    #[test]
    fn escapes_query_component() {
        assert_eq!(escape_query("about:blank"), "about%3Ablank");
        assert_eq!(
            escape_query("http://127.0.0.1:5611/a?b=c#d"),
            "http%3A%2F%2F127.0.0.1%3A5611%2Fa%3Fb%3Dc%23d"
        );
        // unreserved 字符保持原样（避免把路径里的 '-' 也编码成 %2D）
        assert_eq!(escape_query("a-Z_0.9~"), "a-Z_0.9~");
    }

    /// 拉起失败必须是**显式错误**且带可归因信息（路径入文案，不含空 Ok）。
    #[tokio::test]
    async fn launch_with_missing_binary_is_explicit_error() {
        let bogus = std::env::temp_dir().join("hd-browser-no-such-binary");
        let err = match CdpSession::launch(&bogus, "about:blank").await {
            Ok(_) => panic!("不存在的可执行文件必须报错"),
            Err(e) => e,
        };
        assert!(err.contains("启动无头浏览器失败"), "{err}");
        assert!(
            err.contains(&bogus.to_string_lossy().to_string()),
            "文案必须带上实际尝试的路径：{err}"
        );
    }
}
