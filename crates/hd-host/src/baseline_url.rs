//! 基线页地址（「返回设置界面」的导航目标）的**纯逻辑**判定。
//!
//! ## 为什么单独成模块（本模块的来历是一次真实事故）
//!
//! 「返回设置界面」有两条通道：远程 Web UI 里的浮动设置按钮（IPC `open_baseline`）
//! 与系统托盘菜单。两条通道消费的是同一份快照 `HostState.baseline_url`。
//!
//! 事故现象：**两条通道一起**把窗口导航到**空白页**。
//!
//! 根因链（每一环都是「零校验」造成的）：
//!
//! 1. 快照在 `setup` 里用 `w.url()` 抓取。而 Tauri 的 `setup` 是在
//!    `WebviewWindowBuilder::from_config(...).build()?` **刚返回**时执行的；此刻
//!    WebView2 的初始导航还在飞行中，`w.url()` 完全可能返回 `about:blank`。
//! 2. 代码对该值不做任何校验就写进快照，还打了一条「已快照基线页地址」的日志 ——
//!    假成功日志让排障方向彻底跑偏（看日志以为快照是对的）。
//! 3. `open_baseline` 只校验「有快照 + 能 `Url::parse`」。`about:blank` 必然能被
//!    parse 成功，`navigate` 也必然 Ok ⇒ 命令返回 `Ok(())`。
//! 4. 前端 `HostSettingsFab` 拿到 `ok === true` 认为跳转成功，因此**既不自隐也不
//!    提示**，用户看到的就是「点了之后一片空白」。
//!
//! 因此本模块的职责只有一个：**在写快照和用它导航之前，先按住语义闸门**。
//! 放在纯逻辑层（无 `tauri` 依赖）是刻意的 —— 这类判定必须能被 `cargo test`
//! 直接覆盖，而不能只靠「跑一遍 GUI 看看」。

use url::Url;

/// 开发态 dev server 的默认端口（与 `tauri.conf.json` 的 `build.devUrl` 一致）。
///
/// 只有在 `devUrl` 缺失/非法时才用它兜底；正常情况下端口应从配置里读，
/// 因为改端口是用户的正当需求。
pub const DEFAULT_DEV_PORT: u16 = 1420;

/// 该 URL 是否**可以**当作「基线页地址」使用。
///
/// 拒绝清单（顺序即判定顺序）：
/// - 空/全空白；
/// - 无法 `Url::parse`（含相对路径，导航需要绝对地址）；
/// - `about:blank` / 任何 `about:`（这正是事故的元凶）；
/// - `data:` / `blob:` / `javascript:` —— 这些是内容载体，不是页面地址，
///   导航过去只会得到空白或报错；
/// - scheme 不在白名单（只接受 `http` / `https` / `tauri`）。
pub fn is_usable_baseline_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    match parsed.scheme() {
        // `tauri://localhost` / `http(s)://tauri.localhost` 是 Tauri 2 的壳内
        // asset 协议（prod 基线页的真实形态），必须放行。
        "http" | "https" | "tauri" => true,
        _ => false,
    }
}

/// 该 URL 是否是**本机基线页**（而不是导航过去之后的服务端远程页）。
///
/// ## 为什么需要这条判据
///
/// 只判「可用」是不够的：服务端 Web UI 的 `http://192.168.1.5:5611/` 同样
/// 「可用」。若把它写进快照，用户点「返回设置界面」会被导航到**自己**（远程页），
/// 看起来就是「点了没反应」—— 另一种形态的假成功。
///
/// 判定为本地基线的三种形态：
/// - `tauri:` scheme（prod，壳内 asset 协议）；
/// - host 为 `tauri.localhost`（Windows 上 wry 对 custom-protocol 的改写形态）；
/// - host ∈ {localhost, 127.0.0.1, ::1} 且端口 == `dev_port`（dev 态 dev server）。
///
/// ⚠️ 端口必须参与判定：本机 5611 是服务端，1420 才是 dev server。只看
/// 「host 是 127.0.0.1」会把服务端误认成基线页。
pub fn looks_like_local_baseline(raw: &str, dev_port: u16) -> bool {
    if !is_usable_baseline_url(raw) {
        return false;
    }
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    if parsed.scheme() == "tauri" {
        return true;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("tauri.localhost") {
        return true;
    }
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1";
    if !is_loopback {
        return false;
    }
    // 显式写了端口就必须等于 dev 端口；未写端口时按 scheme 默认端口处理
    // （http=80 / https=443），那种形态不可能是 dev server，故拒绝。
    parsed.port().map(|p| p == dev_port).unwrap_or(false)
}

/// 从 `build.devUrl` 提取 dev server 端口，缺失/非法时回落 [`DEFAULT_DEV_PORT`]。
pub fn dev_port_from_dev_url(dev_url: Option<&str>) -> u16 {
    dev_url
        .and_then(|u| Url::parse(u.trim()).ok())
        .and_then(|u| u.port())
        .unwrap_or(DEFAULT_DEV_PORT)
}

/// prod（`custom-protocol`）构建下壳内 asset 的**规范 origin**。
///
/// ## 为什么需要这条常量（它防的是一个死局）
///
/// 修好 `about:blank` 之后还剩最后一个坑：prod 包里 `devUrl` 被门控掉（它不是
/// 有效答案），而「自愈」路径读 `w.url()` 时窗口通常**已经停在服务端远程页**，
/// 于是两条常规来源都拿不到基线地址 —— 若此前的 `on_page_load` 因任何原因没
/// 触发（WebView 版本差异、首帧被跳过），用户就彻底回不去了。
///
/// 这个常量是**确定性答案**：它与 Tauri 自己在 prod 下算 `get_app_url` 的兜底
/// 完全一致（`Manager::tauri_protocol_url`）。平台的差异来自 wry：
/// - Windows：默认 `use_https_scheme = false` → `http://tauri.localhost`
/// - macOS / Linux：走自定义协议 → `tauri://localhost`
///
/// 两者都能被 [`looks_like_local_baseline`] 认可，也都能被 `navigate` 正确路由
/// 到内置 asset（同一个 handler）。
pub fn prod_shell_origin() -> &'static str {
    if cfg!(target_os = "windows") {
        // 与实测得到的窗口 URL 形态一致（日志里就是 http://tauri.localhost/）
        "http://tauri.localhost/"
    } else {
        "tauri://localhost"
    }
}

/// 决定「快照该写什么」—— 纯函数，是本模块的核心判据。
///
/// 输入：窗口当前 URL（可能还停在 `about:blank`）、配置里的 `devUrl`（仅 dev
/// 构建传入），以及 prod 构建的壳内 origin 兜底（见 [`prod_shell_origin`]）。
/// 输出：可以安全写入快照的地址；`None` 表示「现在还不知道，先别写」。
///
/// 三级顺序，每级都要过 [`looks_like_local_baseline`] 闸门：
/// 1. **窗口 URL**：最贴近事实（用户可能用了非默认端口的 dev server）；
/// 2. **`devUrl`**：dev 构建下的确定答案（事故当时它就在配置里，却没被用）；
/// 3. **prod 壳内 origin**：prod 构建的确定答案，与 Tauri 自身兜底同源。
///
/// ⚠️ 第 2、3 级互斥（调用方按构建模式只传其中一个），否则 dev 构建会被
/// 误判成 prod、或 prod 构建跳到不存在的 dev server。
pub fn resolve_snapshot(
    current_url: Option<&str>,
    dev_url: Option<&str>,
    dev_port: u16,
    prod_origin: Option<&str>,
) -> Option<String> {
    if let Some(cur) = current_url {
        if looks_like_local_baseline(cur, dev_port) {
            return Some(cur.trim().to_string());
        }
    }
    if let Some(dev) = dev_url {
        if looks_like_local_baseline(dev, dev_port) {
            return Some(dev.trim().to_string());
        }
    }
    if let Some(origin) = prod_origin {
        if looks_like_local_baseline(origin, dev_port) {
            return Some(origin.trim().to_string());
        }
    }
    None
}

/// 页面开始加载时，是否应该把 `page_url` 落定为快照。
///
/// 条件（缺一不可）：
/// - 现有快照**尚不可用**（空，或还是事故留下的 `about:blank` 之类）；
/// - 新页 URL 确实是本地基线页。
///
/// 第二个条件保证「用户进主界面后的远程页加载事件」**不会**覆盖真快照 ——
/// 那会让「返回设置界面」把窗口导航回远程页，退化成点了没反应。
pub fn should_capture_on_page_load(
    existing: Option<&str>,
    page_url: &str,
    dev_port: u16,
) -> bool {
    let existing_usable = matches!(existing, Some(u) if is_usable_baseline_url(u));
    !existing_usable && looks_like_local_baseline(page_url, dev_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_blank_is_never_usable() {
        // 事故元凶：必须被第一道闸门拦住。
        assert!(!is_usable_baseline_url("about:blank"));
        assert!(!is_usable_baseline_url("about:blank#x"));
        assert!(!is_usable_baseline_url("  about:blank  "));
    }

    #[test]
    fn empty_and_unparsable_are_rejected() {
        assert!(!is_usable_baseline_url(""));
        assert!(!is_usable_baseline_url("   "));
        // 相对路径不是可导航的绝对地址
        assert!(!is_usable_baseline_url("/index.html"));
    }

    #[test]
    fn content_schemes_are_rejected() {
        assert!(!is_usable_baseline_url("data:text/html,<h1>x</h1>"));
        assert!(!is_usable_baseline_url("blob:tauri://localhost/abc"));
        assert!(!is_usable_baseline_url("javascript:void(0)"));
        assert!(!is_usable_baseline_url("file:///C:/tmp/x.html"));
    }

    #[test]
    fn real_baseline_shapes_are_usable() {
        assert!(is_usable_baseline_url("tauri://localhost"));
        assert!(is_usable_baseline_url("http://tauri.localhost/"));
        assert!(is_usable_baseline_url("http://localhost:1420"));
        assert!(is_usable_baseline_url("http://127.0.0.1:1420/"));
    }

    #[test]
    fn local_baseline_requires_dev_port_on_loopback() {
        // dev server 端口 → 是基线页
        assert!(looks_like_local_baseline("http://localhost:1420", 1420));
        assert!(looks_like_local_baseline("http://127.0.0.1:1420/", 1420));
        // 服务端端口 → 不是基线页（这是本机 5611 的真实部署形态）
        assert!(!looks_like_local_baseline("http://127.0.0.1:5611/", 1420));
        assert!(!looks_like_local_baseline("http://localhost:5611", 1420));
    }

    #[test]
    fn remote_pages_are_not_local_baseline() {
        assert!(!looks_like_local_baseline("http://192.168.1.5:5611/", 1420));
        assert!(!looks_like_local_baseline("https://example.com/", 1420));
    }

    #[test]
    fn port_less_loopback_is_rejected() {
        // 没写端口的 http://localhost 是 80 端口，不可能是 dev server
        assert!(!looks_like_local_baseline("http://localhost/", 1420));
    }

    #[test]
    fn prod_shell_schemes_are_local_baseline() {
        assert!(looks_like_local_baseline("tauri://localhost", 1420));
        assert!(looks_like_local_baseline("http://tauri.localhost/", 1420));
        assert!(looks_like_local_baseline("https://tauri.localhost/", 1420));
    }

    #[test]
    fn dev_port_is_read_from_dev_url() {
        assert_eq!(dev_port_from_dev_url(Some("http://localhost:1420")), 1420);
        assert_eq!(dev_port_from_dev_url(Some("http://localhost:1500/")), 1500);
        // 缺失/非法/无端口 → 默认 1420
        assert_eq!(dev_port_from_dev_url(None), DEFAULT_DEV_PORT);
        assert_eq!(dev_port_from_dev_url(Some("not a url")), DEFAULT_DEV_PORT);
        assert_eq!(dev_port_from_dev_url(Some("http://localhost")), DEFAULT_DEV_PORT);
    }

    #[test]
    fn snapshot_prefers_usable_window_url() {
        let got = resolve_snapshot(
            Some("http://localhost:1420"),
            Some("http://localhost:9999"),
            1420,
            None,
        );
        assert_eq!(got.as_deref(), Some("http://localhost:1420"));
    }

    #[test]
    fn snapshot_falls_back_to_dev_url_when_window_is_about_blank() {
        // 这正是事故现场：窗口还停在 about:blank，但配置里有确定答案。
        let got = resolve_snapshot(
            Some("about:blank"),
            Some("http://localhost:1420"),
            1420,
            None,
        );
        assert_eq!(got.as_deref(), Some("http://localhost:1420"));
    }

    #[test]
    fn snapshot_refuses_remote_page_urls() {
        // 绝不把服务端远程页当基线页（否则「返回设置」= 导航到自己）
        let got = resolve_snapshot(
            Some("http://192.168.1.5:5611/"),
            Some("http://192.168.1.5:5611/"),
            1420,
            None,
        );
        assert_eq!(got, None);
    }

    #[test]
    fn snapshot_is_none_when_both_candidates_useless() {
        assert_eq!(resolve_snapshot(Some("about:blank"), None, 1420, None), None);
        assert_eq!(
            resolve_snapshot(None, Some("about:blank"), 1420, None),
            None
        );
    }

    #[test]
    fn prod_build_snapshots_from_window_url() {
        // prod（custom-protocol）下 devUrl 会被 Tauri 忽略，窗口 URL 是唯一真相
        let got = resolve_snapshot(Some("tauri://localhost"), None, 1420, None);
        assert_eq!(got.as_deref(), Some("tauri://localhost"));
        let got = resolve_snapshot(Some("http://tauri.localhost/"), None, 1420, None);
        assert_eq!(got.as_deref(), Some("http://tauri.localhost/"));
    }

    #[test]
    fn prod_build_falls_back_to_shell_origin() {
        // prod 的死局场景：窗口已停在远程页 + 无 devUrl + page_load 未触发
        // → 必须靠平台规范 origin 兜底，否则永远回不去设置。
        let origin = prod_shell_origin();
        assert!(looks_like_local_baseline(origin, 1420));
        let got = resolve_snapshot(
            Some("http://127.0.0.1:5611/"),
            None,
            1420,
            Some(origin),
        );
        assert_eq!(got.as_deref(), Some(origin.trim()));
    }

    #[test]
    fn window_url_still_wins_over_prod_origin() {
        // 窗口 URL 可信时优先于常量：用「同一 dev 端口但不同 host 写法」验证
        // （127.0.0.1 与 localhost 都算本地基线，谁在窗口里就用谁）。
        let got = resolve_snapshot(
            Some("http://127.0.0.1:1420/"),
            None,
            1420,
            Some(prod_shell_origin()),
        );
        assert_eq!(got.as_deref(), Some("http://127.0.0.1:1420/"));
    }

    #[test]
    fn non_dev_port_window_url_does_not_become_snapshot() {
        // 端口不等于 dev 端口的 loopback 地址**不是**基线页（例如服务端 5611）。
        // 这类地址既不能当窗口来源，也不能当 devUrl 兜底。
        assert_eq!(
            resolve_snapshot(Some("http://localhost:1500"), None, 1420, None),
            None
        );
    }

    #[test]
    fn prod_origin_is_a_recognisable_local_baseline() {
        // 平台分支产生的两种形态都必须被认可（否则自愈写进去也导航不了）
        assert!(looks_like_local_baseline("http://tauri.localhost/", 1420));
        assert!(looks_like_local_baseline("tauri://localhost", 1420));
        assert!(is_usable_baseline_url(prod_shell_origin()));
    }

    #[test]
    fn page_load_does_not_overwrite_good_snapshot() {
        // 用户已进远程主界面 → 远程页的加载事件绝不能覆盖真快照
        assert!(!should_capture_on_page_load(
            Some("http://localhost:1420"),
            "http://192.168.1.5:5611/",
            1420
        ));
    }

    #[test]
    fn page_load_fills_missing_or_broken_snapshot() {
        // 快照为空，或残留 about:blank → 页面开始加载时补上
        assert!(should_capture_on_page_load(
            None,
            "http://localhost:1420",
            1420
        ));
        assert!(should_capture_on_page_load(
            Some("about:blank"),
            "http://localhost:1420",
            1420
        ));
    }

    #[test]
    fn page_load_ignores_remote_pages_even_when_snapshot_empty() {
        // 快照为空 + 加载的是远程页 → 仍然不写（无真相可写）
        assert!(!should_capture_on_page_load(
            None,
            "http://192.168.1.5:5611/",
            1420
        ));
    }
}
