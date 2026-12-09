//! 壳配置与前端产物的守卫测试（纯文件校验，不需要 gui feature）。
//!
//! ## 为什么需要这个文件
//!
//! `withGlobalTauri` 缺失曾造成一次**极难定位**的真实事故：壳正常启动、托盘正常、
//! 页面正常渲染，但整屏本机能力（执行引擎状态、设备绑定/解绑）全部显示
//! 「当前为浏览器端（未运行在桌面客户端内）」并置灰，用户完全无法继续下一步。
//!
//! 之所以难查，是因为**没有任何一处报错**：
//!   - Rust 侧编译通过（`withGlobalTauri` 是可选字段，缺省即 false）；
//!   - 前端逻辑正确（拿不到 `__TAURI__` 时降级为「浏览器端」本就是设计行为）；
//!   - 结论「运行在浏览器里」看起来完全合理，于是排查方向被带偏到 CSP、端口、构建产物上。
//!
//! 这条链上唯一的破口就是那个配置项，因此用一条测试把它钉住：
//! **它一旦丢失，`cargo test -p hd-host` 立刻失败，并在失败信息里说明后果。**
//!
//! 第二个守卫针对「产物滞后」：`crates/hd-host/ui` 是 `web/dist-baseline` 的同步副本，
//! 改了前端却忘记 `npm run build` + `sync-web.ps1`，壳内跑的就还是旧包 ——
//! 修复看起来「没生效」，实际是根本没被打进二进制。断言关键标记存在即可拦住这种情况。

use std::path::PathBuf;

/// crate 根目录（`cargo test` 的 CWD 不保证是 crate 根，必须用编译期常量）
fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_to_string(rel: &str) -> String {
    let path = crate_root().join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "读取 {} 失败（{}）：该文件是桌面壳的必需构件，不能缺失",
            path.display(),
            e
        )
    })
}

/// 取出 tauri.conf.json 并解析成 JSON，供后续断言使用。
fn tauri_conf() -> serde_json::Value {
    let raw = read_to_string("tauri.conf.json");
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!("tauri.conf.json 不是合法 JSON（{e}）。桌面壳启动时会直接失败，必须先修好格式")
    })
}

/// 🔴 核心守卫：`app.withGlobalTauri` 必须为 true。
#[test]
fn global_tauri_is_enabled() {
    let conf = tauri_conf();
    let value = conf
        .get("app")
        .and_then(|app| app.get("withGlobalTauri"))
        .and_then(|v| v.as_bool());

    assert_eq!(
        value,
        Some(true),
        "🔴 app.withGlobalTauri 必须显式为 true（当前为 {:?}）。\n\
         缺了它，Tauri 2 不会注入 window.__TAURI__，前端 tauriBridge 会把壳内页面\n\
         误判成「浏览器端」，导致执行引擎状态与设备绑定全部置灰、用户卡在首页。\n\
         这个字段缺省值是 false（见 tauri-utils config.rs 的 #[serde(default)]），\n\
         所以「写了才生效」，不能靠省略。",
        value
    );
}

/// CSP 必须放行 IPC 的两个端点，否则桥接层即使拿到 invoke 也发不出请求。
#[test]
fn csp_allows_ipc_endpoints() {
    let conf = tauri_conf();
    let security = conf
        .get("app")
        .and_then(|app| app.get("security"))
        .expect("app.security 缺失：CSP 是桌面壳的安全边界，不允许整块省略");

    // prod 与 dev 两份 CSP 都可能被用到（devCsp 覆盖 csp），逐个检查。
    for key in ["csp", "devCsp"] {
        let Some(csp) = security.get(key).and_then(|v| v.as_str()) else {
            continue; // devCsp 可以缺省，缺省时回落到 csp
        };
        let connect_ok = csp.contains("ipc:") && csp.contains("http://ipc.localhost");
        assert!(
            connect_ok,
            "🔴 {key} 的 connect-src 必须同时包含 `ipc:` 与 `http://ipc.localhost`。\n\
             否则 WebView 会以 CSP 违规拦截 IPC 请求，症状同样是「本机能力不可用」，\n\
             但控制台会看到拒绝记录 —— 与 withGlobalTauri 缺失是两种不同的病，别混。\n\
             当前值：{csp}"
        );
    }
}

/// 🔴 双份真源守卫：`build.rs` 的 APP_COMMANDS 必须覆盖 `SUPPORTED_COMMANDS` 全部命令。
///
/// ## 为什么必须有这条测试
///
/// `build.rs` 是**独立编译单元**，无法 `use crate::commands::SUPPORTED_COMMANDS`，
/// 只能把命令名再抄一遍喂给 `AppManifest`。而一旦声明了 AppManifest，
/// `has_app_acl_manifest` 就为真，Tauri 会对**每一个**自定义命令做 ACL 校验：
///
/// ```ignore
/// if (plugin_command.is_some() || has_app_acl_manifest || !is_local) && invoke.acl.is_none()
/// ```
///
/// 漏抄一条的后果是那条命令**永久 ACL 拒绝**，而且症状极具误导性：命令明明注册了、
/// 能力探测 `list_commands` 也报告支持，点下去却失败。上一轮「浮动设置按钮点了没反应」
/// 就是这条链（当时是根本没声明 manifest，远程 origin 一律被拒）。
///
/// 所以这里把「两份清单必须一致」变成编译期即可发现的失败。
#[test]
fn app_manifest_covers_all_supported_commands() {
    // build.rs 里的 APP_COMMANDS 列表（纯文本解析：它不可被 use，只能读文件）。
    let build_rs = read_to_string("build.rs");
    let list_start = build_rs
        .find("const APP_COMMANDS: &[&str] = &[")
        .expect("build.rs 里找不到 APP_COMMANDS 常量：AppManifest 声明被删了？");
    let list_end = build_rs[list_start..]
        .find("];")
        .map(|i| list_start + i)
        .expect("build.rs 的 APP_COMMANDS 数组没有闭合的 `];`");
    let list_body = &build_rs[list_start..list_end];

    let declared: Vec<String> = list_body
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|s| s.to_string())
        .collect();
    assert!(
        !declared.is_empty(),
        "build.rs 的 APP_COMMANDS 解析为空，正则/格式已变更，请同步本测试"
    );

    // SUPPORTED_COMMANDS 的取值从这里读，避免在测试里再抄一遍。
    let commands_rs = read_to_string("src/commands.rs");
    let start = commands_rs
        .find("pub const SUPPORTED_COMMANDS")
        .expect("commands.rs 里找不到 SUPPORTED_COMMANDS");
    let end = commands_rs[start..]
        .find("];")
        .map(|i| start + i)
        .expect("SUPPORTED_COMMANDS 数组没有闭合的 `];`");
    let supported: Vec<String> = commands_rs[start..end]
        .split('"')
        .skip(1)
        .step_by(2)
        // 数组长度在类型签名里（`[&str; 16]`），不含引号，故 split 出来的都是命令名
        .map(|s| s.to_string())
        .collect();

    for cmd in &supported {
        assert!(
            declared.contains(cmd),
            "🔴 命令 `{cmd}` 在 SUPPORTED_COMMANDS 里，但 build.rs 的 APP_COMMANDS 没有声明它。\n\
             声明了 AppManifest 之后，Tauri 对每个自定义命令都做 ACL 校验，\n\
             未声明的命令会被永久拒绝（`Command {cmd} not allowed by ACL`），\n\
             且能力探测仍会报告「支持」，症状是「点了没反应」。\n\
             修复：把 `{cmd}` 加入 crates/hd-host/build.rs 的 APP_COMMANDS，\n\
             并同步在 capabilities/main.json 里加上 allow-{} 权限。",
            cmd.replace('_', "-")
        );
    }

    // 反向检查：APP_COMMANDS 里也不该有幽灵命令（写错的拼写会静默失效）。
    for cmd in &declared {
        assert!(
            supported.contains(cmd),
            "🔴 build.rs 声明了 `{cmd}`，但它不在 SUPPORTED_COMMANDS 里（拼写错误或已删除）。\n\
             这本身不致故障，但会让权限文件生成一份永不使用的条目，掩盖真实漏项。"
        );
    }
}

/// 🔴 远程页面只能拿到「返回设置」这一个命令（最小权限）。
///
/// 远程内容是服务端下发、可被热更替换的，一旦给它配对/解绑/改地址的能力，
/// 一个被篡改的远程包就能把客户端指向攻击者的服务器。这条测试把该边界钉死。
#[test]
fn remote_capability_is_minimal() {
    let raw = read_to_string("capabilities/main-remote.json");
    let cap: serde_json::Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("capabilities/main-remote.json 不是合法 JSON：{e}"));

    let perms: Vec<String> = cap
        .get("permissions")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    assert_eq!(
        perms,
        vec!["allow-open-baseline".to_string()],
        "🔴 远程 capability 只能有 allow-open-baseline 一项权限，当前为 {perms:?}。\n\
         服务端 Web UI 内的浮标只需要「返回本地设置页」；给它更多权限等于把\n\
         配对/解绑/改服务端地址这些副作用动作暴露给可被热更替换的远程代码。"
    );

    // local 必须显式为 false：这是「只对远程页面生效」的开关。
    assert_eq!(
        cap.get("local").and_then(|v| v.as_bool()),
        Some(false),
        "🔴 capabilities/main-remote.json 必须 `local: false`，否则这份「最小权限」\n\
         会同时作用于本地基线页，把配对/解绑等全部功能一并锁死。"
    );

    // remote.urls 必须存在：没有它，远程 origin 根本匹配不到这个 capability。
    assert!(
        cap.get("remote")
            .and_then(|v| v.get("urls"))
            .and_then(|v| v.as_array())
            .is_some(),
        "🔴 capabilities/main-remote.json 缺少 remote.urls：远程页面将匹配不到任何\n\
         capability，浮标又会退化成「点了没反应」。"
    );
}

/// 🔴 真·守卫：`remote.urls` 的**通配符语义**必须能匹配真实部署地址。
///
/// ## 为什么上一条测试不够（这是一次真实回归）
///
/// 上一版这里写的是 `"http://*"` / `"https://*"`。上一条测试只验证「字段存在且
/// 非空」，于是它**通过**了 —— 而线上浮标依然点了没反应、并且点完就消失。
///
/// 根因在 URL Pattern 标准的端口语义（`urlpattern::constructor_parser`）：
/// 模式里 hostname 存在但**未写 port** 时，port 被补成**空字符串**，而空模式
/// 只匹配空端口。服务端 Web UI 的实际地址是 `http://127.0.0.1:5611`（端口非空），
/// 于是 `http://*` 对它**永不命中** →
/// ACL 判定 remote origin 无权限 → `invoke('open_baseline')` 被拒 →
/// `openHostSettings()` 返回 `ok:false` → 浮标按设计自我隐藏。
///
/// 实测（urlpattern 0.6.0）：`http://*` 对 6 种真实部署地址命中 **0/6**；
/// 改成 `http://*:*` / `https://*:*` 后命中 6/6。
///
/// ## 为什么用「实际匹配」而不是「字符串比对」
///
/// 该缺陷的本质是**语义**而非字面量：`http://*` 看起来天经地义，JSON 也完全合法。
/// 只有把「模式 × 真实地址」喂进同一个 URL Pattern 实现跑一遍，才能真正拦住它。
/// 所以本测试直接依赖 `urlpattern`（tauri 自身 ACL 所用的同一 crate 与同一版本语义），
/// 而不是自己写正则近似 —— 近似必然与真实实现漂移。
#[test]
fn remote_capability_urls_actually_match_real_server_addresses() {
    let raw = read_to_string("capabilities/main-remote.json");
    let cap: serde_json::Value =
        serde_json::from_str(&raw).expect("main-remote.json 必须是合法 JSON");
    let urls: Vec<String> = cap
        .get("remote")
        .and_then(|v| v.get("urls"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    assert!(!urls.is_empty(), "remote.urls 不能为空");

    // 真实部署形态（用户实际会遇到的全部地址形状）：
    // - 本机默认端口（最常用）
    // - 局域网 IP + 5611（跨机部署）
    // - 公网域名 https（隐式 443，端口会被 URL 规范化掉）
    // - 公网 https + 显式端口（反代）
    // - 带 hash 路由 / 带 path 的页面（浮标在 /login 与主界面都可能出现）
    let real_addresses = [
        "http://127.0.0.1:5611/",
        "http://192.168.1.5:5611/",
        "https://harness.example.com/",
        "https://harness.example.com:8443/",
        "http://localhost:5611/#/chat",
        "http://127.0.0.1:5611/login",
    ];

    let patterns: Vec<urlpattern::UrlPattern<regex::Regex>> = urls
        .iter()
        .map(|u| {
            let init = urlpattern::UrlPatternInit {
                base_url: u.parse().ok(),
                ..Default::default()
            };
            urlpattern::UrlPattern::<regex::Regex>::parse(
                init,
                urlpattern::UrlPatternOptions {
                    regex_syntax: urlpattern::RegexSyntax::default(),
                    ignore_case: false,
                },
            )
            .unwrap_or_else(|e| panic!("remote.urls 里的模式 `{u}` 无法解析：{e}"))
        })
        .collect();

    for addr in real_addresses {
        let parsed = url::Url::parse(addr).expect("测试地址必须合法");
        let hit = patterns.iter().any(|p| {
            p.test(urlpattern::UrlPatternMatchInput::Url(parsed.clone()))
                .unwrap_or(false)
        });
        assert!(
            hit,
            "🔴 没有任何一条 remote.urls 能匹配真实地址 `{addr}`。\n\
             当前模式：{urls:?}\n\
             \n\
             这是「浮动设置按钮点了没反应且点完就消失」的直接原因：\n\
             远程页面匹配不到 capability → ACL 拒绝 open_baseline →\n\
             浮标按设计自我隐藏（绝不留死钮）。\n\
             \n\
             最常见的错误写法是 `http://*` —— URL Pattern 标准里「未写 port」等于\n\
             「port 必须是空」，因此它永远匹配不上带非默认端口的地址。\n\
             正确写法：`http://*:*` 与 `https://*:*`（显式通配端口）。"
        );
    }
}

/// 内置基线产物：**存在则校验不滞后，不存在则跳过**。
///
/// ## 为什么必须是「条件断言」而不是硬断言
///
/// `web/dist-baseline/` 与 `crates/hd-host/ui/*` 都是 .gitignore 排除的**构建产物**
/// （见根 .gitignore 第 2、3 节），干净 clone 后只有占位 `ui/index.html`。
/// 若在这里硬断言 `ui/main.js` 存在，CI 上的 `cargo test -p hd-host` 会直接失败 ——
/// 守卫测试反倒成了阻塞项。所以：**产物在就验它是否最新，不在就认作干净 clone。**
#[test]
fn baseline_artifact_is_not_stale_when_present() {
    let ui_dir = crate_root().join("ui");
    assert!(
        ui_dir.join("index.html").exists(),
        "{} 缺少 index.html：这是入库的占位入口，Tauri 的 generate_context!() 在编译期\n\
         就要读取 frontendDist，缺失会直接编译失败。",
        ui_dir.display()
    );

    let main_js_path = ui_dir.join("main.js");
    if !main_js_path.exists() {
        // 干净 clone：还没跑过 build + sync，属正常状态，无需校验。
        eprintln!(
            "[config_guard] ui/main.js 不存在（干净 clone 未构建），跳过产物滞后校验。\n\
             要跑本地形态校验：cd web; npm run build; powershell -File scripts/sync-web.ps1"
        );
        return;
    }

    let main_js = read_to_string("ui/main.js");
    assert!(
        main_js.contains("__TAURI_INTERNALS__"),
        "🔴 crates/hd-host/ui/main.js 中找不到 `__TAURI_INTERNALS__`，说明前端产物已滞后。\n\
         修复前端的桥接层后必须重新打包并同步：\n\
         \x20  cd web; npm run build\n\
         \x20  powershell -File scripts/sync-web.ps1\n\
         否则壳内运行的仍是旧包，改动看起来「完全没生效」。"
    );
}

/// 🔴 「返回设置界面」必须只有一个导航实现（2026-12 空白页事故的纪律守卫）。
///
/// ## 事故回顾（为什么需要一条源码级断言）
///
/// 同一件事（导航回基线页）曾有三份**各自维护**的实现：
/// 1. IPC `open_baseline`；
/// 2. 托盘菜单 `on_menu_event`；
/// 3. `sign_out` 的「自动回基线页」。
///
/// 三份都只做 `Url::parse(snapshot)` + `navigate`，都**没有**校验快照语义。
/// 于是当快照被写成 `about:blank` 时，三条路一起把窗口导到空白页 ——
/// 修一处不够，必须三处都改。这类「同一判据多份拷贝」的伤，光靠单元测试
/// 覆盖不到（测试只覆盖被抽出来的纯函数），必须在源码层面禁止新的拷贝出现。
///
/// ## 断言方式
///
/// `gui.rs` 去掉注释后，`w.navigate(` 只允许出现在 `navigate_to_baseline`
/// 这一个函数里。新增导航点必须走它，否则本测试失败。
///
/// ⚠️ 必须先剥注释再断言：本项目踩过「源码断言被自身说明性注释判红」的坑
/// （见 2026-12 设置页三条需求落地的记录）。
#[test]
fn baseline_navigation_has_single_implementation() {
    let src = read_to_string("src/gui.rs");
    let stripped = strip_rust_comments(&src);

    // 定位唯一允许的实现函数体起点。
    let occurrences: Vec<usize> = stripped
        .match_indices("w.navigate(")
        .map(|(idx, _)| idx)
        .collect();

    assert!(
        !occurrences.is_empty(),
        "🔴 gui.rs 里找不到任何 w.navigate( 调用。若导航已迁走，请同步更新本守卫。"
    );

    // navigate_to_baseline 的函数体区间（见 fn_body_range 的文档）
    let (fn_start, fn_end) = fn_body_range(&stripped, "fn navigate_to_baseline(")
        .expect("gui.rs 里找不到 navigate_to_baseline：统一导航实现被删了？");
    let body_end = fn_end;

    // 「导航到主界面」是**另一件事**（目标是远程页，不是基线页），允许存在，
    // 但必须发生在 navigate_to_web_ui 的区间内 —— 故这里只查「基线导航是否重复」：
    // 若某个 w.navigate( 落在 navigate_to_baseline 之外，再看它是否属于
    // navigate_to_web_ui；只有两者都不属时才判红。
    let (web_ui_start, web_ui_end) = fn_body_range(&stripped, "fn navigate_to_web_ui(")
        .expect("gui.rs 里找不到 navigate_to_web_ui：导航到主界面的实现被删了？");

    for idx in occurrences {
        let in_baseline = idx > fn_start && idx < body_end;
        let in_web_ui = idx > web_ui_start && idx < web_ui_end;
        assert!(
            in_baseline || in_web_ui,
            "🔴 gui.rs 在 navigate_to_baseline / navigate_to_web_ui 之外出现了裸 \
             `w.navigate(` 调用（偏移 {idx}）。\n\
             这违反「返回设置界面只有一份实现」的纪律，真实后果是 2026-12 的\n\
             「点设置按钮/托盘都跳到空白页」—— 三份拷贝同时中毒（IPC、托盘、\n\
             sign_out、set_server_base_url），且单元测试覆盖不到拷贝点。\n\
             请改为调用 navigate_to_baseline。"
        );
    }
}

/// 🔴 导航链路**禁止**调用阻塞式 WebView getter（2026-12 卡死事故的纪律守卫）。
///
/// ## 事故回顾
///
/// 上一轮修「空白页」时，我在 `navigate_to_baseline` 里加了
/// `let before = w.url();` / `let after = w.url();` 用于日志。结果用户反馈：
/// **对话进行中点设置按钮，整个程序卡死**。
///
/// 根因（证据链已逐层核实）：
/// 1. `WebviewWindow::url()` → `Webview::url()` → `webview_getter!(WebviewMessage::Url)`
///    （`tauri/src/webview/mod.rs` / `tauri-runtime-wry/src/lib.rs`）；
/// 2. 该宏是 `send_user_message(...)?; rx.recv()` —— **阻塞等待回包**；
/// 3. `open_baseline` 当时是**同步** command，跑在主线程；主线程既在阻塞等回包，
///    又是唯一能跑 WebView2 COM 消息泵、处理该消息并回包的线程；
/// 4. 对话进行中 WebView 正忙（渲染 SSE 流式输出），回包更慢 → 自锁死。
///
/// ## 断言方式
///
/// 剥注释后，`navigate_to_baseline` 的函数体内**不得**出现 `.url()` /
/// `WebviewMessage::Url` 这类阻塞式 getter。
/// 需要「当前页面 URL」时应改由 `on_page_load` 事件回调提供（参数直接传入，零阻塞）。
///
/// `set_focus` / `navigate` / `eval` 都是**发布式**调用（不等回包），不在禁止之列。
#[test]
fn baseline_navigation_must_not_call_blocking_webview_getters() {
    let src = read_to_string("src/gui.rs");
    let stripped = strip_rust_comments(&src);

    let (fn_start, fn_end) = fn_body_range(&stripped, "fn navigate_to_baseline(")
        .expect("gui.rs 里找不到 navigate_to_baseline：统一导航实现被删了？");
    let body = &stripped[fn_start..fn_end];

    // 阻塞式 getter 的两种写法都要拦（写法可能因绑定名不同而变化）。
    let forbidden = [".url()", "WebviewMessage::Url"];
    for pat in forbidden {
        assert!(
            !body.contains(pat),
            "🔴 navigate_to_baseline 里出现了阻塞式 WebView getter `{pat}`。\n\
             \n\
             为什么这是致命的：`WebviewWindow::url()` 不是读缓存，而是通过\n\
             `getter!` 宏 send 消息后 `rx.recv()` **阻塞等待回包**\n\
             （tauri-runtime-wry 的 getter! / webview_getter! 宏）。\n\
             \n\
             本函数由同步 command 在主线程调用，而主线程正是唯一能跑 WebView2\n\
             消息泵、处理该消息并回包的人 —— 主线程自己等自己。\n\
             对话进行中 WebView 忙于渲染时，就表现为「点设置按钮整个程序卡死」。\n\
             \n\
             正确做法：需要当前页面 URL 时，改用 `Builder::on_page_load` 事件\n\
             回调（url 由调用方作为参数直接传入，零阻塞）；或只依赖已落定的\n\
             快照 / 配置。日志不要为了「更详细」而引入阻塞调用。"
        );
    }
}

/// 🔴 全局纪律：`gui.rs` 生产代码**任何位置**都不得调用阻塞式 WebView getter。
///
/// ## 为什么把范围从「单个函数」扩大到「整个文件」
///
/// 上一条测试只守 `navigate_to_baseline`。但这类伤的本质是「**谁在什么线程上调用**」，
/// 而 `gui.rs` 里多数 command 仍是**同步**的（跑在主线程）。只要有人在其中任何一处
/// 为了打日志而取一次 `w.url()` / `w.inner_size()` / `w.is_maximized()`，
/// 就可能在 WebView 繁忙时复现同一个卡死。
///
/// 与其逐个函数加守卫（必然漏），不如对整个文件的**生产代码**一刀切禁止。
/// 真要读这些值，正确姿势是：从 `on_page_load` 等事件回调拿（参数已传入），
/// 或把 command 改成 `async` 后再读。
///
/// ⚠️ 注释里出现 `w.url()` 是允许的（本模块文档大量引用它作为反面教材）——
/// 故必须先 `strip_rust_comments` 再断言。
#[test]
fn gui_production_code_avoids_blocking_webview_getters() {
    let src = read_to_string("src/gui.rs");
    let stripped = strip_rust_comments(&src);

    // 阻塞式 getter 的完整清单（都走 getter! 宏：send + rx.recv()）。
    // 只列**窗口/WebView 句柄**上的方法；不列 AppHandle 的纯内存访问器。
    let blocking = [
        ".url()",
        ".inner_size()",
        ".outer_size()",
        ".inner_position()",
        ".outer_position()",
        ".is_maximized()",
        ".is_minimized()",
        ".is_focused()",
        ".is_visible()",
        ".is_resizable()",
        ".is_decorated()",
        ".is_always_on_top()",
        ".scale_factor()",
        ".title()",
        ".theme()",
        ".cookies()",
        "WebviewMessage::Url",
    ];

    let mut hits: Vec<String> = Vec::new();
    // 逐行扫描而非全文字符串查找：`payload.url()` 是 `PageLoadPayload` 的
    // **纯内存字段访问器**（值早已在事件参数里），与阻塞式 `w.url()` 无关。
    // 全局字符串查找分不清二者，会误报 —— 本仓库首次运行就误报了 on_page_load 那行。
    for (lineno, line) in stripped.lines().enumerate() {
        for pat in blocking {
            let Some(pos) = line.find(pat) else { continue };
            // 白名单：接收者是 `payload`（事件参数）时不拦 —— 它是值访问器。
            // 其它接收者（w / webview / window 等句柄）一律拦。
            if line[..pos].ends_with("payload") {
                continue;
            }
            hits.push(format!("`{pat}` @ gui.rs:{}", lineno + 1));
        }
    }

    assert!(
        hits.is_empty(),
        "🔴 gui.rs 的生产代码里出现了阻塞式 WebView getter：\n  {}\n\
         \n\
         这些方法都通过 `getter!` 宏 `send + rx.recv()` **阻塞等待来事件循环回包**。\n\
         而 gui.rs 里多数 `#[tauri::command]` 是同步的（跑在主线程），主线程同时\n\
         又是唯一能跑 WebView2 消息泵、回包的人 —— 主线程自己等自己。\n\
         真实后果（2026-12 已发生两次）：对话进行中点设置按钮 → 整个程序卡死。\n\
         \n\
         正确做法：\n\
         1. 需要「当前页面 URL」→ 用 `Builder::on_page_load` 回调（参数直接传入）；\n\
         2. 需要窗口尺寸/状态 → 把 command 改成 `async`，或由前端通过 IPC 传入；\n\
         3. 纯日志需求 → 宁可不打这一行，也不要引入阻塞调用。",
        hits.join("\n  ")
    );
}

/// 🔴 托盘图标必须显式设置（2026-12「托盘里图标显示为空白」的纪律守卫）。
///
/// ## 事故回顾
///
/// `TrayIconBuilder` 只 `build()` 了，**从未调用 `.icon(...)`**。Tauri 2 的托盘
/// 构造器**不会**继承应用图标，它把图标当纯可选属性透传给 `tray-icon`：
///
/// ```ignore
/// // tray-icon/src/platform_impl/windows/mod.rs
/// let hicon = attrs.icon.as_ref().map(|i| i.inner.as_raw_handle());
/// register_tray_icon(hwnd, internal_id, guid, &hicon, &attrs.tooltip, true);
/// //                       ↑ None 时 NIF_ICON 不置位 → 注册一个没有图标句柄的条目
/// ```
///
/// 结果是：工具提示和菜单**全部正常**（用户左右键都点得通），唯独托盘格子里
/// 是一片空白，而且**不产生任何 `Err`/日志** —— 纯静默失效，只能靠静态守卫拦。
///
/// ## 断言方式
///
/// 剥注释后：
/// 1. `gui.rs` 必须存在 `.icon(` 调用（喂图标）；
/// 2. 托盘构造链上必须经由 `tray_icon_image(`（保证有兜底，不是裸取一次
///    `default_window_icon()` 就算了 —— 那一路在资源段缺失时返回 `None`）；
/// 3. `Cargo.toml` 的 tauri 依赖必须启用 `image-png`（否则 `Image::from_bytes`
///    根本不存在，兜底代码编不过 —— 有人「顺手精简 feature」时会在这里被拦）。
#[test]
fn tray_icon_is_explicitly_set_with_fallback() {
    let src = read_to_string("src/gui.rs");
    let stripped = strip_rust_comments(&src);

    assert!(
        stripped.contains(".icon("),
        "🔴 gui.rs 里找不到任何 `.icon(` 调用。\n\
         托盘图标**必须显式喂**：Tauri 2 的 TrayIconBuilder 不会继承应用图标\n\
         （tray-icon 的 `attrs.icon` 为 None 时 `NIF_ICON` 不置位）。\n\
         真实后果：托盘里注册一个没有图标句柄的空条目 —— 菜单和提示都正常，\n\
         只有格子是空白，且不报任何错（2026-12 用户反馈）。\n\
         正确做法：`.icon(tray_icon_image(app.handle()))` 那一套两级取图。"
    );

    assert!(
        stripped.contains("tray_icon_image("),
        "🔴 gui.rs 里找不到 `tray_icon_image(`。\n\
         直接 `app.default_window_icon()` 单取一次是不够的：它在图标资源段缺失/\n\
         加载失败时返回 None（且只打日志），于是又退回「托盘空白」。\n\
         必须经由 tray_icon_image 走「应用图标 → 内嵌 PNG」两级兜底。"
    );

    // 托盘必须在**同一个构造链**上同时具备 menu 与 icon。
    // 这里查的是「托盘菜单仍存在」——防止有人为了修图标把 menu 弄丢
    // （历史上就出现过「只 build 了图标、从未 menu()」的另一半缺陷）。
    let (setup_start, setup_end) = fn_body_range(&stripped, "fn run()")
        .expect("gui.rs 里找不到 run()：GUI 入口被改名了？");
    let run_body = &stripped[setup_start..setup_end];
    assert!(
        run_body.contains("TrayIconBuilder"),
        "🔴 run() 里找不到 TrayIconBuilder：托盘创建被移走了？请同步更新本守卫。"
    );

    // feature 门禁：兜底 PNG 解码依赖 `image-png`。
    let cargo = read_to_string("Cargo.toml");
    assert!(
        cargo.contains("\"image-png\""),
        "🔴 Cargo.toml 的 tauri 依赖没有启用 `image-png`。\n\
         兜底路径 `Image::from_bytes` 只在启用 image-png（或 image-ico）时才存在，\n\
         摘掉它会让 gui 构建直接编译失败 —— 或者更糟：有人把兜底代码删掉来「修编译错误」，\n\
         于是托盘又回到空白。"
    );
}

/// 提取 `fn <name>(` 所在函数体的字节区间 `[start, end)`。
///
/// 从函数名处起，找到**缩进为 0 的 `}`**（顶层闭括号）作为结束 ——
/// 用缩进判据而非「第一个 \n}\n」：函数体内可能含嵌套块（match/if），
/// 简单截断会漏判后半段，而守卫测试要守的正是「后半段有没有违规调用」。
fn fn_body_range(src: &str, signature: &str) -> Option<(usize, usize)> {
    let start = src.find(signature)?;
    let end = src[start..]
        .lines()
        .scan(start, |offset, line| {
            let line_start = *offset;
            *offset += line.len() + 1;
            Some((line_start, line))
        })
        .skip(1)
        .find(|(_, line)| *line == "}")
        .map(|(line_start, _)| line_start)
        .unwrap_or(src.len());
    Some((start, end))
}

/// 剥掉 Rust 源码里的行注释与块注释，返回等长占位（保留偏移）。
///
/// 保留长度是刻意的：断言里用的是**字节偏移区间**，若剥注释时改变长度，
/// 偏移关系就失真（同文件内的判断会全部错位）。
fn strip_rust_comments(src: &str) -> String {
    let bytes: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_line = false;
    let mut in_block = false;
    // 是否处于字符串字面量内（不处理 raw string：本仓库尚未在 gui.rs 使用，
    // 若引入需同步扩展；注释里出现的 `w.navigate(` 已在下方被剥离）。
    let mut in_str = false;

    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();

        if in_line {
            if c == '\n' {
                in_line = false;
                out.push('\n');
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }

        if in_block {
            if c == '*' && next == Some('/') {
                in_block = false;
                out.push_str("  ");
                i += 2;
                continue;
            }
            out.push(if c == '\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }

        if in_str {
            out.push(c);
            if c == '\\' {
                // 转义：把下一个字符原样带出，避免 `\"` 提前结束字符串。
                if let Some(n) = next {
                    out.push(n);
                    i += 2;
                    continue;
                }
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }

        if c == '/' && next == Some('/') {
            in_line = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if c == '/' && next == Some('*') {
            in_block = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if c == '"' {
            in_str = true;
        }

        out.push(c);
        i += 1;
    }

    out
}
