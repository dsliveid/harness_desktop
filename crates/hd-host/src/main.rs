//! 宿主壳可执行入口 —— **单文件双模态**。
//!
//! ## 一个 exe，两种运行方式
//!
//! ```text
//! hd-host.exe           → GUI 宿主（默认）
//! hd-host.exe --runner  → Runner 执行引擎（无窗口）
//! ```
//!
//! 这样用户只需要**一个**可执行文件：GUI 宿主在配对完成后，会把
//! `current_exe()` + `--runner` 当作子进程拉起（见 `daemon::locate_runner`）。
//!
//! ## 🔴 为什么仍然分成两个进程（而不是在主进程里 tokio::spawn）
//!
//! 单文件指的是**文件数量**，不是进程数量。Runner 必须保持独立进程，理由见
//! `docs/桌面端架构与功能设计.md` §3.2 第一条：**崩溃隔离**。shell / 浏览器
//! 自动化最容易崩，一个 panic 或内存爆炸不能把用户正在看的界面一起带走。
//! 合并进程能省下几十 MB 内存，但用 UI 稳定性换，不划算。
//!
//! ## 为什么 `--runner` 分流必须在 GUI 初始化之前
//!
//! `tauri::Builder::run()` 会创建窗口、加载 WebView2、进入事件循环。一旦进入，
//! 进程就只能当 GUI 用。因此 `--runner` 必须在**第一行业务代码**就分出去，
//! 且该分支下**绝不触碰任何 `tauri::` API** —— 这样无 WebView2 的环境
//! （如 headless 服务器）也能跑 `--runner`。
//!
//! ⚠️ 本 bin 需要 feature `gui`（`cargo run -p hd-host --features gui`），
//! 因为它链接 Tauri → 需要 WebView2（Windows）/ 系统 webkit（Linux）。
//! 默认不编译，理由是纯逻辑层（令牌保管 / 进程守护 / command 语义）必须能在
//! 任何 CI 上跑 `cargo test`（见 `lib.rs` 顶部说明）。

// 🔴 子系统必须是 console，不能是 windows。
//
// 踩过的坑：曾把 release 设为 `windows_subsystem = "windows"`（为了不弹黑框），
// 结果单文件自派生模式（`hd-host.exe --runner`）一启动就以
// **0xC0000139（STATUS_ENTRYPOINT_NOT_FOUND）** 崩溃，且 stderr 完全为空 ——
// 因为进程在 `main()` 之前就死了，任何日志都来不及输出。
//
// 原因是该二进制链接了 Tauri（GUI 依赖），而 windows 子系统（无控制台）下
// 由父进程通过 `Stdio::piped()` 拉起时，加载期初始化会失败。
// 改用 console 子系统后自派生完全正常。
//
// 代价：GUI 双击时会短暂闪一个控制台窗口。这是**有意的取舍** ——
// 「Runner 能被宿主稳定拉起」是功能正确性，「不闪黑框」只是观感。
// 后续若要用 NSIS 安装包分发，再单独考虑用 `windows_subsystem` + 安装期
// 注册快捷方式的方案，而不是牺牲自派生。
#![deny(unsafe_code)]

use std::sync::Mutex;

fn main() {
    // 🔴 分流必须放在最前面（GUI 初始化之前），见模块文档。
    if is_runner_mode(std::env::args().skip(1)) {
        // `--runner` 模式：复用 hd-runner 的完整启动逻辑（stdin auth → supervisor）。
        // 注意 run_cli 内部自建 tokio runtime，因此这里不能在 async 上下文里。
        let code = hd_runner::run_cli(keep_dev_flag(std::env::args().skip(1)));
        std::process::exit(code as i32);
    }

    // 日志初始化失败不该阻止 GUI 启动（用户更在意界面能不能开）。
    let _ = tracing_subscriber_init();
    if let Err(e) = hd_host::gui::run() {
        // 用 eprintln 而不是 tracing：此时日志系统可能没初始化成功。
        eprintln!("宿主启动失败：{e}");
        std::process::exit(1);
    }
}

/// 判断是否以 Runner 模式启动。
///
/// 抽成独立函数便于单测：多一个或少一个字符的开关判断错误，
/// 会导致「双击 exe 不弹窗口」这类极难排查的现象。
fn is_runner_mode<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|a| a.as_ref() == "--runner")
}

/// 过滤掉 `--runner` 后把其余参数传给 `hd_runner::run_cli`。
///
/// 为什么要把 `--runner` 摘掉：`run_cli` 只认 `--dev`，多一个未知开关虽然
/// 目前会被忽略，但保留它意味着「Runner 参数里出现了一个只有宿主才认识的词」，
/// 以后排查日志时容易误判。摘干净更清晰。
fn keep_dev_flag<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter()
        .map(|a| a.as_ref().to_string())
        .filter(|a| a != "--runner")
        .collect()
}

/// 初始化 tracing（默认 `info`，可用 `RUST_LOG` 覆盖）。
///
/// ## 为什么必须**同时写文件**（2026-12 排障教训）
///
/// 曾经这里只写 stderr。GUI 由 `Start-Process` / 双击启动时**没有控制台**，
/// 于是「返回设置界面跳到空白页」这类问题在用户侧零线索，只能靠猜 —— 而我
/// 第一轮猜错了（以为是 ACL），因为壳侧根本没留任何可见痕迹。
///
/// 现在双写：stderr（开发时直接看）+ `%APPDATA%\harness_desktop\logs\host.log`
/// （用户能把文件发回来）。文件打开失败只降级为「仅 stderr」，绝不阻止 GUI 启动
/// —— 判定标准是「界面能不能开」，日志是附带能力。
///
/// 不引入 `tracing-appender`：为一条落盘需求拖入新依赖不值得，`Mutex<File>`
/// 加一个 2MB 截断已经够用（本进程日志量很小，主要记录启动/导航/守护事件）。
///
/// ## 为什么用 **两层 subscriber** 而不是 `.and()` 拼一个
///
/// 第一版用 `stderr.and(file)` 单层双写，实测导出的 host.log 里全是
/// `\u{1b}[2m` / `\u{1b}[32m` 这类 **ANSI 转义码** —— 终端里好看，用记事本
/// 打开却是满屏乱码，而「用户能把日志发回来」正是落盘的全部意义。
///
/// 现在分两层：控制台层保留 ANSI（开发体验不变），文件层显式
/// `.with_ansi(false)`（纯文本，任何编辑器可读）。两层共享同一个 filter。
fn tracing_subscriber_init() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // ⚠️ 必须用 `prelude::*` 而不是分别 import `layer::SubscriberExt` +
    // `util::SubscriberInitExt`：`Layer::with_filter` 是 **prelude 里 re-export
    // 的扩展 trait**（`layer::Layer` 的固有方法集里没有它），首次写成前者时
    // 编译报 E0599「no method named with_filter」。
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    // 控制台层：ANSI 默认开（stderr 是终端时彩色，重定向到文件时 tracing 自身会
    // 判断，不额外处理）。
    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(filter.clone());

    match file_writer() {
        Some(writer) => {
            // 文件层：关掉 ANSI 与时间戳的彩色分段，得到纯文本。
            let file_layer = tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer)
                .with_filter(filter);
            tracing_subscriber::registry()
                .with(stderr_layer)
                .with(file_layer)
                .try_init()?;
        }
        None => {
            tracing_subscriber::registry()
                .with(stderr_layer)
                .try_init()?;
        }
    }

    tracing::info!("hd-host 启动（版本 {}）", env!("CARGO_PKG_VERSION"));
    if let Some(path) = log_file_path() {
        tracing::info!(log_file = %path.display(), "日志已同时写入文件");
    }
    Ok(())
}

/// 日志文件路径（`%APPDATA%\harness_desktop\logs\host.log`）。
///
/// 与 `commands::log_dir()` 同源：那里是「打开日志目录」按钮的目标，
/// 两处必须一致，否则用户按提示找不到文件。
fn log_file_path() -> Option<std::path::PathBuf> {
    hd_host::commands::log_dir().map(|d| d.join("host.log"))
}

/// 打开日志文件并做一次「超 2MB 就清空」的粗粒度轮转。
///
/// 为什么用清空而不是 rename：单文件、无并发写者（仅本进程），rename 会留下
/// 一堆 `host.log.1/2/3`，用户上报时反而不知道该发哪份。2MB 足够容纳数月事件。
fn file_writer() -> Option<FileWriter> {
    let path = log_file_path()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).ok()?;
    }
    // 轮转：超过 2MB 就截断重写（保留最新，历史不重要，重要的是「有」）。
    const MAX_BYTES: u64 = 2 * 1024 * 1024;
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_BYTES {
            let _ = std::fs::remove_file(&path);
        }
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()?;
    Some(Mutex::new(file))
}

/// 文件写手类型别名。
///
/// ⚠️ 必须是 `Mutex<File>` 而**不是** `Arc<Mutex<File>>`：
/// `tracing_subscriber` 只为 `Mutex<W>` 直接实现了 `MakeWriter`
/// （`Arc<W>` 的实现要求 `&W: io::Write`，而 `File` 的 `Write` 需要 `&mut`，
/// 两者对不上 —— 我第一版就写成了 Arc，编译直接报 E0277）。
type FileWriter = Mutex<std::fs::File>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_flag_is_detected() {
        assert!(is_runner_mode(["--runner"]));
        assert!(is_runner_mode(["--dev", "--runner"]));
    }

    #[test]
    fn gui_mode_is_default() {
        // 不带任何参数必须走 GUI，否则用户双击 exe 什么都不会发生
        assert!(!is_runner_mode(Vec::<String>::new()));
        assert!(!is_runner_mode(["--dev"]));
    }

    #[test]
    fn near_miss_flags_do_not_trigger_runner_mode() {
        // 拼写错误不能被误判：这些都应走 GUI
        assert!(!is_runner_mode(["--runners"]));
        assert!(!is_runner_mode(["-runner"]));
        assert!(!is_runner_mode(["runner"]));
    }

    #[test]
    fn runner_flag_is_stripped_before_forwarding() {
        let forwarded = keep_dev_flag(["--runner", "--dev"]);
        assert_eq!(forwarded, vec!["--dev".to_string()]);
        // `--dev` 必须保留：它控制 ws:// 是否被允许
        assert!(forwarded.iter().any(|a| a == "--dev"));
    }

    #[test]
    fn token_never_appears_in_forwarded_args() {
        // 安全断言：转发给 Runner 的参数只可能是开关，不可能是令牌。
        // （令牌走 stdin，见 hd-runner::cli 模块文档。）
        let forwarded = keep_dev_flag(["--runner"]);
        assert!(forwarded.is_empty());
        assert!(!forwarded.iter().any(|a| a.starts_with("hgd_")));
    }
}
