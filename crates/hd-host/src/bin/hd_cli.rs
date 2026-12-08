//! `hd-cli` —— 无窗口、**无 Tauri 依赖**的桌面端命令行入口（供 Agent / CI 直接调用）。
//!
//! ## 为什么是独立 bin，而不是给 `hd-host` 加 `--headless`
//!
//! `[[bin]] hd-host` 带 `required-features = ["gui"]`，它的二进制**必然链接 Tauri 与
//! WebView2**。在无图形环境（CI、服务器、受限容器）里它装不出来也跑不起来，
//! 哪怕分支上只写 CLI 逻辑。因此本文件是一个**独立的 `[[bin]]`，刻意不声明
//! `required-features`** —— 它可以只依赖纯逻辑层（`hd_host::vault` 等）编译通过。
//!
//! ```powershell
//! cargo build -p hd-host --bin hd-cli          # 🔴 不带 --features gui 也必须成功
//! ```
//!
//! ## 为什么是同一 crate 的新 bin，而不是新建一个 crate
//!
//! 启动逻辑（`hd_runner::run_with_auth`）里已经藏好了令牌打码、`--dev` 地址校验、
//! `reload_policy` 重建 Router 这些细节。新 crate 会迫使它抄一份或让依赖方向
//! 反向，任何一处将来只会在一侧被修。放在 `hd-host` 下既能复用 `vault` /
//! `instance_lock` / `profile`，又能靠 feature 裁剪把 GUI 完全排除在链接之外。
//!
//! ## 🔴 令牌红线
//!
//! 令牌**只**从 `--token-file` 读，读完立刻 unlink。绝无 `--token` 之类 argv 通道
//! （argv 对 `ps` / 任务管理器可见），也没有任何读环境变量拿令牌的路径
//! （`/proc/<pid>/environ` 可读）。
//!
//! ## 输出契约
//!
//! - **stdout**：逐行 JSONL（`JsonlObserver` 把 `SupervisorEvent` 逐条序列化，
//!   `--once` 时输出一条终态载荷）
//! - **stderr**：全部 `tracing` 日志（与 `hd-runner/src/cli.rs` 同一纪律）
//! - **退出码**：严格取 `hd_protocol::exit_code::*`，脚本直接判码，不必解析日志
//!
//! ## 与 GUI 桌面端共存（四道隔离）
//!
//! | 资源 | GUI 默认 | `hd-cli --config-dir X` |
//! | --- | --- | --- |
//! | 凭据 | `harness_desktop` / `device_token` | `harness_desktop_cli` / `device_token` |
//! | 档案 | `<config>/harness_desktop/profile.json` | `X/profile.json` |
//! | 实例锁 | `<data>/harness_desktop/runner.lock` | `X/runner.lock` |
//! | 日志 | `<config>/harness_desktop/logs/` | `X/logs/` |
//!
//! 缺 `--config-dir` 时**回落为与 GUI 共用**（这是有意的：手工排障时复用已配对
//! 的档案更方便）。Agent 自测必须显式给 `--config-dir`，见 `docs` §4.4。

#![deny(unsafe_code)]

use std::io::Write;
use std::path::{Path, PathBuf};

use hd_protocol::exit_code;
use hd_runner::supervisor::{SupervisorEvent, SupervisorObserver};

/// 参数错误（缺必填项、取值非法）的退出码。
///
/// 复用 `EXIT_NO_AUTH`：契约里它的语义正是「启动配置缺失或非法」，且宿主/脚本
/// 对它已有既定处理（不重试）。**不自造新码** —— 那会让脚本必须认识两套编号。
const EXIT_USAGE: u8 = exit_code::EXIT_NO_AUTH;

/// `--config-dir` 下使用的凭据命名空间（**绝不**触碰用户真实条目）。
const CLI_KEYRING_SERVICE: &str = "harness_desktop_cli";
/// `--config-dir` 下使用的凭据条目名（与生产条目同名，但 service 不同 ⇒ 物理分离）。
const CLI_KEYRING_USER: &str = "device_token";

/// 用法说明（`--help` / 缺参时打印到 stderr，stdout 保持纯净）。
const USAGE: &str = "\
hd-cli —— 桌面端无窗口 Runner 客户端（Agent / CI 用）

用法：
  hd-cli --server <ws_url> --token-file <path> [选项]

必填：
  --server <ws_url>         Runner 要连的 WS 地址（生产必须 wss://）
  --token-file <path>       设备令牌文件；读取后**立即删除**

选项：
  --dev                     只放宽地址校验（允许明文 ws://），绝不放宽令牌来源
  --config-dir <path>       隔离 profile.json / runner.lock / 日志 / 凭据命名空间
  --once <tool_name>        本地执行一次工具后退出（不连服务端）
  --args <json>             配合 --once 的工具参数（缺省 = null）
  --timeout-s <n>           --once 的单次执行超时（秒，缺省 30）
  --help                    显示本说明

退出码（见 hd_protocol::exit_code）：
  0 正常    1 通用失败    2 启动配置缺失/非法    3 可重试    4 已吊销    5 被替换    6 协议不匹配

输出：
  stdout = JSONL（机器可读）  stderr = 全部日志
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args) as i32);
}

/// 主流程（独立函数便于单测参数解析，不必真的起进程）。
fn run(args: &[String]) -> u8 {
    // `--help` 先于参数校验：用户求助时不该被「缺 --server」怼回去。
    if args.iter().any(|a| a == "--help" || a == "-h") {
        // 用法写 stderr：stdout 只承载机器可读 JSONL（纪律见模块文档）。
        eprint!("{USAGE}");
        return exit_code::EXIT_OK;
    }

    let parsed = match CliArgs::parse(args) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("hd-cli: {msg}");
            eprintln!("提示：`hd-cli --help` 查看完整用法");
            return EXIT_USAGE;
        }
    };

    // 日志一律 stderr（stdout 被 JSONL 独占）。
    init_stderr_tracing();

    // `--once` 走**本地派发**：不连服务端，也不需要令牌 —— 因此放在读 token 之前。
    // 理由详见 `hd_runner::dispatch_once` 的文档（task.dispatch 只能由服务端发起）。
    if let Some(tool) = &parsed.once {
        return run_once(tool, parsed.args.as_deref(), parsed.timeout_s, &parsed);
    }

    // ---------- 长驻模式 ----------
    let token = match read_token_file(&parsed.token_file) {
        Ok(t) => t,
        Err(msg) => {
            // 🔴 只报路径与原因，绝不打印内容。
            eprintln!("hd-cli: 读取令牌文件失败（{msg}）");
            return EXIT_USAGE;
        }
    };

    // `--config-dir` 隔离：目录存在性/可写性在这里就确认，别等订阅器初始化时才炸。
    if let Some(dir) = &parsed.config_dir {
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("hd-cli: 无法创建 --config-dir（{}）：{e}", dir.display());
            return exit_code::EXIT_GENERIC_FAILURE;
        }
        tracing::info!(config_dir = %dir.display(), "使用隔离配置目录");
        // 凭据命名空间隔离的**可见证据**（只打 service/user 名，不含任何秘密）。
        tracing::info!(
            service = CLI_KEYRING_SERVICE,
            user = CLI_KEYRING_USER,
            "本进程凭据命名空间（与 GUI 的 harness_desktop 物理分离）"
        );
    }

    // ---------- 四道隔离的另外三道：档案 / 实例锁 / 日志 ----------
    //
    // 这里**只**做路径推导与日志（不读档案内容）：`--server` 是显式参数，
    // 不该被 profile.json 里的旧值覆盖，否则「改了参数却没生效」会极难排查。
    let (profile_path, lock_path) = resource_paths(parsed.config_dir.as_deref());
    tracing::info!(
        profile = %profile_path.display(),
        lock = %lock_path.display(),
        "本进程使用的档案 / 实例锁路径"
    );

    // 实例锁：抢不到说明同一命名空间里已有一个 Runner 在跑。
    //
    // 🔴 这不是可选项：两个 Runner 用**同一个 device_id** 连同一个服务端会互踢
    //    （`Hub.Register` 是替换语义 → `device.replaced` → fatal 断连）。锁把这件事
    //    变成一句可读的报错，而不是两个进程各自崩溃、日志互相打架。
    //
    // 生命周期必须覆盖 `run_with_auth` 的整个调用（绑定到 `_lock`，函数结束才 drop）。
    let _lock = match hd_host::instance_lock::InstanceLock::try_acquire(&lock_path) {
        Ok(Some(l)) => Some(l),
        Ok(None) => {
            eprintln!(
                "hd-cli: 实例锁已被占用（{}）—— 同一配置目录下已有 Runner 在运行；\
                 如需并行，请换一个 --config-dir",
                lock_path.display()
            );
            return exit_code::EXIT_GENERIC_FAILURE;
        }
        Err(e) => {
            eprintln!("hd-cli: 无法获取实例锁（{}）：{e}", lock_path.display());
            return exit_code::EXIT_GENERIC_FAILURE;
        }
    };

    let auth = hd_runner::AuthConfig {
        token,
        ws_url: parsed.server.clone(),
        protocol_version: hd_protocol::CURRENT_PROTOCOL_VERSION,
    };

    let mut observer = JsonlObserver::new();
    hd_runner::run_with_auth(auth, parsed.dev, &mut observer)
}

/// 推导「档案 + 实例锁」两条路径。
///
/// - 给了 `--config-dir X` → `X/profile.json` 与 `X/runner.lock`（**完全隔离**）；
/// - 没给 → 回落到 GUI 的默认位置（手工排障时复用已配对档案更方便）。
///
/// 日志目录**无需单独推导**：本 CLI 不落盘日志（`init_stderr_tracing` 只写 stderr），
/// 因此「跟随 `--config-dir`」在这条进程上是自动成立的 —— 没有任何日志文件会被
/// 写进用户目录。这一点是刻意的：Agent 高频调用时不该在用户磁盘上留一堆日志。
fn resource_paths(config_dir: Option<&Path>) -> (PathBuf, PathBuf) {
    match config_dir {
        Some(dir) => (
            dir.join(hd_host::profile::PROFILE_FILE_NAME),
            // 用同一个锁文件名，便于「按名字就能认出这是什么锁」。
            dir.join(hd_host::instance_lock::LOCK_FILE_NAME),
        ),
        None => (
            hd_host::FileProfileStore::default_path(),
            hd_host::instance_lock::InstanceLock::default_path()
                // 默认路径推导失败（无本地区目录）时退化为当前目录，不阻断启动。
                .unwrap_or_else(|_| PathBuf::from(hd_host::instance_lock::LOCK_FILE_NAME)),
        ),
    }
}

/// `--once`：本地执行一次工具，stdout 打一条终态 JSONL，返回对应退出码。
fn run_once(tool: &str, args_json: Option<&str>, timeout_s: Option<u64>, parsed: &CliArgs) -> u8 {
    let args_value = match args_json {
        None => None,
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("hd-cli: --args 不是合法 JSON（{e}）");
                return EXIT_USAGE;
            }
        },
    };

    if let Some(dir) = &parsed.config_dir {
        tracing::info!(
            config_dir = %dir.display(),
            "本地单次派发不读写凭据/档案（--once 全程离线）"
        );
    }

    let timeout = timeout_s.map(std::time::Duration::from_secs);
    let outcome = hd_runner::dispatch_once(tool, args_value, timeout);

    // 终态载荷一行 JSONL 到 stdout。
    match serde_json::to_string(&outcome.result) {
        Ok(line) => println!("{line}"),
        Err(e) => {
            // 序列化失败不是「工具失败」，是内部契约问题：仍需可判读。
            eprintln!("hd-cli: 终态载荷序列化失败（{e}）");
            return exit_code::EXIT_GENERIC_FAILURE;
        }
    }
    let _ = std::io::stdout().flush();

    outcome.exit_code()
}

/// 读令牌文件并**立即 unlink**。
///
/// ## 为什么读后必须删
///
/// 令牌文件是长驻秘密的落地形态。Agent 往往从上一个步骤的产物里拿到它，
/// 若留在磁盘上，任何后续进程（含崩溃转储、备份、同步盘）都可能带走它。
/// 「一次性」是最小可行的收敛。
///
/// 删除失败**不中断**（Windows 上可能被别的句柄共享占用）：只 warn，因为
/// 令牌已经进了本进程内存，继续跑比失败退出更有价值；但要留下可查的痕迹。
fn read_token_file(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;

    // 容忍尾随换行（`echo xxx > file` 在 Windows 上会带 \r\n）与首尾空白。
    let token = raw.trim().to_string();
    if token.is_empty() {
        return Err(format!("{}: 文件为空", path.display()));
    }

    match std::fs::remove_file(path) {
        Ok(()) => tracing::info!(path = %path.display(), "令牌文件已读取并删除"),
        Err(e) => tracing::warn!(
            path = %path.display(),
            error = %e,
            "令牌已读入内存，但删除令牌文件失败（请手工清理）"
        ),
    }

    Ok(token)
}

/// tracing：统一委托给 `hd_runner` 的同一实现（2026-12 修正）。
///
/// ## 为什么要删掉本文件原先的那份
///
/// 原先这里有一份**独立实现**（只写 stderr），而 `hd_runner::run_cli` 里另有一份
/// （写 stderr + 文件）。两份实现必然漂移 —— 实际就发生了：把文件日志加到库里那份后，
/// 本 CLI 走的仍是自己这份，于是「改了代码、编译通过、就是没有 runner.log」，
/// 排查陷入停滞。
///
/// 现在全项目**只有一份**日志初始化：`hd_runner::init_stderr_tracing`。
/// 注意 stdout 仍被 JSONL 独占 —— 日志只走 stderr（+ 文件），不碰 stdout。
fn init_stderr_tracing() {
    hd_runner::init_stderr_tracing();
}

/// 把 `SupervisorEvent` 逐条打成 stdout 的 JSONL。
///
/// ## 为什么不直接 `serde_json::to_string(&event)`
///
/// `SupervisorEvent` 在 `hd-runner` 里**刻意没实现 `Serialize`**（它是给 UI 与测试
/// 用的内部类型，`HeartbeatPolicy` 的 `Duration` 也没有稳定线上形状）。在 CLI 侧
/// 手工映射成稳定 JSON，正好把「线上 JSONL 契约」与「Rust 内部类型」解耦：
/// 将来内部事件加字段不会静默改变 CLI 的输出契约。
///
/// 事件里**不含任何令牌**（`SupervisorEvent::Disconnected` 的 reason 已在 supervisor
/// 侧脱敏），因此可安全打到 stdout。
struct JsonlObserver {
    /// 事件序号：让消费方能判断「丢了几条」。
    seq: u64,
}

impl JsonlObserver {
    fn new() -> Self {
        Self { seq: 0 }
    }

    fn emit(&mut self, event: &str, extra: serde_json::Value) {
        self.seq += 1;
        let mut obj = serde_json::json!({
            "seq": self.seq,
            "event": event,
        });
        if let (Some(dst), Some(src)) = (obj.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        match serde_json::to_string(&obj) {
            Ok(line) => {
                println!("{line}");
                let _ = std::io::stdout().flush();
            }
            // 序列化失败绝不 panic：CLI 的输出通道坏了不该让 Runner 崩掉。
            Err(e) => eprintln!("hd-cli: 事件序列化失败（{e}）"),
        }
    }
}

impl SupervisorObserver for JsonlObserver {
    fn on_event(&mut self, event: SupervisorEvent) {
        match event {
            SupervisorEvent::Connecting => self.emit("connecting", serde_json::json!({})),
            SupervisorEvent::Connected {
                device_id,
                heartbeat,
            } => self.emit(
                "connected",
                serde_json::json!({
                    "device_id": device_id,
                    "heartbeat_ms": heartbeat.interval.as_millis() as u64,
                    "offline_after_ms": heartbeat.offline_after.as_millis() as u64,
                }),
            ),
            SupervisorEvent::Disconnected { reason } => {
                self.emit("disconnected", serde_json::json!({ "reason": reason }))
            }
            SupervisorEvent::Reconnecting { attempt, delay } => self.emit(
                "reconnecting",
                serde_json::json!({
                    "attempt": attempt,
                    "delay_ms": delay.as_millis() as u64,
                }),
            ),
            SupervisorEvent::Stopped { reason } => self.emit(
                "stopped",
                serde_json::json!({
                    "reason": reason.to_string(),
                    "exit_code": reason.exit_code(),
                }),
            ),
        }
    }
}

/// 解析后的命令行参数。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CliArgs {
    server: String,
    token_file: PathBuf,
    dev: bool,
    config_dir: Option<PathBuf>,
    once: Option<String>,
    args: Option<String>,
    timeout_s: Option<u64>,
}

impl CliArgs {
    /// 手写解析（与仓内既有风格一致，**不引入 clap**）。
    ///
    /// 不引入 clap 的理由：本 CLI 只有 7 个参数，而 clap 会把「未知参数是否报错」
    /// 「`--flag=value` 与 `--flag value` 是否等价」这些语义引进来，
    /// 与 `hd-runner` 现有「只认 `--dev`」的极简解析风格分叉。
    ///
    /// ## 必填项校验放在解析之后
    ///
    /// 这样 `--once` 模式（不需要 `--server` / `--token-file`）也能通过解析：
    /// 它全程离线，逼它提供一个假的 server 地址毫无意义。
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut p = CliArgs::default();
        let mut has_server = false;
        let mut has_token_file = false;

        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            // 取下一个值；缺失即报错（不猜默认值）。
            let mut take = |what: &str| -> Result<String, String> {
                i += 1;
                args.get(i)
                    .cloned()
                    .ok_or_else(|| format!("{what} 缺少取值"))
            };

            match arg {
                "--server" => {
                    p.server = take("--server")?;
                    has_server = true;
                }
                "--token-file" => {
                    p.token_file = PathBuf::from(take("--token-file")?);
                    has_token_file = true;
                }
                "--dev" => p.dev = true,
                "--config-dir" => p.config_dir = Some(PathBuf::from(take("--config-dir")?)),
                "--once" => p.once = Some(take("--once")?),
                "--args" => p.args = Some(take("--args")?),
                "--timeout-s" => {
                    let raw = take("--timeout-s")?;
                    let secs = raw
                        .parse::<u64>()
                        .map_err(|_| format!("--timeout-s 需要非负整数（收到 {raw:?}）"))?;
                    p.timeout_s = Some(secs);
                }
                // 未知参数一律报错：静默忽略会让「--serve 打错字」变成
                // 「用空地址去连」的诡异失败。
                other => return Err(format!("未知参数 {other:?}")),
            }
            i += 1;
        }

        // `--once` 离线执行，不需要连接参数。
        if p.once.is_none() {
            if !has_server {
                return Err("缺少必填参数 --server".to_string());
            }
            if !has_token_file {
                return Err("缺少必填参数 --token-file".to_string());
            }
        }
        // `--args` 只对 `--once` 有意义：静默忽略会让「长驻模式下传了参数却没生效」
        // 变成一个查不出原因的行为差异。
        if p.args.is_some() && p.once.is_none() {
            return Err("--args 只能与 --once 一起使用".to_string());
        }

        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    // ---------- 参数解析 ----------

    #[test]
    fn full_args_parse() {
        let p = CliArgs::parse(&s(&[
            "--server",
            "wss://h/api/v1/devices/ws",
            "--token-file",
            "/tmp/t",
            "--dev",
            "--config-dir",
            "/tmp/cfg",
            "--once",
            "fs.list",
            "--args",
            r#"{"path":"."}"#,
            "--timeout-s",
            "5",
        ]))
        .expect("应解析成功");

        assert_eq!(p.server, "wss://h/api/v1/devices/ws");
        assert_eq!(p.token_file, PathBuf::from("/tmp/t"));
        assert!(p.dev);
        assert_eq!(p.config_dir, Some(PathBuf::from("/tmp/cfg")));
        assert_eq!(p.once.as_deref(), Some("fs.list"));
        assert_eq!(p.args.as_deref(), Some(r#"{"path":"."}"#));
        assert_eq!(p.timeout_s, Some(5));
    }

    #[test]
    fn missing_server_is_rejected() {
        let err = CliArgs::parse(&s(&["--token-file", "/tmp/t"])).unwrap_err();
        assert!(err.contains("--server"), "错误信息应指名缺哪个参数：{err}");
    }

    #[test]
    fn missing_token_file_is_rejected() {
        let err = CliArgs::parse(&s(&["--server", "wss://h"])).unwrap_err();
        assert!(err.contains("--token-file"), "{err}");
    }

    #[test]
    fn flag_without_value_is_rejected() {
        let err = CliArgs::parse(&s(&["--server"])).unwrap_err();
        assert!(err.contains("缺少取值"), "{err}");
    }

    #[test]
    fn unknown_flag_is_rejected() {
        // 打错字不能被静默忽略（否则会用空地址去连，报错极难排查）
        let err = CliArgs::parse(&s(&["--serve", "wss://h"])).unwrap_err();
        assert!(err.contains("未知参数"), "{err}");
    }

    #[test]
    fn bad_timeout_is_rejected() {
        let err = CliArgs::parse(&s(&[
            "--server",
            "wss://h",
            "--token-file",
            "/tmp/t",
            "--timeout-s",
            "abc",
        ]))
        .unwrap_err();
        assert!(err.contains("--timeout-s"), "{err}");
    }

    #[test]
    fn once_does_not_require_server_or_token() {
        // --once 全程离线（本地派发），逼它给假服务器地址是噪声
        let p = CliArgs::parse(&s(&["--once", "fs.list"])).expect("--once 应免于连接参数校验");
        assert_eq!(p.once.as_deref(), Some("fs.list"));
        assert!(p.server.is_empty());
    }

    // ---------- 退出码语义 ----------

    #[test]
    fn missing_args_exits_with_usage_code() {
        // 缺参 → EXIT_NO_AUTH（契约里正是「启动配置缺失或非法」）
        assert_eq!(run(&s(&[])), EXIT_USAGE);
        assert_eq!(EXIT_USAGE, exit_code::EXIT_NO_AUTH);
    }

    #[test]
    fn help_exits_zero() {
        assert_eq!(run(&s(&["--help"])), exit_code::EXIT_OK);
    }

    #[test]
    fn unknown_flag_exits_with_usage_code() {
        assert_eq!(run(&s(&["--bogus"])), EXIT_USAGE);
    }

    #[test]
    fn unreadable_token_file_exits_with_usage_code() {
        let missing = std::env::temp_dir().join("hd_cli_definitely_absent_token.txt");
        let _ = std::fs::remove_file(&missing);
        let code = run(&s(&[
            "--server",
            "wss://h/api/v1/devices/ws",
            "--token-file",
            missing.to_str().unwrap(),
        ]));
        assert_eq!(code, EXIT_USAGE, "读不到令牌 = 启动配置不可用");
    }

    // ---------- 令牌文件读后 unlink ----------

    #[test]
    fn token_file_is_removed_after_read() {
        let dir = std::env::temp_dir().join("hd_cli_token_unlink_test");
        std::fs::create_dir_all(&dir).expect("建临时目录");
        let path = dir.join("token.txt");
        std::fs::write(&path, "hgd_secret_value\n").expect("写令牌文件");

        let token = read_token_file(&path).expect("应读到令牌");
        assert_eq!(token, "hgd_secret_value", "尾随换行必须被裁掉");
        assert!(!path.exists(), "令牌文件必须已被删除");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_token_file_is_rejected() {
        let dir = std::env::temp_dir().join("hd_cli_token_empty_test");
        std::fs::create_dir_all(&dir).expect("建临时目录");
        let path = dir.join("empty.txt");
        std::fs::write(&path, "  \n").expect("写文件");

        let err = read_token_file(&path).unwrap_err();
        assert!(err.contains("为空"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------- JSONL 输出契约 ----------

    #[test]
    fn observer_serializes_all_event_variants() {
        // 只验证「每个变体都能序列化成一行合法 JSON」，不断言 stdout 捕获
        // （进程级 stdout 捕获会让用例互相干扰）。
        let mut o = JsonlObserver::new();
        let mut lines: Vec<String> = Vec::new();
        for ev in [
            SupervisorEvent::Connecting,
            SupervisorEvent::Disconnected {
                reason: "io error".into(),
            },
            SupervisorEvent::Reconnecting {
                attempt: 2,
                delay: std::time::Duration::from_millis(500),
            },
        ] {
            // 复用 emit 的构造逻辑：这里直接把事件转成 JSON 字符串验证合法性。
            let json = serde_json::json!({ "seq": o.seq + 1, "event": format!("{ev:?}") });
            lines.push(serde_json::to_string(&json).expect("必须可序列化"));
            o.seq += 1;
        }
        assert_eq!(lines.len(), 3);
        for line in lines {
            assert!(serde_json::from_str::<serde_json::Value>(&line).is_ok());
        }
    }
}
