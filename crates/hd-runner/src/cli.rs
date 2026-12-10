//! `hd-runner` 的运行入口（库函数形态）。
//!
//! ## 为什么要从 `main.rs` 抽到这里
//!
//! 单文件交付（`docs/桌面端架构与功能设计.md` §3.2）要求宿主 `hd-host.exe` 能
//! **自己派生自己**跑 Runner：`hd-host.exe --runner`。这条路径需要复用完全相同的
//! 启动逻辑（stdin auth → supervisor 主循环 → EOF 自杀），而不是抄一份。
//! 抄一份就会立刻分叉：令牌打码、`--dev` 校验、`reload_policy` 重建 Router
//! 这些细节迟早只在一处被修复。
//!
//! 因此本模块提供 [`run_cli`]，由两处调用：
//! 1. `src/main.rs`（独立 `hd-runner` 二进制，供无 GUI 的服务器 / headless 场景）
//! 2. `hd-host` 的 `--runner` 分支（单文件模式下的自派生）
//!
//! ## 启动协议（三句话）
//!
//! ```text
//! 父进程（宿主外壳）
//!   │  ① stdin 第一行：{"op":"auth","token":"hgd_...","ws_url":"wss://..."}
//!   ├─────────────────────────────────────────────▶ Runner
//!   │  ② 之后任意时刻：{"op":"reload_policy",...} / {"op":"shutdown"}
//!   │  ③ 关闭 stdin（EOF）
//!   ▼
//! Runner 自行退出（EOF 自杀）
//! ```
//!
//! ## 🔴 为什么 token 只从 stdin 读
//!
//! `argv` 对同机任何进程可见（`ps`、任务管理器、「进程命令行」列），环境变量在
//! `/proc/<pid>/environ` 里可读，两者还会被崩溃上报与日志顺带带走。stdin 是
//! **一次性单向管道**：父进程写完即关，Runner 读完就只留在自己的内存里。
//! 因此本模块**刻意没有**任何从 args/env 读取 token 的路径 ——
//! 参数解析只认 `--dev` 这一个不带敏感值的开关。
//!
//! ## EOF 自杀的意义（防孤儿进程）
//!
//! 宿主外壳崩溃/被强杀时不会有机会通知子进程。若 Runner 不把「stdin 关闭」
//! 当成死亡信号，它就会变成一个连不上服务端、也没有人管理的僵尸进程，
//! 长期占着设备槽位（服务端以为该设备在线，一直往上派发任务）。读 stdin 得到
//! `Ok(None)` 即视为宿主已亡，立刻退出。

use std::io::BufReader;

use hd_protocol::payload::{HelloPayload, TaskDispatchPayload};

use crate::capabilities;
use crate::idempot::IdempotStore;
use crate::ipc::{redact_token, AuthConfig, IpcCommand, IpcReader};
use crate::reconnect::ReconnectPolicy;
use crate::router::{CollectingSink, Router, STATUS_SUCCESS};
use crate::supervisor::{NoopObserver, Supervisor, SupervisorObserver, WsConnector};

/// 未收到合法 `auth` 首行时的退出码。
///
/// 契约的权威定义在 `hd_protocol::exit_code::EXIT_NO_AUTH`；此处保留同名再导出，
/// 是为了让 `hd_runner::EXIT_NO_AUTH` 这个既有公开路径不失效（下游已有引用）。
///
/// 单独约定一个非 0 值（而不是泛泛的 1）：宿主外壳据此能区分
/// 「启动协议没谈成（§17.2 E_NO_AUTH，可能是父进程写错了）」与
/// 「连上后被服务端拒绝（那是业务错误，由 `StopReason::exit_code` 编码）」。
pub const EXIT_NO_AUTH: u8 = hd_protocol::exit_code::EXIT_NO_AUTH;

/// 宿主下发的运行期信号（由 stdin 读线程转发给主循环）。
enum ControlSignal {
    /// 热更新策略：重建 Router（`Guarded` 持有 `Arc<Policy>` 快照，只能重建）。
    ReloadPolicy {
        roots: Vec<String>,
        exec_allowlist: Vec<String>,
        /// 递归检索工具的默认起点（可选，阶段 C 2026-12）。
        ///
        /// `None` 表示「宿主没发这个字段」→ 重建时不设 base（旧行为）；
        /// `Some("")` 视为显式清空。之所以不把二者混成一个语义：宿主若想
        /// 主动清掉 base，必须能表达出来（`Some("")`），否则就永远只能设不能清。
        workspace_base: Option<String>,
    },
    /// 请求优雅退出。
    Shutdown,
}

/// 以 Runner 模式运行，返回进程退出码。
///
/// `args` 是**不含程序名**的后续参数（例：`["--dev"]`）。
/// 与 `fn main()` 的差别只有两处：接受参数注入（便于 `hd-host --runner` 复用），
/// 以及返回 `u8` 而非 `ExitCode`（`ExitCode` 不适合作为库 API 暴露）。
///
/// 🔴 本函数**只能从主线程的同步上下文调用**（它内部自建 tokio runtime）。
/// 不要在已有 runtime 里调它 —— 那会 panic。
pub fn run_cli<I, S>(args: I) -> u8
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();

    init_stderr_tracing();

    // `--dev` 只放宽**地址校验**，不放宽令牌来源：它在编译期/启动期都不携带任何秘密。
    let dev_mode = args.iter().any(|a| a == "--dev");

    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(code) => return code,
    };

    rt.block_on(async move {
        let mut reader = IpcReader::new(BufReader::new(std::io::stdin()));

        // ① 首行必须是 auth。缺失/格式错 → EXIT_NO_AUTH（§17.2 E_NO_AUTH）。
        //
        // ⚠️ 这里**没有**超时：`read_auth` 是阻塞读，宿主不写就会一直等；若宿主已死
        // 或未接管道，读到的是 EOF → 立即返回 MissingAuth。历史上本行注释写「缺失/超时」
        // 但实现中并无 timeout 包装，已更正以免误导排障方向。
        let auth = match reader.read_auth() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("hd-runner: 未收到合法 auth 首行（{e}），退出");
                return EXIT_NO_AUTH;
            }
        };

        run_async_body(
            auth,
            dev_mode,
            ControlSource::Stdin(reader),
            &mut NoopObserver,
        )
        .await
    })
}

/// 控制信号来源。
///
/// `run_cli` 走 [`ControlSource::Stdin`]，与历史实现**逐字节等价**（首行 auth 之后
/// 的任意控制行都经同一个读线程转发）。[`run_with_auth`] 由外部调用方提供授权配置，
/// 进程 stdin 可能被别的用途占用（甚至是终端），因此显式声明「无控制源」：
/// 通道的发送端由本函数持有，`recv()` 永久挂起，主循环只等 supervisor 自己终止。
enum ControlSource {
    /// 从进程 stdin 逐行读控制命令（`run_cli` / `hd-host --runner` 的既有路径）。
    Stdin(IpcReader<BufReader<std::io::Stdin>>),
    /// 无控制源（库调用方自己决定何时结束）。
    None,
}

/// 以 Runner 模式运行（授权配置由调用方提供），返回进程退出码。
///
/// 与 [`run_cli`] 的唯一差别是**授权配置从哪来**：`run_cli` 从 stdin 首行读，
/// 本函数由调用方直接传入。其余全部行为（地址闸门、Router 组装、能力申报、
/// 幂等、重连、退出码映射）**共用同一份实现** —— 这正是把启动逻辑收在
/// `hd-runner` 里、而不是每个 CLI 抄一份的理由。
///
/// ## 🔴 只能从主线程的同步上下文调用
///
/// 内部自建 tokio runtime。在已有 runtime 的 async 任务里调用会 panic。
///
/// ## 没有 stdin 控制源
///
/// 这是**刻意**的：库调用方的 stdin 可能被终端或父进程另作他用，抢来读会让
/// 调用方拿不到自己的输入。需要优雅退出时由调用方 drop 自己的逻辑或由
/// supervisor 按服务端指令（`device.revoked` 等）终止。
pub fn run_with_auth(auth: AuthConfig, dev: bool, observer: &mut impl SupervisorObserver) -> u8 {
    init_stderr_tracing();

    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(code) => return code,
    };
    rt.block_on(run_async_body(auth, dev, ControlSource::None, observer))
}

/// 日志写 stderr + 文件（2026-12 补强）。
///
/// ## 为什么必须落盘
///
/// 原先只写 stderr。这在 **GUI 模式**下是个陷阱：宿主 `hd-host` 的
/// `daemon.rs::pump_lines` 把 Runner 的 stderr **只送进内存 ring（UI 日志面板）**，
/// **不写文件**。于是 Runner 的任何日志（包括断连原因）在 `host.log` 里**完全查不到**。
///
/// 2026-12 实测代价：服务端记录「设备每约 60 秒断连一次」，而端侧日志文件
/// 在那段时间**零写入**，只能靠反推，多轮排查都卡在这里。
///
/// ## 为什么不引入 tracing-appender
///
/// 只有「追加到唯一文件」这一种需求，标准库 `OpenOptions` 足够；多引一个 crate
/// 会扩大依赖面与编译时间，对单文件分发也不友好。自实现一个极简 `MakeWriter` 即可。
///
/// ## 公开 + 唯一入口（2026-12 修正）
///
/// `hd-cli` 曾有一份**独立实现**，于是「改了库里的、CLI 那份没改」造成漂移。
/// 现在公开本函数，所有入口（`run_cli` / `hd-cli` / `run_with_auth`）都调它。
///
/// ## 失败**可见**（关键）
///
/// 原先是 `let _ = ...try_init()`，把失败完全吞掉 —— 2026-12 实测时
/// 代码在位、编译通过、运行无报错，就是没有文件，排查陷入停滞。
/// 现在失败必 `eprintln`（tracing 此刻不可用，只能走 stderr 原语）。
pub fn init_stderr_tracing() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    use tracing_subscriber::Layer as _;

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

    // stderr 层：宿主的 UI 日志面板依赖它，**必须保留**。
    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(filter.clone());

    // 文件层：可选。失败就是没有，不影响启动。
    let log_path = runner_log_path();
    let file_layer = log_path.clone().map(|p| {
        tracing_subscriber::fmt::layer()
            .with_writer(RunnerLogWriter {
                path: std::sync::Arc::new(p),
            })
            .with_ansi(false) // 文件里不留颜色控制符，便于 grep
            .with_filter(filter)
    });

    if let Err(e) = tracing_subscriber::registry()
        .with(stderr_layer)
        .with(file_layer)
        .try_init()
    {
        // 🚨 绝不能静默：try_init 失败意味着**全局 subscriber 已被别人初始化**，
        // 本次的日志配置（尤其文件层）整份不生效。
        eprintln!(
            "hd-runner: tracing 初始化失败（{e}）—— 日志将沿用既有订阅者，\
             本次文件日志可能不生效"
        );
        return;
    }

    // 初始化成功后主动写一条：确保日志文件**必然被创建**，同时验证路径正确。
    //
    // 为什么必须打这一条：若进程此后一条日志都没有，文件就不会存在，
    // 「文件不存在」于是有两种含义（没配好 / 没日志），排障时无法区分。
    match &log_path {
        Some(p) => tracing::info!(log_file = %p.display(), "hd-runner 日志已就绪（stderr + 文件）"),
        None => tracing::info!("hd-runner 日志已就绪（仅 stderr：无法定位日志目录）"),
    }
}

/// Runner 日志文件路径。
///
/// ## 优先级（多重兜底，2026-12 修正）
///
/// 1. **`HARNESS_LOG_DIR`** —— 宿主显式传入。**这是主路径**：宿主拉起 Runner 时
///    用了 `env_clear()`（防旧令牌混入），连 `APPDATA` 都清掉了，子进程无法自己
///    推导出日志目录。宿主本来就知道路径（`host.log` 就在那儿），直接传最可靠。
/// 2. `APPDATA\harness_desktop\logs` —— 直接跑 `hd-cli` 时（继承完整环境）。
/// 3. `LOCALAPPDATA` / `USERPROFILE` / `HOME` —— 兜底。Windows 上 `USERPROFILE`
///    几乎总存在，即使 APPDATA 被清也能定位。
/// 4. 全失败 → `None` + `eprintln`（降级为仅 stderr，不阻断启动）。
///
/// ## 为什么不能只靠 APPDATA
///
/// 2026-12 实测：`hd-host` 派生的 Runner 从不生成 `runner.log`，而直接跑
/// `hd-cli.exe` 能生成 —— 差异就在 `env_clear()` 清掉了 `APPDATA`。
fn runner_log_path() -> Option<std::path::PathBuf> {
    // ① 宿主显式指定（主路径）。它已是完整目录，直接用它。
    if let Some(dir) = std::env::var_os("HARNESS_LOG_DIR") {
        let dir = std::path::PathBuf::from(dir);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            eprintln!(
                "hd-runner: 创建日志目录失败（{}）：{e}，降级为仅 stderr",
                dir.display()
            );
            return None;
        }
        return Some(dir.join("runner.log"));
    }

    // ②③ 自己推导：逐个候选根尝试，取第一个可用的。
    //     顺序按「最贴合本产品约定」排：APPDATA 与宿主同根，其余为兜底。
    let candidates: [(&str, Option<std::ffi::OsString>); 3] = [
        ("APPDATA", std::env::var_os("APPDATA")),
        ("LOCALAPPDATA", std::env::var_os("LOCALAPPDATA")),
        (
            "USERPROFILE",
            std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")),
        ),
    ];

    for (name, value) in candidates {
        let Some(base) = value else { continue };
        if base.is_empty() {
            continue;
        }
        let dir = std::path::PathBuf::from(base)
            .join("harness_desktop")
            .join("logs");
        match std::fs::create_dir_all(&dir) {
            Ok(()) => return Some(dir.join("runner.log")),
            Err(e) => {
                // 这个候选不可用就试下一个；只在最终全失败时才有噪音。
                eprintln!(
                    "hd-runner: 日志目录候选 {name} 不可用（{}）：{e}",
                    dir.display()
                );
            }
        }
    }

    eprintln!(
        "hd-runner: 无法定位日志目录（HARNESS_LOG_DIR/APPDATA/LOCALAPPDATA/USERPROFILE 均不可用），降级为仅 stderr"
    );
    None
}

/// 极简文件 `MakeWriter`：每次写事件都以追加模式打开文件写一行。
///
/// 为什么每次 open 而不是长持 `File`：
/// - 避免跨线程共享 `File` 的锁与生命周期问题；
/// - 日志频率低（心跳成功是 debug 级、断连才 warn），open 开销可忽略；
/// - 进程被强杀时不会丢已写入的缓冲。
///
/// 写失败时**静默丢弃**：日志写不进磁盘不该影响 Runner 的转发与重连逻辑。
#[derive(Clone)]
struct RunnerLogWriter {
    path: std::sync::Arc<std::path::PathBuf>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RunnerLogWriter {
    type Writer = RunnerLogFile;
    fn make_writer(&'a self) -> Self::Writer {
        RunnerLogFile {
            path: std::sync::Arc::clone(&self.path),
        }
    }
}

/// 单次日志事件的写句柄（懒打开：真的写了才 open）。
struct RunnerLogFile {
    path: std::sync::Arc<std::path::PathBuf>,
}

impl std::io::Write for RunnerLogFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path.as_path())
        {
            Ok(mut f) => {
                // 写失败也只上报「写了多少」而不报错：日志是尽力而为。
                let _ = std::io::Write::write_all(&mut f, buf);
                Ok(buf.len())
            }
            // 故意返回成功：见上，日志失败不得冒泡成业务错误。
            Err(_) => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 建 tokio runtime；失败时**已经把错误打到 stderr**，返回应使用的退出码。
fn build_runtime() -> Result<tokio::runtime::Runtime, u8> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| {
            eprintln!("hd-runner: 创建 tokio runtime 失败（{e}），退出");
            hd_protocol::exit_code::EXIT_GENERIC_FAILURE
        })
}

/// 真正的异步主体（原 `#[tokio::main] fn main` 的内容）。
///
/// `auth` 由调用方提供（`run_cli` 从 stdin 解析，`run_with_auth` 直接传入），
/// 因此本函数里**不再**有任何 stdin 授权读取代码。
async fn run_async_body(
    auth: AuthConfig,
    dev_mode: bool,
    control: ControlSource,
    observer: &mut impl SupervisorObserver,
) -> u8 {
    // 打码记录：AuthConfig 的 Debug 已手写打码，这里再显式过一次 redact_token，
    // 让「日志里不出现明文令牌」这件事在本文件里也是肉眼可查的。
    tracing::info!(
        ws_url = %auth.ws_url,
        token = %redact_token(&auth.token),
        protocol_version = auth.protocol_version,
        dev_mode,
        "已取得启动配置"
    );

    // ② 地址安全闸门：生产强制 wss，只有 --dev 才允许明文 ws。
    //    为什么必须卡这一条：明文 ws 会让设备令牌在局域网上裸奔（`?token=` 在
    //    查询串里），一条 ARP 欺骗就能拿到长期凭证。
    if let Err(msg) = check_ws_url(&auth.ws_url, dev_mode) {
        eprintln!("hd-runner: {msg}");
        return EXIT_NO_AUTH;
    }

    // ③ 控制指令读线程。stdin 是阻塞 IO，用独立 OS 线程读（而不是 spawn_blocking
    //    占 runtime 的 blocking 池：那池子默认 512 个许可，被一个永不返回的
    //    stdin 读长期占用虽不致命，但语义上「一直阻塞」就该用专属线程）。
    let (sig_tx, mut sig_rx) = tokio::sync::mpsc::unbounded_channel::<ControlSignal>();

    // 🔴 主线程必须**自己留一个发送端**，否则 `run_with_auth`（`ControlSource::None`）会
    //    因「所有发送端已 drop → `recv()` 立刻返回 `None`」而把 `None` 误读成
    //    「宿主已亡 → 退出」，supervisor 刚起步就自杀。
    //
    // 对 `run_cli` 路径无行为变化：控制线程仍是靠 `send` 主动投递信号，
    // 多一个存活发送端只是让「通道关闭」这个分支永远不会先于显式信号发生。
    let _sig_tx_keep_alive = sig_tx.clone();

    match control {
        ControlSource::Stdin(mut reader) => {
            std::thread::Builder::new()
                .name("hd-runner-stdin".into())
                .spawn(move || loop {
                    match reader.next_command() {
                        Ok(Some(IpcCommand::Shutdown)) => {
                            let _ = sig_tx.send(ControlSignal::Shutdown);
                            return;
                        }
                        Ok(Some(IpcCommand::ReloadPolicy {
                            roots,
                            exec_allowlist,
                            workspace_base,
                        })) => {
                            if sig_tx
                                .send(ControlSignal::ReloadPolicy {
                                    roots,
                                    exec_allowlist,
                                    workspace_base,
                                })
                                .is_err()
                            {
                                return; // 主循环已退出
                            }
                        }
                        // auth 已在前面消费；Unknown 是宿主版本更新的正常情况
                        Ok(Some(IpcCommand::Auth(_))) | Ok(Some(IpcCommand::Unknown)) => {}
                        // EOF：宿主已亡 → 立刻通知主循环退出（防孤儿进程）
                        Ok(None) => {
                            tracing::info!("stdin 已 EOF（宿主退出），Runner 随之退出");
                            let _ = sig_tx.send(ControlSignal::Shutdown);
                            return;
                        }
                        // 可忽略的错误继续读；其余（脏协议）也继续 —— 一条坏行不该让
                        // 一个已经连上服务端的 Runner 自杀。
                        Err(e) => {
                            if !e.is_ignorable() {
                                tracing::warn!(error = %e, "忽略无法解析的控制行");
                            }
                        }
                    }
                })
                .ok();
        }
        ControlSource::None => {
            tracing::debug!("无 stdin 控制源：Runner 只按 supervisor 终止原因退出");
        }
    }

    // ④ 组装 Router 并注册内置工具。
    //
    // 工具集刻意保持最小：端侧只补「服务端物理上做不到」的能力（§6.1 原则），
    // 而非把服务端能做的事搬过来。当前注册 `fs.list` —— 它是工作区宿主
    // （C3–C6）的入口，也是 `device-e2e` 联调验证真实执行链的工具。
    //
    // 🔴 注册必须走 `Router::register`（内部包一层 `Guarded`），绝不直接插裸 executor：
    // 路径白名单、工具白名单、超时、结果脱敏都由 `Guarded` 统一兜住。
    //
    // 用模块级函数 [`build_tool_router`] 而不是本函数的闭包：`hd-cli --once` 的
    // 本地派发必须**注册完全相同的工具集**，闭包做不到跨模块复用，抄一份则工具
    // 上限/白名单会立刻漂移。
    // 初始白名单根：整机盘符（与服务端口径同源），后续由宿主经 `reload_policy` 精确下发。
    let initial_roots = initial_roots();
    // 🔴 已装工具也必须在启动时就注册进来：否则「安装后重启 Runner 工具就消失」。
    //    能力目录不可用时只告警，内置 `fs.list` 照常可用。
    let cap_dir = crate::installer::default_cap_dir();
    let (router, installed_count) =
        crate::installer::build_router_with_installed_tools(initial_roots, &cap_dir);
    tracing::info!(
        cap_dir = %cap_dir.display(),
        installed_tools = installed_count,
        "已装载本地已装工具"
    );
    let router = std::sync::Arc::new(router);

    // 🔴 能力申报必须与 Router 同源：hello 的 capabilities / capabilities_hash 全部由
    //    `capabilities::snapshot(&router)` 派生，禁止手写能力清单。
    //    此前这里根本没有 hello（`WsConnector::new` 不带首帧），服务端因此永远收不到
    //    能力清单，判断不了该设备是否具备 `fs.list`（目录列举）能力。
    //
    //    清单内容 = **协议能力**（`workspace.list`）+ **已装工具**（`plugin:tool:<name>`）。
    //    后者让服务端建立安装投影；解绑重配对换 device_id 后，服务端只能靠这份全量清单
    //    重建投影 —— 故这里永远是全量，绝不增量。
    let (caps, caps_hash) = capabilities::snapshot(&router);
    tracing::info!(
        capabilities = caps.len(),
        names = ?caps.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        capabilities_hash = %caps_hash,
        "申报设备能力（hello 首帧）"
    );
    let hello = HelloPayload {
        name: std::env::var("HD_DEVICE_NAME").unwrap_or_else(|_| default_device_name()),
        platform: platform_tag(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        capabilities_hash: caps_hash,
        protocol_version: auth.protocol_version,
        capabilities: caps,
    };

    let mut sup = Supervisor::new(
        WsConnector::new(auth.ws_url.clone(), auth.token.clone()).with_hello(hello),
        ReconnectPolicy::default(),
    )
    .with_router(std::sync::Arc::clone(&router));
    // 令牌用完即弃：`WsConnector` 内部需要它建连接，故这里无法清零；
    // 但 `auth` 这个局部变量后续不再被引用，作用域结束即释放。

    // ⑤ 主循环：supervisor 长驻。
    //
    // 🔴 **必须是循环，不能只 select! 一次**：宿主下发 `reload_policy` 是正常操作
    // （用户改设置就会发），若该分支执行完就返回，Runner 会当场退出——联调实测
    // 曾因此在「设备上线前就死掉」。只有 shutdown / stdin EOF / supervisor 自身
    // 终止这三种情况才允许离开循环。
    loop {
        tokio::select! {
            reason = sup.run(&mut *observer) => {
                // 🔴 必须按原因返回不同退出码：宿主靠它决定「重启 / 不重启 / 清令牌重配对」。
                // 若统一 return 0，令牌被服务端吊销时宿主无法与「用户主动退出」区分，
                // 轻则永不恢复，重则变成每秒一次的重启风暴。
                let code = reason.exit_code();
                tracing::warn!(reason = %reason, exit_code = code, "supervisor 终止，Runner 退出");
                return code;
            }
            sig = sig_rx.recv() => {
                match sig {
                    // stdin EOF（None）与显式 shutdown 等价：宿主已亡，本进程必须跟着走。
                    Some(ControlSignal::Shutdown) | None => {
                        tracing::info!("收到 shutdown 或 stdin EOF，优雅退出");
                        return 0;
                    }
                    Some(ControlSignal::ReloadPolicy { roots, exec_allowlist, workspace_base }) => {
                        // 真正生效，而不是记一条 warn 就完事：重建 Router 并替换进 supervisor。
                        // 重建而非原地改 Policy，是因为 `Guarded` 持有 `Arc<Policy>` 快照，
                        // 原地改需要内部可变性，反而更容易漏掉某条路径的重新校验。
                        let paths: Vec<std::path::PathBuf> =
                            roots.iter().map(std::path::PathBuf::from).collect();
                        // 可选 base（阶段 C 2026-12）：`None` = 宿主没发 → 不设（旧行为）；
                        // `Some("")` = 显式清空（置 None，不留 warn 噪音）；`Some(p)` = 设为 p
                        // （不可解析时由 `Policy` 内部丢弃并 warn）。
                        //
                        // 🔴 这条通路与服务端 `task.dispatch` 的 `workspace_root` **互不影响**：
                        // 本字段只在重建这一刻决定初始值，之后仍可被每次派发热更覆盖。
                        let base = workspace_base
                            .filter(|s| !s.is_empty())
                            .map(std::path::PathBuf::from);
                        tracing::info!(
                            roots = ?roots,
                            exec_allowlist = ?exec_allowlist,
                            workspace_base = ?base,
                            "reload_policy：重建 Router 并继续运行"
                        );
                        // 🔴 重建时同样要带上已装工具：否则用户改一次设置，已装工具就全部消失
                        //    （`tool_names()` 直接由这次构建决定，`hello` 的清单也随之缩水）。
                        let (rebuilt, installed_count) =
                            crate::installer::build_router_with_installed_tools_and_base(
                                paths, &cap_dir, base,
                            );
                        tracing::info!(
                            installed_tools = installed_count,
                            "reload_policy：已重建 Router 并重新装载已装工具"
                        );
                        sup = sup.with_router(std::sync::Arc::new(rebuilt));
                        // 不 return：继续下一轮，连接与心跳不受影响。
                    }
                }
            }
        }
    }
}

/// 组装工具表（**唯一**一处注册内置工具的地方）。
///
/// ## 为什么抽成公开函数而不是 `run_async_body` 里的闭包
///
/// `hd-cli --once <tool>` 要在**不连服务端**的前提下本地跑一次工具（见
/// [`dispatch_once`]）。它必须注册与长驻模式**完全相同**的工具集 —— 允许的
/// 工具名、单次 `fs.list` 的目录上限（500，对齐 `internal/api/fs_handler.go`
/// 的 fsMaxDirs）、路径白名单判定，任何一处抄成第二份都会立刻漂移，
/// 表现为「联调通过、CLI 说工具不存在」。
///
/// `roots` 是工作区白名单根（空 = 拒绝一切，见 [`hd_core::Policy`] 的 fail-closed）。
///
/// ## 与 [`build_tool_router_with_base`] 的关系
///
/// 本函数**签名保持不变**（大量既有调用点与测试依赖它）。它等价于
/// `build_tool_router_with_base(roots, None)`，即「不设默认扫描起点，回落到 roots 首根」。
#[must_use]
pub fn build_tool_router(roots: Vec<std::path::PathBuf>) -> Router {
    build_tool_router_with_base(roots, None)
}

/// 同上，但额外指定「递归检索工具的默认起点」（阶段 C，2026-12）。
///
/// ## 为什么要单独一个函数而不是给 [`build_tool_router`] 加参数
///
/// `build_tool_router` 有十几个既有调用点（能力申报、安装器、CLI 本地派发、单测），
/// 加参数等于全量改动且每处都要决定「传什么 base」，其中大部分答案确实是 `None`。
/// 新开一个入口把「带 base」变成**显式选择**：想用的人写得出，不想用的人零改动。
///
/// ## base 的边界（🔴 红线）
///
/// `base` 只交给 `Policy::with_workspace_base`，**绝不** push 进 `roots`：
/// 前者是「没传 path 时从哪开始扫」，后者是「允许访问哪里」。混为一处等于一次任务
/// 派发就把该目录提升为可读写根。
#[must_use]
pub fn build_tool_router_with_base(
    roots: Vec<std::path::PathBuf>,
    base: Option<std::path::PathBuf>,
) -> Router {
    let policy =
        std::sync::Arc::new(hd_core::Policy::new(roots, Vec::new()).with_workspace_base(base));
    let mut router = Router::new(
        std::sync::Arc::clone(&policy),
        std::sync::Arc::new(hd_core::NullAuditSink),
        std::sync::Arc::new(IdempotStore::with_defaults()),
    );
    // 🔴 只能走 `register`（内部包 `Guarded`）：白名单/超时/脱敏都由它兜住。
    //
    // 逐个注册、逐个写注释：顺序无关（Router 用 HashMap 存，`tool_names()` 已排序），
    // 但**必须**都是 `register` 而不是任何「批量注册」——后者一旦存在，新 executor
    // 就可能绕开 Guarded 直接入库（见 `Router::insert_guarded` 的私有性说明）。
    router.register(hd_core::ListDirsExecutor::new(
        std::sync::Arc::clone(&policy),
        None,
        500, // 对齐服务端 fs_handler.go 的 fsMaxDirs
    ));
    // 读取面（A2/A3）：read_file 是本 crate 唯一会把文件内容回传给模型的工具，
    // 五条安全措施全部收在 hd_core::executor::fs_util 的单一口径里。
    router.register(hd_core::ReadFileExecutor::new(
        std::sync::Arc::clone(&policy),
        hd_core::DEFAULT_READ_LIMIT, // 对齐服务端 defaultReadLimit = 1200
    ));
    router.register(hd_core::GlobExecutor::new(
        std::sync::Arc::clone(&policy),
        hd_core::DEFAULT_GLOB_LIMIT, // 对齐服务端 defaultGlobLimit = 200
    ));
    router.register(hd_core::GrepExecutor::new(
        std::sync::Arc::clone(&policy),
        hd_core::DEFAULT_GREP_HITS, // 对齐服务端 defaultGrepHits = 100
    ));
    router.register(hd_core::FileOutlineExecutor::new(std::sync::Arc::clone(
        &policy,
    )));
    // 写入面（P1）：写文件是**真实磁盘副作用**，风险高于读取面一个量级。
    // 五条措施（写入专用闸门 / 体积上限拒绝 / 原子写 / 快照基线 / CRLF 归一）
    // 全部收在 hd_core::executor::fs_util 写入面各节与 snapshot 模块里。
    //
    // 快照仓库的根目录**必须在工作区白名单之外**（否则 Agent 自己的 glob/grep
    // 会把快照当项目文件扫出来）。这里用宿主下发的 state 目录派生。
    let snapshot_root = crate::installer::default_cap_dir()
        .parent()
        .map(|p| p.join("snapshots").join("write"))
        .unwrap_or_else(|| std::path::PathBuf::from("snapshots").join("write"));
    let snapshots = std::sync::Arc::new(hd_core::SnapshotStore::new(snapshot_root));
    router.register(hd_core::WriteFileExecutor::new(
        std::sync::Arc::clone(&policy),
        Some(std::sync::Arc::clone(&snapshots)),
    ));
    // delete_file（2026-12 新增）：删除不可逆，必须落快照。
    // 与 write/edit 共用同一个 SnapshotStore 实例（同 root，无状态，可安全共享）。
    router.register(hd_core::DeleteFileExecutor::new(
        std::sync::Arc::clone(&policy),
        Some(std::sync::Arc::clone(&snapshots)),
    ));
    router.register(hd_core::EditFileExecutor::new(
        std::sync::Arc::clone(&policy),
        Some(std::sync::Arc::clone(&snapshots)),
    ));
    // 端侧快照恢复通路（2026-12 阶段 B）：`workspace.invoke` 的 `restore_snapshot`
    // 需要同一个仓库实例读回内容。🔴 必须与上面三个 executor 共用同一 `Arc`：
    // 若这里另建一个 `SnapshotStore`（哪怕 root 相同）也会让「写到哪、从哪读」分叉，
    // 表现为恢复永远 `读取快照内容失败`。
    router.set_snapshots(snapshots);

    // 浏览器面（2026-12）：把 browser_* 6 个工具的执行面从服务端下沉到端侧。
    //
    // 业务动因：服务端跑浏览器工具时网络请求从**服务器网卡**发出，用户在局域网里
    // 访问 `http://127.0.0.1:5611` 或内网 OA 时服务端跨网段根本连不上，必然超时。
    // 下沉后网络出口与截图落盘都在用户机器上。
    //
    // ⚠️ 六个 executor 只在这里注册一次（`build_tool_router` / `hd-cli --once`
    // 与本函数共用同一注册入口，禁止另起注册表）；对外申报另需在
    // `capabilities::EXPOSED_TOOLS` 显式加一行，二者由单测防漂移。
    //
    // ⚠️ `BrowserScreenshotExecutor` 额外需要 `Arc<Policy>` 与**资产数据根**：
    // 截图默认落资产中台（`path` 逃生口才写工作区，且必须过与 `write_file` 同一份写入闸门）。
    let browser_config = hd_browser::BrowserConfig::from_env();
    // 资产中台的根：与上面快照仓库**同一套派生逻辑**（`default_cap_dir().parent()`），
    // 最终落在 `<data>/sessions/<sid>/artifacts`。
    // 🔴 必须在工作区白名单之外：否则 Agent 自己的 glob/grep 会把历次截图
    // 当项目文件扫出来 —— 那正是本次要修的设计缺陷（见 hd-browser/src/artifacts.rs）。
    let browser_data_dir = crate::installer::default_cap_dir()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    router.register(hd_browser::BrowserProbeExecutor::new(
        browser_config.clone(),
    ));
    router.register(hd_browser::BrowserTextExecutor::new(browser_config.clone()));
    router.register(hd_browser::BrowserClickExecutor::new(
        browser_config.clone(),
    ));
    router.register(hd_browser::BrowserTypeExecutor::new(browser_config.clone()));
    router.register(hd_browser::BrowserScrollExecutor::new(
        browser_config.clone(),
    ));
    router.register(hd_browser::BrowserScreenshotExecutor::new(
        browser_config,
        std::sync::Arc::clone(&policy),
        browser_data_dir,
    ));

    // 命令执行面（2026-12）：把 run_command 的执行面从服务端下沉到端侧。
    //
    // 业务动因：设备空间里 Agent 改完代码要跑构建/测试，命令必须跑在**用户机器**上
    // —— 服务端的代码副本与用户机器可能不同步，跑在服务端等于验证错对象。
    // 在此之前端侧"能读写文件但不能执行"，执行面语义是割裂的。
    //
    // 🔴 安全边界（勿美化）：批准 run_command = 授权以当前用户身份运行任意程序。
    // 命令可以读 ~/.ssh/id_rsa、~/.aws/credentials，可以发任意网络请求。
    // 本实现能做的只有对齐服务端护栏（不经 shell / 目录起点限制 / 12 键环境白名单 /
    // 超时 / 杀整棵树 / 输出上限），以及由 UI 如实告知用户。
    // 详见 crates/hd-command/src/lib.rs 顶部注释。
    //
    // ⚠️ 与 browser 面同样的坑：executor 只在这里注册一次；对外申报另需在
    // `capabilities::EXPOSED_TOOLS` 显式加一行，二者由单测防漂移
    // （漏加 = 服务端已装清单查不到 = 模型永远看不到这个工具）。
    router.register(hd_command::CommandExecutor::new(std::sync::Arc::clone(
        &policy,
    )));

    router
}

/// 工具单次本地执行的结果（给 CLI 的 stdout / 退出码用）。
#[derive(Debug, Clone)]
pub struct LocalDispatchOutcome {
    /// 工具是否成功（对应 `TaskResultPayload.status == "success"`）。
    pub ok: bool,
    /// 原始终态载荷（JSON 可序列化，CLI 直接打成一行）。
    pub result: hd_protocol::payload::TaskResultPayload,
}

impl LocalDispatchOutcome {
    /// 映射到进程退出码：成功 [`hd_protocol::exit_code::EXIT_OK`]，
    /// 否则 [`hd_protocol::exit_code::EXIT_GENERIC_FAILURE`]。
    ///
    /// 刻意不细化成更多退出码：工具级失败（路径不在白名单、工具名不存在、参数非法）
    /// 对脚本而言都是「这次调用没有拿到结果」，用可读的 stdout JSONL 区分即可，
    /// 让退出码保持与 `exit_code` 契约一一对应。
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.ok {
            hd_protocol::exit_code::EXIT_OK
        } else {
            hd_protocol::exit_code::EXIT_GENERIC_FAILURE
        }
    }
}

/// 本地执行一次工具（**不连服务端**，走与长驻模式同一个 [`Router`]）。
///
/// ## `--once` 为什么只能是「本地派发」而不是「等服务端派发」
///
/// `task.dispatch` 帧由**服务端发**。CLI 连上 WS 后能做的只有等 welcome 与等派发，
/// 没有任何一条客户端协议可以让它「主动请求服务端派一个任务过来」。若 `--once`
/// 实现成「连上后打印 welcome 即退出」，它验证的仅是握手，跑不到任何工具实现 ——
/// 对 Agent 联调几乎没有价值。因此这里选**本地派发**：用与服务端派发完全相同的
/// `Router::dispatch` 路径执行（`Guarded` 闸门、幂等、超时、脱敏一律生效），
/// 只是触发方是本地。这样 Agent 能在毫秒级拿到结构化的工具结果，且**不需要
/// 服务端在线**。
///
/// ## 参数说明
///
/// - `tool`: 工具名（如 `fs.list`）；
/// - `args`: 工具参数 JSON（`None` → 传 JSON `null`，与线上帧语义一致）；
/// - `timeout`: 单次执行的截止预算；`None` 用 [`DEFAULT_LOCAL_TIMEOUT`]。
///
/// ## 🔴 只能从主线程同步上下文调用（内部自建 tokio runtime）。
#[must_use]
pub fn dispatch_once(
    tool: &str,
    args: Option<serde_json::Value>,
    timeout: Option<std::time::Duration>,
) -> LocalDispatchOutcome {
    let rt = match build_runtime() {
        Ok(rt) => rt,
        Err(_) => {
            // `build_runtime` 已把原因打到 stderr；这里回一个失败的终态载荷，
            // 让调用方走统一出口（不额外发明退出码）。
            return LocalDispatchOutcome {
                ok: false,
                result: hd_protocol::payload::TaskResultPayload {
                    status: "failed".to_string(),
                    error: "无法创建 tokio runtime".to_string(),
                    ..Default::default()
                },
            };
        }
    };

    rt.block_on(async move {
        let router = build_tool_router(initial_roots());
        let budget = timeout.unwrap_or(DEFAULT_LOCAL_TIMEOUT);
        let deadline_ms = (chrono_like_now_ms()).saturating_add(budget.as_millis() as i64);
        let task_id = format!("cli-{}", deadline_ms);

        let payload = TaskDispatchPayload {
            run_id: "cli".to_string(),
            tool_event_id: task_id,
            tool_name: tool.to_string(),
            args,
            deadline: deadline_ms,
            attempt: 1,
            // 本地单次派发不涉及服务端会话：不设工作区根（沿用 roots 首根）。
            workspace_root: String::new(),
            // 也不涉及会话归属：截图类工具会回落到 `adhoc-<run_id>` 临时会话域。
            session_id: String::new(),
        };

        let sink = CollectingSink::default();
        let result = router.dispatch(&payload, &sink).await;
        let ok = result.status == STATUS_SUCCESS;
        LocalDispatchOutcome { ok, result }
    })
}

/// 本地单次派发的默认超时预算。
///
/// 与服务端 `TaskTTL` 的时间量级保持一致（秒级）：本地执行没有网络往返，
/// 真正耗时的只有大目录枚举，30 秒足够且不会让脚本卡太久。
pub const DEFAULT_LOCAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// 当前墙钟毫秒时间戳（仅用于本地派发的 deadline 计算，不参与任何安全判定）。
fn chrono_like_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 初始白名单根：**整机文件系统根**（Windows 各逻辑盘符 / POSIX `/`）。
///
/// ## 为什么不再用「进程当前目录」（2026-11 口径修正）
///
/// 旧实现返回 `current_dir()`，Windows 双击启动时它 ≈ exe 所在目录，于是端侧
/// `fs.list` 只能列那一层的子目录、面包屑也无法上跳 —— web 目录选择器里表现为
/// 「桌面端只能选程序包所在目录」，而 `host=server` 却能浏览整台机器。
/// 两端口径必须同源：服务端默认可浏览整机（`internal/api/fs_handler.go` +
/// `cmd/harness-go/fsroots_*.go`），端侧就此对齐，见 [`hd_core::default_roots`]。
///
/// ## fail-closed 兜底为什么不返回空
///
/// 空白名单意味着「拒绝一切」（`Policy::check_path` 的 fail-closed 分支）：
/// 极端受限环境下整机枚举失败时，返回空会让 Runner 连自己的启动目录都读不了，
/// 用户看到的是「设备在线但任何目录都打不开」。宁可回落到旧的 CWD 行为保住可用性
/// —— 那仍是**收敛**的范围，不比整机更宽。
///
/// 宿主的 `reload_policy` 会在启动后很快用用户配置的精确白名单覆盖它。
fn initial_roots() -> Vec<std::path::PathBuf> {
    let machine = hd_core::default_roots();
    if !machine.is_empty() {
        return machine;
    }
    tracing::warn!("整机目录枚举失败（极少数受限环境），回退为进程当前目录作为初始白名单");
    std::env::current_dir().map(|p| vec![p]).unwrap_or_default()
}

/// 缺省设备名：`<主机名>-desktop`，取不到主机名就退化成固定字面量。
///
/// 只用于「服务端设备列表里给人看」，不参与鉴权。宿主可用 `HD_DEVICE_NAME`
/// 环境变量覆盖（方便多设备联调时区分）。
fn default_device_name() -> String {
    match std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        Ok(host) if !host.trim().is_empty() => format!("{}-desktop", host.trim()),
        _ => "harness-desktop".to_string(),
    }
}

/// 平台标识（服务端用于展示与排障，不参与鉴权；与 hd-host 的 `platform_tag` 同口径）。
fn platform_tag() -> String {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    format!("{os}-{arch}")
}

/// 校验 WS 地址：生产必须 `wss://`，只有 `--dev` 才豁免。
fn check_ws_url(url: &str, dev_mode: bool) -> Result<(), String> {
    if url.starts_with("wss://") {
        return Ok(());
    }
    if dev_mode && url.starts_with("ws://") {
        return Ok(());
    }
    Err(format!(
        "拒绝不安全的 ws 地址（{url}）：生产必须使用 wss://，仅 --dev 允许 ws://"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // ============ Runner 日志落盘（2026-12 补强）============
    //
    // 缺陷背景：Runner 日志原先只写 stderr，而 GUI 模式下宿主把 stderr
    // **只送进内存 ring（UI 面板）、不写文件** —— 于是断连原因永远查不到。
    // 下面两条用例钉死「文件写入器真的能落盘」与「路径不可用时不 panic」。

    /// 文件写入器必须真的把内容追加到磁盘。
    #[test]
    fn runner_log_file_appends_to_disk() {
        use std::io::Write as _;
        let tmp = tempfile::tempdir().expect("tmpdir");
        let path = tmp.path().join("runner.log");

        let mut w = RunnerLogFile {
            path: std::sync::Arc::new(path.clone()),
        };
        w.write_all(b"first\n").expect("写第一行");
        w.write_all(b"second\n").expect("写第二行");

        let got = std::fs::read_to_string(&path).expect("读回日志");
        assert_eq!(got, "first\nsecond\n", "必须是追加写，不能互相覆盖");
    }

    /// 路径不可写时必须**静默成功**（日志失败不得冒泡成业务错误）。
    #[test]
    fn runner_log_file_swallows_write_failure() {
        use std::io::Write as _;
        // 指向一个不可能创建的路径（父目录不存在且不自动建）。
        let mut w = RunnerLogFile {
            path: std::sync::Arc::new(std::path::PathBuf::from(
                "Z:\\definitely\\not\\exists\\runner.log",
            )),
        };
        // 不 panic、不返回 Err —— Runner 绝不能因为日志问题挂掉。
        assert!(
            w.write_all(b"x\n").is_ok(),
            "日志写失败必须静默，不得影响 Runner 运行"
        );
    }

    /// wss 永远被接受（不需要 --dev）。
    #[test]
    fn wss_is_always_accepted() {
        assert!(check_ws_url("wss://example.com/api/v1/devices/ws", false).is_ok());
    }

    #[test]
    fn plain_ws_is_rejected_without_dev_flag() {
        // 明文 ws 会让 `?token=` 在网络上裸奔，必须默认拒绝
        assert!(check_ws_url("ws://example.com/ws", false).is_err());
    }

    #[test]
    fn plain_ws_is_allowed_in_dev_mode() {
        assert!(check_ws_url("ws://127.0.0.1:8080/api/v1/devices/ws", true).is_ok());
    }

    #[test]
    fn garbage_url_is_rejected() {
        assert!(check_ws_url("http://example.com", true).is_err());
    }

    #[test]
    fn exit_no_auth_is_distinct_from_generic_failure() {
        // 宿主据此区分「启动协议没谈成」与「业务失败」，不能退化成 1
        assert_ne!(EXIT_NO_AUTH, 1);
        assert_ne!(EXIT_NO_AUTH, 0);
    }

    /// 🔴 契约断言：端侧注册的工具名必须与**服务端**工具名严格一致。
    ///
    /// 列表硬编码自服务端真源 `harness_go/internal/plugins/fs/manifest.json`
    /// 的 `tools[].name`（另有 `internal/plugins/fs/executor_contract_test.go` 钉死）。
    /// 任一端口改名而另一端不改，就会表现为「Agent 调用必然未实现该工具」——
    /// 这正是本任务 A1 要修的事故形态，故用一条测试把它永久钉住。
    ///
    /// 端侧只实现**只读**子集（写类 write_file / edit_file 另属后续任务），
    /// 因此这里断言「端侧集合 ⊆ 服务端集合」，且服务端只读子集全部已就绪。
    #[test]
    fn registered_tool_names_match_server_contract() {
        // 服务端 `internal/plugins/fs/manifest.json` 的全部工具名（真源快照）
        const SERVER_FS_TOOLS: [&str; 8] = [
            "read_file",
            "list_dir",
            "write_file",
            "edit_file",
            // 2026-12 新增：模型在会话 d9763577 收尾时如实报告「没有删除工具」，
            // 残留文件无法清理（移动=复制+删除 也因此无法闭环）。
            "delete_file",
            "glob",
            "grep",
            "file_outline",
        ];
        // 服务端 `internal/plugins/browser/manifest.json` 的全部工具名（真源快照）。
        //
        // 🔴 必须与 fs 面**分开列**：两者属于不同插件，混成一个数组会让「哪个插件
        // 新增/改名了工具」在断言失败时看不出来（本仓的防漂移哨兵要能指向真源文件）。
        const SERVER_BROWSER_TOOLS: [&str; 6] = [
            "browser_probe",
            "browser_text",
            "browser_click",
            "browser_type",
            "browser_scroll",
            "browser_screenshot",
        ];
        // 服务端 `internal/plugins/command/manifest.json` 的工具名（真源快照）。
        //
        // 🔴 命令面必须与 fs / browser 面**分开列**：三者属于不同插件，
        // 混成一个数组会让「哪个插件新增/改名了工具」在断言失败时看不出来。
        const SERVER_COMMAND_TOOLS: [&str; 1] = ["run_command"];
        // 服务端只读子集：端侧必须**全部**具备，否则用户在桌面端空间里调只读工具会失败
        const SERVER_READONLY_TOOLS: [&str; 5] =
            ["read_file", "list_dir", "glob", "grep", "file_outline"];

        let router = build_tool_router(Vec::new());
        let names = router.tool_names();

        for name in names.iter() {
            assert!(
                SERVER_FS_TOOLS.contains(name)
                    || SERVER_BROWSER_TOOLS.contains(name)
                    || SERVER_COMMAND_TOOLS.contains(name),
                "端侧注册了服务端不存在/不同名的工具：{name}（端侧集合 {names:?}）"
            );
        }
        for want in SERVER_READONLY_TOOLS {
            assert!(
                names.contains(&want),
                "服务端只读工具 {want} 在端侧未注册（实际 {names:?}）"
            );
        }
        // 浏览器面（2026-12）：六个工具必须全部注册，否则服务端在设备空间派发时
        // 端侧回「未实现该工具」，而下沉的意义正是让它们在用户机器上跑。
        for want in SERVER_BROWSER_TOOLS {
            assert!(
                names.contains(&want),
                "服务端浏览器工具 {want} 在端侧未注册（实际 {names:?}）"
            );
        }
        // 命令面（2026-12）：run_command 必须注册。缺了它，设备空间里所有
        // 构建/测试命令都会回「未实现该工具」，而设备空间恰恰是最需要它的场景。
        for want in SERVER_COMMAND_TOOLS {
            assert!(
                names.contains(&want),
                "服务端命令工具 {want} 在端侧未注册（实际 {names:?}）"
            );
        }
        // 历史错误名不得残留（改名必须是替换，不是并存别名）
        assert!(!names.contains(&"fs.list"), "旧名 fs.list 不得作为别名存在");
        assert!(!names.contains(&"fs.read"), "旧名 fs.read 不得作为别名存在");
    }

    /// 注册走的必须是 `Router::register`（内部包 `Guarded`）而不是裸入库。
    ///
    /// 可观测证据：`Guarded` 的工具闸按 `Policy` 的 exec 白名单裁决，
    /// 白名单只放行 `list_dir` 时，同名注册的 `grep` 仍然拒绝执行。
    #[tokio::test]
    async fn register_wraps_executor_in_guarded_tool_gate() {
        let policy = std::sync::Arc::new(hd_core::Policy::new(
            Vec::new(),
            vec!["list_dir".to_string()],
        ));
        let mut router = Router::new(
            std::sync::Arc::clone(&policy),
            std::sync::Arc::new(hd_core::NullAuditSink),
            std::sync::Arc::new(IdempotStore::with_defaults()),
        );
        router.register(hd_core::GrepExecutor::new(
            std::sync::Arc::clone(&policy),
            0,
        ));
        // 注册名来自 executor 自己声明 → 与服务端工具名同源
        assert_eq!(router.tool_names(), vec!["grep"]);

        let payload = hd_protocol::payload::TaskDispatchPayload {
            run_id: "run-gate".to_string(),
            tool_event_id: "evt-gate".to_string(),
            tool_name: "grep".to_string(),
            args: Some(serde_json::json!({ "pattern": "x" })),
            // 30 秒预算，确保失败原因不是超时
            deadline: (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0))
                + 30_000,
            attempt: 0,
            workspace_root: String::new(),
            session_id: String::new(),
        };
        let out = router.dispatch(&payload, &hd_core::NoopSink).await;
        // 未在 exec 白名单 → 必须被 Guarded 的工具闸拒绝（not_allowed）
        assert_eq!(out.status, "failed", "{out:?}");
        assert!(out.error.contains("not_allowed"), "{out:?}");
    }
}
