//! 端到端验收：**真实 Runner 进程** + 真实假服务端 → stdout 出现 `welcome` 控制行。
//!
//! ## 为什么必须是「真子进程 + 真端口」
//!
//! 本文件守的是 2026-12 修掉的一个真实缺陷：`SupervisorEvent::Connected` 只发给
//! `SupervisorObserver`，而宿主拉起的 Runner 走 `run_cli` → `NoopObserver`，
//! 事件**被直接丢弃**。后果在真机日志里可见：
//!   - 宿主的 `device_status.device_id` 永远为空 → 界面显示「设备 ID 未上报」；
//!   - `runner.log` 里启动后一片空白，服务端到底连上没有只能反推。
//!
//! 单测（`heartbeat.rs` / `daemon.rs`）能证明「构造与解析自洽」，但证明不了
//! 「Runner 真的在**握手成功后**往 stdout 写了那一行」—— 那需要一套真实的
//! stdin/stdout 管道、一次真实的 WS 握手、一个真实的下发 welcome 的服务端。
//! 因此这里改用 `hd-testkit::FakeServer` 开真实端口，并以子进程方式跑 `hd-runner`
//! （`run_cli` 就是宿主拉起的那个入口），逐行读它的 stdout。

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hd_testkit::{FakeServer, FakeServerConfig};

/// 可执行文件：单包分发下 Runner 就是 `hd-host` 自己的 `--runner` 进程
/// （见 `hd-runner/Cargo.toml` 顶部「为什么本 crate 只有 lib」）。
///
/// `CARGO_BIN_EXE_hd-host` 由 cargo 在 hd-host 的测试构建期注入；本 crate 没有 bin，
/// 因此退化为按 workspace target 目录推导，再断言文件存在 —— 找不到就直接失败，
/// 绝不让测试「静默跳过」（跳过等于这条回归守卫不存在）。
fn runner_exe() -> std::path::PathBuf {
    // target/debug/deps/<test>.exe → target/debug/
    let mut p = std::env::current_exe().expect("取当前测试可执行路径失败");
    p.pop(); // deps
    p.pop(); // debug
    let name = if cfg!(windows) { "hd-host.exe" } else { "hd-host" };
    let exe = p.join(name);
    assert!(
        exe.is_file(),
        "找不到 Runner 可执行文件：{}\n\
         🔴 该 bin 需要 gui feature 才会产出：\n\
         \x20  cargo build -p hd-host --features gui --bin hd-host\n\
         （不带 gui 时 cargo 只编 lib，`cargo test` 不会替你构建这个 bin，\n\
         \x20 于是测试会拿磁盘上**陈旧**的 exe 去跑，表现为「明明改了对的实现却仍失败」——实测踩过）",
        exe.display()
    );
    exe
}

/// 等到 stdout 出现 welcome 控制行；超时返回 `None`（带上已看到的原始行便于排障）。
///
/// 🔴 必须用**带超时**的读取：`read_line` 在没有输出时会无限阻塞，
/// 于是「Runner 没写那一行」这个失败现场不会被报出来，整个测试挂死
/// （实测踩过：测试卡 60+ 秒仍未结束，看不到任何断言信息）。
/// 这里在独立线程里做阻塞读，主线程按 deadline 轮询 recv_timeout。
fn read_until_welcome(
    stdout: std::process::ChildStdout,
    limit: Duration,
) -> (Option<String>, Vec<String>) {
    use std::sync::mpsc;

    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => break, // EOF：子进程关闭 stdout
                Ok(_) => {
                    if tx.send(line.trim_end().to_string()).is_err() {
                        break; // 主线程已放弃等待
                    }
                }
                Err(_) => break,
            }
        }
    });

    let started = Instant::now();
    let mut seen = Vec::new();
    loop {
        let remaining = match limit.checked_sub(started.elapsed()) {
            Some(r) if !r.is_zero() => r,
            _ => return (None, seen),
        };
        match rx.recv_timeout(remaining) {
            Ok(trimmed) => {
                if trimmed.contains("\"op\":\"welcome\"") {
                    seen.push(trimmed.clone());
                    return (Some(trimmed), seen);
                }
                if !trimmed.is_empty() {
                    seen.push(trimmed);
                }
            }
            // 通道关闭（EOF）或超时，两种都收工
            Err(_) => return (None, seen),
        }
    }
}

#[test]
fn runner_emits_welcome_control_line_after_handshake() {
    // 🔴 必须是**多线程 runtime 且全程持有**：
    // `FakeServer::start` 内部 `tokio::spawn` 了 accept/服务循环，任务只有在 runtime
    // 被驱动时才会推进。若用 current_thread runtime 并在 `block_on(start)` 返回后闲置，
    // 那个任务就再也不会被调度 —— 表现为 Runner 连上 TCP 后永远收不到 welcome、
    // stdout 一片空白，看起来像「Runner 握手挂死」（实测在这一步卡了很久）。
    // multi-thread runtime 的 worker 线程会一直推进已 spawn 的任务，因此 `rt` 只需活着。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("建 runtime 失败");

    // 假服务端：心跳刻意用非 15 秒，能同时验证「节奏来自 welcome 而不是硬编码」。
    let server = rt
        .block_on(FakeServer::start(FakeServerConfig {
            token: "hgd_e2e_token".into(),
            device_id: "dev_welcome_e2e".into(),
            heartbeat_s: 3,
            offline_after_s: 30,
        }))
        .expect("启动假服务端失败");
    let ws_url = server.url.clone();

    let mut child = Command::new(runner_exe())
        .arg("--runner")
        .arg("--dev")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("拉起 Runner 子进程失败");

    // 首行 auth：宿主就是这样把令牌交给 Runner 的（令牌只走 stdin，不进 argv）
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let auth = format!(
            r#"{{"op":"auth","token":"hgd_e2e_token","ws_url":"{ws_url}","protocol_version":{}}}"#,
            hd_protocol::CURRENT_PROTOCOL_VERSION
        );
        stdin
            .write_all(format!("{auth}\n").as_bytes())
            .expect("写 auth 行失败");
        stdin.flush().expect("flush auth 行失败");
    }

    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take();
    let (found, seen) = read_until_welcome(stdout, Duration::from_secs(20));

    // 收尾顺序（不可颠倒）：先 kill 再读 stderr。
    // 子进程还在跑时管道写端未关，`read_to_string` 会一直阻塞（实测踩过）；
    // kill 之后写端关闭 → 读立即返回 EOF，既能拿到已缓冲的诊断，又不会挂死。
    let _ = child.kill();
    let _ = child.wait();
    let mut stderr_text = String::new();
    if let Some(mut err) = stderr {
        use std::io::Read as _;
        let _ = err.read_to_string(&mut stderr_text);
    }
    server.shutdown();

    let line = found.unwrap_or_else(|| {
        panic!(
            "Runner 未在 stdout 发出 welcome 控制行；stdout 已见行：{seen:?}；stderr：{stderr_text}"
        )
    });

    // 形状断言：宿主 `pump_lines` 依赖这些字段（缺一即「设备 ID 未上报」复发）
    assert!(
        line.contains("\"device_id\":\"dev_welcome_e2e\""),
        "welcome 控制行必须携带服务端下发的设备 ID：{line}"
    );
    assert!(
        line.contains("\"heartbeat_s\":3"),
        "welcome 控制行必须携带 welcome 下发的心跳节奏（不得硬编码）：{line}"
    );
    // 🔴 安全红线：这是 stdout 明文通道，绝不能出现令牌
    assert!(
        !line.contains("hgd_e2e_token"),
        "welcome 控制行泄露了设备令牌：{line}"
    );
}
