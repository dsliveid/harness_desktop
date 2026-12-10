//! `run_command` 的边界行为：大输出、管道挂死、取消语义。
//!
//! ## 为什么这些必须单独测
//!
//! `run_command` 最容易出的不是"功能不对"，而是**挂死**：
//! 子进程写满管道缓冲区后阻塞，而读取端已经放弃 → 命令永远不退出，
//! Router 的 deadline 兜底才会砍，用户看到的是"卡了很久然后超时"。
//!
//! 服务端 `hostimpl/command.go` 在这些点上都踩过并留了注释，端侧必须等价。

use std::time::Duration;

use hd_command::executor::{CommandExecutor, MAX_OUTPUT_BYTES};
use hd_core::executor::{ExecCtx, ExecError, Executor, ProgressSink};
use hd_core::security::guard::Policy;
use serde_json::json;
use std::sync::Arc;

/// 收集 progress 的 sink（验证流式输出真的往上报）。
#[derive(Default)]
struct CollectSink {
    chunks: std::sync::Mutex<Vec<String>>,
}
impl ProgressSink for CollectSink {
    fn chunk(&self, s: &str) {
        if let Ok(mut g) = self.chunks.lock() {
            g.push(s.to_string());
        }
    }
}
impl CollectSink {
    /// 当前已上报的 chunk 数（用来断言"确实有流式输出"，而不是最后一次性给）。
    fn count(&self) -> usize {
        self.chunks.lock().map(|g| g.len()).unwrap_or(0)
    }
}

fn exec_with(
    root: &std::path::Path,
    args: serde_json::Value,
    budget: Duration,
) -> (Result<hd_core::executor::ExecOutput, ExecError>, Duration) {
    let (out, elapsed, _chunks) = exec_with_chunks(root, args, budget);
    (out, elapsed)
}

/// 同上，但额外返回 progress chunk 数（验证流式输出）。
fn exec_with_chunks(
    root: &std::path::Path,
    args: serde_json::Value,
    budget: Duration,
) -> (
    Result<hd_core::executor::ExecOutput, ExecError>,
    Duration,
    usize,
) {
    let policy = Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new()));
    let ex = CommandExecutor::new(policy);
    let ctx = ExecCtx::with_timeout("t", "r", budget, 1);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let sink = CollectSink::default();
    let started = std::time::Instant::now();
    let out = rt.block_on(ex.execute(&ctx, &args, &sink));
    (out, started.elapsed(), sink.count())
}

/// 平台命令：输出 N 行文本。
fn many_lines(n: usize) -> serde_json::Value {
    #[cfg(windows)]
    {
        // powershell 生成大量行。注意不要在 Rust 的 format! 里用 powershell 的
        // `-f` 格式运算符（`{0:D5}` 会被 Rust 当成自己的格式语法而报错）；
        // 拼好后作为单个字符串传给 powershell 的 -Command。
        let script = format!("1..{n} | ForEach-Object {{ 'line-' + $_ + '-' + ('x' * 40) }}");
        json!({
            "cmd": "powershell",
            "args": ["-NoProfile", "-Command", script],
            "timeout_s": 60
        })
    }
    #[cfg(unix)]
    {
        json!({
            "cmd": "sh",
            "args": ["-c", format!("i=0; while [ $i -lt {n} ]; do echo \"line-$i-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"; i=$((i+1)); done")],
            "timeout_s": 60
        })
    }
}

/// 🔴 大输出：超过 `MAX_OUTPUT_BYTES` 时必须**正常结束**且标记 truncated。
///
/// ## 关于「会不会挂死」的实测结论（2026-12）
///
/// 早期以为"超限后 break 会让子进程写满管道缓冲区而挂死"。实测否定了这点：
/// 读端 drop/close 时管道被关闭，子进程下次 write 收到 EPIPE 自行退出
/// （Go 侧探针实测 512µs 内退出）。
///
/// 但实现仍选择"继续消费到 EOF"，理由见 `read_stream` 的注释
/// （不依赖对端 errno 语义、保留完整进度流、与服务端口径一致）。
///
/// 本用例真正锁的是：
///  - 大输出能正常结束（不因实现改动而真的挂死）；
///  - `truncated` 如实标记；
///  - 正文被限制在上限量级（不累积全部输出）；
///  - **进度是流式上报的**（逐行 chunk，而不是最后一次性给）。
#[test]
fn huge_output_does_not_hang_and_marks_truncated() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let root = tmp.path().to_path_buf();

    // 5000 行 × 约 55 字节 ≈ 275KB，远超 64KB 上限。
    let args = many_lines(5000);

    let (out, elapsed, chunks) = exec_with_chunks(&root, args, Duration::from_secs(120));

    // ① 不得挂死：远小于 Router 预算就应返回。
    assert!(
        elapsed < Duration::from_secs(90),
        "大输出命令应正常结束，实际耗时 {elapsed:?}（疑似管道没继续消费导致阻塞）"
    );

    // ② 必须是**流式**上报（逐行 chunk），而不是最后一次性给。
    //    这是 `run_command` 相对其它工具的核心价值（用户能实时看到进度）。
    assert!(
        chunks > 1,
        "应逐行上报 progress（流式输出），实际只收到 {chunks} 个 chunk"
    );

    let out = out.expect("大输出不应报错（截断是正常终态）");
    let body = &out.result;
    assert_eq!(
        body.get("truncated").and_then(|v| v.as_bool()),
        Some(true),
        "超过 {MAX_OUTPUT_BYTES} 字节必须标记 truncated=true"
    );
    assert_eq!(
        body.get("is_error").and_then(|v| v.as_bool()),
        Some(false),
        "输出被截断但命令本身成功了（exit=0），不应标 is_error"
    );
    // 内容确实被限制在量级内（不累积全部 275KB）
    let content = body.get("content").and_then(|v| v.as_str()).unwrap_or("");
    assert!(
        content.len() < MAX_OUTPUT_BYTES * 3,
        "正文应被限制在上限量级，实际 {} 字节",
        content.len()
    );
}

/// stderr 大量输出同样不能挂死（stderr 管道与 stdout 是两条独立的缓冲区）。
#[test]
fn huge_stderr_does_not_hang() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let root = tmp.path().to_path_buf();

    #[cfg(windows)]
    let args = json!({
        "cmd": "powershell",
        "args": ["-NoProfile", "-Command",
            "[Console]::Error.WriteLine(('e' * 100) * 2000)"],
        "timeout_s": 60
    });
    #[cfg(unix)]
    let args = json!({
        "cmd": "sh",
        "args": ["-c", "yes 'eeeeeeeeeeeeeeeeeeee' | head -n 5000 >&2"],
        "timeout_s": 60
    });

    let (out, elapsed) = exec_with(&root, args, Duration::from_secs(120));
    assert!(
        elapsed < Duration::from_secs(90),
        "大 stderr 应正常结束，实际 {elapsed:?}"
    );
    // 不关心内容，只关心没挂死且拿到了结果
    assert!(out.is_ok(), "大 stderr 不应导致执行器报错");
}

/// 超时必须真的在预算附近返回（不能等子进程自己结束）。
#[test]
fn timeout_returns_near_budget() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let root = tmp.path().to_path_buf();

    #[cfg(windows)]
    let args = json!({
        "cmd": "powershell",
        "args": ["-NoProfile", "-Command", "Start-Sleep -Seconds 60"],
        "timeout_s": 2
    });
    #[cfg(unix)]
    let args = json!({
        "cmd": "sh",
        "args": ["-c", "sleep 60"],
        "timeout_s": 2
    });

    let (out, elapsed) = exec_with(&root, args, Duration::from_secs(120));
    let out = out.expect("超时是正常终态，不应报错");

    assert!(
        elapsed < Duration::from_secs(20),
        "timeout_s=2 应在数秒内返回，实际 {elapsed:?}（超时未生效或管道未释放）"
    );
    assert_eq!(
        out.result.get("timed_out").and_then(|v| v.as_bool()),
        Some(true),
        "应标记 timed_out=true"
    );
    assert_eq!(
        out.result.get("is_error").and_then(|v| v.as_bool()),
        Some(true),
        "超时算错误（与服务端 command.go 口径一致）"
    );
}

/// `ctx` 预算小于参数 `timeout_s` 时，取**较小者**（Router 是硬上限）。
///
/// 若不取较小者：一个 `timeout_s=600` 的命令会在 Router 30s 砍断后留下
/// 大量输出无法回传，且模型看到的是"超时"而非"我们没等完"。
#[test]
fn executor_respects_ctx_budget_over_param() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let root = tmp.path().to_path_buf();

    #[cfg(windows)]
    let args = json!({
        "cmd": "powershell",
        "args": ["-NoProfile", "-Command", "Start-Sleep -Seconds 60"],
        "timeout_s": 600 // 参数要 10 分钟
    });
    #[cfg(unix)]
    let args = json!({
        "cmd": "sh",
        "args": ["-c", "sleep 60"],
        "timeout_s": 600
    });

    // 但 ctx 只给 2 秒 —— 必须以 ctx 为准
    let (out, elapsed) = exec_with(&root, args, Duration::from_secs(2));
    let out = out.expect("超时是正常终态");

    assert!(
        elapsed < Duration::from_secs(20),
        "ctx 预算 2s 必须优先于参数 600s，实际 {elapsed:?}"
    );
    assert_eq!(
        out.result.get("timed_out").and_then(|v| v.as_bool()),
        Some(true),
        "应以 ctx 预算触发超时"
    );
}
