//! `run_command` 的端侧实现：在**用户机器**上执行命令。
//!
//! ## 为什么端侧需要这个工具
//!
//! 设备空间里 Agent 改完代码要跑构建/测试，命令必须跑在**用户机器**上 ——
//! 服务端的代码副本与用户机器可能不同步，跑在服务端等于验证错对象。
//! 在此之前端侧是「能读写文件但不能执行」，执行面语义割裂。
//!
//! ## 🔴 安全边界（必须如实理解，勿美化）
//!
//! **批准 `run_command` = 授权以当前用户身份运行任意程序。** 这不是 Policy
//! 能沙箱化的东西：
//!
//! - 命令可以 `cd ..` 出去，或直接按绝对路径访问任意文件；
//! - 命令可以读 `~/.ssh/id_rsa`、`~/.aws/credentials`、浏览器 cookie；
//! - 命令可以发起任意网络请求。
//!
//! 本实现能做的只有**对齐服务端护栏**（不经 shell / 工作目录起点限制 /
//! 环境变量白名单 / 超时 / 杀整棵树 / 输出上限），以及**如实告知**用户。
//! 任何"加了 Policy 校验所以安全"的说法都是自我安慰 —— 见 `proctree.rs` 与
//! `env.rs` 顶部注释。
//!
//! ## 与 `Policy` 的关系
//!
//! `dir` 参数过 `Policy::check_path_input`（与 `read_file` 同一套归属判定）。
//! 但必须明确：**它只约束命令的工作目录起点，不约束进程行为**。

use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use hd_core::executor::{ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
use hd_core::security::guard::Policy;

use crate::proctree::{self, Program};

/// 单次输出上限（stdout + stderr 各自截断）。对齐服务端 `MaxOutputBytes`（64KiB）？
///
/// 服务端是 `MaxOutputBytes = 64 << 10`（64KiB，`hostimpl/command.go:32`）。
/// 端侧取同一量级但略大：端侧还要把输出经 WS 帧回传，而 `Limits::max_output_bytes`
/// 默认 1MB 是**帧上限**，两者语义不同。这里按服务端口径取 64KiB，
/// 保证同一命令在端侧与服务端看到的内容规模一致。
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// 默认超时（服务端 `DefaultCommandTimeout` 同量级）。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// 超时上限（对齐服务端 `MaxCommandTimeout` 语义：调用方可指定但不得无限）。
pub const MAX_TIMEOUT: Duration = Duration::from_secs(600);

/// `run_command` 的 Executor 实现。
pub struct CommandExecutor {
    policy: std::sync::Arc<Policy>,
}

impl CommandExecutor {
    pub fn new(policy: std::sync::Arc<Policy>) -> Self {
        Self { policy }
    }

    /// 解析参数：`(program, dir)`。
    ///
    /// 任何缺失/非法都在**触达子进程之前**拒绝。
    fn parse_args(
        &self,
        args: &serde_json::Value,
    ) -> Result<(Program, PathBuf, Duration), ExecError> {
        let cmd = args
            .get("cmd")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::BadArgs("run_command: cmd 不能为空".to_string()))?
            .to_string();

        // args 允许缺省（= 无参数），但若给了必须是字符串数组。
        let arg_list = match args.get("args") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, it) in items.iter().enumerate() {
                    let s = it.as_str().ok_or_else(|| {
                        ExecError::BadArgs(format!("run_command: args[{i}] 必须是字符串"))
                    })?;
                    out.push(s.to_string());
                }
                out
            }
            Some(_) => {
                return Err(ExecError::BadArgs(
                    "run_command: args 必须是字符串数组".to_string(),
                ))
            }
        };

        // 工作目录：缺省 = 工作区根本身（与 fs 工具口径一致）。
        // 🔴 复用 `check_path_input`：绝不在本 crate 手写 root.join，
        // 那会让"命令的目录校验"与"文件工具的目录校验"出现两套实现并漂移。
        let dir_raw = args
            .get("dir")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".");
        let dir = self.policy.check_path_input(Path::new(dir_raw))?;

        // 超时：调用方可指定，但被夹在 (0, MAX_TIMEOUT]。
        let timeout_s = args.get("timeout_s").and_then(|v| v.as_u64());
        let timeout = match timeout_s {
            Some(s) if s > 0 => {
                let want = Duration::from_secs(s);
                if want > MAX_TIMEOUT {
                    MAX_TIMEOUT
                } else {
                    want
                }
            }
            _ => DEFAULT_TIMEOUT,
        };

        Ok((
            Program {
                cmd,
                args: arg_list,
            },
            dir,
            timeout,
        ))
    }
}

#[async_trait]
impl Executor for CommandExecutor {
    fn tool_name(&self) -> &'static str {
        // 服务端真源：`internal/plugins/command/manifest.json` 的 tools[].name
        "run_command"
    }

    fn limits(&self) -> Limits {
        Limits {
            // 比默认 30s 长：构建/测试类命令天然耗时。
            // 真正的单次超时由参数 timeout_s 决定（本字段是 Router 的兜底上限）。
            timeout: MAX_TIMEOUT + Duration::from_secs(10),
            max_output_bytes: MAX_OUTPUT_BYTES * 4,
        }
    }

    /// 🔴 本工具**不使用** `Guarded` 的路径预校验。
    ///
    /// `Guarded` 会把 args 里名为 `path`/`dir`/`cwd`/`target`/`root` 的字段
    /// 当作**文件路径**过闸。对本工具而言 `dir` 确实是路径（我们要校验它），
    /// 但预校验的语义是 `PathGate::Existing`（要求目录存在）—— 那恰好是我们要的。
    ///
    /// 选择 `Existing`：命令的工作目录**必须已存在**（不存在就该报错，
    /// 而不是像 write_file 那样补建父目录——给命令凭空造工作目录毫无意义）。
    fn path_gate(&self) -> hd_core::executor::PathGate {
        hd_core::executor::PathGate::Existing
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &serde_json::Value,
        sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let (program, dir, want_timeout) = self.parse_args(args)?;

        // 有效超时 = 调用方想要的时间，与 Router 给的剩余预算取较小者。
        // 不这么做的话，一个 timeout_s=600 的命令会在 Router 30s 砍断后
        // 留下大量输出无法回传，且模型看到的是"超时"而非"我们没等完"。
        let budget = ctx.remaining();
        let timeout = if budget.is_zero() {
            return Err(ExecError::Timeout);
        } else if budget < want_timeout {
            budget
        } else {
            want_timeout
        };

        run_and_collect(&program, &dir, timeout, sink).await
    }
}

/// 真正的执行与输出收集。
///
/// 抽成自由函数而不是塞在 `execute` 里：便于单独测试超时/取消语义。
async fn run_and_collect(
    program: &Program,
    dir: &Path,
    timeout: Duration,
    sink: &dyn ProgressSink,
) -> Result<ExecOutput, ExecError> {
    let (mut child, killer) = proctree::spawn(program, dir)
        .map_err(|e| ExecError::Io(format!("启动命令失败（{}）：{e}", program.cmd)))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    // stdout / stderr 必须**并发**读：串行读会在子进程写满另一条管道时互锁死。
    //
    // 这里用 `tokio::join!` 而不是 `tokio::spawn`：`spawn` 要求 future 是 `'static`，
    // 而 `sink: &dyn ProgressSink` 是借用（调用方栈上对象）。`join!` 在同一栈帧内
    // 并发轮询三个 future，无需 `'static`，也不需要 `Arc` 包装 sink —— 少一层分配，
    // 也避免"为了 spawn 而把 sink 改成 'static"这种为了并发而扭曲接口的做法。
    let wait_fut = async {
        match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(st)) => WaitOutcome::Exited(st.code()),
            Ok(Err(e)) => WaitOutcome::WaitFailed(e.to_string()),
            Err(_) => {
                // 🔴 超时：必须杀**整棵树**。只杀直接子进程会让孙进程继续跑，
                // 用户看到"已超时"而机器上还有东西在写文件。
                let tree_ok = killer.kill_tree();
                if !tree_ok {
                    tracing::warn!(
                        cmd = %program.cmd,
                        "超时后未能回收整棵进程树，仅终止了直接子进程"
                    );
                }
                // 杀了之后要 reap，否则子进程变僵尸。
                let _ = child.wait().await;
                WaitOutcome::TimedOut
            }
        }
    };
    let out_fut = read_stream(stdout, StdoutSink(sink));
    let err_fut = read_stream(stderr, StderrSink);

    let (wait, (out, out_trunc), (err, err_trunc)) = tokio::join!(wait_fut, out_fut, err_fut);

    // 收尾：正常退出时也确保树被清掉（幂等 no-op）。
    // 超时分支内部已 kill 过，重复调用无副作用。
    let _ = killer.kill_tree();

    let (status_code, timed_out) = match wait {
        WaitOutcome::Exited(code) => (code.unwrap_or(-1), false),
        // 被信号杀死：与服务端 `exit=-1` 口径一致
        WaitOutcome::TimedOut => (-1, true),
        WaitOutcome::WaitFailed(e) => return Err(ExecError::Io(format!("等待命令结束失败：{e}"))),
    };
    let exit_code = status_code;

    let truncated = out_trunc || err_trunc;
    let mut text = String::new();
    if timed_out {
        text.push_str(&format!(
            "命令 {} 执行超时（{}s），已终止整个进程树\n",
            program.cmd,
            timeout.as_secs()
        ));
    } else {
        text.push_str(&format!("命令 {} exit={exit_code}\n", program.cmd));
    }
    if !out.trim().is_empty() {
        text.push_str("\n[stdout]\n");
        text.push_str(out.trim_end_matches('\n'));
        text.push('\n');
    }
    if !err.trim().is_empty() {
        text.push_str("\n[stderr]\n");
        text.push_str(err.trim_end_matches('\n'));
        text.push('\n');
    }
    if truncated {
        text.push_str(&format!(
            "\n[输出已截断：超过 {} 字节上限]\n",
            MAX_OUTPUT_BYTES
        ));
    }

    let payload = serde_json::json!({
        "content": text,
        "cmd": program.cmd,
        "args": program.args,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "truncated": truncated,
        // 🔴 `is_error`：与服务端本地实现的 `toolapi.Result.IsError` **同语义**。
        //
        // 为什么必须有它（2026-12 真实缺陷，据会话 5e0a0207 实测发现）：
        // 端侧 `Router::dispatch` 只要 executor 返回 `Ok` 就判 `status=success`，
        // 于是 `exit=3` 的命令在服务端看到的是「工具成功」。而服务端本地执行
        // 同一命令时 `IsError=true` → `failure(ToolError)`，模型明确知道命令失败。
        //
        // 后果：模型会以为命令跑成功了，不去修正 —— 这比直接报错危险得多
        // （用户以为测试通过，实际编译都失败了）。
        //
        // 判定口径对齐服务端 `plugins/command/command.go`：
        //   - 超时 → 算错误；
        //   - 非零退出码 → 算错误；
        //   - exit=0 → 成功。
        //
        // ## 关于「取消」（端侧当前不存在这条路径）
        //
        // 服务端把 `Cancelled` 与 `TimedOut` 分开，且取消**不算错误**
        // （取消是用户意图，标成错误会触发模型"工具坏了"的误判、进而重跑
        // 已被用户中止的操作）。
        //
        // 但端侧协议（`hd-protocol`）**没有任务级取消帧** —— `ExecCtx` 也只有
        // `deadline` 没有取消信号。所以端侧不存在"取消"这一终态，本工具也就
        // 无需区分它。若将来加了任务取消，必须同步补一个 `cancelled` 字段
        // 并让 `is_error` 排除它 —— 那时改这一行。
        "is_error": timed_out || exit_code != 0,
    });
    Ok(ExecOutput::untrusted(payload))
}

/// 子进程等待的结果（`join!` 需要把三种结局收成一个类型）。
enum WaitOutcome {
    /// 正常退出（`None` = 被信号杀死，Windows 上不会出现）。
    Exited(Option<i32>),
    /// 超时，已杀整棵树。
    TimedOut,
    /// `wait` 本身出错（极少见，但必须显式处理而不是 unwrap）。
    WaitFailed(String),
}

/// 只转发 stdout 的 sink 包装（供将来需要区分来源时使用）。
struct StdoutSink<'a>(&'a dyn ProgressSink);
impl ProgressSink for StdoutSink<'_> {
    fn chunk(&self, s: &str) {
        self.0.chunk(s);
    }
}

/// stderr 不进进度流：进度流是给"实时看到命令在干什么"用的，
/// 混入 stderr 会让用户误以为命令在报错。错误在终态里完整回传。
struct StderrSink;
impl ProgressSink for StderrSink {
    fn chunk(&self, _s: &str) {}
}

/// 读一条流，返回 `(内容, 是否被截断)`。
///
/// ## 超限后继续消费管道（但不累积）—— 真实机制说明（2026-12 实测修正）
///
/// 早期注释写的是"直接 break 会让子进程写满管道缓冲区后被阻塞，命令永远不退出"。
/// **实测证明这个说法不准确**：在 Rust/Go 里读端被 drop/close 时会关闭管道，
/// 子进程下一次 write 收到 `EPIPE` 就自行退出（实测 512µs 内退出）。
///
/// 但仍选择"继续消费到 EOF"，因为另外三条理由：
///
/// 1. **不依赖 errno 语义**：子进程若忽略 `EPIPE` 继续重试写（某些 shell 内建、
///    或 `head` 类工具的上游），就会被无限重试卡住。继续消费掉是确定性行为。
/// 2. **保留完整进度流**：`sink.chunk` 仍在被调用，用户能继续看到命令输出，
///    而不是"输出突然停了但命令还在跑"。
/// 3. **与服务端口径一致**：`hostimpl/command.go:150-152` 同样刻意继续消费。
///
/// 代价只是多读几个字节的内存带宽，换来的是不依赖对端 write 错误的处理方式 ——
/// 对一个要在各种用户机器上跑任意命令的工具，这个取舍是对的。
async fn read_stream<R>(stream: Option<R>, sink: impl ProgressSink) -> (String, bool)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::{AsyncBufReadExt, BufReader};

    let Some(stream) = stream else {
        return (String::new(), false);
    };
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    let mut collected = String::new();
    let mut truncated = false;

    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break, // EOF
            Ok(_) => {
                let line = String::from_utf8_lossy(&buf);
                if collected.len() < MAX_OUTPUT_BYTES {
                    collected.push_str(&line);
                } else if !truncated {
                    truncated = true;
                    // 截断后仍继续读（不 break），只是不再累积。
                }
                // 即使已截断，仍上报进度 —— 用户要能看到命令还在产出。
                sink.chunk(&line);
            }
            Err(_) => break,
        }
    }
    (collected, truncated)
}
