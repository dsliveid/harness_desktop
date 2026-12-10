//! 进程树回收：确保命令派生出的**孙进程**也被清理。
//!
//! ## 为什么这是本 crate 最容易出缺陷的地方
//!
//! `tokio::process::Command` 的 `kill()` 只杀**直接子进程**。而真实命令几乎都会
//! 派生孙进程：
//!
//! - `sh -c "a | b"` → shell 是子进程，`a`/`b` 是孙进程；
//! - `go test ./...` → go 自己再拉起编译出的测试二进制；
//! - `npm run build` → npm（node）再拉起真正的构建器。
//!
//! 只杀直接子进程的后果：**超时/取消后孙进程继续跑**，继续占 CPU、继续写文件、
//! 继续把输出灌进已经关闭的管道。用户看到「工具已取消」，但机器上还有东西在跑。
//! 本项目在服务端已踩过这个坑（`hostimpl/command.go` 的 `attachProcessTree` /
//! `killTree` 就是那次修复的产物），端侧必须等价实现。
//!
//! ## 平台策略
//!
//! ### Unix：独立进程组
//!
//! 启动前用 `CommandExt::process_group(0)` 让子进程成为**新进程组组长**
//! （pgid == 子进程 pid）。杀的时候向 `-pgid` 发信号即覆盖整组。
//! 这样做还有一个额外好处：绝不会误杀端侧 Runner 自身（它不在该组）。
//!
//! ### Windows：Job Object（**不是** `taskkill /T`）
//!
//! 第一版用 `taskkill /T /F /PID`，被集成测试当场抓出失败（marker 文件在被
//! "杀干净"之后仍继续增长）。根因是 `/T` 靠遍历父子关系，而 `cmd /c start /b ...`
//! 这类结构会让孙进程**脱离**父进程树，链路一断就漏杀。
//!
//! 正确做法是 Job Object（内核级容器，`KILL_ON_JOB_CLOSE` 一次性清空整组），
//! 详见 `proctree_windows.rs` 顶部注释。服务端
//! （`hostimpl/proctree_windows.go:5-12`）早已采用同一方案。

use std::process::Stdio;

use tokio::process::Command;

#[cfg(windows)]
mod win_job {
    // Windows 专用实现在独立文件里（含大量 unsafe 与 Win32 结构体定义）。
    pub use crate::proctree_windows::JobHandle;
}

/// 端侧不启用 shell：`cmd` + `args[]` 直传。
///
/// 与 `harness_go/internal/tools/hostimpl/command.go:83` 的
/// `exec.Command(cmd, args...)` 同口径 —— **绝不拼字符串给 shell 执行**，
/// 那是命令注入的经典入口（模型生成的参数里只要有一个引号就破防）。
#[derive(Debug, Clone)]
pub struct Program {
    /// 可执行文件名（PATH 查找）或绝对路径。
    pub cmd: String,
    /// 参数列表（逐个传，不经 shell 解释）。
    pub args: Vec<String>,
}

/// 启动子进程，并把它放进可整树回收的位置。
///
/// 返回 `(child, killer)`：`killer` 在需要提前终止时调用（超时/取消）。
///
/// ## 为什么要返回 killer 而不是直接用 `child.kill()`
///
/// `child.kill()` 只杀直接子进程。`killer` 封装了「杀整棵树」的平台差异，
/// 调用点无需 `#[cfg]` 分支，也不会有人误用 `child.kill()`。
pub fn spawn(
    program: &Program,
    dir: &std::path::Path,
) -> std::io::Result<(tokio::process::Child, Killer)> {
    let mut cmd = Command::new(&program.cmd);
    cmd.args(&program.args)
        .current_dir(dir)
        // 🔴 环境变量**只**给白名单内的键：见 `env.rs` 顶部关于凭据泄漏的论证。
        .env_clear()
        .envs(super::env::whitelisted_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // 关掉 tokio 的默认 kill_on_drop：我们要自己控制回收时机，
        // 否则 drop 时只杀直接子进程，恰好是最危险的行为。
        .kill_on_drop(false);

    #[cfg(unix)]
    let job = {
        use std::os::unix::process::CommandExt;
        // 新进程组：pgid = 子进程 pid，杀 -pgid 即覆盖整组。
        cmd.process_group(0);
        None
    };

    #[cfg(windows)]
    let job = {
        // Job 必须在**启动前**建好，启动后立刻把子进程放进去 ——
        // 中间任何延迟都会给孙进程"先跑出去"的窗口。
        Some(win_job::JobHandle::create()?)
    };

    let child = cmd.spawn()?;
    let pid = child.id();

    #[cfg(windows)]
    {
        if let (Some(j), Some(p)) = (&job, pid) {
            if let Err(e) = j.assign_pid(p) {
                // 加入 Job 失败 → 整树回收能力不可用。
                // 不中断执行（命令本身是好的），但必须留痕：
                // 后续 kill_tree 会退回只杀直接子进程，孙进程可能残留。
                tracing::warn!(
                    pid = p,
                    error = %e,
                    "子进程未能加入 Job Object，超时/取消时可能漏杀孙进程"
                );
            }
        }
    }

    Ok((
        child,
        Killer {
            pid,
            #[cfg(windows)]
            job,
        },
    ))
}

/// 「杀整棵树」的能力持有者。
///
/// 创建后立即绑定到某个已启动的子进程；进程正常退出后**无需**调用
/// （`kill_tree` 对已退出 pid 是幂等的）。
pub struct Killer {
    /// 子进程 pid（Unix 下同时是进程组 id）。
    pid: Option<u32>,
    /// Windows：承载子进程树的 Job Object。关闭即杀光成员。
    #[cfg(windows)]
    job: Option<win_job::JobHandle>,
}

// Windows 的 JobHandle 已 unsafe impl Send/Sync；这里显式沿用以便 Killer 可跨线程。
#[cfg(windows)]
unsafe impl Send for Killer {}
#[cfg(windows)]
unsafe impl Sync for Killer {}

impl std::fmt::Debug for Killer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Killer").field("pid", &self.pid).finish()
    }
}

impl Killer {
    /// 用一个已知 pid 构造（主要供测试注入 / Unix 路径）。
    ///
    /// Windows 上这样构造的 Killer **没有** Job，`kill_tree` 会退回只杀该 pid
    /// —— 这正是要避免的形态，故仅供单测纯逻辑分支用。
    pub fn new(pid: u32) -> Self {
        Self {
            pid: Some(pid),
            #[cfg(windows)]
            job: None,
        }
    }

    /// 终止整棵进程树。
    ///
    /// 幂等：pid 已退出 / 不存在时不报错（清理路径不该因"没东西可杀"而失败）。
    ///
    /// ## 返回
    ///
    /// `true` = 已执行整树回收；`false` = 平台能力不可用（Windows 上没有 Job），
    /// 调用方应记 warn，不能假装成功。
    pub fn kill_tree(&self) -> bool {
        #[cfg(unix)]
        {
            let Some(pid) = self.pid else {
                return false;
            };
            // 负 pid = 向整个进程组发信号。先 TERM 给一次清理机会，再 KILL 兜底。
            let pgid = pid as i32;
            libc_kill(-pgid, 15); // SIGTERM
            libc_kill(-pgid, 9); // SIGKILL
            true
        }
        #[cfg(windows)]
        {
            match &self.job {
                Some(j) => {
                    // Job 内的进程由内核追踪，父子链路断裂也不影响。
                    j.terminate_all();
                    // 补一刀：直接终结主进程（Job 终止有极短延迟）。
                    if let Some(pid) = self.pid {
                        crate::proctree_windows::terminate_pid(pid);
                    }
                    true
                }
                None => {
                    // 没有 Job（例如单测里用 `Killer::new` 构造）：
                    // 只能杀直接子进程 —— 这是不完整的能力，必须返回 false 留痕。
                    if let Some(pid) = self.pid {
                        crate::proctree_windows::terminate_pid(pid);
                    }
                    false
                }
            }
        }
    }
}

/// Unix 下直接发信号（不引 `libc` 依赖：信号号在 POSIX 里是稳定的常量）。
///
/// 为什么不用 `nix` / `libc` crate：只用到 `kill` 一个函数，为它引一个依赖
/// 不符合本仓「依赖能不用就不用」的口径。`extern "C"` 声明 3 行即可。
#[cfg(unix)]
#[allow(non_snake_case)]
mod unix_ffi {
    extern "C" {
        // 签名见 POSIX: int kill(pid_t pid, int sig)
        fn kill(pid: i32, sig: i32) -> i32;
    }

    /// 发信号，**刻意忽略返回值**：进程可能已退出（ESRCH），这不是错误。
    pub fn kill_quietly(pid: i32, sig: i32) {
        // SAFETY: kill(2) 对任意整数参数都是安全的——它只是查进程表发信号，
        // 不涉及内存访问。负 pid 表示进程组，这是 POSIX 定义的语义。
        unsafe {
            let _ = kill(pid, sig);
        }
    }
}

#[cfg(unix)]
use unix_ffi::kill_quietly as libc_kill;

#[cfg(test)]
mod tests {
    use super::*;

    /// `Killer` 对已退出的 pid 必须幂等（清理路径不该失败）。
    #[test]
    fn kill_tree_is_idempotent_for_dead_pid() {
        let k = Killer::new(9_999_999); // 几乎必然不存在的 pid
                                        // 不 panic、不阻塞即为通过（返回值取决于平台能力，不做断言）。
        let _ = k.kill_tree();
        let _ = k.kill_tree();
    }

    /// 真正验证「孙进程也被回收」的用例放在 `tests/tree_kill.rs`（集成测试），
    /// 因为需要起真实子进程；此处只覆盖纯逻辑分支。
    #[test]
    fn program_is_plain_struct() {
        let p = Program {
            cmd: "echo".to_string(),
            args: vec!["hi".to_string()],
        };
        assert_eq!(p.cmd, "echo");
        assert_eq!(p.args, vec!["hi".to_string()]);
    }
}
