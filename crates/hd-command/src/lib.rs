//! 端侧命令执行能力（`run_command`）。
//!
//! ## 这个 crate 存在的理由
//!
//! 设备空间里 Agent 改完代码要跑构建/测试，命令必须跑在**用户机器**上。
//! 在此之前端侧只有 `fs_*` 系列（纯文件操作），"能读写但不能执行"是执行面语义的割裂。
//!
//! ## 🔴 与其他 crate 的边界
//!
//! | crate | 能力 | 安全性是否可由 `Policy` 刻画 |
//! | --- | --- | --- |
//! | `hd-core` | 文件读写 / 检索 | **是**（三闸完全覆盖） |
//! | `hd-browser` | 浏览器（CDP / HTTP） | **否**（天生要出网） |
//! | `hd-command` | 子进程执行 | **否**（命令可 cd 出去、读任意绝对路径、发网络请求） |
//!
//! 这正是 `hd-command` 不能塞进 `hd-core` 的根本理由：hd-core 的所有执行器都满足
//! "安全性可由 Policy 完全刻画"这一隐含假设，而命令执行**打破**它。混进去会让
//! 后续任何人都误以为"加个 Policy 校验就够了"。
//!
//! ## 安全护栏（与 `harness_go/internal/tools/hostimpl/command.go` 对齐）
//!
//! | 护栏 | 端侧实现 |
//! | --- | --- |
//! | 不经 shell（`cmd` + `args[]` 直传） | `proctree::spawn` |
//! | 工作目录限制 | `CommandExecutor::parse_args` 过 `Policy::check_path_input` |
//! | 环境变量白名单（12 键） | `env::ENV_WHITELIST` |
//! | 超时（默认 120s / 上限 600s） | `executor::DEFAULT_TIMEOUT` / `MAX_TIMEOUT` |
//! | 杀整棵进程树 | `proctree::Killer::kill_tree` |
//! | 输出上限且有界消费 | `executor::read_stream`（超限后仍继续读） |
//!
//! ## 明确达不到的事（勿美化）
//!
//! **批准 `run_command` = 授权以当前用户身份运行任意程序。** 命令可以读
//! `~/.ssh/id_rsa`、`~/.aws/credentials`、浏览器 cookie。环境变量白名单
//! **挡不住**这些（磁盘凭据不是环境变量），`Policy` 目录校验**只约束起点**。
//! 这是 `run_command` 的固有语义，不是本实现的缺陷 —— UI 必须如实告知用户。

pub mod env;
pub mod executor;
pub mod proctree;
#[cfg(windows)]
pub mod proctree_windows;

pub use env::ENV_WHITELIST;
pub use executor::{CommandExecutor, DEFAULT_TIMEOUT, MAX_OUTPUT_BYTES, MAX_TIMEOUT};
pub use proctree::{Killer, Program};
