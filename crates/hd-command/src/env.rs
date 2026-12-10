//! 子进程环境变量白名单（对齐服务端）。
//!
//! ## 为什么是白名单，而不是凭据黑名单（2026-12 决策，勿改）
//!
//! 黑名单（剥离 `*_TOKEN` / `AWS_SECRET_ACCESS_KEY` 之类）看起来更"不影响功能"，
//! 但它有三个致命缺陷：
//!
//! 1. **枚举不完**：新工具天天出现，漏一个就失效；模型还能通过通配猜到你过滤了
//!    什么，换个变量名（如 `FOO_AUTH`）就绕过。
//! 2. **清得了 env，清不了磁盘**：`~/.aws/credentials`、`~/.ssh/id_rsa`、
//!    `~/.npmrc`、`~/.docker/config.json` 全是明文凭据，而 `HOME`/`USERPROFILE`
//!    在 `run_command` 的语义下必然可用（否则工具链都跑不起来）。
//! 3. **虚假安全感**：加了黑名单会让人觉得"凭据问题已解决"，反而放松对
//!    「批准 run_command = 授权以该用户身份运行任意程序」这个真实边界的警惕。
//!
//! 因此本 crate 与**服务端完全一致**地采用白名单，且键名逐字对齐
//! `harness_go/cmd/harness-go/host_wiring.go:116-120` 的 `commandEnvWhitelist`。
//!
//! ## 这 12 个键为什么够用
//!
//! - `PATH` / `PATHEXT`：找可执行文件（`go`、`cargo`、`node` 都在 PATH 里）；
//! - `HOME` / `USERPROFILE`：多数工具链靠它定位自己的配置与缓存目录，
//!   缺失会导致 `go build`、`cargo` 直接报错；
//! - `TEMP` / `TMP`：编译器等需要临时目录；
//! - `SYSTEMROOT` / `COMSPEC` / `WINDIR` / `PROGRAMFILES` / `APPDATA` /
//!   `LOCALAPPDATA`：Windows 上启动子进程与定位已装工具必需。
//!
//! 刻意**不含** `GOPATH` / `CARGO_HOME` / `JAVA_HOME` 等：Go/Cargo/JDK 都有自己的
//! 默认目录（`~/go`、`~/.cargo`、系统默认），服务端同样不含这些键而工具链可用。

/// 子进程可继承的环境变量键（**必须与 Go 侧逐字一致**）。
///
/// 🔴 跨语言一致性由 `hd-runner` 的 `run_command_env_whitelist_matches_server`
/// 测试守住 —— 任一侧新增/改名而另一侧没跟，测试会失败。
/// 不做成"运行时从服务端拉取"：端侧必须能在**完全离线**下独立工作，
/// 环境白名单是安全属性，不能依赖一次网络往返才生效。
pub const ENV_WHITELIST: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
];

/// 按白名单从当前进程环境中筛出可继承的变量。
///
/// 返回 `(key, value)` 列表，供 `tokio::process::Command::envs` 使用。
///
/// ## 🔴 Windows 上的大小写陷阱（实测，必须按此实现）
///
/// Windows 环境变量名**大小写不敏感**，但两个标准库的枚举行为不同：
///
/// | 来源 | `Path` 变量返回的名字 |
/// | --- | --- |
/// | Go `os.Environ()` | `PATH`（Go 在启动时把 PATH 单独归一为全大写） |
/// | Rust `std::env::vars()` | `Path`（保留进程环境块里的原始大小写） |
///
/// 实测：PowerShell `Get-ChildItem Env:` 显示本机是 `Path`，Go 侧精确匹配
/// `"PATH"` 却命中了 —— 因为 Go 做了归一。若 Rust 侧沿用精确大写匹配，
/// **在 Windows 上会一个都匹配不上**，子进程完全拿不到 PATH，
/// 表现为「任何命令都启动失败」。这正是本函数用 `eq_ignore_ascii_case` 的原因。
///
/// 大小写不敏感匹配在 Windows 上是**正确**语义（变量名本就无大小写），
/// 在 Unix 上不会造成误匹配（Unix 变量名极少同时存在仅大小写不同的两个键，
/// 且本白名单里全是常见的全大写名）。
///
/// ## 其它行为要点
///
/// - **只读当前进程环境**，不修改它；
/// - 白名单外的键**一个都不传**，即使它们存在于父进程环境中；
/// - 传给子进程的键名沿用**原始大小写**（不强行改成全大写）：
///   Windows 上两者等价，而保留原名最不容易让日志/排障产生困惑。
pub fn whitelisted_env() -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(ENV_WHITELIST.len());
    for (k, v) in std::env::vars() {
        if ENV_WHITELIST.iter().any(|w| w.eq_ignore_ascii_case(&k)) {
            out.push((k, v));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🔴 环境变量是**进程级全局**，本模块的用例会读写它。
    ///
    /// 三个用例（读白名单 / 验证敏感变量被过滤 / 验证纯只读）若并行跑，
    /// 其中 `sensitive_vars_are_not_inherited` 的 `set_var`/`remove_var`
    /// 会让另两个用例看到不一致的快照 —— 表现为「单独跑都过，一起跑随机挂」。
    ///
    /// Cargo 默认按测试名并行；用一把全局锁把本模块的用例串起来。
    /// 不用 `--test-threads=1`：那会拖慢整个 crate 的其它用例。
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// 拿锁；若前一个用例 panic 导致锁中毒，取回内部值继续
    /// （本模块用例之间不共享数据，只需要互斥；锁中毒不影响正确性）。
    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        match ENV_LOCK.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// 白名单本身必须与 Go 侧 `commandEnvWhitelist` **逐字一致**。
    ///
    /// 这里硬编码一份"Go 侧真源快照"。任一侧漂移时本用例失败，
    /// 提示去核对 `harness_go/cmd/harness-go/host_wiring.go`。
    /// （跨 crate 的强一致校验在 `hd-runner/tests/run_command_assembly.rs`，
    /// 那里能同时看到端侧与内置的 Go 侧清单副本。）
    #[test]
    fn whitelist_matches_server_snapshot() {
        const SERVER_SNAPSHOT: [&str; 12] = [
            "PATH",
            "PATHEXT",
            "HOME",
            "USERPROFILE",
            "TEMP",
            "TMP",
            "SYSTEMROOT",
            "COMSPEC",
            "WINDIR",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMFILES",
        ];
        assert_eq!(
            ENV_WHITELIST.len(),
            SERVER_SNAPSHOT.len(),
            "白名单键数必须与服务端一致（服务端真源：host_wiring.go:117-120）"
        );
        for (i, want) in SERVER_SNAPSHOT.iter().enumerate() {
            assert_eq!(
                ENV_WHITELIST[i], *want,
                "第 {i} 个键与服务端不一致（真源：host_wiring.go:117-120）"
            );
        }
    }

    /// 🔴 白名单外的敏感变量**绝不能**出现在子进程环境里。
    ///
    /// 反向验证过：把 `whitelisted_env` 改成直接 `std::env::vars().collect()`
    /// 后本用例失败。
    #[test]
    fn sensitive_vars_are_not_inherited() {
        let _g = env_guard();
        // 用"看起来像凭据"的自定义变量验证过滤生效。
        // 不依赖真实凭据是否存在（那会让用例在干净机器上无效）。
        const PROBE: &str = "HD_CMD_TEST_SECRET_TOKEN";
        std::env::set_var(PROBE, "super-secret-value");

        let env = whitelisted_env();
        let leaked = env.iter().any(|(k, _)| k == PROBE);
        // 清理，避免污染同进程内其它用例
        std::env::remove_var(PROBE);

        assert!(
            !leaked,
            "白名单外的变量 {PROBE} 不得传给子进程（凭据泄漏通道）"
        );
    }

    /// PATH 必须能传承 —— 否则任何工具链都找不到可执行文件，功能等于不可用。
    ///
    /// 🔴 断言用大小写不敏感匹配：Windows 上 Rust 拿到的是 `Path`（实测），
    /// 而白名单写的是 `PATH`。用精确匹配会让本用例在 Windows 上假失败，
    /// 更重要的是会让 `whitelisted_env` 漏掉 PATH（真实缺陷，已修复）。
    #[test]
    fn path_is_inherited_when_present() {
        let _g = env_guard();
        // PATH 在本测试进程里几乎必然存在；若确实不存在则跳过（不误报）。
        let has_path = std::env::vars().any(|(k, _)| k.eq_ignore_ascii_case("PATH"));
        if !has_path {
            return;
        }
        let env = whitelisted_env();
        assert!(
            env.iter().any(|(k, _)| k.eq_ignore_ascii_case("PATH")),
            "PATH 必须被继承，否则子进程找不到任何可执行文件（实际继承：{:?}）",
            env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>()
        );
    }

    /// 🔴 大小写不敏感匹配：Windows 上必须能命中 `Path` 这个实际写法。
    ///
    /// 这是本 crate 唯一一处"库行为差异"导致的功能性缺陷（不是风格问题）：
    /// 用精确大写匹配时 Windows 上白名单一个都匹配不上，任何命令都起不来。
    #[test]
    fn whitelist_matching_is_case_insensitive() {
        // 纯逻辑验证，不依赖真实环境变量。
        let probe = "PATH";
        assert!(
            ENV_WHITELIST.iter().any(|w| w.eq_ignore_ascii_case(probe)),
            "全大写 PATH 应命中白名单"
        );
        assert!(
            ENV_WHITELIST.iter().any(|w| w.eq_ignore_ascii_case("Path")),
            "Windows 实际写法 Path 也必须命中白名单"
        );
        assert!(
            ENV_WHITELIST.iter().any(|w| w.eq_ignore_ascii_case("pAtH")),
            "任意大小写组合都应命中（Windows 环境变量名不区分大小写）"
        );
    }

    /// 白名单查询不得修改当前进程环境（纯读）。
    #[test]
    fn whitelisted_env_is_read_only() {
        let _g = env_guard();
        let before: Vec<(String, String)> = std::env::vars().collect();
        let _ = whitelisted_env();
        let after: Vec<(String, String)> = std::env::vars().collect();
        assert_eq!(before, after, "读取白名单不得修改进程环境");
    }
}
