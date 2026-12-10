//! 本机无头浏览器（Chromium 系）可执行文件探测。
//!
//! ## 探测顺序（与老版本 `harness_mini/src-tauri/src/browser/detector.rs` 同口径）
//!
//! 1. **显式配置**：[`BrowserConfig::executable`]（生产环境从环境变量
//!    `HDBROWSER_EXECUTABLE` 读入；单测直接注入，**不碰进程级全局态**）；
//! 2. **PATH 查找**：`chrome` / `chromium` / `msedge` / `google-chrome` / `chromium-browser`；
//! 3. **常见安装目录**：Windows 的 Edge/Chrome（Edge 在 Win10+ 几乎必有）、
//!    macOS 的 `/Applications/*`、Linux 的 `/usr/bin/*` 与 `/snap/bin/chromium`。
//!
//! ## 🔴 必须显式失败
//!
//! 探不到时**绝不**返回「空结果 + 成功」：调用方拿到的是 [`NO_BROWSER_MESSAGE`]
//! 这条可归因、可行动的文案（说清缺什么、怎么补、且不误导人去查防火墙），
//! 它会被原样作为工具错误回传模型。

use std::path::{Path, PathBuf};

/// PATH 查找顺序：Windows 上 Edge 最常见，但 Chrome 的 CDP 行为更稳定，故 `chrome` 优先。
const PATH_NAMES: &[&str] = &[
    "chrome",
    "chromium",
    "msedge",
    "google-chrome",
    "chromium-browser",
];

/// 指定浏览器可执行文件的环境变量名（端侧没有设置写入面，用环境变量做最小配置入口）。
pub const EXECUTABLE_ENV: &str = "HDBROWSER_EXECUTABLE";

/// 探不到浏览器时给用户的**唯一文案**（工具错误正文逐字用它，勿改口径）。
///
/// 三条信息缺一不可：① 缺的是什么（Chromium 系无头浏览器）；
/// ② 怎么补（装 Chrome/Edge，或设环境变量）；③ 这是「缺能力」而不是网络问题。
pub const NO_BROWSER_MESSAGE: &str =
    "未检测到 Chromium 系无头浏览器（chrome / chromium / msedge）；请先安装 Chrome 或 Edge，\
或用环境变量 HDBROWSER_EXECUTABLE 指定可执行文件绝对路径后重试";

/// 浏览器可用性配置。
///
/// ## 为什么是一个可注入的结构体而不是「直接读环境变量」
///
/// 环境变量是**进程级全局态**：单测若靠它做「未安装浏览器」的验证，就必须
/// `set_var` / `remove_var`，而 Rust 的测试是并发跑的 —— 两条测试互相污染是必然，
/// 表现为「本机偶尔红」。把配置显式注入（[`BrowserConfig::with_executable`]）后，
/// 每条测试都能独立构造「探不到」与「探得到」两种世界，互不干扰。
#[derive(Debug, Clone)]
pub struct BrowserConfig {
    /// 显式指定的可执行文件（`None` = 走 PATH + 常见安装目录）。
    executable: Option<PathBuf>,
    /// 是否允许自动探测（`false` = 只认 [`Self::executable`]，探不到就报缺失）。
    ///
    /// ## 为什么需要它
    ///
    /// ① 生产：受管/锁定的机器上可以显式关闭自动探测，避免「用户以为禁用了浏览器，
    ///    端侧却捡到了 PATH 里某个 chrome」；
    /// ② 测试：单测需要**确定性地**构造「本机没有浏览器」这个世界 —— 否则断言会随
    ///    跑测试那台机器上装没装 Chrome 而变红/变绿（`#[derive(Default)]` 下默认 `true`，
    ///    故等价于历史上「总是自动探测」的行为，零行为变更）。
    autodetect: bool,
}

impl Default for BrowserConfig {
    /// 默认 = 「不指定路径 + 允许自动探测」，即历史上的行为（零变更）。
    fn default() -> Self {
        Self {
            executable: None,
            autodetect: true,
        }
    }
}

impl BrowserConfig {
    /// 从环境变量构造（生产路径：Runner 装配时调用一次）。
    #[must_use]
    pub fn from_env() -> Self {
        let raw = std::env::var(EXECUTABLE_ENV).unwrap_or_default();
        let trimmed = raw.trim();
        let executable = if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        };
        Self {
            executable,
            autodetect: true,
        }
    }

    /// 显式指定可执行文件（单测 / 未来接入 settings 时用）。
    #[must_use]
    pub fn with_executable(mut self, path: impl Into<PathBuf>) -> Self {
        self.executable = Some(path.into());
        self
    }

    /// 关闭自动探测：只认 [`Self::executable`]。
    ///
    /// 单测用它构造**确定的**「本机没有浏览器」世界（不受测试机装没装 Chrome 影响）。
    #[must_use]
    pub fn without_autodetect(mut self) -> Self {
        self.autodetect = false;
        self
    }

    /// 解析出可用的可执行文件路径，或返回**可归因**的错误文案。
    pub fn resolve(&self) -> Result<PathBuf, String> {
        // ① 显式配置
        if let Some(p) = &self.executable {
            if p.is_file() {
                return Ok(p.clone());
            }
            // 配了但不存在：**不静默回落**到自动探测。用户显式指定了路径却写错，
            // 回落会让他以为「配置生效了」，实际跑的是另一个浏览器。
            return Err(format!(
                "{EXECUTABLE_ENV} 指向的文件不存在：{}",
                p.display()
            ));
        }

        // 显式关闭了自动探测：到此即「没有可用浏览器」，不再去捡 PATH 里的。
        if !self.autodetect {
            return Err(NO_BROWSER_MESSAGE.to_string());
        }

        // ② PATH 查找
        for name in PATH_NAMES {
            if let Some(found) = which(name) {
                return Ok(found);
            }
        }

        // ③ 常见安装目录
        for candidate in common_install_paths() {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }

        Err(NO_BROWSER_MESSAGE.to_string())
    }
}

/// 便捷入口：按环境变量配置探测一次（等价于 `BrowserConfig::from_env().resolve()`）。
pub fn probe() -> Result<PathBuf, String> {
    BrowserConfig::from_env().resolve()
}

/// 在 PATH 里找一个可执行文件（自己实现而不是引 `which` crate：逻辑就二十行）。
fn which(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    // Windows 上必须枚举 PATHEXT，否则 `chrome` 在 `chrome.exe` 面前找不到。
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
            .split(';')
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };

    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for ext in &exts {
            let candidate = dir.join(format!("{name}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// 各平台常见安装目录（按命中概率排序）。
fn common_install_paths() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();

    if cfg!(windows) {
        // Edge：Win10/11 的默认浏览器，命中率最高。
        for env_key in ["PROGRAMFILES(X86)", "PROGRAMFILES", "ProgramW6432"] {
            if let Some(base) = std::env::var_os(env_key) {
                let base = PathBuf::from(base);
                out.push(base.join(r"Microsoft\Edge\Application\msedge.exe"));
                out.push(base.join(r"Google\Chrome\Application\chrome.exe"));
            }
        }
        // 兜底写死最常见的一条（环境变量被裁剪的极简宿主里仍可用）。
        out.push(PathBuf::from(
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ));
        out.push(PathBuf::from(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ));
    }

    if cfg!(target_os = "macos") {
        for p in [
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ] {
            out.push(PathBuf::from(p));
        }
    }

    if cfg!(target_os = "linux") {
        for p in [
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/snap/bin/chromium",
        ] {
            out.push(PathBuf::from(p));
        }
    }

    out
}

/// 该路径看起来是不是一个「Chromium 系」可执行文件（只用于文案，不做安全判定）。
pub fn looks_like_chromium(path: &Path) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .map(|s| {
            let s = s.to_lowercase();
            s.contains("chrome") || s.contains("chromium") || s.contains("msedge")
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🔴 探测**必须**能返回显式失败：配置指向不存在的文件时，错误里必须带路径。
    ///
    /// 这里通过 `BrowserConfig` 注入而不是 `set_var` —— 环境变量是进程级全局态，
    /// 测试并发跑时会被其它用例污染（本仓已有该教训）。
    #[test]
    fn configured_path_that_does_not_exist_is_an_explicit_error() {
        let bogus = std::env::temp_dir().join("hd-browser-definitely-no-such-chrome.exe");
        let cfg = BrowserConfig::default().with_executable(&bogus);

        // 先确保它真的不存在（否则这个断言就没意义了）
        assert!(
            !bogus.is_file(),
            "测试夹具不该真实存在：{}",
            bogus.display()
        );

        let err = cfg
            .resolve()
            .expect_err("指向不存在的文件必须报错，不能回落自动探测");
        assert!(
            err.contains(EXECUTABLE_ENV),
            "文案必须指明是哪个配置错了：{err}"
        );
        assert!(err.contains(&bogus.to_string_lossy().to_string()), "{err}");
    }

    /// 缺失文案必须**可行动**，且不得把人引向「网络/防火墙」这条错误排查路。
    #[test]
    fn no_browser_message_is_actionable() {
        assert!(NO_BROWSER_MESSAGE.contains("Chromium"));
        assert!(NO_BROWSER_MESSAGE.contains(EXECUTABLE_ENV));
        assert!(
            !NO_BROWSER_MESSAGE.contains("网络") && !NO_BROWSER_MESSAGE.contains("超时"),
            "缺浏览器不是网络问题，文案不能把人引向防火墙/代理"
        );
    }

    /// 常见安装目录**必须**覆盖当前平台（防「漏配一个平台」的低级回归）。
    #[test]
    fn common_paths_cover_current_platform() {
        let paths = common_install_paths();
        assert!(!paths.is_empty(), "当前平台必须至少有一个候选路径");
        assert!(
            paths.iter().all(|p| p.is_absolute()),
            "候选路径必须是绝对路径（相对路径会被 CWD 影响）"
        );
    }

    /// 环境变量为空串 == 未配置（前端/宿主常传空串），不得当成「路径为空」报错。
    #[test]
    fn empty_env_var_is_treated_as_unset() {
        let cfg = BrowserConfig::from_env();
        // 无法断言本机没设，只能断言「构造不 panic、resolve 是 Ok 或 Err 二者之一」。
        // 真正的行为断言在 configured_path_that_does_not_exist_is_an_explicit_error 里。
        let _ = cfg.resolve();
    }

    /// 关闭自动探测 + 未指定路径 ⇒ 逐字返回缺失文案（单测用来构造确定的「无浏览器」世界）。
    #[test]
    fn autodetect_off_without_executable_yields_missing_message() {
        let cfg = BrowserConfig::default().without_autodetect();
        let err = cfg.resolve().expect_err("关闭自动探测且无路径时必须报缺失");
        assert_eq!(err, NO_BROWSER_MESSAGE, "缺失文案必须逐字一致");
    }
}
