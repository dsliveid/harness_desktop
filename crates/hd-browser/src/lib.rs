//! # hd-browser —— 端侧无头浏览器能力（Chromium CDP 最小集）
//!
//! ## 这个 crate 为什么存在
//!
//! 服务端的 `browser_*` 工具原本在**服务器机器**上跑，网络请求从服务器网卡发出。
//! 用户在局域网里访问 `http://127.0.0.1:5611` 或内网 OA 时，服务端跨网段根本连不上。
//! 本 crate 把这份执行面**下沉到用户机器**：网络出口与截图落盘都在端侧。
//!
//! ## 范围（刻意最小）
//!
//! 只实现服务端 `harness_go/internal/plugins/browser/manifest.json` 声明的 6 个工具，
//! 工具名与参数名**逐字对齐**（见 [`tools`] 各 executor 的 `parse_args`）。
//! 老版本 `harness_mini/src-tauri/src/browser/` 那套 ~700KB 实现（flows / journal /
//! perceive）本项目一个都不需要，此处只借用了三条思路：
//! 「探测顺序」「browser 端点 → `/json/new` → page target」「withPage 的子进程回收保证」。
//!
//! ## 三条不可退让的红线
//!
//! 1. **探不到浏览器必须显式失败**（[`detector::NO_BROWSER_MESSAGE`]），绝不静默返回空；
//! 2. **选择器未命中必须显式报错**，绝不「点了但没找到，回成功」；
//! 3. **截图默认落资产中台，不落工作区**（[`artifacts::ArtifactManager`]）：截图是
//!    Agent 看页面用的中间产物，不属于用户代码仓库。传 `path` 是显式逃生口，
//!    此时仍走 `PathGate::WriteTarget` 写入闸门（待创建的输出文件天然不存在，
//!    用默认的 `Existing` 闸门会被预校验误拦成 `fs.path_not_found`）。
#![deny(unsafe_code)]

pub mod artifacts;
pub mod base64;
pub mod cdp;
pub mod detector;
pub mod tools;

pub use artifacts::{ArtifactManager, SessionArtifact};
pub use cdp::CdpSession;
pub use detector::{probe, BrowserConfig, NO_BROWSER_MESSAGE};
pub use tools::{
    BrowserClickExecutor, BrowserProbeExecutor, BrowserScreenshotExecutor, BrowserScrollExecutor,
    BrowserTextExecutor, BrowserTypeExecutor, BROWSER_TOOL_NAMES,
};
