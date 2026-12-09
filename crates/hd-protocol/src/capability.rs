//! 设备能力的**唯一真相源**（能力名常量 + 工具名 → 能力名映射）。
//!
//! ## 为什么必须放在协议层
//!
//! 能力名（`workspace.list` 这类字符串）有三个消费方，此前各自手写字面量：
//! 1. `hd-host/src/pairing.rs` 配对请求的能力申报；
//! 2. `hd-runner/src/capabilities.rs` 的 `hello` / `ping` 能力清单；
//! 3. `harness_go` 服务端的派发判定（`pkg/toolapi/spec.go` 的合法常量）。
//!
//! 只要其中任意一处拼错一个字符，就会出现**最难查的一类故障**：端侧明明注册了
//! executor，服务端却认为「该设备不具备 workspace.list 能力」，于是永远不派发，
//! 前端表现为「桌面端空间」目录选择器永久转圈/置灰，而日志里没有任何报错。
//!
//! 因此本模块把「工具名 → 能力名」固化成一张表，所有申报点都必须经它派生；
//! 表外的工具即使被注册也**不申报**（保持既有白名单语义，见 `capabilities.rs`）。
//!
//! ## 与 Go 侧的关系
//!
//! 常量值必须逐字对齐 `harness_go/pkg/toolapi/spec.go` 的合法能力常量词汇，
//! 不得自造。`harness_go` 侧对能力的判定是字符串比较，拼错即静默失效。

/// 工作区目录列举能力。
///
/// 对应端侧工具 `list_dir`（`hd_core::ListDirsExecutor`）：只读列举白名单内的子目录
/// （只读目录名、不读文件内容、跳过软链）。服务端本身跑在服务器上，看不到用户机器
/// 的目录，故必须由端侧提供。
pub const WORKSPACE_LIST: &str = "workspace.list";

/// 工作区文件读取能力（`read_file` / `file_outline` 共用）。
///
/// 逐字对齐 `harness_go/pkg/toolapi/spec.go:95` 的 `CapWorkspaceRead = "workspace.read"`。
pub const WORKSPACE_READ: &str = "workspace.read";

/// 工作区文件写入能力（`write_file` / `edit_file` 共用）。
///
/// 逐字对齐 `harness_go/pkg/toolapi/spec.go:97` 的 `CapWorkspaceWrite = "workspace.write"`。
///
/// ⚠️ 申报该能力会让 `capabilities_hash` 变化（属**预期**）：服务端 `toolview.go`
/// 的已装清单缓存按 hash 失效，正是靠这次变化才能看到新工具。
pub const WORKSPACE_WRITE: &str = "workspace.write";

/// 本地工具名 → 对外申报的能力名。
///
/// 返回 `None` 表示「该工具不对外申报」。**这是唯一的映射入口**：新增需要申报的工具
/// 必须在这里显式加一行（并在 `hd-runner/src/capabilities.rs` 的 `EXPOSED_TOOLS`
/// 里同步），比「忘了申报」更容易在评审里被看见。
///
/// 🔴 键是**服务端工具名**（`list_dir` / `read_file` / `glob` / `grep` / `file_outline`），
/// 逐字对齐 `harness_go/internal/plugins/fs/manifest.json` 的 `tools[].name`。
/// 历史上这里写的是 `fs.list`（已废弃离线名），现已全部改名到服务端词汇，
/// **不得**保留任何旧名别名。
pub fn capability_for_tool(tool: &str) -> Option<&'static str> {
    match tool {
        "list_dir" => Some(WORKSPACE_LIST),
        // 端侧把整个文件原文回传给模型 → 语义上就是 workspace.read
        "read_file" | "file_outline" => Some(WORKSPACE_READ),
        // 写入面两个工具都真实改动磁盘内容 → workspace.write。
        // 服务端常量已存在（`pkg/toolapi/spec.go:97`），非自造。
        // 删除同样是改动磁盘内容，复用同一协议能力（不新造 workspace.delete —
        // 服务端词汇表没有该常量，禁止自造）。
        "write_file" | "edit_file" | "delete_file" => Some(WORKSPACE_WRITE),
        // glob / grep 只返回路径与命中行，不整文件外传，且服务端词汇表没有
        // workspace.search 这类常量（禁止自造），故不申报协议能力 ——
        // 它们仍会出现在 plugin:tool: 已装清单里（服务端据此投影安装态）。
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_dir_maps_to_workspace_list() {
        assert_eq!(capability_for_tool("list_dir"), Some(WORKSPACE_LIST));
    }

    #[test]
    fn read_file_and_outline_map_to_workspace_read() {
        assert_eq!(capability_for_tool("read_file"), Some(WORKSPACE_READ));
        assert_eq!(capability_for_tool("file_outline"), Some(WORKSPACE_READ));
        assert_eq!(WORKSPACE_READ, "workspace.read");
    }

    #[test]
    fn write_tools_map_to_workspace_write() {
        // 写入面申报 workspace.write，服务端常量见 pkg/toolapi/spec.go:97
        assert_eq!(capability_for_tool("write_file"), Some(WORKSPACE_WRITE));
        assert_eq!(capability_for_tool("edit_file"), Some(WORKSPACE_WRITE));
        assert_eq!(WORKSPACE_WRITE, "workspace.write");
    }

    #[test]
    fn unknown_tool_is_not_reported() {
        // 表外工具一律不申报（白名单语义），不得退化成「原样返回工具名」
        assert_eq!(capability_for_tool("fs.list"), None, "旧名不得被兼容");
        assert_eq!(capability_for_tool("fs.read"), None);
        assert_eq!(capability_for_tool("process"), None);
        assert_eq!(capability_for_tool(""), None);
    }

    #[test]
    fn workspace_list_constant_matches_go_vocabulary() {
        // 逐字对齐 harness_go/pkg/toolapi/spec.go 的合法能力常量
        assert_eq!(WORKSPACE_LIST, "workspace.list");
    }

    /// 能力名与方法名是两个命名空间，**不得**被「顺手统一」。
    #[test]
    fn capability_name_differs_from_tool_name() {
        assert_ne!(capability_for_tool("list_dir"), Some("list_dir"));
    }
}
