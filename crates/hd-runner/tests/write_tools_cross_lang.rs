//! 写入面跨端一致性门禁：**端侧注册名/入参字段/错误码 必须与服务端真源逐字一致**。
//!
//! # 为什么需要独立一个文件（R1 事故的教训）
//!
//! 历史上签名载荷两端不同源，两侧单测各自全绿、串联即失败。写入面有**同型风险**：
//! 服务端 `invokeWriteFile` 与端侧 `WriteFileExecutor` 若对参数名、错误文案或
//! 工具名有任何一处不一致，表现是「模型在桌面端空间里照着服务端的 schema 调，
//! 端侧却认为参数缺失」，且两边测试都发现不了。
//!
//! 本文件**直接读服务端真源文件**（`harness_go/internal/plugins/fs/manifest.json`），
//! 不是手抄一份清单来比对——手抄的第二份清单本身就会漂移。
//!
//! ## 若本文件失败
//!
//! 说明端侧与服务端的写入面契约已经分叉。**不要改这里的断言来迁就代码**，
//! 应当判断哪一侧是正确的（服务端是真源），然后修另一侧。

use std::path::PathBuf;

/// 服务端 fs 插件 manifest 的路径（相对本仓库根，向上回溯到同级目录）。
fn server_manifest_path() -> PathBuf {
    // crates/hd-runner/tests/xxx.rs → 仓库根 → ../harness_go
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    here.parent() // crates
        .and_then(|p| p.parent()) // 仓库根
        .and_then(|p| p.parent()) // WorkSpace/Other
        .map(|p| p.join("harness_go").join("internal").join("plugins").join("fs").join("manifest.json"))
        .unwrap_or_else(|| PathBuf::from("missing"))
}

/// 读取服务端 manifest 原文。文件不存在时**返回 None** 并让调用方跳过——
/// 端侧单仓库检出（无同级 harness_go）时不该因缺文件而红，但一旦文件在，
/// 就必须严格比对。
fn read_server_manifest() -> Option<String> {
    let path = server_manifest_path();
    std::fs::read_to_string(&path).ok()
}

/// 端侧注册的两个写入工具名（必须与服务端 manifest 的 `tools[].name` 一致）。
const CLIENT_WRITE_TOOLS: [&str; 2] = ["write_file", "edit_file"];

#[test]
fn client_write_tool_names_exist_in_server_manifest() {
    let Some(manifest) = read_server_manifest() else {
        eprintln!(
            "⚠️ 跳过：未找到同级 harness_go 仓库（{:?}），无法做跨端比对",
            server_manifest_path()
        );
        return;
    };
    for tool in CLIENT_WRITE_TOOLS {
        let needle = format!("\"name\": \"{tool}\"");
        assert!(
            manifest.contains(&needle),
            "端侧注册的工具 {tool} 在服务端 manifest 中不存在（工具名必须逐字一致）"
        );
    }
}

#[test]
fn client_write_tools_declare_executor_any() {
    // 🚨 executor 守卫断言：写入面两个工具在服务端**必须**声明 executor=any。
    //    一旦被改成默认 server，设备空间里会「看得见但调不了」
    //    （device_runner.go 对 Executor=server 显式拒绝），而端侧测试仍可能全绿。
    let Some(manifest) = read_server_manifest() else {
        eprintln!("⚠️ 跳过：未找到同级 harness_go 仓库");
        return;
    };
    for tool in CLIENT_WRITE_TOOLS {
        // 定位该工具块：从 "name": "<tool>" 起，到下一个 "name": 之前
        let start = manifest
            .find(&format!("\"name\": \"{tool}\""))
            .unwrap_or_else(|| panic!("manifest 里找不到 {tool}"));
        let rest = &manifest[start..];
        let end = rest[1..]
            .find("\"name\": \"")
            .map(|p| p + 1)
            .unwrap_or(rest.len());
        let block = &rest[..end];
        assert!(
            block.contains("\"executor\": \"any\""),
            "{tool} 的服务端 executor 必须为 \"any\"（否则设备空间不可执行但测试可能全绿）；实际块：\n{block}"
        );
    }
}

#[test]
fn client_edit_file_arg_keys_match_server_schema() {
    let Some(manifest) = read_server_manifest() else {
        eprintln!("⚠️ 跳过：未找到同级 harness_go 仓库");
        return;
    };
    // 服务端 edit_file 的 schema 必须同时包含这四个键；端侧 EDIT_FILE_ARG_KEYS 与其一致。
    for key in hd_core::EDIT_FILE_ARG_KEYS {
        let needle = format!("\"{key}\"");
        assert!(
            manifest.contains(&needle),
            "edit_file 的参数名 {key} 在服务端 manifest schema 中不存在"
        );
    }
    // 反向：端侧不认的键不该出现在 schema 里造成误派发（当前 schema 恰为这 4 个）。
    assert_eq!(
        hd_core::EDIT_FILE_ARG_KEYS,
        ["path", "old_string", "new_string", "replace_all"],
        "端侧 edit_file 参数名清单变更时必须同步此处与服务端 manifest"
    );
}

#[test]
fn write_file_requires_path_and_content() {
    // write_file 的必填字段（服务端 manifest 的 required 数组）必须被端侧实现接受。
    let Some(manifest) = read_server_manifest() else {
        eprintln!("⚠️ 跳过：未找到同级 harness_go 仓库");
        return;
    };
    for key in ["path", "content"] {
        assert!(
            manifest.contains(&format!("\"{key}\"")),
            "write_file 的参数名 {key} 在服务端 manifest 中不存在"
        );
    }
}

#[test]
fn client_write_tools_are_exposed_for_capability_reporting() {
    // 🚨 注入可见性守卫：端侧若不把两个工具加入 EXPOSED_TOOLS，
    //    服务端 toolview.go 的已装清单查不到它们 → 客户端空间对话里根本没有这两个工具。
    //    「代码全绿但功能不可见」正是这里要拦的假成功。
    let exposed = hd_runner::capabilities::builtin_tool_names();
    for tool in CLIENT_WRITE_TOOLS {
        assert!(
            exposed.contains(&tool),
            "写入工具 {tool} 未出现在 EXPOSED_TOOLS（builtin_tool_names）中：\
             服务端将无法在客户端空间注入该工具定义。当前清单：{exposed:?}"
        );
    }
}

#[test]
fn client_write_tools_report_workspace_write_capability() {
    // 两个写入工具都必须映射到 workspace.write（协议层唯一映射入口）。
    for tool in CLIENT_WRITE_TOOLS {
        let cap = hd_protocol::capability::capability_for_tool(tool);
        assert_eq!(
            cap,
            Some("workspace.write"),
            "{tool} 应申报 workspace.write，实际 {cap:?}"
        );
    }
}
