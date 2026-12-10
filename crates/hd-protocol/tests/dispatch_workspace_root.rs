//! 阶段 C（2026-12）：`TaskDispatchPayload.workspace_root` 的向后兼容门禁。
//!
//! ## 为什么单独成文件而不是塞进 golden fixture 测试
//!
//! `fixtures/*.json` 由 Go 侧 `scripts/gen-fixtures.go` 生成，**只有服务端真的发出该字段**
//! 时才会出现在 fixture 里。而本字段最脆弱的场景恰好是「旧服务端根本不发这个键」——
//! 那一帧永远不会被生成进 fixture。因此这里用**手写 JSON** 覆盖两侧：
//! 缺键（旧服务端）与有键（新服务端）。

use hd_protocol::payload::TaskDispatchPayload;

/// 🔴 最重要的一例：旧服务端不发 `workspace_root`，端侧升级后依然必须解析成功。
///
/// 若这里失败，意味着「端侧升级会直接断掉与老服务端的全部任务派发」，
/// 这比功能缺失严重一个量级 —— 所以该断言值单独占一个测试名。
#[test]
fn old_server_payload_without_workspace_root_still_parses() {
    let raw = r#"{
        "run_id":"run_1",
        "tool_event_id":"te_1",
        "tool_name":"glob",
        "args":{"pattern":"**/*.rs"},
        "deadline":1765000000000,
        "attempt":1
    }"#;
    let p: TaskDispatchPayload = serde_json::from_str(raw).expect("缺 workspace_root 键必须可解析");
    assert_eq!(p.tool_name, "glob");
    assert_eq!(
        p.workspace_root, "",
        "缺键时 serde(default) 应给出空串（端侧据此按『不设置默认起点』处理）"
    );
}

/// 新服务端下发 `workspace_root` 时端侧能原样取到（不做任何改写）。
#[test]
fn payload_with_workspace_root_exposes_raw_value() {
    let raw = r#"{
        "run_id":"run_2",
        "tool_event_id":"te_2",
        "tool_name":"grep",
        "args":null,
        "deadline":1765000000000,
        "attempt":2,
        "workspace_root":"F:\\WorkSpace\\Other\\harness_go"
    }"#;
    let p: TaskDispatchPayload = serde_json::from_str(raw).expect("含键负载必须可解析");
    assert_eq!(p.workspace_root, r"F:\WorkSpace\Other\harness_go");
    assert_eq!(p.attempt, 2, "新增字段不得影响既有字段解析");
}

/// 显式空串同样按「未设置」处理（服务端若不用 omitempty 也不会把端侧坑到）。
#[test]
fn empty_workspace_root_is_treated_as_unset() {
    let raw = r#"{
        "run_id":"run_3",
        "tool_event_id":"te_3",
        "tool_name":"glob",
        "deadline":1,
        "workspace_root":""
    }"#;
    let p: TaskDispatchPayload = serde_json::from_str(raw).expect("空串负载必须可解析");
    assert!(p.workspace_root.is_empty());
    assert_eq!(p.attempt, 1, "attempt 缺省仍应是 1（既有 default_attempt 语义不变）");
}

/// 序列化时空串同样**省略键**（与 Go 侧 `omitempty` 逐字符对齐）。
///
/// 为什么端侧也要验这条：本结构体目前虽是服→端单向，但 `hd-testkit` 的假服务端与
/// 端侧自测都需要「造一帧派发」。若 Rust 侧把空串写成 `"workspace_root":""`，
/// 就会造出服务端**永远不会发**的形态，测试因此失去了代表性。
#[test]
fn empty_workspace_root_is_omitted_on_serialize() {
    let p: TaskDispatchPayload = serde_json::from_str(
        r#"{"run_id":"r","tool_event_id":"t","tool_name":"glob","deadline":1}"#,
    )
    .expect("解析");
    let v = serde_json::to_value(&p).expect("序列化");
    assert!(
        v.get("workspace_root").is_none(),
        "空串必须省略该键（对齐 Go omitempty）：{v}"
    );

    let with = TaskDispatchPayload {
        workspace_root: r"F:\WorkSpace\Other\harness_go".to_string(),
        ..p
    };
    let v2 = serde_json::to_value(&with).expect("序列化");
    assert_eq!(
        v2["workspace_root"],
        serde_json::json!(r"F:\WorkSpace\Other\harness_go"),
        "非空时应原样出现"
    );
}

/// 双向契约留痕：新增字段不得让「只解析、不序列化」的旧调用点失效。
///
/// 该断言是编译期契约的运行时留痕：`DeserializeOwned` 与 `Serialize` 同时成立。
#[test]
fn dispatch_payload_is_both_deserialize_and_serialize() {
    fn assert_de<T: serde::de::DeserializeOwned>() {}
    fn assert_ser<T: serde::Serialize>() {}
    assert_de::<TaskDispatchPayload>();
    assert_ser::<TaskDispatchPayload>();
}

/* ============ 2026-12：`session_id`（截图资产化会话隔离域） ============ */

/// 🔴 旧服务端不发 `session_id`（本次新增字段）时必须照样解析成功。
///
/// 与 `workspace_root` 同一条兼容底线，但后果不同：缺 `workspace_root` 只是「不设默认起点」；
/// 缺 `session_id` 会让截图落进端侧的 `adhoc-<run_id>` 临时域 —— 功能可用但会话归属丢失，
/// 所以必须在协议层钉死「缺键可解析」，端侧再自行回落 + 文案告知。
#[test]
fn old_server_payload_without_session_id_still_parses() {
    let raw = r#"{
        "run_id":"run_4",
        "tool_event_id":"te_4",
        "tool_name":"browser_screenshot",
        "args":{},
        "deadline":1765000000000,
        "attempt":1
    }"#;
    let p: TaskDispatchPayload =
        serde_json::from_str(raw).expect("缺 session_id 键必须可解析");
    assert_eq!(p.session_id, "", "缺键时 serde(default) 给出空串");
}

/// 新服务端下发 `session_id` 时原样取到；空串序列化时省略键（对齐 Go omitempty）。
#[test]
fn session_id_round_trips_and_empty_is_omitted() {
    let raw = r#"{
        "run_id":"run_5",
        "tool_event_id":"te_5",
        "tool_name":"browser_screenshot",
        "deadline":1765000000000,
        "session_id":"sess-abc-123"
    }"#;
    let p: TaskDispatchPayload = serde_json::from_str(raw).expect("解析");
    assert_eq!(p.session_id, "sess-abc-123");
    let v = serde_json::to_value(&p).expect("序列化");
    assert_eq!(v["session_id"], serde_json::json!("sess-abc-123"));

    let empty: TaskDispatchPayload = serde_json::from_str(
        r#"{"run_id":"r","tool_event_id":"t","tool_name":"glob","deadline":1}"#,
    )
    .expect("解析");
    let v2 = serde_json::to_value(&empty).expect("序列化");
    assert!(
        v2.get("session_id").is_none(),
        "空串必须省略该键（对齐 Go omitempty）：{v2}"
    );
}

