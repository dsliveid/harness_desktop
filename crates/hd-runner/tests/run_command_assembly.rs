//! 装配级验收：`run_command` 必须真的能在端侧跑起来，且安全护栏真的生效。
//!
//! ## 为什么必须有这一层
//!
//! 本仓反复出现的失败形态是「零件全绿但装起来不对」：
//! `CommandExecutor` 单测全通过、`EXPOSED_TOOLS` 也加了，但若 `cli.rs` 漏了
//! `router.register(..)`，模型永远看不到这个工具 —— 而所有单测依然是绿的。
//! 上一轮快照阶段 B 就因为缺这一层，让 `set_snapshots` 漏装配整整悬了一轮。
//!
//! 故本文件走**真实装配入口** `build_tool_router`，断言：
//! 1. `run_command` 出现在 `tool_names()` 里（装配成功）；
//! 2. 真的能执行命令并拿到 stdout/exit_code（不是只有结构体）；
//! 3. 白名单外的环境变量**没有**传到子进程（安全护栏生效）；
//! 4. 工作目录越界被 `Policy` 拒绝；
//! 5. 非零退出码如实回报。

use std::sync::Arc;

use hd_protocol::payload::TaskDispatchPayload;
use hd_runner::router::DEFAULT_SINK;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn payload(id: &str, args: serde_json::Value, root: &str) -> TaskDispatchPayload {
    TaskDispatchPayload {
        run_id: "run-cmd".to_string(),
        tool_event_id: id.to_string(),
        tool_name: "run_command".to_string(),
        args: Some(args),
        deadline: now_ms() + 60_000,
        attempt: 1,
        workspace_root: root.to_string(),
        session_id: String::new(),
    }
}

/// 平台相关的 `echo` 命令（避免依赖 shell 语法）。
fn echo_cmd(text: &str) -> serde_json::Value {
    #[cfg(windows)]
    {
        serde_json::json!({ "cmd": "cmd", "args": ["/c", "echo", text] })
    }
    #[cfg(unix)]
    {
        serde_json::json!({ "cmd": "echo", "args": [text] })
    }
}

#[tokio::test]
async fn run_command_is_wired_and_executes_real_process() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir");
    let root = work.to_string_lossy().into_owned();

    let router = hd_runner::build_tool_router(vec![work.clone()]);

    // ① 装配断言：漏了 `router.register(..)` 时这里立刻失败。
    assert!(
        router.has_tool("run_command"),
        "build_tool_router 必须注册 run_command，否则设备空间里所有构建/测试命令\
         都会回「未实现该工具」（单测全绿也照样不可用）。实际已注册：{:?}",
        router.tool_names()
    );

    // ② 真实执行：必须拿到 stdout 与 exit_code，而不是只有一个空壳结果。
    let res = router
        .dispatch(
            &payload("evt-cmd-1", echo_cmd("HD_CMD_OK"), &root),
            &DEFAULT_SINK,
        )
        .await;
    assert_eq!(res.status, "success", "命令应执行成功：{:?}", res.error);

    let body = res.result.expect("必须有结果体");
    let content = body
        .get("content")
        .and_then(|v| v.as_str())
        .expect("结果必须带 content 文本");
    assert!(
        content.contains("HD_CMD_OK"),
        "stdout 应回传命令输出，实际 content={content:?}"
    );
    assert_eq!(
        body.get("exit_code").and_then(|v| v.as_i64()),
        Some(0),
        "exit_code 必须如实回传（模型据此判断成功/失败）"
    );
    assert_eq!(
        body.get("timed_out").and_then(|v| v.as_bool()),
        Some(false),
        "正常退出不应标记 timed_out"
    );
}

/// 🔴 白名单外的环境变量**不能**出现在子进程里（凭据泄漏通道）。
///
/// 反向验证过：把 `whitelisted_env` 改成继承全部环境后本用例失败。
#[tokio::test]
async fn run_command_does_not_leak_sensitive_env() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir");
    let root = work.to_string_lossy().into_owned();

    // 造一个"看起来是凭据"的变量，然后让子进程把它打印出来。
    const PROBE: &str = "HD_CMD_ASSEMBLY_SECRET";
    std::env::set_var(PROBE, "leak-me");

    let router = hd_runner::build_tool_router(vec![work.clone()]);

    #[cfg(windows)]
    let args = serde_json::json!({ "cmd": "cmd", "args": ["/c", "echo", &format!("%{PROBE}%")] });
    #[cfg(unix)]
    let args = serde_json::json!({ "cmd": "sh", "args": ["-c", &format!("echo ${PROBE}")] });

    let res = router
        .dispatch(&payload("evt-env-1", args, &root), &DEFAULT_SINK)
        .await;
    std::env::remove_var(PROBE);

    assert_eq!(res.status, "success");
    let content = res
        .result
        .as_ref()
        .and_then(|b| b.get("content"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    assert!(
        !content.contains("leak-me"),
        "🔴 白名单外的环境变量泄漏进了子进程（凭据会经 stdout 进入服务端日志与\
         模型上下文）。实际输出：{content:?}"
    );
}

/// 工作目录越界必须被 `Policy` 拒绝（与 fs 工具同一套闸门）。
#[tokio::test]
async fn run_command_rejects_dir_outside_roots() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir");
    let root = work.to_string_lossy().into_owned();

    let router = hd_runner::build_tool_router(vec![work.clone()]);

    // `..` 穿越：必须在触达子进程之前被拒
    let mut args = echo_cmd("nope");
    args.as_object_mut()
        .expect("obj")
        .insert("dir".to_string(), serde_json::json!("../"));

    let res = router
        .dispatch(&payload("evt-dir-1", args, &root), &DEFAULT_SINK)
        .await;

    // 闸门拒绝会表现为 failed（Guarded 预校验或 executor 内部拒绝）
    assert_eq!(
        res.status, "failed",
        "越界工作目录必须被拒绝，实际 status={} result={:?}",
        res.status, res.result
    );
    let err = res.error.to_lowercase();
    assert!(
        err.contains("路径") || err.contains("目录") || err.contains("path") || err.contains(".."),
        "拒绝原因应指向路径/目录问题，实际：{:?}",
        res.error
    );
}

/// 非零退出码必须如实回报（模型据此自我纠正），而不是伪装成功。
///
/// 🔴 同时验证 `is_error` 标记：服务端靠它把工具状态从 success 降为 error。
/// 缺了它会出现**静默假成功** —— 模型以为命令跑通了，不去修正
/// （真实发生过：会话 5e0a0207 里 `exit 3` 的命令 status 落成了 ok）。
#[tokio::test]
async fn run_command_reports_nonzero_exit_code() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir");
    let root = work.to_string_lossy().into_owned();

    let router = hd_runner::build_tool_router(vec![work.clone()]);

    #[cfg(windows)]
    let args = serde_json::json!({ "cmd": "cmd", "args": ["/c", "exit", "3"] });
    #[cfg(unix)]
    let args = serde_json::json!({ "cmd": "sh", "args": ["-c", "exit 3"] });

    let res = router
        .dispatch(&payload("evt-exit-1", args, &root), &DEFAULT_SINK)
        .await;

    let body = res.result.expect("必须有结果体");
    assert_eq!(
        body.get("exit_code").and_then(|v| v.as_i64()),
        Some(3),
        "非零退出码必须如实回报（模型据此判断命令失败），实际 {:?}",
        body.get("exit_code")
    );
    let content = body.get("content").and_then(|v| v.as_str()).unwrap_or("");
    assert!(
        content.contains("exit=3"),
        "文本里应显式标出退出码，实际：{content:?}"
    );
    // 🔴 服务端据这个字段把工具状态降为 error（与本地 IsError 同语义）。
    assert_eq!(
        body.get("is_error").and_then(|v| v.as_bool()),
        Some(true),
        "非零退出码必须带 is_error=true，否则服务端会把它当成功（静默假成功）"
    );
}

/// 成功退出时 `is_error` 必须为 `false`（不能一律标错，那会让模型误以为工具坏了）。
#[tokio::test]
async fn run_command_success_sets_is_error_false() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir");
    let root = work.to_string_lossy().into_owned();

    let router = hd_runner::build_tool_router(vec![work.clone()]);
    let res = router
        .dispatch(&payload("evt-ok-1", echo_cmd("OK"), &root), &DEFAULT_SINK)
        .await;

    let body = res.result.expect("必须有结果体");
    assert_eq!(
        body.get("is_error").and_then(|v| v.as_bool()),
        Some(false),
        "exit=0 必须是 is_error=false，实际 {:?}",
        body.get("is_error")
    );
}

/// 端侧与服务端的**环境变量白名单必须逐字一致**（跨语言守卫）。
///
/// 真源：`harness_go/cmd/harness-go/host_wiring.go:117-120` 的 `commandEnvWhitelist`。
/// 这里内置一份快照副本 —— 任一侧新增/改名而另一侧没跟，本用例失败并指向真源文件。
#[test]
fn env_whitelist_matches_server_host_wiring() {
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
    let local = hd_command::ENV_WHITELIST;
    assert_eq!(
        local.len(),
        SERVER_SNAPSHOT.len(),
        "端侧白名单键数({}) 与服务端({}) 不一致；真源见 \
         harness_go/cmd/harness-go/host_wiring.go:117-120",
        local.len(),
        SERVER_SNAPSHOT.len()
    );
    for (i, want) in SERVER_SNAPSHOT.iter().enumerate() {
        assert_eq!(
            local[i], *want,
            "第 {i} 个键不一致；真源见 harness_go/cmd/harness-go/host_wiring.go:117-120"
        );
    }
}

/// `Arc` 只是为了让编译器确认 `CommandExecutor` 可被 Router 持有（类型契约）。
#[allow(dead_code)]
fn _assert_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<hd_command::CommandExecutor>();
    let _ = Arc::new(());
}
