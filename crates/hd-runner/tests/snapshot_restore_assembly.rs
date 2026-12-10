//! 装配级验证：`cli::build_tool_router` 产出的 Router **真的**装配了快照仓库。
//!
//! ## 为什么必须有这一层测试（2026-12 阶段 B 收尾）
//!
//! 阶段 B 的三块零件当时各自单测全绿：
//! - `hd-core`：`restore_checked_sync` 三道闸门（路径一致性 / Policy / skipped）；
//! - `hd-runner`：`workspace_invoke::handle_restore_snapshot` 的失败分类；
//! - `cli`：`build_tool_router` 注册了 write/edit/delete 三个快照生产者。
//!
//! **但没有任何用例覆盖「装配」这一步** —— `router.set_snapshots(..)` 一旦漏写，
//! 上面三层测试全绿而功能整体不可用（端侧只会回 `unsupported`）。这是本项目
//! 反复出现的失败形态（"代码全绿但模型看不到工具"同源）：**零件对 ≠ 装起来对**。
//!
//! 故本文件只做一件事：走真实装配入口 `build_tool_router`，跑
//! 「写入产生快照 → 能力代理回滚 → 磁盘内容真的回到旧值」，用**读回的文件内容**
//! 断言，而不是只看接口返回 `ok`。
//!
//! ## 为什么三条用例挤在**一个** `#[test]` 里
//!
//! 三条场景都必须先设 `HD_CAPABILITIES_DIR` 把能力目录（进而把快照根）指到临时目录，
//! 而环境变量是**进程级全局**：拆成三个用例在同一个测试二进制内并行跑会互相覆盖，
//! 表现为「单独跑都过、一起跑随机挂」。顺序执行是这里唯一确定的做法。

use std::sync::Arc;

use hd_protocol::payload::{workspace_op, TaskDispatchPayload, WorkspaceInvokePayload};
use hd_runner::router::DEFAULT_SINK;
use hd_runner::workspace_invoke::handle_workspace_invoke;

/// 与 `Router` 里墙钟毫秒换算同源：服务端给的是绝对时间戳。
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn dispatch_payload(
    id: &str,
    tool: &str,
    args: serde_json::Value,
    workspace_root: &str,
) -> TaskDispatchPayload {
    TaskDispatchPayload {
        run_id: "run-assembly".to_string(),
        tool_event_id: id.to_string(),
        tool_name: tool.to_string(),
        args: Some(args),
        deadline: now_ms() + 30_000,
        attempt: 1,
        workspace_root: workspace_root.to_string(),
        // 本套装配测试不涉及会话归属（资产中台另有一组单测覆盖）。
        session_id: String::new(),
    }
}

fn restore_req(snapshot_id: &str, path: &str, workspace_root: &str) -> WorkspaceInvokePayload {
    WorkspaceInvokePayload {
        op: workspace_op::RESTORE_SNAPSHOT.to_string(),
        path: path.to_string(),
        snapshot_id: snapshot_id.to_string(),
        workspace_root: workspace_root.to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn built_router_restores_device_snapshot_and_rejects_mismatched_path() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    let cap = tmp.path().join("cap");
    std::fs::create_dir_all(&work).expect("mkdir work");
    std::fs::create_dir_all(&cap).expect("mkdir cap");

    // 快照根由 `default_cap_dir().parent()/snapshots/write` 派生，故 env 一设即隔离。
    // SAFETY(逻辑): edition 2021 下 `set_var` 是安全函数；本测试二进制内只有本文件
    // 使用它，且三条场景顺序执行（见文件头注释）。
    std::env::set_var(hd_runner::installer::CAP_DIR_ENV, &cap);
    // 清理可能从宿主继承的 workspace_root 干扰：本用例只认显式下发的那一份。

    let target = work.join("a.txt");
    std::fs::write(&target, "ORIGINAL").expect("seed");

    let router = Arc::new(hd_runner::build_tool_router(vec![work.clone()]));
    let work_root = work.to_string_lossy().into_owned();

    // ── ① 未装配时的对照先钉住：本用例后面的成功必须是 set_snapshots 带来的 ──
    //
    // `build_tool_router` 已装配，故这里改为断言「装配确实存在」——直接读访问器，
    // 比推断「大概装上了」可诊断得多（漏装配时断言信息一眼看出问题在哪）。
    assert!(
        router.snapshots().is_some(),
        "build_tool_router 必须装配快照仓库，否则 restore_snapshot 只能回 unsupported"
    );

    // ── ② 真实写入：产生 before 基线快照 ──
    let res = router
        .dispatch(
            &dispatch_payload(
                "evt-write-1",
                "write_file",
                serde_json::json!({ "path": "a.txt", "content": "CHANGED" }),
                &work_root,
            ),
            &DEFAULT_SINK,
        )
        .await;
    assert_eq!(res.status, "success", "写入应成功：{:?}", res.error);

    let body = res.result.expect("写入必须带结果体");
    let snap_id = body
        .get("snapshot")
        .and_then(|s| s.get("id"))
        .and_then(|v| v.as_str())
        .expect("覆盖已有文件必须回传快照 ID（阶段 A 契约）")
        .to_string();
    let snap_path = body
        .get("snapshot")
        .and_then(|s| s.get("path"))
        .and_then(|v| v.as_str())
        .expect("快照必须回传相对路径供服务端做一致性校验")
        .to_string();
    assert_eq!(
        std::fs::read_to_string(&target).expect("read"),
        "CHANGED",
        "写入应已落盘（否则后面的回滚断言没有意义）"
    );

    // ── ③ 跨端回滚：服务端只会知道相对路径 + 快照 ID ──
    let ok_resp = handle_workspace_invoke(
        Some(&router),
        &restore_req(&snap_id, &snap_path, &work_root),
    );
    assert!(
        ok_resp.ok,
        "装配齐全时恢复必须成功（code={:?} error={:?}）",
        ok_resp.code, ok_resp.error
    );
    // 🔴 断言的是**磁盘真实内容**：接口返回 ok 而文件没变，是本模块最危险的假成功。
    assert_eq!(
        std::fs::read_to_string(&target).expect("read"),
        "ORIGINAL",
        "恢复后文件内容必须回到写入前的旧值"
    );

    // ── ④ 路径篡改/错配：必须被拒绝且零改动 ──
    //
    // 这同时证明「装配后走的确实是 restore_checked_sync（带闸门）而非 restore」：
    // 后者只信任 meta.path，任何 path 都会"成功"。
    std::fs::write(&target, "CHANGED-AGAIN").expect("simulate");
    let denied =
        handle_workspace_invoke(Some(&router), &restore_req(&snap_id, "b.txt", &work_root));
    assert!(!denied.ok, "期望路径与快照记录不一致时必须拒绝");
    assert_eq!(
        denied.code, "path_denied",
        "路径不一致属越权/篡改信号，必须分类为 path_denied 而不是 io（实际 error={:?}）",
        denied.error
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("read"),
        "CHANGED-AGAIN",
        "被拒绝的恢复必须零改动"
    );

    // ── ⑤ 未装配快照能力的 Router：明确 unsupported，绝不假装成功 ──
    //
    // 用 `--once` 这类精简装配（不经 build_tool_router）的真实形态做对照。
    let bare = Arc::new(hd_runner::Router::with_defaults(Arc::new(
        hd_core::Policy::new(vec![work.clone()], Vec::new()),
    )));
    let unsupported =
        handle_workspace_invoke(Some(&bare), &restore_req(&snap_id, &snap_path, &work_root));
    assert!(!unsupported.ok, "未装配快照仓库时不得返回成功");
    assert_eq!(
        unsupported.code, "unsupported",
        "未装配必须回 unsupported（服务端据此快速失败，而不是反复重试）"
    );

    // ── ⑥ 占用查询（D-UI）：必须回报真实条数与字节数 ──
    //
    // 🔴 断言 count 与真实快照目录一致，而不是「大于 0 就行」：
    // 后者在把"1 条"错报成"100 条"时也能过。
    let usage_req = WorkspaceInvokePayload {
        op: workspace_op::SNAPSHOT_USAGE.to_string(),
        workspace_root: work_root.clone(),
        ..Default::default()
    };
    let usage = handle_workspace_invoke(Some(&router), &usage_req);
    assert!(
        usage.ok,
        "装配齐全时占用查询必须成功（code={:?}）",
        usage.code
    );
    assert!(
        usage.size > 0,
        "写入过一次覆盖后必有一条 before 快照，字节数应大于 0（实际 {}）",
        usage.size
    );
    assert_eq!(
        usage.snapshot_count, 1,
        "此前只产生过一条 before 快照（恢复不产生新快照），实际 {}",
        usage.snapshot_count
    );

    // ── ⑦ 占用查询在未装配时同样 fail-closed，绝不返回 0 ──
    //
    // 返回 0 会让 UI 显示「占用 0 字节」——用户以为一切正常，
    // 实际磁盘正在被静默占满。这是本接口唯一不可接受的失败方向。
    let bare_usage = handle_workspace_invoke(Some(&bare), &usage_req);
    assert!(!bare_usage.ok, "未装配时占用查询不得返回成功");
    assert_eq!(
        bare_usage.code, "unsupported",
        "未装配必须回 unsupported，而不是谎报 0 字节"
    );
    assert_eq!(
        bare_usage.size, 0,
        "失败时不得带任何数字（避免被误读为真实占用）"
    );

    // ── ⑧ 占用查询必须是纯只读：查完快照条数不变 ──
    for _ in 0..3 {
        let again = handle_workspace_invoke(Some(&router), &usage_req);
        assert!(again.ok);
        assert_eq!(
            again.snapshot_count, usage.snapshot_count,
            "反复查询不得改变快照条数（查询接口绝不能顺手淘汰）"
        );
    }

    std::env::remove_var(hd_runner::installer::CAP_DIR_ENV);
}
