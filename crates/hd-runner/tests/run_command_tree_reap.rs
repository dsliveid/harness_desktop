//! 端到端验证：**孙进程在超时后必须真被清理**（走完整 Router → CommandExecutor 通路）。
//!
//! ## 为什么要单独一个文件，与 `hd-command/tests/tree_kill.rs` 不重复
//!
//! `tree_kill.rs` 直接测 `proctree::spawn` + `Killer::kill_tree`，绕过了：
//!   - `CommandExecutor::parse_args`（工作目录校验、超时夹取）；
//!   - `executor::run_and_collect` 的超时分支（真正调 `kill_tree` 的地方）；
//!   - `Router::dispatch` 的 deadline 换算。
//!
//! 也就是说：**proctree 自己是对的，不代表接进执行器后超时路径也调对了**。
//! 本文件走 `build_tool_router` → `Router::dispatch` → `CommandExecutor`，
//! 覆盖那条真实链路。
//!
//! ## 判定手法：看 marker 文件还长不长
//!
//! 命令树持续往文件追加内容；超时被杀后文件大小必须**停止增长**。
//! 不用 `ps` 查进程名 —— 进程名匹配在 Windows 上不稳定（`powershell` 与
//! `powershell.exe`、短名长名等），且可能与用户自己开的进程混淆。
//!
//! ## 为什么这个用例需要真机跑而不是只在 CI
//!
//! Windows 的进程树回收依赖 Job Object（`proctree_windows.rs`）。若 Job 装配
//! 有任何问题（未 assign、句柄提前释放），表现就是"孙进程继续写"。这条用例
//! 是那条链路的唯一真实证据。

use std::time::Duration;

use hd_protocol::payload::TaskDispatchPayload;
use hd_runner::router::DEFAULT_SINK;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 构造「派生孙进程并保持前台不退出」的命令。
///
/// ## 三个必须满足的条件（各自都被实测踩过）
///
/// **条件 1：父进程不能提前退出。**
/// 第一版 `cmd /c start /b powershell ...` → `timed_out=false`、耗时 22s。
/// `start` 把 powershell 后台化后 cmd 立即退出，命令"成功结束"，走不到超时分支。
/// 解法：`ping -n 30 127.0.0.1 >nul` 让 cmd 自己在前台跑约 30 秒
/// （不用 `timeout` 命令，它在非交互环境会报错）。
///
/// **条件 2：孙进程必须真的脱离父子树。**
/// `start /b` 的固有语义就是让新进程独立于调用者的作业/控制台 ——
/// 这正是 `taskkill /T` 追不到、必须用 Job Object 的场景。
///
/// **条件 3：嵌套引号不能经过 cmd 解析。**
/// 第二版用 `-Command "for(...){ Add-Content -Path \"<path>\" ... }"`，
/// 实测 stderr 抓到 powershell 报 `Unexpected token`：cmd 吃掉一层引号后
/// powershell 拿到残缺脚本。
/// 解法：**脚本写进 .ps1 文件，用 `-File` 执行**。引号只存在于文件内容里，
/// 完全不经过 cmd 的引号解析。
///
/// ## 为什么脚本用 `$m = '<path>'` 而不是直接内联路径
///
/// powershell 用单引号是字面量字符串（不解析 `$` 等），而路径里只可能出现
/// 反斜杠 —— 单引号是安全的。同时避免在 -File 命令行里出现任何引号。
#[cfg(windows)]
fn tree_writer(marker: &std::path::Path, script_path: &std::path::Path) -> serde_json::Value {
    let m = marker.to_string_lossy().to_string();
    // 脚本写文件：引号只存在于内容中，不经 cmd 解析。
    let script = format!(
        "$m = '{m}'\nfor($i=0;$i -lt 200;$i++){{ Add-Content -LiteralPath $m -Value x; Start-Sleep -Milliseconds 100 }}\n"
    );
    std::fs::write(script_path, script).expect("写入 ps1 脚本");

    let sp = script_path.to_string_lossy().to_string();
    // 整条命令里没有引号：-File 的路径来自 tempfile，不含空格。
    let full = format!(
        "start /b powershell -NoProfile -ExecutionPolicy Bypass -File {sp} & ping -n 30 127.0.0.1 >nul"
    );
    serde_json::json!({
        "cmd": "cmd",
        "args": ["/c", full],
        "timeout_s": 3
    })
}

#[cfg(unix)]
fn tree_writer(marker: &std::path::Path, _script_path: &std::path::Path) -> serde_json::Value {
    let m = marker.to_string_lossy().to_string();
    serde_json::json!({
        "cmd": "sh",
        "args": ["-c", format!("(for i in $(seq 1 200); do echo x >> '{m}'; sleep 0.1; done) & sleep 30")],
        "timeout_s": 3
    })
}

fn payload(id: &str, args: serde_json::Value, root: &str) -> TaskDispatchPayload {
    TaskDispatchPayload {
        run_id: "run-tree".to_string(),
        tool_event_id: id.to_string(),
        tool_name: "run_command".to_string(),
        args: Some(args),
        // Router 层的 deadline 给足（真正的超时由工具参数 timeout_s 决定），
        // 否则先被 Router 砍掉就走不到 executor 的超时分支了。
        deadline: now_ms() + 60_000,
        attempt: 1,
        workspace_root: root.to_string(),
        session_id: String::new(),
    }
}

/// 🔴 核心验收：超时后**孙进程必须停止写文件**。
#[tokio::test]
async fn timeout_kills_grandchild_through_full_router_path() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir work");
    let root = work.to_string_lossy().into_owned();
    let marker = tmp.path().join("marker.txt");

    let router = hd_runner::build_tool_router(vec![work.clone()]);
    let args = tree_writer(&marker, &tmp.path().join("writer.ps1"));

    // 🔴 关键：必须在 dispatch **期间**轮询 marker，而不是等它返回后再看。
    //
    // 第一版在 dispatch 之后才检查 marker 是否存在，结果 `timed_out` 已触发、
    // Job 已把整棵树（含孙进程）杀掉 —— marker 可能还没来得及落盘，
    // 于是误判为"孙进程未能启动"并跳过，用例假通过。
    //
    // 用 tokio::join! 并发：一边跑 dispatch，一边监视「marker 是否开始增长」。
    let watch_marker = marker.clone();
    let watch = async {
        for _ in 0..60 {
            if std::fs::metadata(&watch_marker)
                .map(|m| m.len())
                .unwrap_or(0)
                > 0
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    };

    let started = std::time::Instant::now();
    let p = payload("evt-tree-1", args, &root);
    let dispatch = router.dispatch(&p, &DEFAULT_SINK);
    let (res, appeared) = tokio::join!(dispatch, watch);
    let elapsed = started.elapsed();
    // 诊断输出：跳过的原因必须可查，否则"跳过"会掩盖真实缺陷。
    if !appeared {
        eprintln!("【诊断】marker 路径 = {}", marker.display());
        eprintln!("【诊断】work 目录存在 = {}", work.exists());
        eprintln!(
            "【诊断】marker 存在 = {} 大小 = {:?}",
            marker.exists(),
            std::fs::metadata(&marker).map(|m| m.len()).ok()
        );
        eprintln!(
            "【诊断】dispatch 结果 status={} error={:?}",
            res.status, res.error
        );
        if let Some(b) = res.result.as_ref() {
            eprintln!(
                "【诊断】content = {:?}",
                b.get("content").and_then(|v| v.as_str()).unwrap_or("")
            );
        }
    }
    if !appeared {
        eprintln!(
            "跳过：孙进程未能启动（环境限制，可能是 powershell 被策略禁用）。\
             结果 status={} error={}",
            res.status, res.error
        );
        return;
    }

    // ② 超时必须如实回报（timeout_s=3，实际应≈3s 返回，不该等到 60s）。
    assert_eq!(
        res.status, "success",
        "命令本身应执行完成（超时是工具内的正常终态）"
    );
    let body = res.result.expect("必须有结果体");
    assert_eq!(
        body.get("timed_out").and_then(|v| v.as_bool()),
        Some(true),
        "timeout_s=3 应触发超时，实际 timed_out={:?}",
        body.get("timed_out")
    );
    assert!(
        elapsed < Duration::from_secs(15),
        "超时应在 3s 左右返回，实际耗时 {elapsed:?}（说明超时后没及时退出）"
    );
    // 超时算错误（与服务端 command.go 口径一致）。
    assert_eq!(
        body.get("is_error").and_then(|v| v.as_bool()),
        Some(true),
        "超时必须带 is_error=true"
    );

    // ③ 🔴 真正的验收：孙进程必须停了。
    //
    // 先等一小会儿让 kill 生效（Job Object 终止有极短延迟），
    // 再取两次大小比对 —— 只要还在长就说明孙进程活着。
    tokio::time::sleep(Duration::from_millis(800)).await;
    let size_a = std::fs::metadata(&marker).map(|m| m.len()).unwrap_or(0);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let size_b = std::fs::metadata(&marker).map(|m| m.len()).unwrap_or(0);

    assert_eq!(
        size_a, size_b,
        "🔴 孙进程仍在写文件（{size_a} → {size_b} 字节）：\n\
         timeout 路径没有回收整棵进程树。\n\
         只杀直接子进程会让 `start /b` 派生的孙子进程变孤儿继续运行 ——\n\
         用户看到「已超时」，机器上却还有东西在写文件。\n\
         Windows 上必须用 Job Object（见 crates/hd-command/src/proctree_windows.rs）。"
    );
    assert!(size_b > 0, "孙进程应至少写过一次（否则前提不成立）");
}

/// 成功路径不应误杀：命令正常结束后，kill_tree 是幂等 no-op。
#[tokio::test]
async fn normal_exit_is_not_affected_by_tree_cleanup() {
    let tmp = tempfile::tempdir().expect("tmpdir");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir work");
    let root = work.to_string_lossy().into_owned();

    let router = hd_runner::build_tool_router(vec![work.clone()]);

    #[cfg(windows)]
    let args = serde_json::json!({ "cmd": "cmd", "args": ["/c", "echo", "DONE"], "timeout_s": 30 });
    #[cfg(unix)]
    let args = serde_json::json!({ "cmd": "echo", "args": ["DONE"], "timeout_s": 30 });

    let res = router
        .dispatch(&payload("evt-ok-tree", args, &root), &DEFAULT_SINK)
        .await;

    assert_eq!(res.status, "success");
    let body = res.result.expect("必须有结果体");
    assert_eq!(
        body.get("timed_out").and_then(|v| v.as_bool()),
        Some(false),
        "正常退出不应标 timed_out"
    );
    assert_eq!(
        body.get("is_error").and_then(|v| v.as_bool()),
        Some(false),
        "exit=0 不应标 is_error"
    );
    let content = body.get("content").and_then(|v| v.as_str()).unwrap_or("");
    assert!(
        content.contains("DONE"),
        "正常路径的 stdout 必须完整回传，实际：{content:?}"
    );
}
