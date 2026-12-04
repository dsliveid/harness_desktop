//! `hd-cli` 的**进程级**验收：真拉起刚构建的可执行文件，判退出码与令牌文件是否被删。
//!
//! ## 为什么要在 bin 内单测之外再加一层
//!
//! bin 内的 `#[cfg(test)]` 覆盖了参数解析与 `read_token_file`，但**没有覆盖**
//! 「`main` 真的把退出码交给操作系统」这条链（`std::process::exit`）+ 「stdout 只有
//! JSONL，日志在 stderr」这条纪律。这两件事只能靠真进程验证，且正是 Agent 依赖的契约。
//!
//! ## 🔴 不需要 gui feature
//!
//! 本文件只依赖 `hd-cli` 这个 bin（刻意不带 `required-features`），因此在无 WebView2
//! 的环境同样能跑 —— 这正是本任务的**关键判据**之一。
//!
//! ```powershell
//! cargo test -p hd-host --test hd_cli_e2e
//! ```

use std::path::PathBuf;
use std::process::Command;

/// 刚构建的 `hd-cli` 可执行文件（cargo 注入，比手拼 `target/debug` 稳）。
fn hd_cli_exe() -> PathBuf {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_hd-cli"));
    assert!(
        exe.is_file(),
        "hd-cli 未构建（先 `cargo build -p hd-host --bin hd-cli`）：{}",
        exe.display()
    );
    exe
}

/// 退出码（被信号终止时返回 -1，让断言能给出明确差异）。
fn code_of(out: std::process::Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

#[test]
fn missing_required_args_exits_2_and_writes_nothing_to_stdout() {
    let out = Command::new(hd_cli_exe())
        .output()
        .expect("应能拉起 hd-cli");

    assert_eq!(code_of(out.clone()), 2, "缺参必须退出 2（EXIT_NO_AUTH）");
    // stdout 只承载 JSONL：用法与错误一律走 stderr。
    assert!(
        out.stdout.is_empty(),
        "缺参时 stdout 必须为空（日志/用法不能污染机器可读通道）：{:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--server") || err.contains("--token-file"),
        "stderr 应指出缺哪个参数：{err}"
    );
}

#[test]
fn help_exits_0_and_prints_usage_to_stderr() {
    let out = Command::new(hd_cli_exe())
        .arg("--help")
        .output()
        .expect("应能拉起 hd-cli");

    assert_eq!(code_of(out.clone()), 0);
    assert!(out.stdout.is_empty(), "help 也不能污染 stdout");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--token-file"),
        "用法里应含 --token-file：{err}"
    );
    assert!(err.contains("退出码"), "应解释退出码语义：{err}");
}

#[test]
fn unreadable_token_file_exits_2() {
    // 构造一个绝不存在的路径（不创建文件）。
    let missing = std::env::temp_dir().join("hd_cli_e2e_absent_token.txt");
    let _ = std::fs::remove_file(&missing);

    let out = Command::new(hd_cli_exe())
        .args([
            "--server",
            "wss://example.invalid/api/v1/devices/ws",
            "--token-file",
            missing.to_str().unwrap(),
        ])
        .output()
        .expect("应能拉起 hd-cli");

    assert_eq!(code_of(out.clone()), 2, "读不到令牌 = 启动配置不可用");
    assert!(out.stdout.is_empty());
    // 🔴 关键安全断言：错误信息只提路径，绝不能把（并不存在的）令牌内容带出去。
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("令牌文件"), "错误应可定位：{err}");
    assert!(!err.contains("hgd_"), "错误输出绝不能出现令牌形态：{err}");
}

#[test]
fn token_file_is_deleted_even_when_connect_fails() {
    // 令牌文件被**读取即 unlink**，与后续连不连得上无关 —— 这条不变量正是
    // 「令牌不留在磁盘上」的全部保证，值得独立断言。
    let dir = std::env::temp_dir().join("hd_cli_e2e_unlink");
    std::fs::create_dir_all(&dir).expect("建临时目录");
    let token_path = dir.join("token.txt");
    std::fs::write(&token_path, "hgd_e2e_dummy_token\n").expect("写令牌文件");

    let out = Command::new(hd_cli_exe())
        .args([
            "--server",
            // 明文 ws 必须配 --dev；这里给 --dev 让它通过地址闸门，
            // 从而真正走到「读令牌 → 尝试连接 → 失败退出」的路径。
            "ws://127.0.0.1:1/api/v1/devices/ws",
            "--dev",
            "--token-file",
            token_path.to_str().unwrap(),
        ])
        .output()
        .expect("应能拉起 hd-cli");

    assert!(
        !token_path.exists(),
        "令牌文件必须已被删除（读后立即 unlink）"
    );
    // 连不上 127.0.0.1:1 → 走重试预算耗尽，退出码应为 3（EXIT_RETRYABLE）。
    // 若实现把它归到别的档，这里会明确失败而不是「恰好非 0 就算过」。
    assert_eq!(
        code_of(out),
        3,
        "连不上服务端应映射为 EXIT_RETRYABLE(3)，与 exit_code 契约一致"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn once_runs_locally_without_server_or_token() {
    // --once 全程离线：不给 --server / --token-file 也能跑，且打印一条终态 JSONL。
    let out = Command::new(hd_cli_exe())
        .args(["--once", "fs.list", "--args", r#"{"path":"."}"#])
        .output()
        .expect("应能拉起 hd-cli");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let first = stdout
        .lines()
        .next()
        .unwrap_or_else(|| panic!("--once 必须往 stdout 打一条终态 JSONL，实际为空"));
    let parsed: serde_json::Value = serde_json::from_str(first)
        .unwrap_or_else(|e| panic!("stdout 首行不是合法 JSON（{e}）：{first}"));

    // 终态载荷的必填字段（与 TaskResultPayload 对齐）。
    for key in ["task_id", "run_id", "tool_event_id", "status"] {
        assert!(parsed.get(key).is_some(), "终态载荷缺少字段 {key}：{first}");
    }
    // 本机找不到 `.` 之外的根时也可能失败，但**必须**有明确 status 可判读。
    let status = parsed["status"].as_str().unwrap_or_default();
    assert!(
        status == "success" || status == "failed",
        "status 必须是 success/failed，实际 {status:?}"
    );
    // 退出码与 status 必须一致（脚本判码依赖这条）。
    let expected = if status == "success" { 0 } else { 1 };
    assert_eq!(code_of(out), expected, "退出码必须与 status 一致");
}

#[test]
fn once_reports_unknown_tool_as_failed_with_exit_1() {
    let out = Command::new(hd_cli_exe())
        .args(["--once", "no.such.tool"])
        .output()
        .expect("应能拉起 hd-cli");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let first = stdout.lines().next().expect("应有终态 JSONL");
    let parsed: serde_json::Value = serde_json::from_str(first).expect("合法 JSON");
    assert_eq!(parsed["status"], "failed", "未知工具必须回 failed：{first}");
    assert_eq!(code_of(out), 1, "工具失败 → EXIT_GENERIC_FAILURE");
}

#[test]
fn bad_args_json_exits_2() {
    let out = Command::new(hd_cli_exe())
        .args(["--once", "fs.list", "--args", "{not json"])
        .output()
        .expect("应能拉起 hd-cli");

    assert_eq!(code_of(out.clone()), 2, "--args 非法是启动配置问题");
    assert!(out.stdout.is_empty(), "解析失败不该产出机器可读结果");
}

#[test]
fn config_dir_is_created_and_isolated() {
    // --config-dir 必须被创建（Agent 会把它指向一个全新的临时路径）。
    let dir = std::env::temp_dir().join("hd_cli_e2e_config_iso");
    let _ = std::fs::remove_dir_all(&dir);

    let token_path = dir.join("token.txt");
    std::fs::create_dir_all(&dir).expect("建目录");
    std::fs::write(&token_path, "hgd_iso_dummy\n").expect("写令牌文件");

    let out = Command::new(hd_cli_exe())
        .args([
            "--server",
            "ws://127.0.0.1:1/api/v1/devices/ws",
            "--dev",
            "--token-file",
            token_path.to_str().unwrap(),
            "--config-dir",
            dir.to_str().unwrap(),
        ])
        .output()
        .expect("应能拉起 hd-cli");

    // 令牌文件在 --config-dir 里也要被删掉（路径解析不该被 config-dir 影响）。
    assert!(!token_path.exists(), "令牌文件必须已被删除");

    // stderr 里应能看到隔离命名空间的名字 —— 这是「没碰生产条目」的可查证据。
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("harness_desktop_cli"),
        "应记录 CLI 独立凭据命名空间（证明未触碰 harness_desktop）：{err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
