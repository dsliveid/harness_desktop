//! 进程树回收的真实验证：**孙进程必须被杀掉**。
//!
//! ## 为什么必须有这个测试文件
//!
//! `tokio::process::Child::kill()` 只杀直接子进程。真实命令几乎都会派生孙进程
//! （`sh -c "a | b"`、`go test` 的测试二进制、`npm` 的子 node）。只杀直接子进程的
//! 后果是「用户看到工具已取消，但机器上还有东西在跑」—— 继续占 CPU、继续写文件。
//!
//! 这是本项目在服务端已经踩过的坑，端侧必须用**真实进程**验证，不能只测纯逻辑。
//!
//! ## 测试手法
//!
//! 起一个「父进程 → 孙进程」的结构，父进程先退出（或被杀），然后检查孙进程是否
//! 也被清理。为了让测试稳定可重复：
//!
//! - Windows 用 `cmd /c` 派生子进程写标记文件；
//! - Unix 用 `sh -c` 同理。
//!
//! 断言落在**文件是否被创建/更新**上，而不是去 `ps` 里查进程名
//! （进程名匹配在不同平台/时机下都不稳定，是我们踩过的坑）。

use std::time::Duration;

use hd_command::proctree::{self, Program};

/// 平台相关的「起一个长期运行的子进程树」的命令。
///
/// 返回 `(cmd, args)`：执行后会派生一个每隔 100ms 触碰一次的孙进程。
fn spawn_tree_writer(marker: &std::path::Path) -> (String, Vec<String>) {
    let m = marker.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        // 外层 cmd 立刻退出 → 内层 powershell 成为"被遗弃的孙进程"，
        // 它会持续写 marker 文件。若进程树回收正确，marker 不应继续长大。
        (
            "cmd".to_string(),
            vec![
                "/c".to_string(),
                "start".to_string(),
                "/b".to_string(),
                "powershell".to_string(),
                "-NoProfile".to_string(),
                "-Command".to_string(),
                format!(
                    "for($i=0;$i -lt 100;$i++){{ Add-Content -Path '{m}' -Value 'x'; Start-Sleep -Milliseconds 100 }}"
                ),
            ],
        )
    }
    #[cfg(unix)]
    {
        // sh 后台起一个持续写文件的孙进程，然后 sh 自己立刻退出。
        (
            "sh".to_string(),
            vec![
                "-c".to_string(),
                format!("(for i in $(seq 1 100); do echo x >> '{m}'; sleep 0.1; done) & exit 0"),
            ],
        )
    }
}

/// 🔴 杀掉父进程后，孙进程必须一并停止。
///
/// 做法：让命令树持续写 marker 文件；杀掉整棵树后等待一段时间，
/// marker 大小不应再增长。
#[tokio::test]
async fn killing_tree_stops_grandchild_writes() {
    let tmp = std::env::temp_dir().join(format!(
        "hd-cmd-tree-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let marker = tmp.join("marker.txt");

    let (cmd, args) = spawn_tree_writer(&marker);
    let program = Program { cmd, args };

    let (mut child, killer) = proctree::spawn(&program, &tmp).expect("spawn 命令树");

    // 等孙进程开始写（给足启动时间，Windows 上 powershell 冷启动较慢）
    let mut appeared = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if marker.exists() {
            appeared = true;
            break;
        }
    }

    // 杀整棵树（模拟超时/取消路径）
    let killed = killer.kill_tree();
    let _ = child.wait().await;

    if !appeared {
        // 环境不支持（例如 powershell 被策略禁用）：不算失败，
        // 但要明确跳过而不是静默通过 —— 输出到 stderr 便于排障。
        eprintln!("跳过：孙进程未能启动（环境限制），本平台无法验证进程树回收");
        let _ = std::fs::remove_dir_all(&tmp);
        return;
    }

    assert!(
        killed,
        "平台应能执行整树回收（kill_tree 返回 false 表示能力不可用）"
    );

    // 记录杀完瞬间的大小，再等一会儿看是否还在长。
    // 留一点余量：杀进程本身有延迟，第一次读可能还没完全停。
    tokio::time::sleep(Duration::from_millis(600)).await;
    let size_a = std::fs::metadata(&marker).map(|m| m.len()).unwrap_or(0);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let size_b = std::fs::metadata(&marker).map(|m| m.len()).unwrap_or(0);

    let _ = std::fs::remove_dir_all(&tmp);

    assert_eq!(
        size_a, size_b,
        "🔴 孙进程仍在写文件（{size_a} → {size_b} 字节）：整树回收失效。\
         只杀直接子进程会让孙进程变孤儿继续运行。"
    );
}

/// 正常退出后 `kill_tree` 必须幂等（不 panic、不报错）。
#[tokio::test]
async fn kill_after_normal_exit_is_noop() {
    let tmp = std::env::temp_dir().join(format!("hd-cmd-noop-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("mkdir");

    #[cfg(windows)]
    let (cmd, args) = (
        "cmd".to_string(),
        vec!["/c".to_string(), "echo".to_string(), "hi".to_string()],
    );
    #[cfg(unix)]
    let (cmd, args) = (
        "sh".to_string(),
        vec!["-c".to_string(), "echo hi".to_string()],
    );

    let program = Program { cmd, args };
    let (mut child, killer) = proctree::spawn(&program, &tmp).expect("spawn");
    let _ = child.wait().await;

    // 进程已退出，kill_tree 应是安全的 no-op
    let _ = killer.kill_tree();
    let _ = killer.kill_tree();

    let _ = std::fs::remove_dir_all(&tmp);
}
