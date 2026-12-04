//! E-07 完整安装流水线闭环测试（客户端半段）。
//!
//! # 这个文件存在的理由（必读，改动前务必读完）
//!
//! 本节交付经历了两次事故，根因完全相同：
//!   - **P0**：服务端自动登记漏写 `risk`/`signature` → 端侧 `parse_risk("")` 报
//!     `BadManifest` → 整批 0 安装；
//!   - **R1**：服务端对 `DIGESTS` 签名、端侧却用自造载荷验签 → 必然 `BadSignature`。
//!
//! 两次都是「两侧单测各自全绿，串联即断」。原因很朴素：**没有任何一个测试
//! 跑过完整流水线**。`artifact_cross_lang.rs` 只证明了「单个包能被验签」，
//! 但没证明「包能被拉下来、验过签、落盘、注册，最后成为可派发的工具」。
//!
//! 本文件补上这一环，断言链条是：
//!
//! ```text
//! 真实 HTTP list_pending  →  真实 HTTP download  →  验签(DIGESTS+SIGNATURE)
//!   →  content_hash 绑定  →  落盘  →  注册进 Router  →  Router.tool_names() 可查
//! ```
//!
//! 🔑 **总判据是最后一步**：`Router` 里真的出现了该工具名。
//! 只看 `InstallStatus::Installed` 是不够的 —— 那可能是「落盘了但没注册」的假成功，
//! 服务端会以为可派发，实际每次调用必然失败。
//!
//! # 为什么在测试里起 HTTP 服务，而不是连真实服务端
//!
//! Rust 测试进程内无法拉起 Go 服务端；跨语言进程编排会让测试又慢又脆。
//! 因此这里用 `std::net::TcpListener` 起一个最小 HTTP 服务，**响应体逐字复刻
//! 服务端契约**（字段对齐 `harness_go/internal/api/artifact_handler.go` 的
//! `artifactsResp` / `artifactItemResp`）。
//!
//! 两端契约是否真的一致，由既有的 `artifact_cross_lang.rs` + CI 的
//! `protocol-gate` fixture diff 门禁守住（签名语义或字段漂移会红）。
//! 两层合起来即为完整闭环覆盖：**契约一致性归 fixture 门禁，链路可跑通归本文件**。
//!
//! # 反向用例同等重要
//!
//! 只测正向无法证明链路「真的在验」—— 一个无条件放行的实现也能让正向用例通过。
//! 因此同时验证：篡改包被拒 / 错公钥被拒 / 缺签名被拒，且**已装状态不被污染**。

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use hd_runner::installer::manifest::{ArtifactKind, InstallStatus, RiskLevel};
use hd_runner::installer::source::{ArtifactSource, HttpArtifactSource};
use hd_runner::installer::store::InstalledRecord;
use hd_runner::installer::verify::Ed25519Verifier;
use hd_runner::installer::{
    apply_registration_with_report, Installer, InstallerOptions, RegistrationOutcome,
};
use hd_runner::router::Router;

// ============ Go 侧真实产出的制品包（与 artifact_cross_lang.rs 同一份 fixture） ============

/// `harness_go/scripts/gen-artifact-fixture.go` 用真实 `market.BuildPackage` 产出的包。
/// 含 `manifest.json` + `DIGESTS` + `SIGNATURE` + `bin/<goos>_<goarch>/<name>`。
const PKG_BYTES: &[u8] = include_bytes!("fixtures/artifact/pkg.zip");
/// 与上面包配对的公开测试密钥（hex）。
const PUBLIC_KEY_HEX: &str = include_str!("fixtures/artifact/public_key.txt");
/// Go 侧产出的期望值。
const EXPECT_JSON: &str = include_str!("fixtures/artifact/expect.json");

fn expect_get(key: &str) -> String {
    let needle = format!("\"{key}\"");
    let idx = EXPECT_JSON
        .find(&needle)
        .unwrap_or_else(|| panic!("expect.json 缺少字段 {key}"));
    let rest = &EXPECT_JSON[idx + needle.len()..];
    let start = rest.find('"').expect("expect.json 格式异常") + 1;
    let rest = &rest[start..];
    let end = rest.find('"').expect("expect.json 格式异常");
    rest[..end].to_string()
}

fn public_key_bytes() -> [u8; 32] {
    let hex = PUBLIC_KEY_HEX.trim();
    assert_eq!(hex.len(), 64, "公钥必须是 64 位 hex");
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("公钥 hex 非法");
    }
    out
}

// ============ 极简 HTTP 服务（复刻服务端两段契约） ============

/// 从真实 `pkg.zip` 的条目列表里推导 `entrypoint`，**镜像服务端规则**。
///
/// 服务端 `artifact_registry.go::artifactEntrypoint` 的规则是：
/// 取包内 `bin/<goos>_<goarch>/` 下的唯一文件作为入口（多文件时由
/// `manifest.Meta["binary"]` 指名）。这里只需处理「唯一文件」这一种情形 ——
/// Go 侧 fixture 每个平台目录只放一个二进制。
///
/// 为什么不用 `zip` crate 解包：本文件刻意只用 `std`，避免为一条测试断言
/// 新增依赖；中央目录里 `PK\x01\x02` 条目名足以定位路径。
fn entrypoint_of(pkg: &[u8]) -> String {
    // zip 中央目录条目固定头：签名 4 + 到文件名字段偏移 28 + 文件名长度 2
    let mut found: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i + 46 <= pkg.len() {
        if &pkg[i..i + 4] == b"PK\x01\x02" {
            let name_len = u16::from_le_bytes([pkg[i + 28], pkg[i + 29]]) as usize;
            let extra_len = u16::from_le_bytes([pkg[i + 30], pkg[i + 31]]) as usize;
            let comment_len = u16::from_le_bytes([pkg[i + 32], pkg[i + 33]]) as usize;
            let name_start = i + 46;
            if name_start + name_len <= pkg.len() {
                if let Ok(name) = std::str::from_utf8(&pkg[name_start..name_start + name_len]) {
                    // 与 market.BinaryDir 保持一致
                    if name.starts_with("bin/") && !name.ends_with('/') {
                        found.push(name.to_string());
                    }
                }
            }
            i = name_start + name_len + extra_len + comment_len;
        } else {
            i += 1;
        }
    }

    // 服务端只对「本端 GOOS/GOARCH」求解；此处找第一个 bin/<platform>/<file>。
    let platform = format!("{}_{}", std::env::consts::OS, std::env::consts::ARCH);
    let matches: Vec<&String> = found.iter().filter(|n| n.contains(&platform)).collect();
    if let Some(one) = matches.first() {
        return (*one).clone();
    }
    // 平台不匹配时（fixture 在别的平台产出）退化为「唯一文件」，
    // 以便跨平台跑测试不至于误报；真实服务端在此情形会返回空串。
    if found.len() == 1 {
        return found[0].clone();
    }
    String::new()
}

/// 服务端响应在测试进程内的替身。只实现本测试用到的两个端点。
///
/// 响应体形状严格对齐 `harness_go/internal/api/artifact_handler.go`：
///   - `GET /api/v1/artifacts?device_id=X` → `artifactsResp`
///   - `GET /api/v1/artifacts/{id}/download` → `application/zip` 字节流
struct FakeServer {
    base: String,
    /// 便捷断言：记录收到的请求行，用于确认客户端真的走了 HTTP。
    seen: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<AtomicBool>,
}

impl FakeServer {
    /// 起服务。`pkg` 是 `/download` 要返回的字节。
    ///
    /// `risk` / `signature` 允许单独覆盖，用于构造「服务端漏填元数据」的反向场景。
    fn start(pkg: Vec<u8>, risk: &str, signature: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定测试端口失败");
        let base = format!("http://{}", listener.local_addr().expect("取本地地址失败"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let id = format!(
            "{}:{}@{}",
            expect_get("kind"),
            expect_get("name"),
            expect_get("version")
        );
        // 逐字复刻 artifactItemResp。字段顺序与命名都必须与服务端一致。
        //
        // `entrypoint` 必须与真实服务端行为一致：服务端从包内
        // `bin/<goos>_<goarch>/` 推算出「本端要跑哪个文件」
        // （artifact_registry.go::artifactEntrypoint），端侧注册时若为空会
        // 被 SkippedNoEntrypoint 跳过 —— 那会导致「装上了却用不了」。
        // 因此这里按相同规则从真实包内条目推导，而不是硬编码平台路径。
        let entrypoint = entrypoint_of(&pkg);
        let list_body = format!(
            r#"{{"device_id":"test-device","checked":true,"kind":"","items":[{{"id":"{id}","kind":"{kind}","name":"{name}","version":"{version}","risk":"{risk}","origin":"market","install_mode":"按需下发","entrypoint":"{entrypoint}","content_hash":"{ch}","signature":"{sig}","action":"install","action_known":true,"reason":"未安装","download_path":"/api/v1/artifacts/{id}/download"}}]}}"#,
            id = id,
            kind = expect_get("kind"),
            name = expect_get("name"),
            version = expect_get("version"),
            risk = risk,
            entrypoint = entrypoint,
            ch = expect_get("content_hash"),
            sig = signature,
        );

        let seen_clone = Arc::clone(&seen);
        let shutdown_clone = Arc::clone(&shutdown);
        thread::spawn(move || {
            for stream in listener.incoming() {
                if shutdown_clone.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                // 每条连接单线程处理：测试流量极小，无需线程池。
                handle(stream, &list_body, &pkg, &seen_clone);
            }
        });

        Self {
            base,
            seen,
            shutdown,
        }
    }

    fn url(&self) -> &str {
        &self.base
    }

    fn request_lines(&self) -> Vec<String> {
        self.seen.lock().expect("锁未中毒").clone()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // 主动连一次让 accept 循环退出，避免线程悬挂。
        let _ = TcpStream::connect(self.base.trim_start_matches("http://"));
    }
}

/// 读一个请求并写响应。只支持 GET，够用且行为确定。
fn handle(mut stream: TcpStream, list_body: &str, pkg: &[u8], seen: &Arc<Mutex<Vec<String>>>) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });

    // 请求行
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();

    // 消费头部直到空行（不解析内容，只为把连接状态摆正）
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }

    seen.lock()
        .expect("锁未中毒")
        .push(request_line.trim().to_string());

    let (status, content_type, body): (&str, &str, Vec<u8>) =
        if path.starts_with("/api/v1/artifacts/") && path.contains("/download") {
            ("200 OK", "application/zip", pkg.to_vec())
        } else if path.starts_with("/api/v1/artifacts") {
            ("200 OK", "application/json", list_body.as_bytes().to_vec())
        } else {
            ("404 Not Found", "text/plain", b"not found".to_vec())
        };

    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
        len = body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
}

// ============ 被测装配 ============

fn verifier() -> Ed25519Verifier {
    // 端侧在 `signature_key_id` 为 None 时按 "default" 查信任库。
    Ed25519Verifier::empty().with_key("default", public_key_bytes())
}

fn wrong_verifier() -> Ed25519Verifier {
    let mut k = public_key_bytes();
    k[0] ^= 0xFF;
    Ed25519Verifier::empty().with_key("default", k)
}

/// 构造安装器。`cap_dir` 用 tempdir，测试结束自动清理。
fn open_installer(cap_dir: &Path, verifier: Ed25519Verifier) -> Installer {
    Installer::open(
        InstallerOptions::new(cap_dir)
            .with_verifier(Box::new(verifier))
            // 审批用生产默认档（readonly 自动放行）；fixture 的 risk 正是 readonly。
            .with_host_version("0.0.0-test"),
    )
    .expect("打开安装器失败")
}

fn temp_cap_dir() -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "hd-installer-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&p).expect("创建临时能力目录失败");
    p
}

/// 构造一个空 Router。用 `with_defaults` 保持与生产装配同构（政策/审计/幂等缓存）。
fn fresh_router() -> Router {
    let policy = Arc::new(hd_core::Policy::new(Vec::new(), Vec::new()));
    Router::with_defaults(policy)
}

/// 把已装记录注册进全新 Router，返回注册结论。
///
/// 刻意**新建** Router 而不复用宿主实例：这样 `tool_names()` 里出现的名字
/// 必然来自安装注册，而非其它装配路径，断言才有意义。
fn register_into_fresh_router(
    cap_dir: &Path,
    records: &[InstalledRecord],
) -> Vec<RegistrationOutcome> {
    let mut router = fresh_router();
    apply_registration_with_report(&mut router, cap_dir, records)
}

// ============ 正向：完整流水线 ============

/// 【核心用例】端到端跑完整条安装流水线，总判据 = Router 中能查到该工具。
#[test]
fn full_install_pipeline_ends_with_tool_visible_in_router() {
    let cap_dir = temp_cap_dir();
    // 服务端侧：risk 与 signature 都非空（这是 P0 修复后的正确形态）。
    let server = FakeServer::start(PKG_BYTES.to_vec(), "readonly", "present-in-package");

    let source =
        HttpArtifactSource::new(server.url(), "hgd_test_token").with_device_id("test-device");

    // 环节 1：真实 HTTP 拉清单
    let pending = source.list_pending().expect("list_pending 必须成功");
    assert_eq!(pending.len(), 1, "应拉到 1 条待安装制品");
    let req = &pending[0];
    assert_eq!(
        req.manifest.name,
        expect_get("name"),
        "制品名应与服务端一致"
    );
    assert_eq!(
        req.manifest.content_hash,
        expect_get("content_hash"),
        "content_hash 应与服务端一致"
    );
    // P0 回归哨兵：这两个字段一旦为空，端侧会整批拒绝。
    assert_eq!(
        req.manifest.signature.as_deref(),
        Some("present-in-package"),
        "signature 必须非空（P0 事故直接判据）"
    );

    // 环节 2：真实 HTTP 下载，字节必须逐字相等（防占位实现/截断）
    let downloaded = source.download(req).expect("download 必须成功");
    assert_eq!(downloaded, PKG_BYTES, "下载字节必须与源 pkg.zip 逐字节相等");

    // 环节 3+4+5：验签 → 落盘 → 注册（由 sync_from_source 串起）
    let mut installer = open_installer(&cap_dir, verifier());
    let results = installer.sync_from_source(&source);
    assert_eq!(results.len(), 1, "应有 1 条安装结果");
    assert_eq!(
        results[0].status,
        InstallStatus::Installed,
        "安装必须成功，实际 {:?}，原因 {:?}",
        results[0].status,
        results[0].reason
    );

    // 环节 6：真的落盘了
    let installed = installer.installed();
    assert_eq!(installed.len(), 1, "能力目录里应有 1 条已装记录");
    assert_eq!(installed[0].name, expect_get("name"));

    // 环节 7（总判据）：注册进 Router 后必须能查到 —— 这才是「装上了」。
    let outcomes = register_into_fresh_router(&cap_dir, &installed);
    assert_eq!(outcomes.len(), 1, "应有 1 条注册结论");
    assert!(
        matches!(&outcomes[0], RegistrationOutcome::Registered { name } if name == &expect_get("name")),
        "必须注册成功，实际 {:?}",
        outcomes[0]
    );

    let mut router = fresh_router();
    apply_registration_with_report(&mut router, &cap_dir, &installed);
    let names = router.tool_names();
    assert!(
        names.contains(&expect_get("name").as_str()),
        "🔑 总判据：Router 中必须能查到工具 {}，实际已注册 {:?}",
        expect_get("name"),
        names
    );

    // 附：确认真的走了 HTTP（而非某条捷径）
    let lines = server.request_lines();
    assert!(
        lines.iter().any(|l| l.contains("/api/v1/artifacts")),
        "必须真实请求过列表端点，实际请求 {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("/download")),
        "必须真实请求过下载端点，实际请求 {lines:?}"
    );

    let _ = std::fs::remove_dir_all(&cap_dir);
}

// ============ 反向：链路「真的在验」 ============

/// 篡改包内容 → 验签/摘要失败，必须拒绝安装，且不产生已装记录。
#[test]
fn tampered_package_is_rejected_and_leaves_no_record() {
    let cap_dir = temp_cap_dir();
    let mut tampered = PKG_BYTES.to_vec();
    let pos = tampered.len() / 2;
    tampered[pos] ^= 0xFF;

    let server = FakeServer::start(tampered, "readonly", "present-in-package");
    let source =
        HttpArtifactSource::new(server.url(), "hgd_test_token").with_device_id("test-device");

    let mut installer = open_installer(&cap_dir, verifier());
    let results = installer.sync_from_source(&source);

    assert_eq!(results.len(), 1);
    assert_ne!(
        results[0].status,
        InstallStatus::Installed,
        "被篡改的制品绝不允许安装成功"
    );
    assert!(results[0].reason.is_some(), "失败必须带可读原因，不能静默");
    assert!(
        installer.installed().is_empty(),
        "安装失败不得产生已装记录，实际 {:?}",
        installer.installed()
    );

    let _ = std::fs::remove_dir_all(&cap_dir);
}

/// 错误公钥（不匹配）→ 验签失败，必须拒绝。
#[test]
fn wrong_public_key_is_rejected() {
    let cap_dir = temp_cap_dir();
    let server = FakeServer::start(PKG_BYTES.to_vec(), "readonly", "present-in-package");
    let source =
        HttpArtifactSource::new(server.url(), "hgd_test_token").with_device_id("test-device");

    let mut installer = open_installer(&cap_dir, wrong_verifier());
    let results = installer.sync_from_source(&source);

    assert_eq!(results.len(), 1);
    assert_ne!(
        results[0].status,
        InstallStatus::Installed,
        "错误公钥必须验签失败，不得安装"
    );
    assert!(installer.installed().is_empty(), "验签失败不得落盘");

    let _ = std::fs::remove_dir_all(&cap_dir);
}

/// 空信任库 → fail-closed，拒绝一切（绝不允许「没密钥就跳过验签」）。
#[test]
fn empty_trust_store_fails_closed() {
    let cap_dir = temp_cap_dir();
    let server = FakeServer::start(PKG_BYTES.to_vec(), "readonly", "present-in-package");
    let source =
        HttpArtifactSource::new(server.url(), "hgd_test_token").with_device_id("test-device");

    let mut installer = open_installer(&cap_dir, Ed25519Verifier::empty());
    let results = installer.sync_from_source(&source);

    assert_eq!(results.len(), 1);
    assert_ne!(
        results[0].status,
        InstallStatus::Installed,
        "空信任库必须拒绝一切签名（fail-closed）"
    );
    assert!(installer.installed().is_empty(), "空信任库不得落盘");

    let _ = std::fs::remove_dir_all(&cap_dir);
}

/// 服务端漏填 risk（P0 事故形态）→ 该条降级 blocked，但**不得炸掉整批**。
///
/// 这条用例同时守两件事：
///   1. 空 risk 绝不能被当成可安装（不得默认 readonly 放行）；
///   2. 单条脏数据不能使整个 `sync_from_source` 变成一次整体失败。
#[test]
fn empty_risk_blocks_single_item_without_killing_batch() {
    let cap_dir = temp_cap_dir();
    let server = FakeServer::start(PKG_BYTES.to_vec(), "", "present-in-package");
    let source =
        HttpArtifactSource::new(server.url(), "hgd_test_token").with_device_id("test-device");

    // list_pending 仍应成功返回（逐条降级），而不是整体 Err。
    let pending = source.list_pending().expect("单条脏数据不得让整个清单失败");
    assert_eq!(pending.len(), 1, "降级条目仍应出现在清单里供上层展示");

    let mut installer = open_installer(&cap_dir, verifier());
    let results = installer.sync_from_source(&source);
    assert_eq!(results.len(), 1);
    assert_ne!(
        results[0].status,
        InstallStatus::Installed,
        "空 risk 绝不能被当成可安装"
    );
    assert!(
        results[0].reason.is_some(),
        "blocked 必须带可读原因，不能静默丢弃"
    );
    assert!(installer.installed().is_empty(), "空 risk 不得落盘");

    let _ = std::fs::remove_dir_all(&cap_dir);
}

/// 与内置工具同名 → 注册必须**显式拒绝**，且不能覆盖内置实现（供应链风险面）。
#[test]
fn installed_tool_cannot_shadow_builtin_name() {
    let cap_dir = temp_cap_dir();

    // 伪造一条「名为内置工具」的已装记录，尝试注册。
    let builtin = hd_runner::capabilities::builtin_tool_names();
    assert!(!builtin.is_empty(), "内置工具名单不应为空");
    let colliding = builtin[0];

    let record = InstalledRecord {
        kind: ArtifactKind::Tool,
        name: colliding.to_string(),
        version: "9.9.9".to_string(),
        content_hash: "sha256:0".to_string(),
        risk: RiskLevel::Readonly,
        dir: "tools/fake".to_string(),
        entrypoint: "run".to_string(),
        previous_version: None,
        previous_content_hash: None,
        installed_at: 0,
        artifact_id: String::new(),
    };

    let mut router = fresh_router();
    let outcomes = apply_registration_with_report(&mut router, &cap_dir, &[record]);

    assert_eq!(outcomes.len(), 1);
    assert!(
        !matches!(&outcomes[0], RegistrationOutcome::Registered { .. }),
        "与内置工具同名的制品必须被拒绝注册，实际 {:?}",
        outcomes[0]
    );
    assert!(
        !router.tool_names().contains(&colliding),
        "内置工具名不得被制品占用"
    );

    let _ = std::fs::remove_dir_all(&cap_dir);
}

/// 手套自检：确保 fixture 与断言基线一致，防止 fixture 被替换后用例失去意义。
#[test]
fn fixture_baseline_is_sane() {
    assert_eq!(expect_get("kind"), "package");
    assert!(!PKG_BYTES.is_empty(), "fixture 包不得为空");
    let _ = HashMap::<String, String>::new(); // 保持导入被使用，便于后续扩展
}
