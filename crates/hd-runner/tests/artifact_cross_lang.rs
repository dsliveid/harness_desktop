//! 跨端制品验签门禁：**直接消费 Go 侧 `harness_go` 真实产出的制品包**。
//!
//! # 为什么必须有这个文件（R1 缺陷的教训，改动前务必读完）
//!
//! R1 事故的形态是：服务端 `market.Sign` 对 **`DIGESTS` 原始字节** 签名，而端侧旧实现
//! 用自造载荷 `hd-artifact-v1\n<kind>\n<name>\n<version>\n<content_hash>` 验签。
//! 两侧的**单元测试各自全绿**，因为每一侧都只在跟自己的假设对齐；一旦串联，
//! 任何真实制品必然 `BadSignature` —— **没有任何测试用「对方的真实产出」喂过自己的验签器**。
//!
//! 本文件补上这一环：fixture 由 `harness_go/scripts/gen-artifact-fixture.go` 调用
//! 真实的 `market.BuildPackage` 产出（固定测试密钥，逐字节可复现），这里直接验签。
//!
//! ## 回归方式（CI 门禁已落地）
//!
//! ```text
//! # 1. 在 harness_go 侧重新生成（服务端改了包格式/签名语义就必须重跑）
//! cd ../harness_go && go run scripts/gen-artifact-fixture.go \
//!     -out ../harness_desktop/crates/hd-runner/tests/fixtures/artifact
//! #    或直接跑封装脚本：.\scripts\gen-artifact-fixture.ps1
//! # 2. 在 harness_desktop 侧验证
//! cargo test -p hd-runner --test artifact_cross_lang
//! ```
//!
//! `.github/workflows/ci.yml` 的 `protocol-gate` job 已把本 fixture 纳入漂移门禁：
//!   - 「校验 fixtures 改动须有 protocol-sync 标签」把本目录列入 `GUARDED`，
//!     手改 fixture 必须带 `protocol-sync` 标签才放行；
//!   - 「跨仓重新生成 fixtures 并比对」在配置 `HARNESS_GO_TOKEN` 时会真正调用
//!     `scripts/gen-artifact-fixture.go` 重新生成并 `git diff --exit-code`，
//!     不一致即失败 —— 这是唯一能证明 fixture 反映当前服务端实现的手段；
//!   - 「制品跨端验签门禁」直接跑本测试文件。
//!
//! ⚠️ fixture 里的密钥是**公开的测试密钥**，仅用于门禁，绝不能用于真实发布。

use hd_runner::installer::manifest::{ArtifactKind, ArtifactManifest, InstallMode, RiskLevel};
use hd_runner::installer::verify::{verify_artifact, Ed25519Verifier, Sha256Hasher};

/// Go 侧 `market.BuildPackage` 真实产出的制品包字节。
const PKG_BYTES: &[u8] = include_bytes!("fixtures/artifact/pkg.zip");
/// Go 侧产出的固定测试公钥（hex）。
const PUBLIC_KEY_HEX: &str = include_str!("fixtures/artifact/public_key.txt");
/// Go 侧产出的期望值（kind / name / version / content_hash / risk）。
const EXPECT_JSON: &str = include_str!("fixtures/artifact/expect.json");

/// 解析 Go 侧产出的 expect.json（只用最简单的取值，不引 serde_json 之外的依赖）。
fn expect_get(key: &str) -> String {
    // expect.json 是扁平对象，形如 "kind": "package"。这里只做最小定位，避免为
    // 一个测试夹具引入额外的反序列化结构体。
    let needle = format!("\"{key}\"");
    let idx = EXPECT_JSON
        .find(&needle)
        .unwrap_or_else(|| panic!("expect.json 缺少字段 {key}: {EXPECT_JSON}"));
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

/// 按 Go 侧真实产出构造端侧 manifest（模拟服务端 `/api/v1/artifacts` 列表项）。
fn manifest_from_expect() -> ArtifactManifest {
    ArtifactManifest {
        id: format!(
            "{}:{}@{}",
            expect_get("kind"),
            expect_get("name"),
            expect_get("version")
        ),
        kind: ArtifactKind::Tool,
        name: expect_get("name"),
        version: expect_get("version"),
        risk: RiskLevel::Readonly,
        install_mode: InstallMode::OnDemand,
        deps: Vec::new(),
        entrypoint: String::new(),
        content_hash: expect_get("content_hash"),
        // 签名存在性由 verify_artifact 自身从包内 SIGNATURE 判定；这里给非空，
        // 模拟「服务端列表已下发签名」的正向场景。
        signature: Some("present-in-package".to_string()),
        signature_key_id: None,
        min_host_version: None,
        origin: Some("market".to_string()),
        description: None,
    }
}

fn verifier() -> Ed25519Verifier {
    // 端侧在 manifest.signature_key_id 为 None 时按 `"default"` 查信任库
    // （verify.rs 的签名密钥选择逻辑），因此这里必须注册到同名 key，
    // 否则会先撞 UnknownSigningKey 而不是真正走到验签。
    Ed25519Verifier::empty().with_key("default", public_key_bytes())
}

/// 【核心门禁】Go 侧真实产出的制品包，必须能通过端侧验签。
///
/// 这是 R1 缺陷的直接回归哨兵：若任一侧改了签名载荷语义而另一侧没跟，
/// 本用例立刻失败。
#[test]
fn go_produced_package_passes_rust_verification() {
    let m = manifest_from_expect();
    let result = verify_artifact(&m, PKG_BYTES, &verifier(), &Sha256Hasher);
    assert!(
        result.is_ok(),
        "Go 侧 market 真实产出的制品包必须能通过端侧验签，实际失败：{:?}\n\
         若此处失败，通常是两端签名载荷语义再次漂移 —— \
         请对比 harness_go/internal/market/format.go::Sign 与 \
         hd-runner/installer/verify.rs 的验签载荷。",
        result.err()
    );
}

/// 篡改包内字节 → 必须验签失败（证明验签不是空转）。
///
/// 翻转 zip 中部的一个字节：既不破坏 zip 中央目录（仍可解出 DIGESTS 参与验签），
/// 又足以让 `content_hash` 与包内文件摘要对不上。
#[test]
fn tampered_package_fails_verification() {
    let m = manifest_from_expect();
    let mut tampered = PKG_BYTES.to_vec();
    // 取中部偏移，避开 zip 头与结尾中央目录。
    let pos = tampered.len() / 2;
    tampered[pos] ^= 0xFF;

    let result = verify_artifact(&m, &tampered, &verifier(), &Sha256Hasher);
    assert!(result.is_err(), "被篡改的制品包绝不允许通过验签");
}

/// content_hash 与包不匹配 → 必须失败（证明摘要绑定生效）。
#[test]
fn mismatched_content_hash_fails_verification() {
    let mut m = manifest_from_expect();
    m.content_hash =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string();

    let result = verify_artifact(&m, PKG_BYTES, &verifier(), &Sha256Hasher);
    assert!(result.is_err(), "content_hash 不匹配时必须拒绝");
}

/// 空信任库 = 拒绝一切（fail-closed），绝不允许「没有密钥就跳过验签」。
#[test]
fn empty_trust_store_rejects_everything() {
    let m = manifest_from_expect();
    let result = verify_artifact(&m, PKG_BYTES, &Ed25519Verifier::empty(), &Sha256Hasher);
    assert!(
        result.is_err(),
        "信任库为空时必须拒绝一切签名（fail-closed）"
    );
}

/// 用**错误的**公钥验签 → 必须失败（证明真的是用对应公钥校验，而非无条件放行）。
#[test]
fn wrong_public_key_fails_verification() {
    let m = manifest_from_expect();
    let mut wrong = public_key_bytes();
    wrong[0] ^= 0xFF;
    let v = Ed25519Verifier::empty().with_key("wrong", wrong);

    let result = verify_artifact(&m, PKG_BYTES, &v, &Sha256Hasher);
    assert!(result.is_err(), "错误公钥必须验签失败");
}

/// 期望值自检：确保 fixture 真的是「Go 侧 package 制品」，且字段齐全。
///
/// 防止 fixture 被误替换成别的形态后，上面的正向用例变成「验了一个不该验的东西」。
#[test]
fn fixture_expectations_are_consistent() {
    assert_eq!(expect_get("kind"), "package", "Go 侧制品 kind 应为 package");
    assert_eq!(expect_get("name"), "crosslang");
    assert_eq!(expect_get("version"), "1.0.0");
    let hash = expect_get("content_hash");
    assert!(
        hash.starts_with("sha256:") && hash.len() == 7 + 64,
        "content_hash 必须是 sha256:<64 hex>，实际 {hash}"
    );
    assert_eq!(expect_get("risk"), "readonly", "risk 必须非空且可解析");
    assert!(!PKG_BYTES.is_empty(), "fixture pkg.zip 不得为空");
}
