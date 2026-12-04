//! 验签与摘要（文档 §2.6 / §4.2 第 3 步）。
//!
//! ## 🔴 信任模型（与 `harness_go/internal/market` 逐字节同源）
//!
//! 制品是一个 **zip 包**（`pkg.zip`），包内固定三个文件（真源
//! `harness_go/internal/market/format.go:52-59` 的 `ManifestFile` / `DigestsFile` /
//! `SignatureFile` 常量）：
//!
//! ```text
//! manifest.json          — 发布方清单（包内版本，服务端另有一份元数据副本）
//! DIGESTS                — "SHA256" 首行 + 逐行 "<包内相对路径>:<sha256hex>"
//! SIGNATURE              — ed25519 签名（hex），签名对象是 **DIGESTS 文件的原始字节**
//! ```
//!
//! 信任根 = **包内 `DIGESTS` + `SIGNATURE` 这一对**：
//!
//! 1. 发布方用私钥对 `DIGESTS` 原始字节签名（`market.Sign`，format.go:301-304）；
//! 2. 服务端登记制品时把包内 `SIGNATURE` **原样转发**，服务端**从不重新签名**
//!    （「发布方签名、服务端仅转发」是既定信任模型）；
//! 3. 端侧因此只能用 `DIGESTS` 字节当载荷验签 —— 用任何其它载荷（例如本文件底部
//!    保留的 [`signing_payload`] 旧定义）都必然 `BadSignature`。
//!
//! 为什么这个信任根不弱于「签名清单字段」：`DIGESTS` 覆盖包内 `manifest.json` 与
//! 每个 bin 文件的 sha256（`market.BuildDigests`，format.go:285-299），因此签名一旦
//! 通过，包内清单与二进制的完整性同时被钉死；随后再用 `content_hash`（整包 zip 的
//! sha256）把「服务端元数据」与「实际下载到的包」绑定。
//!
//! ## 三条不可绕过的检查，顺序固定
//!
//! 1. **签名存在性**：`manifest.signature`（及包内 `SIGNATURE`）双缺 → 立刻
//!    [`InstallError::MissingSignature`]。这是「未签名的制品一律不可信」的铁律，
//!    **没有任何开关能把它降级成 warn**；
//! 2. **签名有效性**：对 **`DIGESTS` 原始字节**做 ed25519 校验；包内缺 `DIGESTS`
//!    → [`InstallError::MissingDigests`]（没有载荷就无从验签，一律拒绝）；
//! 3. **摘要**：`sha256(下载字节)` 必须逐字等于 `manifest.content_hash`。
//!
//! 顺序不能反：摘要只能证明「内容与清单一致」，**不能证明清单本身可信** ——
//! 攻击者完全可以同时篡改制件与清单里的 `content_hash`。只有先验签，才能把
//! 「包内容」提升为可信事实，此后的摘要比对才有意义。
//!
//! 额外一道（不替代上面任何一条）：验签通过后再核对 `DIGESTS` 逐行与实际包内文件
//! 的 sha256（对齐 `market.verifyDigests`，format.go:171-196）—— 防「签名对、但包内
//! 个别文件被替换」。
//!
//! ## 为什么用 `ring` 而不是 `ed25519-dalek`
//!
//! 本 workspace 的依赖树里 `ring 0.17.14` **已经存在**（tokio-tungstenite 的 rustls
//! 后端）。直接复用它：零新增传递依赖、无需审计第二套密码学实现、端侧体积不增。
//! `ed25519-dalek` 需要新增 `curve25519-dalek`/`zeroize` 等一串箱子，对本项目的
//! 「端侧分发包体积是硬指标」不利。

use std::collections::HashMap;

use crate::installer::manifest::{ArtifactManifest, InstallError, HASH_PREFIX, SIGNATURE_PREFIX};

/// 包内固定文件名：发布方清单（真源 `harness_go/internal/market/format.go:54`）。
pub const MANIFEST_FILE: &str = "manifest.json";
/// 包内固定文件名：摘要清单（真源 `market/format.go:55`，`DigestsFile`）。
pub const DIGESTS_FILE: &str = "DIGESTS";
/// 包内固定文件名：签名（真源 `market/format.go:56`，`SignatureFile`）。
pub const SIGNATURE_FILE: &str = "SIGNATURE";

/// 单包内文件大小上限（与 `market.Parse` 的 `io.LimitReader(rc, 512<<20)` 对齐）。
const MAX_ENTRY_BYTES: u64 = 512 << 20;

/// ⚠️ 旧签名载荷的域分隔标签：**服务端从未采用**，仅保留供历史测试/文档引用。
///
/// 服务端的签名载荷是 `DIGESTS` 文件内容（`market.Sign` 直接签 digests 字节），
/// 而非这里拼出的清单字段串 —— 用这个载荷去验任何真实制品都必然 `BadSignature`。
/// 保留原因见 [`signing_payload`]。
pub const SIGNING_DOMAIN: &str = "hd-artifact-v1";

/// ⚠️ **服务端未采用的旧载荷定义，勿用于验签。**
///
/// 历史设计设想「发布方按清单稳定字段签名」，但 `harness_go` 全仓搜索
/// `hd-artifact-v1` 零匹配 —— 服务端（发布方）实际签的是包内 `DIGESTS` 文件的
/// 原始字节。保留本函数是为了不留下「看不见的历史语义断层」：
///
/// - 它是 [`SIGNING_DOMAIN`] 这个协议常量唯一的产出点，删掉常量就成了无主字符串；
/// - 单测 `legacy_signing_payload_must_not_verify_against_real_package` 用它构造
///   「按旧语义签名」的反向样例，**证明端侧已不再走这条载荷**（回归哨兵）。
#[must_use]
pub fn signing_payload(m: &ArtifactManifest) -> Vec<u8> {
    format!(
        "{SIGNING_DOMAIN}\n{}\n{}\n{}\n{}",
        m.kind.as_str(),
        m.name,
        m.version,
        m.content_hash
    )
    .into_bytes()
}

/// 签名校验端口。
///
/// 抽成 trait 的目的：单测可以注入确定性实现，生产实现（[`Ed25519Verifier`]）
/// 则持有真实信任库。**任何实现都不得在签名缺失时返回 `Ok`** —— 缺失判定在本
/// trait 之外（[`verify_artifact`]）先做，make it impossible 而非「靠实现方自觉」。
pub trait SignatureVerifier: Send + Sync {
    /// 校验 `payload` 上的 `signature`。
    ///
    /// - `key_id`：manifest 的 `signature_key_id`，`None` 表示用默认密钥；
    /// - `signature`：形如 `ed25519:<hex>`（前綴可缺省）。
    fn verify(
        &self,
        key_id: Option<&str>,
        payload: &[u8],
        signature: &str,
    ) -> Result<(), InstallError>;
}

/// 摘要计算端口（单测可替换成固定实现，避免为了「摘要不符」造真实碰撞）。
pub trait ContentHasher: Send + Sync {
    /// 计算 `sha256:<64 hex>`。
    fn content_hash(&self, bytes: &[u8]) -> String;
}

/// 真实的 SHA-256 实现。
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256Hasher;

impl ContentHasher for Sha256Hasher {
    fn content_hash(&self, bytes: &[u8]) -> String {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(bytes);
        format!("{HASH_PREFIX}{}", hex::encode(digest))
    }
}

/// ed25519 验签器（`ring` 后端）。
///
/// `trusted_keys` 是 `key_id → 32 字节公钥`。约定：
/// - manifest 未声明 `signature_key_id` 时使用键 `"default"`；
/// - **信任库为空 = 拒绝一切**（fail-closed）。绝不允许「没有密钥就跳过验签」。
#[derive(Debug, Clone, Default)]
pub struct Ed25519Verifier {
    trusted_keys: HashMap<String, [u8; 32]>,
}

impl Ed25519Verifier {
    /// 空信任库（拒绝一切签名）。仅用于占位，实际装配必须 [`Self::with_key`]。
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// 加入一把受信公钥。
    #[must_use]
    pub fn with_key(mut self, key_id: impl Into<String>, public_key: [u8; 32]) -> Self {
        self.trusted_keys.insert(key_id.into(), public_key);
        self
    }

    /// 受信公钥数量（装配自检用）。
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.trusted_keys.len()
    }
}

/// 默认密钥 ID（manifest 未指定时）。
pub const DEFAULT_KEY_ID: &str = "default";

impl SignatureVerifier for Ed25519Verifier {
    fn verify(
        &self,
        key_id: Option<&str>,
        payload: &[u8],
        signature: &str,
    ) -> Result<(), InstallError> {
        let key_id = key_id.unwrap_or(DEFAULT_KEY_ID);
        let public_key = self
            .trusted_keys
            .get(key_id)
            .ok_or_else(|| InstallError::UnknownSigningKey(key_id.to_string()))?;

        let hex_part = signature
            .strip_prefix(SIGNATURE_PREFIX)
            .unwrap_or(signature)
            .trim();
        let sig_bytes = hex::decode(hex_part)
            .map_err(|e| InstallError::BadSignature(format!("签名非 hex：{e}")))?;

        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key.as_slice())
            .verify(payload, &sig_bytes)
            .map_err(|_| InstallError::BadSignature("ed25519 校验未通过".to_string()))
    }
}

/// 从 `pkg.zip` 字节解出包内文件表（`包内相对路径 → 内容`）。
///
/// 与 `harness_go/internal/market/format.go:94-115` 的 `Parse` 逐条对齐：
/// - 条目名按 `./` 前缀剥离后规范化（Go 侧 `path.Clean(TrimPrefix(ToSlash(name), "./"))`）；
/// - **越界条目名一律硬拒**（`../`、`/../`、绝对路径 → 疑似 zip-slip）；
/// - 单条目读取上限 512MB（与 Go 侧 `io.LimitReader(rc, 512<<20)` 一致）。
///
/// 为什么必须在端侧解包而不能只信服务端元数据：签名载荷 `DIGESTS` 与 `SIGNATURE`
/// 都在包里，不解包就没有信任根可验。
fn read_package(bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>, InstallError> {
    use std::io::Read;

    let reader = std::io::Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(reader)
        .map_err(|e| InstallError::BadPackage(format!("不是合法 zip：{e}")))?;

    let mut files: HashMap<String, Vec<u8>> = HashMap::with_capacity(archive.len());
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| InstallError::BadPackage(format!("读取第 {i} 个条目失败：{e}")))?;

        let raw_name = entry.name().replace('\\', "/");
        let name = normalize_entry_name(&raw_name)?;

        let mut content = Vec::new();
        (&mut entry)
            .take(MAX_ENTRY_BYTES + 1)
            .read_to_end(&mut content)
            .map_err(|e| InstallError::BadPackage(format!("读取包内文件 {name} 失败：{e}")))?;
        if content.len() as u64 > MAX_ENTRY_BYTES {
            return Err(InstallError::BadPackage(format!(
                "包内文件 {name} 超过 {MAX_ENTRY_BYTES} 字节上限"
            )));
        }
        files.insert(name, content);
    }
    Ok(files)
}

/// 规范化包内条目名并做越界判定（对齐 `market/format.go:101-104`）。
fn normalize_entry_name(raw: &str) -> Result<String, InstallError> {
    let trimmed = raw.strip_prefix("./").unwrap_or(raw).trim();
    if trimmed.is_empty() {
        return Err(InstallError::BadPackage(format!("包内条目名为空：{raw:?}")));
    }
    // 目录条目（以 `/` 结尾）不承载内容，用空名占位后由调用方忽略即可；
    // 但路径越界仍必须硬拒。
    let body = trimmed.trim_end_matches('/');
    let is_absolute = body.starts_with('/') || body.contains(':');
    let escapes = body == ".."
        || body.starts_with("../")
        || body.contains("/../")
        || body.ends_with("/..")
        || body.split('/').any(|seg| seg == "..");
    if is_absolute || escapes {
        return Err(InstallError::BadPackage(format!(
            "包内路径越界：{raw:?}（疑似路径穿越，拒绝）"
        )));
    }
    Ok(trimmed.to_string())
}

/// 逐行核对 `DIGESTS` 与实际包内容（对齐 `market.verifyDigests`，format.go:171-196，
/// 并额外要求「包内每个文件都必须被 DIGESTS 覆盖」）。
///
/// 这一步**不替代**签名：它防的是「签名合法、但包内个别文件被替换」（例如服务端在
/// 转发时被中间人换掉 bin）。首行必须是 `SHA256`，每行 `"<包内路径>:<hex>"`。
fn verify_digests(digests: &[u8], files: &HashMap<String, Vec<u8>>) -> Result<(), InstallError> {
    let text = String::from_utf8_lossy(digests);
    let mut listed: Vec<&str> = Vec::new();
    let mut lines = text.lines();
    match lines.next().map(str::trim) {
        Some("SHA256") => {}
        _ => {
            return Err(InstallError::BadDigests(format!(
                "DIGESTS 首行应为 SHA256（实际 {:?}）",
                text.lines().next().unwrap_or("")
            )))
        }
    }
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (name, want) = line
            .split_once(':')
            .ok_or_else(|| InstallError::BadDigests(format!("DIGESTS 行格式非法：{line:?}")))?;
        let content = files
            .get(name)
            .ok_or_else(|| InstallError::BadDigests(format!("DIGESTS 列出的 {name} 在包内缺失")))?;
        let actual = Sha256Hasher
            .content_hash(content)
            .trim_start_matches(HASH_PREFIX)
            .to_ascii_lowercase();
        if !actual.eq_ignore_ascii_case(want.trim()) {
            return Err(InstallError::BadDigests(format!(
                "{name} 内容与 DIGESTS 不一致（期望 {}，实际 {actual}）",
                want.trim()
            )));
        }
        listed.push(name);
    }

    // 纵深防御（比 `market.verifyDigests` 更严）：未被 DIGESTS 列出的文件不在签名覆盖
    // 范围内，等于「包里夹带了不受信任根保护的内容」→ 一律拒绝。
    // `DIGESTS` / `SIGNATURE` 自身不参与摘要（签名对象就是 DIGESTS 字节）。
    for name in files.keys() {
        if name == DIGESTS_FILE || name == SIGNATURE_FILE || name.ends_with('/') {
            continue;
        }
        if !listed.contains(&name.as_str()) {
            return Err(InstallError::BadDigests(format!(
                "包内文件 {name} 未被 DIGESTS 覆盖（签名无法保护它，拒绝）"
            )));
        }
    }
    Ok(())
}

/// 从包内取 `SIGNATURE` 文本（去空白；缺失或空 → `None`）。
fn package_signature(files: &HashMap<String, Vec<u8>>) -> Option<String> {
    files
        .get(SIGNATURE_FILE)
        .map(|b| String::from_utf8_lossy(b).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 完整校验：**先签名存在性 → 再对 DIGESTS 验签 → 再 DIGESTS 逐行比对 → 最后摘要**。
///
/// 这是安装器唯一允许的校验入口。任何绕过它的路径（例如直接比较 hash）都缺少
/// 「清单可信」这一前提，属于安全降级。
///
/// `bytes` 是服务端 `/download` 端点返回的 **pkg.zip 原始字节**
/// （`harness_go/internal/api/artifact_handler.go`，`Content-Type: application/zip`）。
pub fn verify_artifact(
    manifest: &ArtifactManifest,
    bytes: &[u8],
    verifier: &dyn SignatureVerifier,
    hasher: &dyn ContentHasher,
) -> Result<(), InstallError> {
    // ① 签名缺失 → 立即拒绝。绝不因「没有签名就跳过」而放行。
    //    信任根在包里：优先用包内 SIGNATURE；服务端元数据 `manifest.signature`
    //    （服务端登记时把包内 SIGNATURE 原样转发）作为后备，兼容只下发元数据的场景。
    //    两者都没有 → MissingSignature。
    let files = read_package(bytes)?;
    let declared = manifest
        .signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let signature = package_signature(&files)
        .or_else(|| declared.map(str::to_string))
        .ok_or(InstallError::MissingSignature)?;

    // ② 签名载荷 = 包内 DIGESTS 的**原始字节**（服务端 `market.Sign` 的签名对象）。
    //    缺 DIGESTS 时没有载荷可言：不猜、不跳过，直接硬拒。
    let digests = files
        .get(DIGESTS_FILE)
        .ok_or(InstallError::MissingDigests)?;

    verifier.verify(manifest.signature_key_id.as_deref(), digests, &signature)?;

    // ③ DIGESTS 逐行比对实际内容（防「签名对、包内文件被换」）。
    verify_digests(digests, &files)?;

    // ④ 包内容已可信，摘要比对才有效（`content_hash` = 整包 zip 的 sha256）。
    let actual = hasher.content_hash(bytes);
    let expected = manifest.content_hash.trim();
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(InstallError::HashMismatch {
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(())
}

/// 校验制品名与入口路径的安全性（防路径穿越 —— 制品来自网络，名字也是攻击面）。
///
/// 规则刻意保守：
/// - `name` 仅允许 ASCII 字母/数字/`.`/`-`/`_`，且不得以 `.` 开头、不得为空；
/// - `entrypoint` 必须是**相对**路径，不得含 `..` 段，不得是绝对路径或带盘符。
pub fn validate_paths(manifest: &ArtifactManifest) -> Result<(), InstallError> {
    let name = manifest.name.trim();
    if name.is_empty() {
        return Err(InstallError::UnsafeName("制品名为空".into()));
    }
    if name.starts_with('.') {
        return Err(InstallError::UnsafeName(name.to_string()));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(InstallError::UnsafeName(name.to_string()));
    }

    let entry = manifest.entrypoint.trim();
    if entry.is_empty() {
        // 空入口表示「无入口（技能/纯数据制品）」，合法。
        return Ok(());
    }
    let normalized = entry.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return Err(InstallError::UnsafePath(entry.to_string()));
    }
    if normalized
        .split('/')
        .any(|seg| seg == ".." || seg == "." || seg.is_empty())
    {
        return Err(InstallError::UnsafePath(entry.to_string()));
    }
    Ok(())
}

/// 语义化版本比较（只支持 `major.minor.patch`，缺省段按 0 处理）。
///
/// 用于 `min_host_version` 判定与 P4 的版本差量。刻意**不引 `semver` 依赖**：
/// 端侧只需要「能不能装」这一位信息，预发布/构建元数据不参与判定。
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    fn parse(s: &str) -> (u32, u32, u32) {
        let mut it = s.trim().split('.');
        let next = |it: &mut std::str::Split<'_, char>| {
            it.next()
                .map(|p| {
                    p.chars()
                        .take_while(char::is_ascii_digit)
                        .collect::<String>()
                        .parse::<u32>()
                        .unwrap_or(0)
                })
                .unwrap_or(0)
        };
        (next(&mut it), next(&mut it), next(&mut it))
    }
    let (a1, a2, a3) = parse(a);
    let (b1, b2, b3) = parse(b);
    a1.cmp(&b1).then(a2.cmp(&b2)).then(a3.cmp(&b3))
}

/// 客户端版本是否满足 `min_host_version`。
///
/// `min` 为 `None` 视为无要求；`current` 为空串视为「未知」，**按不满足处理**
/// （fail-closed：宁可 blocked 让用户看到原因，也不要装上一个明确声明了版本门槛的制品）。
#[must_use]
pub fn satisfies_min_version(current: &str, min: Option<&str>) -> bool {
    match min.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(_min) if current.trim().is_empty() => false,
        Some(min) => compare_versions(current, min) != std::cmp::Ordering::Less,
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    //! 与 `harness_go/internal/market` **同语义**的最小 `pkg.zip` 构造器（仅测试用）。
    //!
    //! 逐条对齐服务端真源，保证测试验的是「服务端真的会产出的包」：
    //! - 包内文件名：`market/format.go:52-59`（manifest.json / DIGESTS / SIGNATURE）；
    //! - DIGESTS 格式：`market.BuildDigests`（format.go:285-299）；
    //! - 签名对象：`market.Sign`（format.go:301-304），签 DIGESTS 原始字节；
    //! - 组包：`market.BuildPackage`（pack.go:58-79），条目按名稳定排序。

    use std::collections::BTreeMap;
    use std::io::Write;

    use ring::signature::KeyPair;

    use crate::installer::manifest::HASH_PREFIX;
    use crate::installer::verify::{DIGESTS_FILE, MANIFEST_FILE, SIGNATURE_FILE};

    /// 真实 ed25519 密钥对（`ring` 后端，与生产验签同一实现，非假件）。
    pub(crate) struct Signer {
        pub(crate) key_pair: ring::signature::Ed25519KeyPair,
        pub(crate) public: [u8; 32],
    }

    impl Signer {
        pub(crate) fn new() -> Self {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("gen pkcs8");
            let key_pair =
                ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("from pkcs8");
            let mut public = [0u8; 32];
            public.copy_from_slice(key_pair.public_key().as_ref());
            Self { key_pair, public }
        }

        /// 对 DIGESTS 原始字节签名（hex），与 `market.Sign` 一致。
        pub(crate) fn sign_digests_hex(&self, digests: &[u8]) -> String {
            hex::encode(self.key_pair.sign(digests).as_ref())
        }
    }

    /// `sha256:<hex>`（与 [`crate::installer::verify::Sha256Hasher`] 同口径）。
    pub(crate) fn sha256_hash(bytes: &[u8]) -> String {
        format!("{HASH_PREFIX}{}", sha256_hex(bytes))
    }

    /// 裸 hex（DIGESTS 行内格式）。
    pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(bytes))
    }

    /// 对齐 `market.BuildDigests`（format.go:285-299）。
    ///
    /// 注意：`BTreeMap` 天然按名升序迭代，等价于 Go 侧的 `sortStrings`。
    pub(crate) fn build_digests(files: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let mut out = String::from("SHA256\n");
        for (name, content) in files {
            out.push_str(name);
            out.push(':');
            out.push_str(&sha256_hex(content));
            out.push('\n');
        }
        out.into_bytes()
    }

    /// 对齐 `market.BuildPackage`（pack.go:58-79）：条目按名排序、Deflate 压缩。
    pub(crate) fn build_zip(files: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::FileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, content) in files {
                zw.start_file(name.as_str(), opts).expect("start entry");
                zw.write_all(content).expect("write entry");
            }
            zw.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    /// 包内基础文件集：`manifest.json`（占位内容）+ `bin/<entry>`。
    pub(crate) fn base_files(entry: &str, body: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::new();
        files.insert(
            MANIFEST_FILE.to_string(),
            br#"{"kind":"package","name":"placeholder","version":"1.0.0"}"#.to_vec(),
        );
        files.insert(format!("bin/{entry}"), body.to_vec());
        files
    }

    /// 造一个完整制品包；`signer` 为 `None` 时产出未签名包（验证 `MissingSignature`）。
    ///
    /// 返回 `(包字节, 是否带签名)`；整包 `content_hash` 由调用方用 [`sha256_hash`] 计算。
    pub(crate) fn package(entry: &str, body: &[u8], signer: Option<&Signer>) -> Vec<u8> {
        let mut files = base_files(entry, body);
        let digests = build_digests(&files);
        files.insert(DIGESTS_FILE.to_string(), digests.clone());
        if let Some(s) = signer {
            files.insert(
                SIGNATURE_FILE.to_string(),
                s.sign_digests_hex(&digests).into_bytes(),
            );
        }
        build_zip(&files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::manifest::{ArtifactKind, RiskLevel};

    fn manifest(sig: Option<&str>) -> ArtifactManifest {
        ArtifactManifest {
            id: "a1".into(),
            kind: ArtifactKind::Tool,
            name: "read_file".into(),
            version: "1.0.0".into(),
            risk: RiskLevel::Readonly,
            install_mode: Default::default(),
            deps: vec![],
            entrypoint: "bin/read_file".into(),
            content_hash: "sha256:00".into(),
            signature: sig.map(str::to_string),
            signature_key_id: None,
            min_host_version: None,
            origin: None,
            description: None,
        }
    }

    /// 固定实现的验签器：只接受 `ed25519:aa`。
    struct FixedVerifier;
    impl SignatureVerifier for FixedVerifier {
        fn verify(
            &self,
            _key_id: Option<&str>,
            _payload: &[u8],
            signature: &str,
        ) -> Result<(), InstallError> {
            if signature.ends_with("aa") {
                Ok(())
            } else {
                Err(InstallError::BadSignature("test".into()))
            }
        }
    }

    /// 固定摘要器：任何内容都是 `sha256:00`。
    struct FixedHasher;
    impl ContentHasher for FixedHasher {
        fn content_hash(&self, _bytes: &[u8]) -> String {
            "sha256:00".to_string()
        }
    }

    // ---- 与 market 语义同源的包构造（复用 testkit，逐条对齐服务端真源） ----

    /// 造一个「最小 market 包」：`manifest.json` + `bin/<entry>` + DIGESTS（+ 可选 SIGNATURE）。
    ///
    /// `signature_hex` 为 `None` 时**包内不带 SIGNATURE**（用于验证缺失即拒）。
    /// 返回 `(包字节, manifest)`，manifest 的 `content_hash` 已按整包 sha256 填好。
    fn market_package(
        entry: &str,
        body: &[u8],
        signature_hex: Option<&str>,
    ) -> (Vec<u8>, ArtifactManifest) {
        use std::collections::BTreeMap;
        let mut files: BTreeMap<String, Vec<u8>> = testkit::base_files(entry, body);
        let digests = testkit::build_digests(&files);
        files.insert(DIGESTS_FILE.to_string(), digests);
        if let Some(sig) = signature_hex {
            files.insert(SIGNATURE_FILE.to_string(), sig.as_bytes().to_vec());
        }
        let bytes = testkit::build_zip(&files);
        let mut m = manifest(None);
        m.content_hash = testkit::sha256_hash(&bytes);
        (bytes, m)
    }

    #[test]
    fn non_zip_bytes_are_rejected_as_bad_package() {
        let m = manifest(Some("ed25519:aa"));
        let err = verify_artifact(&m, b"not a zip", &FixedVerifier, &FixedHasher).unwrap_err();
        assert!(matches!(err, InstallError::BadPackage(_)), "{err:?}");
        assert!(err.is_fatal(), "解不出信任根必须 fatal");
    }

    #[test]
    fn missing_signature_is_rejected_before_anything_else() {
        // 包内不带 SIGNATURE + manifest 也没有 → 立刻 MissingSignature
        let (bytes, m) = market_package("demo", b"x", None);
        let err = verify_artifact(&m, &bytes, &FixedVerifier, &FixedHasher).unwrap_err();
        assert_eq!(err, InstallError::MissingSignature);

        // 空串与纯空白同样视为缺失
        let mut m = m;
        m.signature = Some("   ".to_string());
        assert_eq!(
            verify_artifact(&m, &bytes, &FixedVerifier, &FixedHasher).unwrap_err(),
            InstallError::MissingSignature
        );
        assert!(InstallError::MissingSignature.is_fatal());
    }

    #[test]
    fn missing_digests_is_rejected() {
        use std::collections::BTreeMap;
        // 有 SIGNATURE，但包里没有 DIGESTS → 无签名载荷可验，必须硬拒（不猜、不跳过）
        let mut files: BTreeMap<String, Vec<u8>> = testkit::base_files("demo", b"x");
        files.insert(SIGNATURE_FILE.to_string(), b"ed25519:aa".to_vec());
        let bytes = testkit::build_zip(&files);
        let mut m = manifest(Some("ed25519:aa"));
        m.content_hash = testkit::sha256_hash(&bytes);

        let err = verify_artifact(&m, &bytes, &FixedVerifier, &FixedHasher).unwrap_err();
        assert_eq!(err, InstallError::MissingDigests);
        assert!(err.is_fatal());
        assert_eq!(err.kind(), "missing_digests");
    }

    #[test]
    fn signature_is_checked_before_hash() {
        // 签名错 + 摘要也对 → 仍必须报签名错（顺序敏感）
        let (bytes, mut m) = market_package("demo", b"x", Some("ed25519:bb"));
        m.content_hash = "sha256:00".to_string(); // FixedHasher 恰好输出这个值
        let err = verify_artifact(&m, &bytes, &FixedVerifier, &FixedHasher).unwrap_err();
        assert!(matches!(err, InstallError::BadSignature(_)), "{err:?}");
    }

    #[test]
    fn hash_mismatch_is_rejected_after_valid_signature() {
        let (bytes, mut m) = market_package("demo", b"x", Some("ed25519:aa"));
        m.content_hash = "sha256:ff".into();
        let err = verify_artifact(&m, &bytes, &FixedVerifier, &FixedHasher).unwrap_err();
        assert!(matches!(err, InstallError::HashMismatch { .. }), "{err:?}");
    }

    #[test]
    fn valid_signature_and_hash_pass() {
        let (bytes, mut m) = market_package("demo", b"x", Some("ed25519:aa"));
        m.content_hash = "sha256:00".to_string();
        verify_artifact(&m, &bytes, &FixedVerifier, &FixedHasher).expect("should pass");
    }

    // ---- R1 核心回归：真实 ed25519 + market 同源包（真密码学，非假件） ----

    /// ✅ 正向：用与 `market.Sign` 完全相同的语义（签 DIGESTS 原始字节）签名 →
    /// 端侧必须验签通过并完成摘要比对。
    #[test]
    fn market_style_digests_signature_passes() {
        let signer = testkit::Signer::new();
        let body = b"#!/bin/sh\necho hi\n";
        let bytes = testkit::package("demo_tool", body, Some(&signer));
        let mut m = manifest(None); // 签名只在包内（服务端元数据可不带）
        m.content_hash = testkit::sha256_hash(&bytes);

        let verifier = Ed25519Verifier::empty().with_key(DEFAULT_KEY_ID, signer.public);
        verify_artifact(&m, &bytes, &verifier, &Sha256Hasher)
            .expect("按 market 语义签 DIGESTS 必须通过");
    }

    /// ❌ 反向（关键哨兵）：用**旧的 `hd-artifact-v1` 载荷**签名 → 必须 `BadSignature`。
    ///
    /// 这条用例直接证明「端侧不再走旧语义」：即使签名本身密码学有效、公钥也受信，
    /// 载荷对不上就必须失败。
    #[test]
    fn legacy_signing_payload_must_not_verify_against_real_package() {
        use std::collections::BTreeMap;

        let signer = testkit::Signer::new();
        let mut m = manifest(None);
        m.name = "demo_tool".into();
        m.content_hash = "sha256:00".into();

        // 旧语义：签 `hd-artifact-v1\n...` 拼出的清单字段串
        let legacy_sig = hex::encode(signer.key_pair.sign(&signing_payload(&m)).as_ref());

        let mut files: BTreeMap<String, Vec<u8>> = testkit::base_files("demo_tool", b"payload");
        let digests = testkit::build_digests(&files);
        files.insert(DIGESTS_FILE.to_string(), digests);
        files.insert(SIGNATURE_FILE.to_string(), legacy_sig.as_bytes().to_vec());
        let bytes = testkit::build_zip(&files);
        m.content_hash = testkit::sha256_hash(&bytes);
        m.signature = Some(format!("{SIGNATURE_PREFIX}{legacy_sig}"));

        let verifier = Ed25519Verifier::empty().with_key(DEFAULT_KEY_ID, signer.public);
        let err = verify_artifact(&m, &bytes, &verifier, &Sha256Hasher).unwrap_err();
        assert!(
            matches!(err, InstallError::BadSignature(_)),
            "旧 hd-artifact-v1 载荷必须验签失败，实际 {err:?}"
        );
        assert!(err.is_fatal(), "验签失败必须 fatal，绝不可降级为告警");
    }

    /// ❌ 反向：DIGESTS 内容被篡改（签名未同步更新）→ 验签失败。
    #[test]
    fn tampered_digests_fails_signature() {
        use std::collections::BTreeMap;

        let signer = testkit::Signer::new();
        let body = b"real bin bytes";
        let mut files: BTreeMap<String, Vec<u8>> = testkit::base_files("demo", body);
        let digests = testkit::build_digests(&files);
        let sig_hex = signer.sign_digests_hex(&digests);

        // 篡改：把 bin/demo 的摘要换成别的内容的摘要
        let tampered = String::from_utf8(digests.clone()).unwrap().replace(
            &testkit::sha256_hex(body),
            &testkit::sha256_hex(b"evil bytes"),
        );
        assert_ne!(
            tampered,
            String::from_utf8(digests).unwrap(),
            "篡改必须生效"
        );

        files.insert(DIGESTS_FILE.to_string(), tampered.into_bytes());
        files.insert(SIGNATURE_FILE.to_string(), sig_hex.into_bytes());
        let bytes = testkit::build_zip(&files);

        // 摘要（整包）刻意对齐，确保失败只能来自验签
        let mut m = manifest(None);
        m.content_hash = testkit::sha256_hash(&bytes);

        let verifier = Ed25519Verifier::empty().with_key(DEFAULT_KEY_ID, signer.public);
        let err = verify_artifact(&m, &bytes, &verifier, &Sha256Hasher).unwrap_err();
        assert!(matches!(err, InstallError::BadSignature(_)), "{err:?}");
    }

    /// ❌ 反向：包内文件被替换（DIGESTS 与 SIGNATURE 都还是原样）→ `BadDigests`。
    ///
    /// 这里刻意把整包 `content_hash` 对齐，证明「摘要相符」并不能掩盖包内篡改。
    #[test]
    fn replaced_package_content_is_rejected_even_if_whole_zip_hash_matches() {
        use std::collections::BTreeMap;

        let signer = testkit::Signer::new();
        let mut files: BTreeMap<String, Vec<u8>> = testkit::base_files("demo", b"good bin");
        let digests = testkit::build_digests(&files);
        let sig_hex = signer.sign_digests_hex(&digests);
        files.insert(DIGESTS_FILE.to_string(), digests);
        files.insert(SIGNATURE_FILE.to_string(), sig_hex.into_bytes());

        // 换掉 bin 内容（DIGESTS / SIGNATURE 原样保留）
        files.insert("bin/demo".to_string(), b"replaced bin".to_vec());
        let bytes = testkit::build_zip(&files);

        let mut m = manifest(None);
        m.content_hash = testkit::sha256_hash(&bytes); // 整包摘要正确

        let verifier = Ed25519Verifier::empty().with_key(DEFAULT_KEY_ID, signer.public);
        let err = verify_artifact(&m, &bytes, &verifier, &Sha256Hasher).unwrap_err();
        assert!(matches!(err, InstallError::BadDigests(_)), "{err:?}");
        assert!(err.is_fatal());
    }

    /// ❌ 反向：包内路径越界（zip-slip）→ `BadPackage`，绝不落盘。
    #[test]
    fn zip_slip_entry_names_are_rejected() {
        use std::collections::BTreeMap;
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        files.insert("../evil.txt".to_string(), b"x".to_vec());
        let bytes = testkit::build_zip(&files);
        let m = manifest(Some("ed25519:aa"));
        let err = verify_artifact(&m, &bytes, &FixedVerifier, &FixedHasher).unwrap_err();
        assert!(matches!(err, InstallError::BadPackage(_)), "{err:?}");
        assert!(err.is_fatal());
    }

    /// ❌ 反向：`content_hash` 与真实包字节不符（真 sha256 路径）→ `HashMismatch`。
    #[test]
    fn content_hash_mismatch_with_real_sha256() {
        let signer = testkit::Signer::new();
        let bytes = testkit::package("demo", b"payload", Some(&signer));
        let mut m = manifest(None);
        m.content_hash = testkit::sha256_hash(b"different bytes");

        let verifier = Ed25519Verifier::empty().with_key(DEFAULT_KEY_ID, signer.public);
        let err = verify_artifact(&m, &bytes, &verifier, &Sha256Hasher).unwrap_err();
        assert!(matches!(err, InstallError::HashMismatch { .. }), "{err:?}");
    }

    /// ❌ 反向：包里夹带一个未被 DIGESTS 覆盖的文件 → `BadDigests`（比服务端更严）。
    #[test]
    fn uncovered_extra_file_is_rejected() {
        use std::collections::BTreeMap;

        let signer = testkit::Signer::new();
        let mut files: BTreeMap<String, Vec<u8>> = testkit::base_files("demo", b"good bin");
        let digests = testkit::build_digests(&files);
        let sig_hex = signer.sign_digests_hex(&digests);
        files.insert(DIGESTS_FILE.to_string(), digests);
        files.insert(SIGNATURE_FILE.to_string(), sig_hex.into_bytes());
        // 夹带：签名覆盖不到的文件
        files.insert("bin/sneaky".to_string(), b"uncovered".to_vec());
        let bytes = testkit::build_zip(&files);

        let mut m = manifest(None);
        m.content_hash = testkit::sha256_hash(&bytes);

        let verifier = Ed25519Verifier::empty().with_key(DEFAULT_KEY_ID, signer.public);
        let err = verify_artifact(&m, &bytes, &verifier, &Sha256Hasher).unwrap_err();
        assert!(matches!(err, InstallError::BadDigests(_)), "{err:?}");
    }

    /// ❌ 反向：未知签名密钥 → `UnknownSigningKey`（公钥来源与校验方式未放宽）。
    #[test]
    fn unknown_key_still_rejected_with_real_package() {
        let signer = testkit::Signer::new();
        let bytes = testkit::package("demo", b"payload", Some(&signer));
        let mut m = manifest(None);
        m.content_hash = testkit::sha256_hash(&bytes);

        let err =
            verify_artifact(&m, &bytes, &Ed25519Verifier::empty(), &Sha256Hasher).unwrap_err();
        assert!(matches!(err, InstallError::UnknownSigningKey(_)), "{err:?}");
    }

    #[test]
    fn signing_payload_is_stable_and_field_ordered() {
        let m = manifest(Some("ed25519:aa"));
        let p = signing_payload(&m);
        assert_eq!(
            String::from_utf8(p).unwrap(),
            "hd-artifact-v1\ntool\nread_file\n1.0.0\nsha256:00"
        );
        // 展示字段变化不影响签名载荷
        let mut m2 = m.clone();
        m2.description = Some("文字说明".into());
        m2.origin = Some("market".into());
        assert_eq!(signing_payload(&m2), signing_payload(&m));
        // 语义字段变化必须改变载荷
        let mut m3 = m.clone();
        m3.version = "2.0.0".into();
        assert_ne!(signing_payload(&m3), signing_payload(&m));
    }

    #[test]
    fn unsafe_names_are_rejected() {
        for bad in ["../etc", "a/b", "", ".hidden", "a b", "让"] {
            let mut m = manifest(Some("ed25519:aa"));
            m.name = bad.to_string();
            assert!(validate_paths(&m).is_err(), "应拒绝：{bad:?}");
        }
        let mut ok = manifest(Some("ed25519:aa"));
        ok.name = "read_file-v1.2".into();
        ok.entrypoint = "bin/read_file".into();
        validate_paths(&ok).expect("合法名应通过");
        // 无入口合法（技能/数据制品）
        ok.entrypoint = String::new();
        validate_paths(&ok).expect("空入口合法");
    }

    #[test]
    fn unsafe_entrypoints_are_rejected() {
        for bad in ["/etc/passwd", "C:/x", "../x", "a/../../b", "a//b"] {
            let mut m = manifest(Some("ed25519:aa"));
            m.entrypoint = bad.to_string();
            assert!(validate_paths(&m).is_err(), "应拒绝入口：{bad:?}");
        }
    }

    #[test]
    fn version_comparison_and_min_host_gate() {
        use std::cmp::Ordering;
        assert_eq!(compare_versions("0.10.0", "0.9.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0", "1.0.1"), Ordering::Less);

        assert!(satisfies_min_version("1.0.0", None));
        assert!(satisfies_min_version("1.0.0", Some("0.9.0")));
        assert!(satisfies_min_version("1.0.0", Some("1.0.0")));
        assert!(!satisfies_min_version("0.8.0", Some("0.9.0")));
        // 未知当前版本 → fail-closed
        assert!(!satisfies_min_version("", Some("0.9.0")));
    }

    #[test]
    fn empty_trust_store_rejects_everything() {
        let v = Ed25519Verifier::empty();
        let err = v
            .verify(None, b"payload", "ed25519:00")
            .expect_err("空信任库必须拒绝");
        assert!(matches!(err, InstallError::UnknownSigningKey(_)), "{err:?}");
    }

    #[test]
    fn real_ed25519_roundtrip_with_ring() {
        use ring::signature::KeyPair;
        // 用 ring 自带的 Ed25519KeyPair 造真签名，验证验签路径确实通了
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).expect("gen");
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("from pkcs8");
        let public = kp.public_key().as_ref().to_vec();
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&public);

        let m = manifest(Some("placeholder"));
        let payload = signing_payload(&m);
        let sig = kp.sign(&payload);
        let sig_hex = format!("{SIGNATURE_PREFIX}{}", hex::encode(sig.as_ref()));

        let verifier = Ed25519Verifier::empty().with_key(DEFAULT_KEY_ID, pubkey);
        verifier
            .verify(None, &payload, &sig_hex)
            .expect("真签名应通过");
        // 篡改载荷必须失败
        let mut tampered = payload.clone();
        tampered[0] ^= 0xff;
        assert!(verifier.verify(None, &tampered, &sig_hex).is_err());
        // 未知 key_id 必须失败
        assert!(verifier.verify(Some("other"), &payload, &sig_hex).is_err());
    }

    #[test]
    fn sha256_hasher_matches_known_vector() {
        // 空串的 sha256 是公开常量，钉死它防止有人把算法换掉
        let h = Sha256Hasher.content_hash(b"");
        assert_eq!(
            h,
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let h2 = Sha256Hasher.content_hash(b"abc");
        assert_eq!(
            h2,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
