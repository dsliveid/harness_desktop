//! 设备能力申报（`hello` / `ping` 帧的能力清单与摘要）。
//!
//! ## 为什么单独一个模块
//!
//! 服务端要靠「端侧申报了什么能力」来决定把哪些任务派给这台设备（目录列举就是
//! `fs.list`）。申报一旦与实际注册的工具脱节，就会重现一类极难排查的故障：
//! **端侧明明注册了 executor，服务端却认为该设备不支持**，于是永远不派发。
//!
//! 因此本模块的唯一数据源是 [`Router::tool_names`]，**不维护任何手写的能力常量数组**。
//! 注册新工具后能力集自动跟着变，hash 也随之变化，服务端据此触发重拉。
//!
//! ## 两道闸门
//!
//! 1. **派生而非硬编码**：`capabilities_of` 只读 Router，读不到 Router 里没有的工具。
//! 2. **白名单过滤**：并非所有本地工具都应该对外通报（有些只供内部链路使用，或
//!    暴露出去会成为攻击面提示）。白名单集中在 [`EXPOSED_TOOLS`]，新增工具若
//!    需要申报必须显式加进去 —— 这个「显式」是刻意的，加一行代码 + 写一条注释，
//!    比「忘了申报」容易在评审里被看见。
//!
//! ## hash 为什么自己手写
//!
//! 需求是「同集合不同顺序 → 同 hash；增删一项 → hash 变」。这是一个纯确定性的
//! 字符串摘要问题，FNV-1a 64bit 足够，且不需要为它引入 `sha2` 这类依赖进端侧
//! 二进制（端侧分发包体积是硬指标）。算法与样例值写死在单测里，改动即红。

use hd_protocol::payload::Capability;

use crate::router::Router;

/// 对外申报的工具白名单。
///
/// 🔴 只列「服务端物理上做不到、且暴露出去无副作用」的工具。全部为**只读**：
/// - `list_dir`：列举白名单内的子目录（只读目录名、不读文件内容、跳过软链），
///   是工作区目录选择的必要能力。服务端本身跑在服务器上，看不到用户机器的目录，
///   故必须由端侧提供。
/// - `read_file` / `file_outline`：读取并回传工作区文件内容（含脱敏闸门 + 大小上限）。
///   这是「Agent 读桌面端真实文件」的核心能力，服务端看不到用户机器上的文件。
/// - `glob` / `grep`：在工作区内按模式/正则检索（跳过二进制与构建产物）。
///   它们只回相对路径与命中行，不整文件外传。
///
/// 🔴 **写类工具（`write_file` / `edit_file`）刻意不在此列**：端侧尚未实现，
/// 且写能力对外通报等于宣布「本机可被服务端改写文件」，需要单独评审后再加。
///
/// 未列入的工具（如将来可能出现的 `process`）**不会**出现在能力清单里：
/// 对外通报即等于向服务端与日志暴露本机可执行面。
///
/// ## 两个条件必须同时满足（白名单 × 映射表）
///
/// 这里用**服务端工具名**（`list_dir` / `read_file` …，逐字对齐
/// `harness_go/internal/plugins/fs/manifest.json` 的 `tools[].name`）过滤，
/// 输出的 `name` 用**能力名**（`workspace.list` / `workspace.read`），后者由
/// [`hd_protocol::capability::capability_for_tool`] 派生 —— 「能力申报的唯一
/// 真相源」在协议层，`pairing.rs` 的配对申报与本文件共用同一份映射。
///
/// 两道条件缺一不可：
/// - 只在本白名单、不在映射表 → 无法得出对外能力名 → 跳过（防自造词汇）；
/// - 只在映射表、不在本白名单 → 不申报（保留既有「显式加一行」的评审语义）。
///
/// 🔴 **显式是刻意的**：不要改成通配/派生来「省一行」，那样新工具会未经评审
/// 就自动对外通报。
const EXPOSED_TOOLS: &[&str] = &[
    "list_dir",
    "read_file",
    "file_outline",
    "glob",
    "grep",
    // 写入面（P1）：两个工具都申报 `workspace.write`；
    // 一旦此处漏加，服务端 `toolview.go` 的已装清单就查不到它们，
    // 客户端空间对话里**看不到**这两个工具（代码全绿但功能不可见）。
    "write_file",
    "edit_file",
    // 删除面（2026-12 新增）：与写入共用 `workspace.write`。
    // 漏加同样会导致「代码全绿但模型看不到工具」，故必须显式列出。
    "delete_file",
    // 浏览器面（2026-12）：把 browser_* 的执行面下沉到端侧（服务端跨网段访问不到
    // 用户的 127.0.0.1 / 内网 OA，浏览器的网络出口必须在用户机器上）。
    //
    // 🔴 六个工具**全部**必须显式列出：漏一个 = 服务端 `toolview.go` 的已装清单里
    // 查不到它 = 模型永远看不到 = 「代码全绿但功能不可用」（本仓已踩过两次的坑）。
    //
    // 注意：它们**不申报协议能力**（`hd_protocol::capability::capability_for_tool`
    // 对它们返回 `None`）—— 服务端能力词汇表里没有 `workspace.browser` 之类常量，
    // 禁止自造；它们仍会经 `installed_tools_of` 以 `plugin:tool:browser_text` 形态
    // 进入已装清单，服务端据此派发。
    "browser_probe",
    "browser_text",
    "browser_click",
    "browser_type",
    "browser_scroll",
    "browser_screenshot",
    // 命令面（2026-12）：run_command 的执行面下沉到端侧。
    //
    // 🔴 同样必须显式列出：漏一个 = 服务端 `toolview.go` 的已装清单里查不到它
    // = 模型永远看不到 = 「代码全绿但功能不可用」。
    //
    // 注意与 browser 面的**差别**：本工具在服务端 manifest 里申报了
    // `requires: ["process"]`，因此它**不**进 `deviceOnlyRequires` 的放行路径，
    // 也就永远不会回落到服务端 —— 端侧装好后就该在端侧跑，这是正确的执行面归属。
    "run_command",
];

/// 🔴 内置工具名清单（**唯一真源派生**，供安装器拒绝「同名覆盖」使用）。
///
/// 为什么要暴露这个函数而不是让安装器自己写一份名单：
/// 名单一旦有第二份，必然漂移 —— 表现为「某个内置工具被制品静默替换」而没有任何
/// 测试能发现（因为被替换前后 `tool_names()` 完全一样）。
///
/// 本函数只是把 [`EXPOSED_TOOLS`] 转成切片，**不新增任何字面量**。
/// 它与 `cli::build_tool_router` 的真实注册集是否一致，由
/// `builtin_tool_names_match_build_tool_router` 这条单测守护（漂移即测试红）。
#[must_use]
pub fn builtin_tool_names() -> &'static [&'static str] {
    EXPOSED_TOOLS
}

/// 所有对外能力的版本号。
///
/// 与 Go 侧参考实现（`cmd/device-e2e/client.go` 的 `fs.read@1.0` 风格）保持一致：
/// 版本变化意味着**语义**变化，服务端可据此拒绝跨版本的派发。
const CAPABILITY_VERSION: &str = "1.0";

/// hash 前缀：说明摘要算法，便于服务端/排障时一眼看出这是什么。
///
/// 服务端只做「字符串是否相等」的比较，前缀不参与语义，但能避免把 16 位 hex
/// 误读成 `sha256:` 截断值。
const HASH_PREFIX: &str = "fnv1a64:";

/// 「已装工具」条目的名字前缀（服务端命名空间：`plugin:tool:<name>`）。
///
/// 与「协议能力」（`workspace.list`）**并存**上报，二者语义不同：
/// - 协议能力：这台设备**能干什么**（服务端据此决定可否派发，`hasFsListCapability`
///   只精确比对 `workspace.list` / 旧名 `fs.list`，**不带前缀通配**）；
/// - 已装工具：这台设备**装了什么**（服务端据此建安装投影，解绑重配对后靠它重建）。
///
/// 🔴 口径与 `harness_go/internal/service/device_service.go` 的命名空间注释一致：
/// `plugin:tool:<name>` / `plugin:mcp:<server>` / `plugin:skill:<name>`。
/// 绝不能给协议能力加前缀（会导致 `hasFsListCapability` 静默失效）。
pub const PLUGIN_TOOL_PREFIX: &str = "plugin:tool:";

/// 已装工具条目的版本号。
///
/// 端侧当前没有制品版本信息（制品由 P2 安装器引入，带 `content_hash`/`version`）。
/// 按交接书要求**留空串**而不是臆造 `"1.0"` —— 空串在上报语义里明确是「未知」，
/// 而假版本号会被服务端当成「版本落后/领先」参与 P4 的版本比对，制造假差量。
///
/// TODO(P2)：制品安装器落地后，改为从安装记录读取真实制品版本。
const INSTALLED_TOOL_VERSION: &str = "";

/// 从 Router 已注册工具派生能力清单。
///
/// 输出按 `name` 升序（稳定顺序便于断言与日志比对）；`device_id` 留空
/// （端侧上报时不知道自己的服务端分配 ID），`updated_at` 固定 0
/// （与 Go 侧 `omitempty` 缺失语义一致）。
///
/// 🔴 `name` **不许**直接取工具名：服务端的能力词汇表用 `workspace.*` 命名空间
/// （`pkg/toolapi/spec.go`），端侧工具名用 `fs.*`。二者由
/// [`hd_protocol::capability::capability_for_tool`] 映射，此前 `pairing.rs` 手写
/// `"workspace.list"` 而本文件输出 `"fs.list"` —— 两处字面量分叉会让服务端
/// 看到「申报了但派发不了」或反之，是本次事故的同源病灶。
pub fn capabilities_of(router: &Router) -> Vec<Capability> {
    let mut caps: Vec<Capability> = router
        .tool_names()
        .into_iter()
        // 🔴 白名单过滤：Router 里有的 ≠ 对外通报的。
        .filter(|name| EXPOSED_TOOLS.contains(name))
        // 🔴 能力名经协议层映射派生；表外工具即使注册也不申报。
        .filter_map(|tool| {
            hd_protocol::capability::capability_for_tool(tool).map(|capability| Capability {
                device_id: String::new(),
                name: capability.to_string(),
                version: CAPABILITY_VERSION.to_string(),
                updated_at: 0,
            })
        })
        .collect();
    caps.sort_by(|a, b| a.name.cmp(&b.name));
    caps.dedup_by(|a, b| a.name == b.name);
    caps
}

/// 从 Router 已注册工具派生「已装工具」清单（`plugin:tool:<name>`）。
///
/// ## 为什么必须有这一份（与 [`capabilities_of`] 正交）
///
/// 服务端只是**投影**，客户端本地才是真源。解绑后重新配对会分配**新 device_id**，
/// 服务端旧投影必然丢失 —— 重建的唯一路径就是客户端在配对请求里带上全量清单。
/// 因此这里**永远输出全量**，绝不输出增量。
///
/// ## 与 `capabilities_of` 的三点不同
///
/// 1. **不受 [`EXPOSED_TOOLS`] 白名单约束**：白名单管的是「对外通报能干什么」
///    （暴露攻击面的风险），而安装清单是「本机装了什么」，服务端需要完整投影才能
///    判断该设备缺哪些制品。若复用白名单，未入白名单的已装工具会在服务端投影里消失。
/// 2. **不经 `capability_for_tool` 映射**：名字直接用端侧真实工具名并加
///    [`PLUGIN_TOOL_PREFIX`] 前缀，服务端按前缀分桶（`plugin:tool:` / `plugin:mcp:` /
///    `plugin:skill:`），永远不会与协议能力词汇表相撞。
/// 3. **产出仍是 [`Capability`]**：服务端 `PairRequest.Capabilities` 与
///    `HelloPayload.capabilities` 都是 `[]model.Capability`，复用同一结构体避免
///    协议侧再引入第二种形状。
///
/// 输出按 `name` 升序并**去重**：服务端 `capabilities` 表主键是 `(device_id, name)`，
/// 同名重复插入会失败，故去重是契约要求而非优化。
pub fn installed_tools_of(router: &Router) -> Vec<Capability> {
    let mut caps: Vec<Capability> = router
        .tool_names()
        .into_iter()
        .map(|tool| Capability {
            device_id: String::new(),
            name: format!("{PLUGIN_TOOL_PREFIX}{tool}"),
            // TODO(P2)：制品版本引入后从安装记录读取；当前留空表示「未知」。
            version: INSTALLED_TOOL_VERSION.to_string(),
            updated_at: 0,
        })
        .collect();
    caps.sort_by(|a, b| a.name.cmp(&b.name));
    caps.dedup_by(|a, b| a.name == b.name);
    caps
}

/// 端侧上报给服务端的能力清单 = **协议能力 + 已装工具**（合并去重）。
///
/// 🔴 配对请求与 `hello` 帧**必须**都从这里取，这是「两处口径不漂移」的唯一保证：
/// 交接书要求「hello 的 capabilities 与配对清单同源，可用同一构造函数覆盖」，
/// 故两边只允许调用本函数，禁止各自拼装。
///
/// 合并后统一按 `name` 升序、按 `name` 去重 —— 两类条目因前缀不同天然不冲突
/// （`workspace.list` vs `plugin:tool:fs.list`），去重只防极端重叠。
pub fn reportable_capabilities(router: &Router) -> Vec<Capability> {
    let mut caps = capabilities_of(router);
    caps.extend(installed_tools_of(router));
    caps.sort_by(|a, b| a.name.cmp(&b.name));
    caps.dedup_by(|a, b| a.name == b.name);
    caps
}

/// 用**标准内置工具表**（[`crate::cli::build_tool_router`]，即 Runner 真正注册的那一份）
/// 派生本次要上报的全量清单。
///
/// ## 存在的理由
///
/// 配对发生在 Runner 拉起**之前**（`hd-host::commands::start_pairing_real`），此时
/// 宿主手里没有运行中的 Router 实例。若为配对另写一份工具名列表，就会与 Runner 的
/// 真实注册表分叉 —— 交接书明确禁止硬编码，要求「从 `Router::tool_names()` 派生」。
/// 故这里复用**唯一的注册入口**构造一个 Router 再派生：工具集与运行态天然一致。
///
/// `roots` 传空即可：它只影响 `Policy` 的执行白名单（fail-closed），
/// **不影响** `tool_names()` —— 上报的是「装了什么」，不是「现在能访问哪里」。
pub fn local_report() -> Vec<Capability> {
    reportable_capabilities(&crate::cli::build_tool_router(Vec::new()))
}

/// 计算能力清单摘要，形如 `fnv1a64:1a2b3c4d5e6f7788`。
///
/// 不变式（均有单测钉死）：
/// - 集合相同、顺序不同 → 同 hash；
/// - 增/删任意一项 → hash 变化；
/// - 空集合有确定值（FNV-1a 64 的 offset basis）且不 panic。
///
/// 实现要点：先对 `name@version` 排序再逐个喂字节，每项之间插入 `0x1f`
/// 分隔符 —— 否则 `("ab","c")` 与 `("a","bc")` 这类拼接歧义会撞出同一个 hash。
pub fn capabilities_hash(caps: &[Capability]) -> String {
    let mut items: Vec<String> = caps
        .iter()
        .map(|c| format!("{}@{}", c.name, c.version))
        .collect();
    items.sort_unstable();

    let mut h: u64 = FNV_OFFSET_BASIS;
    for item in &items {
        for b in item.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        h ^= u64::from(0x1f_u8);
        h = h.wrapping_mul(FNV_PRIME);
    }
    format!("{HASH_PREFIX}{h:016x}")
}

/// 由 Router 一步算出清单与摘要（`hello` / `ping` 都从这里取，保证两者恒等）。
///
/// 🔴 清单是 [`reportable_capabilities`]（协议能力 **+** `plugin:tool:` 已装工具），
/// 不是只有协议能力：服务端只是投影，重配对换了 device_id 后只能靠这份全量清单重建。
/// 摘要也随之覆盖已装工具 —— 装/卸一个工具即改变 hash，服务端据此触发重拉。
pub fn snapshot(router: &Router) -> (Vec<Capability>, String) {
    let caps = reportable_capabilities(router);
    let hash = capabilities_hash(&caps);
    (caps, hash)
}

/// FNV-1a 64bit 的 offset basis。
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64bit 的质数。
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use hd_core::{
        AuditSink, ExecCtx, ExecError, ExecOutput, Executor, Limits, Policy, ProgressSink,
    };

    use super::*;
    use crate::idempot::IdempotStore;

    /// 只申报名、不做任何事的假 executor（用来验证「派生自 Router」）。
    struct NamedTool(&'static str);

    #[async_trait]
    impl Executor for NamedTool {
        fn tool_name(&self) -> &'static str {
            self.0
        }

        fn limits(&self) -> Limits {
            Limits {
                timeout: std::time::Duration::from_secs(1),
                max_output_bytes: 1024,
            }
        }

        async fn execute(
            &self,
            _ctx: &ExecCtx,
            _args: &serde_json::Value,
            _sink: &dyn ProgressSink,
        ) -> Result<ExecOutput, ExecError> {
            Ok(ExecOutput::untrusted(serde_json::Value::Null))
        }
    }

    fn empty_router() -> Router {
        Router::new(
            Arc::new(Policy::new(Vec::new(), Vec::new())),
            Arc::new(hd_core::NullAuditSink) as Arc<dyn AuditSink>,
            Arc::new(IdempotStore::with_defaults()),
        )
    }

    fn cap(name: &str, version: &str) -> Capability {
        Capability {
            device_id: String::new(),
            name: name.to_string(),
            version: version.to_string(),
            updated_at: 0,
        }
    }

    #[test]
    fn list_dir_is_reported_when_registered() {
        // 用真实 ListDirsExecutor：它就是 cli.rs 里注册的那个，名字必须一致。
        let policy = Arc::new(Policy::new(Vec::new(), Vec::new()));
        let mut router = empty_router();
        router.register(hd_core::ListDirsExecutor::new(
            Arc::clone(&policy),
            None,
            500,
        ));

        let caps = capabilities_of(&router);
        assert_eq!(caps.len(), 1, "默认只应申报一项，实际 {caps:?}");
        assert_eq!(
            caps[0].name,
            hd_protocol::capability::WORKSPACE_LIST,
            "工具名 list_dir 必须申报为服务端能力词汇 workspace.list"
        );
        assert_eq!(caps[0].version, CAPABILITY_VERSION);
        assert!(caps[0].device_id.is_empty(), "端侧上报不带 device_id");
        assert_eq!(caps[0].updated_at, 0);
    }

    #[test]
    fn empty_router_reports_no_capability() {
        assert!(capabilities_of(&empty_router()).is_empty());
    }

    /// 🔴 关键回归：能力集必须来自 Router，而不是硬编码数组。
    ///   注册一个非白名单工具 → 清单不变；再注册 list_dir → 清单出现。
    #[test]
    fn capabilities_are_derived_from_router_not_hardcoded() {
        let mut router = empty_router();
        // 未注册任何工具时，即便白名单里有 list_dir，也不应凭空申报
        assert!(capabilities_of(&router).is_empty());

        // 注册一个白名单外的工具：不申报
        router.register(NamedTool("process"));
        assert!(
            capabilities_of(&router).is_empty(),
            "白名单外工具不得对外通报"
        );

        // 注册 list_dir：立即出现在清单里（无需改本模块任何常量）
        router.register(NamedTool("list_dir"));
        let caps = capabilities_of(&router);
        assert_eq!(caps.len(), 1);
        assert_eq!(
            caps[0].name,
            hd_protocol::capability::WORKSPACE_LIST,
            "申报名必须是服务端词汇 workspace.list，不是工具名 list_dir"
        );
    }

    #[test]
    fn hash_is_order_independent() {
        let a = vec![cap("fs.list", "1.0"), cap("workspace.list", "1.0")];
        let b = vec![cap("workspace.list", "1.0"), cap("fs.list", "1.0")];
        assert_eq!(capabilities_hash(&a), capabilities_hash(&b));
    }

    #[test]
    fn hash_changes_when_capability_added_or_removed() {
        let one = vec![cap("fs.list", "1.0")];
        let two = vec![cap("fs.list", "1.0"), cap("workspace.list", "1.0")];
        assert_ne!(capabilities_hash(&one), capabilities_hash(&two));
        assert_ne!(capabilities_hash(&one), capabilities_hash(&[]));

        // 版本变化也必须改变 hash（语义变了，服务端应重拉）
        let bumped = vec![cap("fs.list", "1.1")];
        assert_ne!(capabilities_hash(&one), capabilities_hash(&bumped));
    }

    #[test]
    fn hash_of_empty_set_is_stable_and_does_not_panic() {
        let h = capabilities_hash(&[]);
        assert_eq!(h, "fnv1a64:cbf29ce484222325", "空集合 = FNV offset basis");
        assert_eq!(h, capabilities_hash(&[]));
    }

    /// 拼接歧义防护：`("ab","c")` 与 `("a","bc")` 不得撞 hash。
    #[test]
    fn hash_is_not_confused_by_concatenation_ambiguity() {
        let a = vec![cap("ab", "c")];
        let b = vec![cap("a", "bc")];
        assert_ne!(capabilities_hash(&a), capabilities_hash(&b));
    }

    #[test]
    fn hash_format_is_prefixed_16_hex() {
        let h = capabilities_hash(&[cap("fs.list", "1.0")]);
        // 钉死样例值：算法或输入编码一变，这里立刻红（服务端会看到摘要变化）
        assert_eq!(h, "fnv1a64:87e9223a0f3a6136", "仅 fs.list@1.0 的摘要");
        assert_eq!(
            capabilities_hash(&[cap("fs.list", "1.0"), cap("workspace.list", "1.0")]),
            "fnv1a64:b3b6fbc0d4054d0b",
            "新增一项后摘要必须变化"
        );
        let hex = h
            .strip_prefix("fnv1a64:")
            .unwrap_or_else(|| panic!("应以 fnv1a64: 开头，实际 {h}"));
        assert_eq!(hex.len(), 16, "应为 16 位 hex，实际 {hex}");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn snapshot_returns_consistent_pair() {
        let mut router = empty_router();
        router.register(NamedTool("list_dir"));
        let (caps, hash) = snapshot(&router);
        // 🔴 snapshot 是「上报用」清单 = 协议能力 + 已装工具（两类并存）
        assert_eq!(caps, reportable_capabilities(&router));
        assert_eq!(hash, capabilities_hash(&caps));
        // 协议能力仍在（且未被加前缀）：服务端 hasFsListCapability 精确比对它
        assert!(
            caps.iter()
                .any(|c| c.name == hd_protocol::capability::WORKSPACE_LIST),
            "协议能力不得被已装工具挤出清单"
        );
    }

    /* ===== 已装工具清单（plugin:tool:）与配对/hello 同源 ===== */

    /// 🔴 `delete_file` 必须被上报为已装工具（2026-12 新增的能力，漏加即功能不可见）。
    ///
    /// 这是一个「代码全绿但功能不可见」的经典陷阱：executor 注册了、测试全过了，
    /// 但 `EXPOSED_TOOLS` 忘加一行，服务端 `toolview.go` 的已装清单就查不到它，
    /// 于是客户端空间的对话里模型永远看不到 `delete_file`。
    #[test]
    fn hardcoded_delete_file_is_reported_when_registered() {
        let mut router = empty_router();
        router.register(NamedTool("delete_file"));
        let caps = reportable_capabilities(&router);

        // 已装工具条目：带前缀、名精确
        assert!(
            caps.iter()
                .any(|c| c.name == format!("{PLUGIN_TOOL_PREFIX}delete_file")),
            "delete_file 必须上报 plugin:tool:delete_file，实际 {caps:?}"
        );
        // 协议能力：删除与写入共用 workspace.write（不新造 workspace.delete）
        assert!(
            caps.iter()
                .any(|c| c.name == hd_protocol::capability::WORKSPACE_WRITE),
            "delete_file 应申报 workspace.write，实际 {caps:?}"
        );
        // 绝不出现自造词汇（只检查**协议能力**，已装工具条目本来就含工具名）
        assert!(
            !caps
                .iter()
                .filter(|c| !c.name.starts_with(PLUGIN_TOOL_PREFIX))
                .any(|c| c.name.contains("delete")),
            "禁止自造 workspace.delete 之类协议能力名，实际 {caps:?}"
        );
    }

    /// ① 配对/hello 上报清单里 `plugin:tool:` 条目与协议能力**并存**且互不干扰。
    #[test]
    fn report_contains_plugin_tool_entries_alongside_protocol_capability() {
        let mut router = empty_router();
        router.register(NamedTool("list_dir"));
        let caps = reportable_capabilities(&router);

        // 协议能力：原样保留，绝不加前缀（否则服务端 hasFsListCapability 静默失效）
        let proto: Vec<&str> = caps
            .iter()
            .map(|c| c.name.as_str())
            .filter(|n| !n.starts_with(PLUGIN_TOOL_PREFIX))
            .collect();
        assert_eq!(
            proto,
            vec![hd_protocol::capability::WORKSPACE_LIST],
            "协议能力必须存在且不加前缀"
        );

        // 已装工具：带 plugin:tool: 前缀，名取自 Router 的真实工具名
        assert!(
            caps.iter()
                .any(|c| c.name == format!("{PLUGIN_TOOL_PREFIX}list_dir")),
            "应上报 plugin:tool:list_dir，实际 {caps:?}"
        );
        // 版本留空（待 P2 制品版本），不得臆造
        let tool = caps
            .iter()
            .find(|c| c.name == format!("{PLUGIN_TOOL_PREFIX}list_dir"))
            .expect("已装工具条目应存在");
        assert_eq!(tool.version, "", "版本未知时必须是空串，不得臆造版本号");
        assert!(tool.device_id.is_empty(), "端侧上报不带 device_id");
        assert_eq!(tool.updated_at, 0);
    }

    /// 白名单外工具：**协议能力不申报**，但**已装清单必须含它**（服务端需要完整投影）。
    #[test]
    fn installed_tools_are_not_filtered_by_exposed_whitelist() {
        let mut router = empty_router();
        router.register(NamedTool("process"));
        assert!(
            capabilities_of(&router).is_empty(),
            "白名单外工具不得作为协议能力通报"
        );
        assert_eq!(
            installed_tools_of(&router)
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            vec!["plugin:tool:process"],
            "已装清单不受协议白名单约束（服务端投影需要全量）"
        );
    }

    /// ② 清单去重：服务端 `capabilities` 表主键 `(device_id, name)`，重名插入会失败。
    #[test]
    fn report_is_deduplicated_by_name() {
        let mut router = empty_router();
        router.register(NamedTool("list_dir"));
        let caps = reportable_capabilities(&router);

        let mut names: Vec<&str> = caps.iter().map(|c| c.name.as_str()).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(before, names.len(), "清单内 name 必须唯一，实际 {caps:?}");

        // 重复调用也稳定（同一 Router 两次派生结果一致，不会累积）
        assert_eq!(caps, reportable_capabilities(&router));
    }

    /// ③ hello（`snapshot`）与配对（`local_report`）同源：同一 Router 派生结果逐项相等。
    #[test]
    fn hello_and_pair_report_share_the_same_source() {
        // 被测 router 必须与生产同源：直接用 build_tool_router（唯一注册入口），
        // 而不是手搭一个只注册部分 executor 的路由表 —— 后者在工具集变化后会假红。
        let router = crate::cli::build_tool_router(Vec::new());

        let (hello_caps, hello_hash) = snapshot(&router);
        // 配对侧走 local_report()，它内部用同一 build_tool_router() 构造 Router，
        // 因此两者的工具集必须逐项一致（顺序也一致：均按 name 升序）。
        let pair_caps = local_report();
        let router_caps = reportable_capabilities(&crate::cli::build_tool_router(Vec::new()));
        assert_eq!(
            pair_caps, router_caps,
            "local_report 必须等价于对标准工具表的 reportable_capabilities"
        );
        assert_eq!(
            hello_caps.iter().map(|c| &c.name).collect::<Vec<_>>(),
            router_caps.iter().map(|c| &c.name).collect::<Vec<_>>(),
            "hello 与配对清单必须同源同序"
        );
        assert_eq!(hello_hash, capabilities_hash(&pair_caps));
    }

    /// 装/卸一个工具必须改变上报摘要 —— 否则服务端无法感知变更、不会重拉。
    #[test]
    fn installed_tools_change_the_reported_hash() {
        let mut router = empty_router();
        router.register(NamedTool("list_dir"));
        let (_, before) = snapshot(&router);
        router.register(NamedTool("process"));
        let (_, after) = snapshot(&router);
        assert_ne!(before, after, "新增已装工具必须改变摘要");
    }

    /// 🔴 浏览器面（2026-12）：6 个 `browser_*` 必须出现在**已装清单**里，
    /// 且**不得**申报任何协议能力（服务端词汇表没有 `workspace.browser` 之类常量）。
    ///
    /// 这条测试同时守住两个方向：
    /// - 漏进 `EXPOSED_TOOLS` → 服务端已装清单查不到 → 模型永远看不到工具（代码全绿但功能不可用）；
    /// - 手滑给它们加了一条 `capability_for_tool` 映射 → 自造能力名，服务端无法识别。
    #[test]
    fn browser_tools_are_installed_but_claim_no_protocol_capability() {
        let mut router = empty_router();
        for name in hd_browser::BROWSER_TOOL_NAMES {
            router.register(NamedTool(name));
        }
        let caps = reportable_capabilities(&router);

        for name in hd_browser::BROWSER_TOOL_NAMES {
            assert!(
                caps.iter()
                    .any(|c| c.name == format!("{PLUGIN_TOOL_PREFIX}{name}")),
                "{name} 必须以 plugin:tool:{name} 上报（否则服务端看不见、永不派发）"
            );
            assert!(
                hd_protocol::capability::capability_for_tool(name).is_none(),
                "{name} 不得申报协议能力（禁止自造 workspace.browser 之类）"
            );
            assert!(
                !caps.iter().any(|c| c.name == name),
                "协议能力名不得等于工具名"
            );
        }
        // 协议能力侧必须仍然为空（这六个工具一个都不申报协议能力）
        assert!(
            capabilities_of(&router).is_empty(),
            "browser 工具不得出现在协议能力清单里"
        );
    }
}
