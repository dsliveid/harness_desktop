//! 各帧负载（对齐 `internal/device/protocol.go:187-268`）。
//!
//! 🔴 铁律：**只能追加字段**，禁止删除/改名/改类型。所有字段带 `#[serde(default)]`，
//! 保证旧服务端缺字段时可解析。字段名（`rename`）必须与 Go 的 json tag 逐字符一致。

use serde::{Deserialize, Serialize};

/// 设备能力项（对齐 `model.Capability`）。
///
/// 注意 `updated_at` **没有** omitempty，Go 侧会固定输出 0；故这里不能用
/// `skip_serializing_if`，否则 Rust 序列化结果与 Go 不一致，双向门禁会红。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// 设备 ID（读路径按需填充，端侧上报时通常省略）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_id: String,
    /// 能力名（必须是 `pkg/toolapi/spec.go` 中的合法常量）。
    pub name: String,
    /// 能力版本。
    #[serde(default)]
    pub version: String,
    /// 更新时间（毫秒）。固定输出，无 omitempty。
    #[serde(default)]
    pub updated_at: i64,
}

/// 端侧自述（首帧），对齐 `HelloPayload`。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HelloPayload {
    /// 设备显示名。
    #[serde(default)]
    pub name: String,
    /// 平台标识（如 `windows-amd64`）。
    #[serde(default)]
    pub platform: String,
    /// 客户端版本。
    #[serde(default)]
    pub app_version: String,
    /// 能力清单摘要（变更时服务端据此判断是否需要重拉）。
    #[serde(default)]
    pub capabilities_hash: String,
    /// 端侧协议版本。
    #[serde(default)]
    pub protocol_version: i32,
    /// 能力清单。
    #[serde(default)]
    pub capabilities: Vec<Capability>,
}

/// 握手确认（服务端参数下发），对齐 `WelcomePayload`。
///
/// 需要 `Serialize` 不只是为了对称：`hd-testkit` 假服务端要构造并下发本帧，
/// 真实服务端（Go）也必然序列化它。只实现 `Deserialize` 会让「造服务端」的代码无处安放。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WelcomePayload {
    /// 服务端分配的设备 ID。
    pub device_id: String,
    /// 服务端毫秒时间戳。
    pub server_time: i64,
    /// 服务端协议版本。
    pub protocol_version: i32,
    /// 🔴 心跳间隔（秒）。**端侧必须据此驱动心跳，不得硬编码 15s** —— 服务端调整
    /// 心跳节奏时硬编码会导致端侧被误判离线。
    pub heartbeat_s: i32,
    /// 判定离线的超时（秒）。
    pub offline_after_s: i32,
    /// 待派发任务数。
    #[serde(default)]
    pub pending: i32,
    /// 会话租约代次（0 表示无租约信息）。
    #[serde(default)]
    pub lease_epoch: i64,
}

/// 端侧心跳，对齐 `PingPayload`。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PingPayload {
    /// 负载快照（形状由端侧决定，服务端透传）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load: Option<serde_json::Value>,
    /// 能力清单摘要。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub capabilities_hash: String,
    /// 端侧协议版本。
    #[serde(default)]
    pub protocol_version: i32,
}

/// 服务端心跳应答，对齐 `PongPayload`。
///
/// 同 `WelcomePayload`：需要 `Serialize` 供假服务端/测试构造。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PongPayload {
    /// 服务端毫秒时间戳。
    #[serde(default)]
    pub server_time: i64,
    /// 待派发任务数。
    #[serde(default)]
    pub pending: i32,
    /// 服务端协议版本。
    #[serde(default)]
    pub protocol_version: i32,
}

/// 错误帧负载，对齐 `ErrorPayload`。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ErrorPayload {
    /// 错误码（`device.*` 帧级码或 `fs.*` 业务码，见 [`crate::error_code`]）。
    pub code: String,
    /// 可读消息。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    /// `true` 表示服务端写出本帧后关闭连接。
    #[serde(default)]
    pub fatal: bool,
}

/// 任务派发（服→端），对齐 `TaskDispatchPayload`。
///
/// 🔴 刻意**不设** `task_id` 字段：Go 侧 `TaskID` 与 `ToolEventID` 值恒等
/// （`protocol.go:235` 注释「端侧据此做幂等」）。只解析 `tool_event_id` 可从类型层
/// 杜绝二者分叉——想用 task_id 就必须显式写 `tool_event_id.clone()`，无法拿错。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskDispatchPayload {
    /// 关联 Run。
    pub run_id: String,
    /// 工具事件 ID，**同时是幂等键**（端侧缓存已完成的 ID，断线重派只回放不重跑）。
    pub tool_event_id: String,
    /// 工具名。
    pub tool_name: String,
    /// 工具参数（形状由各工具自定）。
    #[serde(default)]
    pub args: Option<serde_json::Value>,
    /// 截止时间（毫秒时间戳）。端侧超时必须主动回 `failed`，不许挂死。
    pub deadline: i64,
    /// 重派次数（>=1）。
    #[serde(default = "default_attempt")]
    pub attempt: i32,
    /// 会话工作区根：**端侧机器上的绝对路径**（阶段 C，2026-12 增量可选字段）。
    ///
    /// ## 语义：默认扫描起点，**不是授权**
    ///
    /// 服务端的会话工作区根（`harness_go` 的 `WorkspaceRoot`）是**服务端视角**的真实目录；
    /// 端侧机器上对应位置由服务端按会话配置下发。它只用来回答「`glob`/`grep` 没显式
    /// 传 `path` 时从哪开始扫」，因此端侧只会把它喂给
    /// `hd_core::Policy::set_workspace_base` —— 🔴 **绝不**并入 `Policy::roots` 白名单
    /// （那等于一次任务派发就把该目录提升为可读写根）。
    ///
    /// ## 向后兼容
    ///
    /// `#[serde(default)]`：旧服务端根本不发这个键（Go 侧 `omitempty`），必须照样能解析；
    /// 缺省即空串，端侧按「不设置默认起点、沿用旧口径」处理。
    ///
    /// `skip_serializing_if`：与 Go 的 `omitempty` 逐字符对齐。本结构体本是服→端单向
    /// （只 `Deserialize`），但测试要证明「空串不出现」就必须能序列化一次 —— 加
    /// `Serialize` 是纯增量、不改变任何既有解析语义，也让 Go/Rust 双向门禁可对齐。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workspace_root: String,
    /// 会话 ID（2026-12 增量可选字段）：端侧资产中台按它做**会话隔离域**
    /// （`<data>/sessions/<session_id>/artifacts/`）。
    ///
    /// ## 语义
    ///
    /// 纯**分区键**，不是授权：它不参与 `Policy` 的任何归属判定，只决定截图等中间产物
    /// 落在哪个会话目录下。服务端由 `sessionID` 透传而来。
    ///
    /// ## 向后兼容
    ///
    /// `#[serde(default)]`：旧服务端不发这个键时必须照样解析。缺省即空串，
    /// 端侧回落到 `adhoc-<run_id>` 临时会话域（**不报错**，但会在返回文案里说明）。
    ///
    /// ## 🔴 不要塞进 `workspace_root` 复用
    ///
    /// 两者是不同维度：`workspace_root` 是端侧机器上的**绝对路径**，
    /// `session_id` 是**目录名**。混用会让会话目录名变成一条带盘符的路径，
    /// 在 Windows 上直接创建失败（`:` 是非法字符）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
}

fn default_attempt() -> i32 {
    1
}

/// 执行进度流式块（端→服），对齐 `TaskProgressPayload`。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskProgressPayload {
    /// 任务 ID（= `tool_event_id`）。
    pub task_id: String,
    /// 关联 Run。
    pub run_id: String,
    /// 工具事件 ID。
    pub tool_event_id: String,
    /// 流式文本块。
    #[serde(default)]
    pub chunk: String,
}

/// 结果可信度。
///
/// 🔴 **只提供 `Untrusted` 一个变体**：端侧结果恒不可信（不变量 4），Rust 无法构造
/// 不存在的变体 —— 这比「约定不要设 trusted」强得多，是编译期保证而非口头纪律。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceTrust {
    /// 端侧产出，服务端按不可信处理。
    #[default]
    #[serde(rename = "untrusted")]
    Untrusted,
}

/// 任务终态（端→服），对齐 `TaskResultPayload`。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskResultPayload {
    /// 任务 ID（= `tool_event_id`）。
    pub task_id: String,
    /// 关联 Run。
    pub run_id: String,
    /// 工具事件 ID。
    pub tool_event_id: String,
    /// 终态：`success` | `failed` | `cancelled`。
    pub status: String,
    /// 结果体。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    /// 失败原因。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// 可信度，恒 `untrusted`。
    #[serde(default)]
    pub source_trust: SourceTrust,
}

/// 租约被抢占通知（服→端），对齐 `LeaseRevokedPayload`。
///
/// 同 `WelcomePayload`：需要 `Serialize` 供假服务端构造（P3 重连测试会用到）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LeaseRevokedPayload {
    /// 会话 ID。
    pub session_id: String,
    /// 新代次。
    #[serde(default)]
    pub epoch: i64,
    /// 原因。
    #[serde(default)]
    pub reason: String,
}

// ============ fs.* 目录列举族（L1 旁路查询，非任务帧） ============
//
// 对齐 `protocol.go:243-282`（`FsListPayload` / `FsDirEntry` / `FsListResultPayload`）
// 与 `docs/工作区宿主与目录选择对接约定.md` §3.3。
//
// 🔴 三条铁律（均来自真实事故）：
// 1. **不是任务帧**：不产生 `tool_event`、不进幂等缓存、不占任务并发池；
// 2. **`id` 只在信封上配对**：应答的 `env.id` 逐字等于请求的 `env.id`，payload 内无 id 字段；
// 3. **`DirEntry` 只有 `name` + `path`**：多一个元数据字段就会诱使前端把「浏览」
//    升级成「枚举」。

/// 目录列举请求（服→端），对齐 `FsListPayload`。
///
/// `path` 为空串表示「未定位」：端侧只回 `roots`（盘符/挂载点/白名单根），
/// 让用户从根开始浏览。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListPayload {
    /// 目标目录绝对路径；空串 = 未定位（只回 roots）。
    #[serde(default)]
    pub path: String,
    /// 是否附带 roots（Go 侧 `omitempty`）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub with_roots: bool,
}

/// 一个目录项，对齐 `FsDirEntry`。
///
/// 🔴 **只允许 `name` 与 `path`**：这是目录选择器，不是文件浏览器。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsDirEntry {
    /// 显示名（盘根没有 file_name 时退化为全路径）。
    #[serde(default)]
    pub name: String,
    /// 绝对路径（宿主本机口径）。
    #[serde(default)]
    pub path: String,
}

/// 目录列举结果（端→服），对齐 `FsListResultPayload`。
///
/// 字段与 web 端 `DirListing`、桌面端 `hd_core::DirListing` 逐字对齐（`hd-core` 的
/// 本地 `host` 字段**刻意不带上行**：服务端已从连接上下文知道设备身份，
/// 多带字段会被服务端拒绝/丢弃）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListResultPayload {
    /// 当前目录绝对路径；空串 = 未定位（此时只有 roots）。
    #[serde(default)]
    pub path: String,
    /// 上级目录；`null` = 已在白名单根层级（**绝不返回 `".."`**）。
    ///
    /// 🔴 无 `skip_serializing_if`：Go 侧 `Parent *string` 无 omitempty，
    /// `null` 必须显式出现在线上，否则前端无法区分「根层级」与「缺字段」。
    #[serde(default)]
    pub parent: Option<String>,
    /// 宿主路径分隔符（Windows `\`，POSIX `/`），前端据此切面包屑。
    #[serde(default)]
    pub separator: String,
    /// 可选根（仅在 `path` 为空时给出）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<FsDirEntry>,
    /// 子目录（**只含目录，永不含文件**）。
    #[serde(default)]
    pub dirs: Vec<FsDirEntry>,
    /// 目录项过多被截断。
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    /// 端侧拒绝/失败原因（非空表示本次列举失败）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// 端侧错误码（`fs.path_denied` / `fs.path_not_found` / `fs.host_timeout` 等），
    /// 服务端据此映射 `apperr`。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
}

/// `skip_serializing_if` 需要的「为假」判定（Go 侧 `omitempty` 语义）。
fn is_false(v: &bool) -> bool {
    !*v
}

// ============ 工作区能力原语调用（能力代理，2026-12） ============
//
// 服务端真源：`harness_go/internal/device/protocol.go` 的
// `WorkspaceInvokePayload` / `WorkspaceInvokeResultPayload`。
// 字段名必须逐字对齐（JSON 标签），否则服务端解不出请求。

/// 能力原语操作名（对齐 Go 侧 `WorkspaceOp*` 常量）。
pub mod workspace_op {
    /// 读取文件，返回 base64 内容。
    pub const READ_FILE: &str = "read_file";
    /// 写入文件，data 为 base64 内容。
    pub const WRITE_FILE: &str = "write_file";
    /// 列举目录，只返回条目名。
    pub const LIST: &str = "list";
    /// 恢复某个端侧快照到 `path`（2026-12 阶段 B：跨端回滚）。
    ///
    /// 语义与 `write_file` 相反：把 `snapshot_id` 指向的快照内容写回 `path`。
    /// 🔴 端侧**必须**走 `SnapshotStore::restore_checked`（路径一致性 + Policy 写闸门
    /// + skipped 拒绝三闸），绝不能直接信任 meta.json 里的路径 —— 那是越权写盘入口。
    pub const RESTORE_SNAPSHOT: &str = "restore_snapshot";
    /// 查询端侧快照仓库的占用（2026-12 D-UI）。
    ///
    /// 语义：只读统计，返回 `size`（总字节数）与 `snapshot_count`（条数）。
    /// 🔴 端侧必须走 `SnapshotStore::usage_sync`（**只读**：不建目录、不淘汰、不改文件）。
    /// 一个"查询接口把用户可回滚的内容删掉"是本模块最坏的方向。
    ///
    /// 🔴 不返回快照根路径：路径对 UI 无用，回传等于把用户机器的目录结构
    /// 送到服务端日志里。
    pub const SNAPSHOT_USAGE: &str = "snapshot_usage";
}

/// 能力原语调用请求（服→端）。
///
/// `path` 是**相对于端侧工作区根**的路径（绝对路径亦接受）；端侧必须自己过
/// `Policy::check_path_input` / `check_path_for_write_input`——沙箱判定不可外包。
///
/// 📌 2026-12：归一（相对路径 → 工作区根拼接）**只在 `Policy` 内发生一次**。
/// 此前调用方各自手写 `root.join()`，漏写一处就会让「同一份参数在服务端本地执行
/// 成功、派到设备端却报 fs.path_denied」——这是实测踩过的真实事故。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInvokePayload {
    /// 操作名（见 [`workspace_op`]）。
    #[serde(default)]
    pub op: String,
    /// 相对工作区根的路径（空串 = 工作区根本身，仅 list 有意义）。
    #[serde(default)]
    pub path: String,
    /// 要恢复的端侧快照 ID（仅 `restore_snapshot`，2026-12 阶段 B）。
    ///
    /// 与 `path` 配合：`path` 是**调用方声明的期望路径**（端侧据此做路径一致性校验，
    /// 防 meta.json 被篡改后往任意路径写盘）。空串 = 旧服务端未下发该字段，
    /// 端侧在 `restore_snapshot` 分支自行报 `bad_args`，其它分支一律忽略。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub snapshot_id: String,
    /// base64 编码的写入内容（仅 write_file）。
    #[serde(default)]
    pub data: String,
    /// 会话工作区根：**本机上的**绝对路径（服务端 2026-12 起下发）。
    ///
    /// 为什么需要它：能力代理只传相对路径（如 `.harness/todo.json`），归一靠
    /// `Policy::absolutize` 拼到基准上。若本机此刻还没有 `workspace_base`
    /// （首次调用、或 `task.dispatch` 尚未热更），就会回落到白名单首根 `C:\`，
    /// 拼成 `C:\.harness\todo.json` → 必然 `path_not_found`（实测缺陷）。
    ///
    /// 🚨 这**不是**白名单授权：仍由 `Policy` 三闸判归属；
    /// 它只决定「相对路径拼到哪儿」。为空串 = 服务端未下发（旧版本），
    /// 本端回落到既有行为，不做任何额外动作。
    #[serde(default)]
    pub workspace_root: String,
}

/// 能力原语调用结果（端→服）。
///
/// 成功与失败同帧承载（对齐 `FsListResultPayload` 的 error/code 形态），
/// 服务端按 `ok` 判定。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInvokeResultPayload {
    /// base64 编码的读取内容（仅 read_file 成功时给出）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data: String,
    /// 目录条目名（仅 list 成功时给出）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<String>,
    /// 读写字节数（便于服务端做上限与审计校验）。
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub size: i64,
    /// 本次写入在**端侧**落下的快照元数据（2026-12 阶段 A）。
    ///
    /// 此前端侧落了快照却**把 snapshot_id 丢掉了**，服务端永远不知道端侧有快照，
    /// 于是 UI 看不到、RollbackService 也无行可依（实测会话 d9763577：14 次成功
    /// 端侧写操作，主库该会话快照记录 = 0）。
    ///
    /// 🚨 只传元数据不传内容：内容留在本机 CAS，回传全量会让 WS 帧暴涨。
    /// 可选字段（`skip_serializing_if`）：未落快照时该键不出现，旧服务端忽略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<WorkspaceSnapshotMeta>,
    /// 端侧快照仓库的**快照条数**（仅 `snapshot_usage` 成功时给出，2026-12 D-UI）。
    ///
    /// 为什么不复用 `size` 一个字段装两个值：`size` 在全链路已有明确语义
    /// （读写字节数），塞条数进去会让服务端无法区分。条数单独一个字段，
    /// 与 `size`（总字节数）共同回答「占了多大、多少条」。
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub snapshot_count: i64,
    /// 是否成功。false 时必须带 `code` 与 `error`。
    pub ok: bool,
    /// 端侧错误码（path_denied / path_not_found / bad_args / io / timeout）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    /// 可读错误文案。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// 端侧快照的**元数据**（不含内容），与服务端 `WorkspaceSnapshotMeta` 逐字对齐。
///
/// 字段顺序与语义必须与 `harness_go/internal/device/protocol.go` 的同名结构一致。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshotMeta {
    /// 端侧快照 ID（`SnapshotStore` 的目录名）。
    pub id: String,
    /// 产生快照的**相对路径**（相对会话工作区根）。
    ///
    /// 传相对路径而非本机绝对路径：服务端 CAS 与 UI 都以工作区相对路径为键，
    /// 绝对路径会让同一文件在不同机器上产生不同键，无法比对与展示。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// 快照时序语义：before / after。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// 原文件字节数（新建文件时为 0）。
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub size: i64,
}

/// `skip_serializing_if` 需要的「为零」判定（Go 侧 `omitempty` 语义）。
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
