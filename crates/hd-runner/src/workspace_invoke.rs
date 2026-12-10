//! `workspace.invoke` 帧处理：端侧执行工作区能力原语（能力代理，2026-12）。
//!
//! # 这个模块解决什么问题
//!
//! 服务端有一批工具（`record_memory` / `create_plan` / `todo` / `skill` 等）的
//! **逻辑依赖服务端状态**（检索索引、DB），但**落盘目标是用户项目里的文件**。
//! 它们此前在客户端空间根本跑不了：既不能下发到端侧（端侧没有那套逻辑），
//! 在服务端跑又会把文件写进服务器硬盘（`docs/工具执行面与跨端能力分层决策.md` §5.3）。
//!
//! 本模块让这些工具的 Go 逻辑留在服务端，把 `ReadFile` / `WriteFile` / `List`
//! 三个原语下沉到端侧执行——**知识索引在服务端、文件内容在用户机器**。
//!
//! # 三条铁律（与服务端 `workspace_proxy.go` 对齐）
//!
//! 1. **沙箱判定不外包**：服务端只传相对路径，端侧必须自己过
//!    [`Policy::check_path`]（读/list）或 [`Policy::check_path_for_write`]（写）。
//!    服务端无权声称某个路径安全——它根本不知道端侧的真实根。
//! 2. **失败也回帧**：绝不静默。静默会让服务端只能干等 10 秒超时，
//!    这是 `fs.list` 历史上踩过的坑（端侧当未知帧丢弃 → 每次空等 3 秒）。
//! 3. **绝不回落本地**：本模块只做端侧执行，不做任何"端侧不行就服务端来"的判定
//!    ——那个判定若存在，就会重现"文件写到服务器上却不报错"。
//!
//! # 与 `fs.list` 的差异
//!
//! `fs.list` 面向用户的目录选择器（只读、只回目录名）；本模块是**工具内部原语**，
//! 因此：读文件会回内容、写文件会真实落盘。两者共用同一套请求-应答机制，
//! 但走**各自独立的信号量**——目录浏览不该被写文件堵住。

use std::path::Path;
use std::sync::Arc;

use hd_protocol::envelope::MessageType;
use hd_protocol::payload::{workspace_op, WorkspaceInvokePayload, WorkspaceInvokeResultPayload};
use tracing::{debug, warn};

use crate::router::Router;

/// 构造成功结果。
fn ok_read(data: &[u8]) -> WorkspaceInvokeResultPayload {
    WorkspaceInvokeResultPayload {
        data: base64_encode(data),
        size: data.len() as i64,
        ok: true,
        ..Default::default()
    }
}

/// 构造失败结果（带端侧错误码，供服务端映射 apperr）。
fn err(code: &str, message: impl Into<String>) -> WorkspaceInvokeResultPayload {
    WorkspaceInvokeResultPayload {
        ok: false,
        code: code.to_string(),
        error: message.into(),
        ..Default::default()
    }
}

/// 把 [`hd_core::ExecError`] 映射成原语错误码。
///
/// 只用 `ExecError::kind()` 的稳定分类名，**不**解析文案：
/// 文案会随措辞调整变化，分类名才是稳定契约。
fn map_exec_error(e: &hd_core::ExecError) -> WorkspaceInvokeResultPayload {
    err(e.kind(), e.to_string())
}

/// 处理一次 `workspace.invoke` 请求，返回应答帧。
///
/// `router` 为 `None`（未装配工具集）时回 `unsupported`——这会明确告诉服务端
/// 「这台设备不支持能力代理」，而不是让它超时猜测。
pub fn handle_workspace_invoke(
    router: Option<&Arc<Router>>,
    req: &WorkspaceInvokePayload,
) -> WorkspaceInvokeResultPayload {
    // 未装配 router：服务端拿到的应是明确的能力缺失，而非超时。
    let Some(router) = router else {
        return err(
            "unsupported",
            "该设备未装配工作区能力（router 未就绪），无法执行能力原语",
        );
    };
    let policy = router.policy();

    // 🚨 服务端下发的会话工作区根 → 热更为 Policy 的缺省基准（2026-12 修复）。
    //
    // 缺陷形态：能力代理只传相对路径（`.harness/todo.json`）。若本机此刻还没有
    // `workspace_base`（首次调用，或 `task.dispatch` 尚未跑过），`absolutize`
    // 会回落到白名单首根 `C:\`，拼成 `C:\.harness\todo.json` → `path_not_found`。
    // 由每次原语自带基准，时序就不再依赖「之前是否跑过 task.dispatch」。
    //
    // 🔴 复用既有 `set_workspace_base`（内部 canonicalize + fail-closed），
    //    绝不并入 `roots` 白名单 —— 归属判定仍由三闸负责。
    //    解析失败时该函数自己会丢弃并 warn，本处无需额外处理。
    if !req.workspace_root.trim().is_empty() {
        policy.set_workspace_base(Some(std::path::PathBuf::from(&req.workspace_root)));
    }

    match req.op.as_str() {
        workspace_op::READ_FILE => handle_read(policy.as_ref(), req),
        workspace_op::WRITE_FILE => handle_write(policy.as_ref(), req),
        workspace_op::LIST => handle_list(policy.as_ref(), req),
        workspace_op::RESTORE_SNAPSHOT => handle_restore_snapshot(router, policy.as_ref(), req),
        workspace_op::SNAPSHOT_USAGE => handle_snapshot_usage(router),
        other => {
            warn!(op = %other, "收到未知的 workspace.invoke 操作");
            err("bad_args", format!("未知的工作区能力操作：{other}"))
        }
    }
}

/// 读文件：过 `check_path_input`（先按工作区根归一相对路径，再要求存在），返回 base64 内容。
fn handle_read(
    policy: &hd_core::Policy,
    req: &WorkspaceInvokePayload,
) -> WorkspaceInvokeResultPayload {
    if req.path.trim().is_empty() {
        return err("bad_args", "read_file 缺少 path");
    }
    // 服务端传的是**相对路径**（提示词明确承诺「相对路径以工作区为根」）。
    // 归一动作统一由 `Policy::check_path_input` 承担 —— 绝不在此手写 root.join：
    // 那样每加一个能力原语就要抄一遍，漏抄一处就是一次跨端契约漂移（2026-12 实测事故）。
    let real = match policy.check_path_input(Path::new(&req.path)) {
        Ok(real) => real,
        Err(e) => return map_exec_error(&e),
    };
    match std::fs::read(&real) {
        Ok(data) => ok_read(&data),
        Err(e) => err("io", format!("读取 {} 失败：{e}", real.display())),
    }
}

/// 写文件：过 `check_path_for_write_input_creating_parents`（两段式：先归属校验、
/// 再补建父目录、最后复跑严格四闸），原子落盘。
fn handle_write(
    policy: &hd_core::Policy,
    req: &WorkspaceInvokePayload,
) -> WorkspaceInvokeResultPayload {
    if req.path.trim().is_empty() {
        return err("bad_args", "write_file 缺少 path");
    }
    let data = match base64_decode(&req.data) {
        Ok(d) => d,
        Err(e) => return err("bad_args", format!("写入内容 base64 解码失败：{e}")),
    };
    // 与服务端 `WRITE_MAX_BYTES` 同口径：超限拒绝而非截断（截断写会静默毁数据）。
    if data.len() > hd_core::WRITE_MAX_BYTES {
        return err(
            "bad_args",
            format!(
                "写入内容 {} 字节超过端侧上限 {} 字节，已拒绝",
                data.len(),
                hd_core::WRITE_MAX_BYTES
            ),
        );
    }

    // 🔴 两段式闸门（2026-12 修复，顺序不可颠倒）：
    //   ① 归属校验（最近存在祖先 canonicalize 后必须在 roots 内，只读零副作用）；
    //   ② 通过后才 create_dir_all（此前版本是「闸门之后建目录」，故父目录缺失时
    //      永远先被 PathNotFound 打断，那段兜底是死代码）；
    //   ③ 复跑严格四闸（`..` / 保留名 / ADS / 末级软链越界防护一字不减）。
    // 实现统一收敛到 Policy，能力代理与 fs_write 直连通路共用同一份安全逻辑。
    let real = match policy.check_path_for_write_input_creating_parents(Path::new(&req.path)) {
        Ok(real) => real,
        Err(e) => return map_exec_error(&e),
    };
    // 原子写：与服务端本地实现同样保证「要么完整新内容，要么完整旧内容」。
    // 这里用同步版本（本函数在 spawn_blocking 语义的池子里执行，
    // 且 hd-core 的 atomic_write 是 async——故此处直接实现同步原子替换）。
    match atomic_write_sync(&real, &data) {
        Ok(()) => WorkspaceInvokeResultPayload {
            size: data.len() as i64,
            ok: true,
            ..Default::default()
        },
        Err(e) => err("io", format!("写入 {} 失败：{e}", real.display())),
    }
}

/// 列举目录：过 `check_path_input`（要求存在且是目录），只返回条目名。
fn handle_list(
    policy: &hd_core::Policy,
    req: &WorkspaceInvokePayload,
) -> WorkspaceInvokeResultPayload {
    // 空 path 表示「从工作区根开始列」——`absolutize` 对空相对路径的语义正是
    // 「白名单首根」（`root.join("")` == root），故无需在此单开一个分支。
    // 但纯空白串要先归一成空（否则会被当作名为 "  " 的相对目录）。
    let raw = req.path.trim();
    let real = match policy.check_path_input(Path::new(raw)) {
        Ok(real) => real,
        Err(e) => return map_exec_error(&e),
    };
    let rd = match std::fs::read_dir(&real) {
        Ok(rd) => rd,
        Err(e) => return err("io", format!("列举 {} 失败：{e}", real.display())),
    };
    let entries: Vec<String> = rd
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    WorkspaceInvokeResultPayload {
        entries,
        ok: true,
        ..Default::default()
    }
}

/// 恢复端侧快照到 `path`（2026-12 阶段 B：跨端回滚）。
///
/// ## 为什么这里必须是**同步**实现
///
/// 本函数由 [`handle_workspace_invoke`] 调用，而后者在 `spawn_blocking` 语义的
/// 同步池里执行。在那里 `Handle::current().block_on(..)` 会 panic
/// （"Cannot start a runtime from within a runtime"）—— 故走
/// [`hd_core::SnapshotStore::restore_checked_sync`]（与 async 版共用同一 `restore_preflight`）。
///
/// ## 🔴 安全：唯一允许的恢复入口
///
/// **绝不**调用 `SnapshotStore::restore`（它直接信任 meta.json 里的 path 写盘，
/// 等于给远端开一个不经 Policy 闸门的写盘入口）。`restore_checked_sync` 会做
/// ① 路径一致性 ② Policy 写闸门 ③ skipped 拒绝。
///
/// ## 失败分类（服务端据此映射 apperr）
///
/// 文案匹配而非新增错误类型：`restore_checked*` 返回 `Result<(), String>` 是既有契约，
/// 为分类再引入枚举会牵动 hd-core 的公开 API。三条关键词分别是：
/// - "不一致" / "安全闸门" → `path_denied`（这是**越权/篡改**信号，必须显式区分）
/// - "未备份" / "缺少" → `bad_args`（快照存在但内容不可恢复 / 未找到）
/// - 其它 → `io`
fn handle_restore_snapshot(
    router: &Arc<Router>,
    policy: &hd_core::Policy,
    req: &WorkspaceInvokePayload,
) -> WorkspaceInvokeResultPayload {
    // 未装配快照仓库：明确回 unsupported，让服务端快速失败而非猜「是不是重试就好」。
    let Some(store) = router.snapshots() else {
        return err("unsupported", "该设备未装配快照能力");
    };
    let id = req.snapshot_id.trim();
    if id.is_empty() {
        return err("bad_args", "restore_snapshot 缺少 snapshot_id");
    }

    // `path` 为空串是合法入参（旧服务端）：跳过一致性校验，但 Policy 闸门仍在。
    let target = req.path.trim();
    match store.restore_checked_sync(id, target, policy) {
        Ok(()) => {
            // 恢复后的字节数：读回真实文件大小而非猜 meta.size
            // （existed=false 时 meta.size=0，而恢复语义是「删除」，故此处自然得 0）。
            let size = policy
                .absolutize(Path::new(target))
                .ok()
                .and_then(|p| std::fs::metadata(p).ok())
                .map(|m| m.len() as i64)
                .unwrap_or(0);
            WorkspaceInvokeResultPayload {
                size,
                ok: true,
                ..Default::default()
            }
        }
        Err(msg) => {
            let code = if msg.contains("不一致") || msg.contains("安全闸门") {
                "path_denied"
            } else if msg.contains("未备份") || msg.contains("缺少") {
                "bad_args"
            } else {
                "io"
            };
            err(code, msg)
        }
    }
}

/// 查询端侧快照仓库占用（2026-12 D-UI：让用户看到"快照占了多少磁盘"）。
///
/// ## 为什么必须在同步上下文里调 `usage_sync`
///
/// 本函数与 [`handle_restore_snapshot`] 同处 `spawn_blocking` 语义池，
/// `block_on` 会 panic。`SnapshotStore::usage()` 是 async 版，
/// 故只能走 [`hd_core::SnapshotStore::usage_sync`]（口径由 hd-core 的
/// `usage_sync_matches_async_variant` 钉死与 async 版一致）。
///
/// ## 🔴 fail-closed
///
/// 未装配快照仓库时回 `unsupported`，**绝不返回 0**：
/// 那会让 UI 显示"占用 0 字节"——用户以为一切正常，实际磁盘正在被静默占满。
/// 「不知道」必须明确表达为「不知道」。
///
/// ## 🔴 不返回快照根路径
///
/// 路径对 UI 无用，回传等于把用户机器的目录结构送到服务端日志里。
fn handle_snapshot_usage(router: &Arc<Router>) -> WorkspaceInvokeResultPayload {
    let Some(store) = router.snapshots() else {
        return err("unsupported", "该设备未装配快照能力");
    };
    let (bytes, count) = store.usage_sync();
    WorkspaceInvokeResultPayload {
        // 复用既有 `size` 字段装字节数（语义一致：都是「多少字节」）。
        size: i64::try_from(bytes).unwrap_or(i64::MAX),
        snapshot_count: i64::try_from(count).unwrap_or(i64::MAX),
        ok: true,
        ..Default::default()
    }
}

/// 同步原子写：同目录临时文件 → fsync → rename。
///
/// 为什么不直接用 `std::fs::write`：中途失败会留下半截文件（原内容已毁、
/// 新内容不全）。这与 `hd_core::executor::fs_util::atomic_write` 是同一条
/// 保证，只是那边是 async 版本（本处理路径是同步上下文）。
fn atomic_write_sync(real: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let dir = real.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "目标没有父目录")
    })?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".hd-wi-{}-{}.tmp", std::process::id(), stamp));

    let write_result = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        // fsync：保证 rename 前数据真的落盘，否则崩溃后可能 rename 成功但内容为空。
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    // Windows 上 rename 到已存在文件会失败：先删目标再重命名
    // （此时临时文件已完整落盘，删除目标不丢数据）。
    if let Err(first) = std::fs::rename(&tmp, real) {
        if std::fs::remove_file(real).is_ok() {
            if let Err(second) = std::fs::rename(&tmp, real) {
                let _ = std::fs::remove_file(&tmp);
                return Err(second);
            }
        } else {
            let _ = std::fs::remove_file(&tmp);
            return Err(first);
        }
    }
    Ok(())
}

/// 极简 base64 编码（标准字母表 + `=` 填充，无换行）。
///
/// 为什么自己写：`hd-runner` 的依赖树里没有 base64 crate，而为一次帧编码
/// 新增依赖不划算（与 `hd-core` 的 "依赖能不用就不用" 同源原则）。
/// 实现只有十几行，且有往返测试钉死正确性。
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 0x3f] as char);
        out.push(TABLE[(n >> 12) as usize & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// 极简 base64 解码（拒绝非法字符与非 4 的倍数长度）。
pub fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(format!("base64 长度 {} 不是 4 的倍数", bytes.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let last = i == bytes.len() / 4 - 1;
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err("base64 填充 '=' 位置非法".to_string());
        }
        let mut n = 0u32;
        for &c in chunk {
            n = (n << 6) | if c == b'=' { 0 } else { val(c).ok_or_else(|| format!("base64 含非法字符 {:?}", c as char))? };
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// 该帧是否为能力原语请求（供 supervisor 分流）。
#[must_use]
pub fn is_workspace_invoke(t: MessageType) -> bool {
    matches!(t, MessageType::WorkspaceInvoke)
}

/// 构造应答信封类型（供 supervisor 用）。
#[must_use]
pub fn reply_type() -> MessageType {
    MessageType::WorkspaceInvokeResult
}

/// 记录一次能力原语的结果（只记元信息，绝不记录文件内容）。
///
/// 🔴 级别约定（2026-12 修正，勿回退）：
/// - **失败必须 `warn!`**：这是排障的唯一端侧锚点。原实现成功/失败都用 `debug!`，
///   而线上默认日志级别是 info，于是「服务端报 fs.host_timeout，端侧却一片安静」
///   —— 三类根因（未装配 router / 帧不合法 / 磁盘失败）全部淹没，只能靠猜。
/// - 成功保持 `debug!`：能力原语可能高频（一次工具调用连发多个），
///   升到 info 会把真问题淹掉，与 `workspace_proxy.go` 里「迟到应答不刷日志」同口径。
pub fn log_outcome(req_id: &str, op: &str, res: &WorkspaceInvokeResultPayload) {
    if res.ok {
        debug!(req_id = %req_id, op = %op, size = res.size, entries = res.entries.len(), "能力原语执行成功");
    } else {
        warn!(req_id = %req_id, op = %op, code = %res.code, error = %res.error, "能力原语执行失败");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_ascii() {
        for s in ["", "a", "ab", "abc", "abcd", "hello world"] {
            let enc = base64_encode(s.as_bytes());
            assert_eq!(
                base64_decode(&enc).expect("decode"),
                s.as_bytes(),
                "roundtrip 失败: {s:?} (enc={enc})"
            );
        }
    }

    #[test]
    fn base64_matches_known_vectors() {
        // RFC 4648 标准测试向量
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn base64_roundtrip_binary() {
        // 二进制安全：含 NUL 与高位字节
        let data: Vec<u8> = (0u8..=255).collect();
        let enc = base64_encode(&data);
        assert_eq!(base64_decode(&enc).expect("decode"), data);
    }

    #[test]
    fn base64_rejects_invalid() {
        assert!(base64_decode("abc").is_err(), "长度非 4 的倍数应报错");
        assert!(base64_decode("ab!d").is_err(), "非法字符应报错");
        assert!(base64_decode("====").is_err(), "过度填充应报错");
    }

    #[test]
    fn unknown_op_returns_bad_args() {
        let req = WorkspaceInvokePayload {
            op: "explode".into(),
            ..Default::default()
        };
        let res = handle_workspace_invoke(None, &req);
        assert!(!res.ok);
        // 未装配 router 优先报 unsupported（这比 bad_args 更准确）
        assert_eq!(res.code, "unsupported");
    }

    #[test]
    fn missing_router_reports_unsupported_not_timeout() {
        // 关键：未装配时必须明确说"不支持"，让服务端快速失败而非等 10 秒超时。
        let req = WorkspaceInvokePayload {
            op: workspace_op::READ_FILE.into(),
            path: "a.txt".into(),
            ..Default::default()
        };
        let res = handle_workspace_invoke(None, &req);
        assert!(!res.ok);
        assert_eq!(res.code, "unsupported");
        assert!(res.error.contains("未装配工作区能力"));
    }

    // ============ 相对路径必须能解析（2026-12 事故回归） ============
    //
    // 事故形态：服务端提示词承诺「文件工具的相对路径以工作区为根」，但本模块
    // 与 executor 各自手写 root.join，而**工具直派 task.dispatch 那条通道漏了**，
    // 于是同一份参数在服务端本地执行成功、派到设备端就报
    // `fs.path_denied: 该目录不在允许的范围内：WorkSpace/Other/harness_go`。
    //
    // 现在归一只在 `Policy` 内发生一次，以下用例锁定「三个原语都能吃相对路径」。

    /// 造一个以临时目录为唯一白名单根的策略，并预先建好 `WorkSpace/Other/proj`。
    fn policy_with_project() -> (tempfile::TempDir, std::sync::Arc<hd_core::Policy>, String) {
        let tmp = tempfile::tempdir().expect("tmpdir");
        std::fs::create_dir_all(tmp.path().join("WorkSpace/Other/proj")).expect("mkdir");
        std::fs::write(tmp.path().join("WorkSpace/Other/proj/a.txt"), "hello\n").expect("write");
        let policy = std::sync::Arc::new(hd_core::Policy::new(
            vec![tmp.path().to_path_buf()],
            vec!["workspace.read".into()],
        ));
        (tmp, policy, "Workspace/Other/proj".to_string())
    }

    #[test]
    fn read_resolves_relative_path_against_workspace_root() {
        let (_tmp, policy, rel_dir) = policy_with_project();
        let req = WorkspaceInvokePayload {
            op: workspace_op::READ_FILE.into(),
            // 🔴 事故现场的原样入参形态：没有任何盘符前缀的相对路径
            path: format!("{rel_dir}/a.txt"),
            ..Default::default()
        };
        let res = handle_read(&policy, &req);
        assert!(res.ok, "相对路径必须能读，实际 code={} err={}", res.code, res.error);
        assert_eq!(
            base64_decode(&res.data).expect("decode"),
            b"hello\n",
            "内容必须是端侧真实文件"
        );
    }

    #[test]
    fn write_resolves_relative_path_against_workspace_root() {
        let (tmp, policy, rel_dir) = policy_with_project();
        let req = WorkspaceInvokePayload {
            op: workspace_op::WRITE_FILE.into(),
            path: format!("{rel_dir}/new.txt"),
            data: base64_encode(b"written\n"),
            ..Default::default()
        };
        let res = handle_write(&policy, &req);
        assert!(res.ok, "相对路径必须能写，实际 code={} err={}", res.code, res.error);
        // 必须真的落到「工作区根 / rel_dir / new.txt」，而不是进程 CWD
        let got = std::fs::read(tmp.path().join(&rel_dir).join("new.txt")).expect("落盘文件");
        assert_eq!(got, b"written\n");
    }

    #[test]
    fn list_resolves_relative_path_and_empty_means_root() {
        let (_tmp, policy, rel_dir) = policy_with_project();
        // 相对子目录
        let res = handle_list(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::LIST.into(),
                path: rel_dir.clone(),
                ..Default::default()
            },
        );
        assert!(res.ok, "相对路径必须能列，实际 code={} err={}", res.code, res.error);
        assert!(res.entries.iter().any(|e| e == "a.txt"));

        // 空 path = 从工作区根开始（不是报错，也不是进程 CWD）
        let root_res = handle_list(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::LIST.into(),
                path: String::new(),
                ..Default::default()
            },
        );
        assert!(root_res.ok, "空 path 应列工作区根：{}", root_res.error);
        assert!(root_res.entries.iter().any(|e| e == "WorkSpace"));
    }

    /// 🔴 安全底线：相对路径归一**不放松任何闸门**，`..` 仍被拒。
    #[test]
    fn relative_path_with_dotdot_is_still_denied() {
        let (_tmp, policy, _) = policy_with_project();
        let res = handle_read(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::READ_FILE.into(),
                path: "../../../etc/passwd".into(),
                ..Default::default()
            },
        );
        assert!(!res.ok, "含 .. 的相对路径必须拒绝");
        assert_eq!(res.code, "path_denied");
        // 方案 B：文案必须点明是「..」问题，不能再说「不在允许的范围内」
        assert!(
            res.error.contains("上级目录引用"),
            "文案应指明 DotDot 原因，实际：{}",
            res.error
        );
    }

    // ============ 载荷下发的 workspace_root（2026-12 修复）============
    //
    // 缺陷：能力代理只传相对路径，端侧若无 workspace_base 会回落到盘符根，
    // 把 `.harness/todo.json` 拼成 `C:\.harness\todo.json` → path_not_found。
    // 修法：每次原语自带 workspace_root，热更为 Policy 的 base。

    /// 🔴 安全底线：`workspace_root` 只作缺省基准，**绝不并入 roots 白名单**。
    ///
    /// 若被塞进 roots，等于「服务端下发一个路径就扩大了端侧可访问范围」——
    /// 那是严重越权。归属判定必须始终只由 roots 决定。
    #[test]
    fn workspace_root_never_enters_roots_allowlist() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = std::sync::Arc::new(hd_core::Policy::new(
            vec![tmp.path().to_path_buf()],
            Vec::new(),
        ));
        let before = policy.roots().len();

        let other = tempfile::tempdir().expect("another dir");
        let router = crate::router::Router::new(
            std::sync::Arc::clone(&policy),
            std::sync::Arc::new(hd_core::NullAuditSink),
            std::sync::Arc::new(crate::idempot::IdempotStore::with_defaults()),
        );
        // 走真实入口：载荷带 workspace_root → 应只热更 base。
        let _ = handle_workspace_invoke(
            Some(&std::sync::Arc::new(router)),
            &WorkspaceInvokePayload {
                op: workspace_op::LIST.into(),
                path: String::new(),
                workspace_root: other.path().to_string_lossy().into_owned(),
                ..Default::default()
            },
        );

        assert_eq!(
            policy.roots().len(),
            before,
            "🔴 workspace_root 绝不能并入 roots 白名单（那等于扩大可访问范围）"
        );
    }

    /// 下发的 workspace_root 必须被采纳为 base：相对路径拼到它下面。
    #[test]
    fn payload_workspace_root_becomes_default_base() {
        let (tmp, policy, _rel) = policy_with_project();
        // 在同一个白名单根下再建一个子目录当「会话工作区根」
        let sub = tmp.path().join("proj");
        std::fs::create_dir_all(sub.join(".harness")).expect("mkdir");
        std::fs::write(sub.join(".harness").join("todo.json"), b"[]").expect("seed");

        let router = crate::router::Router::new(
            std::sync::Arc::clone(&policy),
            std::sync::Arc::new(hd_core::NullAuditSink),
            std::sync::Arc::new(crate::idempot::IdempotStore::with_defaults()),
        );
        let router = std::sync::Arc::new(router);

        // 相对路径 `.harness/todo.json` 应解析到 workspace_root/proj 下，
        // 而不是白名单首根下（否则会报 path_not_found）。
        let res = handle_workspace_invoke(
            Some(&router),
            &WorkspaceInvokePayload {
                op: workspace_op::READ_FILE.into(),
                path: ".harness/todo.json".into(),
                workspace_root: sub.to_string_lossy().into_owned(),
                ..Default::default()
            },
        );
        assert!(
            res.ok,
            "带 workspace_root 时相对路径应命中 {}，实际 code={} err={}",
            sub.display(),
            res.code,
            res.error
        );
    }

    /// workspace_root 为空（旧服务端）时不得改变既有行为。
    #[test]
    fn empty_workspace_root_keeps_legacy_behaviour() {
        let (_tmp, policy, rel_dir) = policy_with_project();
        let res = handle_list(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::LIST.into(),
                path: rel_dir.clone(),
                workspace_root: String::new(),
                ..Default::default()
            },
        );
        assert!(res.ok, "空 workspace_root 应回落到既有基准：{}", res.error);
    }

    // ============ restore_snapshot：跨端回滚入口（2026-12 阶段 B）============
    //
    // 端侧恢复必须走 `restore_checked_sync`（路径一致性 + Policy 写闸门 + skipped 拒绝）。
    // 以下用例锁定「未装配快照能力」「缺 ID」「真实回滚 + 越权被拒」四条边界。

    /// 造一个以 `root` 为唯一白名单根的 Policy，并返回同一根的 Router。
    fn router_with_root(
        root: &std::path::Path,
        with_store: bool,
    ) -> (std::sync::Arc<crate::router::Router>, std::sync::Arc<hd_core::SnapshotStore>) {
        let policy = std::sync::Arc::new(hd_core::Policy::new(vec![root.to_path_buf()], Vec::new()));
        let mut router = crate::router::Router::new(
            std::sync::Arc::clone(&policy),
            std::sync::Arc::new(hd_core::NullAuditSink),
            std::sync::Arc::new(crate::idempot::IdempotStore::with_defaults()),
        );
        // 快照仓库刻意放在工作区白名单之外（同生产的装配约束）。
        let store = std::sync::Arc::new(hd_core::SnapshotStore::new(
            root.parent().unwrap_or(root).join("snapshots"),
        ));
        if with_store {
            router.set_snapshots(std::sync::Arc::clone(&store));
        }
        (std::sync::Arc::new(router), store)
    }

    /// 未装配快照仓库 → 必须回 `unsupported`（明确的能力缺失，而非 io 猜谜）。
    #[test]
    fn restore_snapshot_without_store_returns_unsupported() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (router, _store) = router_with_root(tmp.path(), false);
        let res = handle_workspace_invoke(
            Some(&router),
            &WorkspaceInvokePayload {
                op: workspace_op::RESTORE_SNAPSHOT.into(),
                path: "a.txt".into(),
                snapshot_id: "whatever".into(),
                ..Default::default()
            },
        );
        assert!(!res.ok, "未装配快照能力绝不能成功");
        assert_eq!(res.code, "unsupported");
        assert!(res.error.contains("未装配快照能力"), "实际: {}", res.error);
    }

    /// 缺 `snapshot_id` → `bad_args`，且不得碰磁盘。
    #[test]
    fn restore_snapshot_empty_id_returns_bad_args() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (router, _store) = router_with_root(tmp.path(), true);
        let res = handle_workspace_invoke(
            Some(&router),
            &WorkspaceInvokePayload {
                op: workspace_op::RESTORE_SNAPSHOT.into(),
                path: "a.txt".into(),
                snapshot_id: "  ".into(),
                ..Default::default()
            },
        );
        assert!(!res.ok);
        assert_eq!(res.code, "bad_args");
        assert!(res.error.contains("缺少 snapshot_id"), "实际: {}", res.error);
    }

    /// 端到端：真实快照 → 写坏 → 经 `workspace.invoke` 恢复 → 磁盘回到旧值。
    ///
    /// 这条用例同时锁定「sync 通路能跑通」（若误用 block_on 会 panic 而非失败）。
    #[test]
    fn restore_snapshot_writes_old_bytes_back() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (router, store) = router_with_root(tmp.path(), true);
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original").expect("seed");

        let id = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt")
            .block_on(store.commit_baseline("write_file", &f))
            .expect("baseline");

        // 模拟被写坏
        std::fs::write(&f, b"broken").expect("simulate");

        let res = handle_workspace_invoke(
            Some(&router),
            &WorkspaceInvokePayload {
                op: workspace_op::RESTORE_SNAPSHOT.into(),
                path: "a.txt".into(),
                snapshot_id: id,
                ..Default::default()
            },
        );
        assert!(res.ok, "恢复应成功，实际 code={} err={}", res.code, res.error);
        assert_eq!(res.size, 8, "应回传恢复后的真实字节数");
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "original",
            "必须逐字节回到写入前"
        );
    }

    /// 🔴 期望路径与 meta 不一致 → `path_denied`，且磁盘零改动。
    ///
    /// 这是防篡改的核心：服务端给的 path 与端侧快照记录的路径不符时，
    /// 绝不能「照着 meta 里的路径写盘」。
    #[test]
    fn restore_snapshot_path_mismatch_returns_path_denied() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (router, store) = router_with_root(tmp.path(), true);
        let f = tmp.path().join("a.txt");
        std::fs::write(&f, b"original").expect("seed");
        let id = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt")
            .block_on(store.commit_baseline("write_file", &f))
            .expect("baseline");
        std::fs::write(&f, b"broken").expect("simulate");

        let res = handle_workspace_invoke(
            Some(&router),
            &WorkspaceInvokePayload {
                op: workspace_op::RESTORE_SNAPSHOT.into(),
                path: "other.txt".into(),
                snapshot_id: id,
                ..Default::default()
            },
        );
        assert!(!res.ok);
        assert_eq!(res.code, "path_denied", "实际: {}", res.error);
        assert_eq!(
            std::fs::read_to_string(&f).expect("read"),
            "broken",
            "拒绝恢复时磁盘必须零改动"
        );
    }

    // ============ 父目录缺失时首次写入（2026-12 死锁修复回归）============
    //
    // 缺陷：`handle_write` 先过严格闸门（要求父目录已存在）、**之后**才
    // `create_dir_all`，于是空工作区首次写 `.harness/todo.json` 必然被
    // `PathNotFound` 打断，那段兜底是死代码 → todo / create_plan 全挂。

    /// 验收核心：空工作区首次写 `.harness/todo.json` 成功，且磁盘真实出现 `.harness`。
    #[test]
    fn write_creates_missing_harness_dir_in_empty_workspace() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = std::sync::Arc::new(hd_core::Policy::new(
            vec![tmp.path().to_path_buf()],
            Vec::new(),
        ));
        assert!(!tmp.path().join(".harness").exists(), "前提：目录尚不存在");

        let res = handle_write(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::WRITE_FILE.into(),
                path: ".harness/todo.json".into(),
                data: base64_encode(b"[]"),
                ..Default::default()
            },
        );
        assert!(
            res.ok,
            "空工作区首次写应成功，实际 code={} err={}",
            res.code, res.error
        );
        assert!(
            tmp.path().join(".harness").is_dir(),
            "磁盘上必须真实出现 .harness"
        );
        assert_eq!(
            std::fs::read(tmp.path().join(".harness").join("todo.json")).expect("落盘"),
            b"[]"
        );
    }

    /// 深层嵌套目录（`.harness/memory/working/x.md`）同样可一次建成。
    #[test]
    fn write_creates_deep_missing_dirs() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = std::sync::Arc::new(hd_core::Policy::new(
            vec![tmp.path().to_path_buf()],
            Vec::new(),
        ));
        let res = handle_write(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::WRITE_FILE.into(),
                path: ".harness/memory/working/x.md".into(),
                data: base64_encode(b"hi"),
                ..Default::default()
            },
        );
        assert!(res.ok, "深层目录首次写应成功：{}", res.error);
        assert!(tmp.path().join(".harness/memory/working/x.md").is_file());
    }

    /// 🔴 安全底线：白名单外的父目录必须拒绝，且**不得先建目录**。
    #[test]
    fn write_rejects_outside_root_without_creating_dirs() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let policy = std::sync::Arc::new(hd_core::Policy::new(vec![root.clone()], Vec::new()));

        // 绝对形态：根外深层目录（其 `a/b` 尚不存在）
        let deep = outside.join("a").join("b").join("x.txt");
        let res = handle_write(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::WRITE_FILE.into(),
                path: deep.to_string_lossy().into_owned(),
                data: base64_encode(b"x"),
                ..Default::default()
            },
        );
        assert!(!res.ok, "根外写入必须拒绝");
        assert_eq!(res.code, "path_denied", "实际 err={}", res.error);
        assert!(
            !outside.join("a").exists(),
            "🔴 拒绝时绝不得先 create_dir_all"
        );

        // 相对形态 + `..` 越界：仍拒（两段式不得绕过闸 1）
        let res = handle_write(
            &policy,
            &WorkspaceInvokePayload {
                op: workspace_op::WRITE_FILE.into(),
                path: "../outside/a/x.txt".into(),
                data: base64_encode(b"x"),
                ..Default::default()
            },
        );
        assert!(!res.ok, "含 .. 的越界路径必须拒绝");
        assert_eq!(res.code, "path_denied", "实际 err={}", res.error);
        assert!(!outside.join("a").exists());
    }
}
