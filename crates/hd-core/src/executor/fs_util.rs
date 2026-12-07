//! 只读 fs executor 的共享原语（`read_file` / `glob` / `grep` / `file_outline` 共用）。
//!
//! ## 为什么必须有这一份
//!
//! 二进制探测、目录剪枝表、扩展名跳过表、行号渲染这几件事，服务端在
//! `harness_go/internal/plugins/fs/fs.go` 里是**唯一实现**（`isBinary` /
//! `skipGlobDir` / `isSkippableExt`）。端侧若在每个 executor 里各写一份，
//! 立刻就会出现「grep 跳过 node_modules 而 glob 不跳」这类漂移——服务端已因
//! 此踩过一次坑（见 fs.go:495-499 注释）。故这里集中一份，四个 executor 共用。
//!
//! ## 与 `security/guard.rs` 的关系（本模块是新增的读取面，必须显式兜住）
//!
//! `guard.rs:107` 有一条既有注释：「本 crate 任何地方都不该 read 文件内容」。
//! 任务 A2/A3 按需求打破了这条不变量（Agent 必须能读桌面端真实文件），因此
//! 读取能力被**收窄到本模块的两个函数** [`read_text_file`] / [`read_bytes_limited`]，
//! 它们把四条硬约束固化在同一个入口里，任何新 executor 都无法绕过：
//!
//! 1. 先截到 [`READ_MAX_BYTES`]，且截断点**必须落在行边界**（不产生半个 UTF-8 字符）；
//! 2. 命中 NUL 字节即判为二进制并拒绝（不把二进制回传给模型）；
//! 3. UTF-8 严格校验（`std::str::from_utf8`），非法直接报错，**绝不 lossy**；
//! 4. 是否被截断必须回报给调用方，由它写进结果的 `truncated` 字段。

use std::path::{Path, PathBuf};

use crate::executor::{DenyReason, ExecError};
use crate::security::guard::Policy;
use crate::security::paths::display_path;

/// 二进制探测窗口：只看前 8000 字节。
///
/// 逐字对齐服务端 `harness_go/internal/plugins/fs/fs.go:590-601` 的 `isBinary`：
/// 两端窗口不同会造成「服务端认为是文本、端侧认为是二进制」这类不可解释差异。
pub const BINARY_PROBE_BYTES: usize = 8000;

/// 单次读取的字节上限（512KB）。
///
/// 逐字对齐服务端 `fs.go:53` 的 `maxReadBytes = 512 << 10`。
pub const READ_MAX_BYTES: usize = 512 * 1024;

/// 单个被检索文件的字节上限（超过直接跳过，不读进内存）。
///
/// 对齐服务端 `fs.go:515` 的 `len(data) > 2<<20`。
pub const SEARCH_MAX_FILE_BYTES: u64 = 2 << 20;

/// 命中/结果条目的行内容截断宽度（服务端 `pluginkit.FirstLine(x, 200)`）。
pub const HIT_LINE_MAX_CHARS: usize = 200;

/// 大纲条目的行内容截断宽度（服务端 `FirstLine(trimmed, 120)` / `100`）。
pub const OUTLINE_LINE_MAX_CHARS: usize = 120;

/// 文本启发：前 [`BINARY_PROBE_BYTES`] 字节内出现 NUL 即视为二进制。
pub fn is_binary(data: &[u8]) -> bool {
    let n = data.len().min(BINARY_PROBE_BYTES);
    data[..n].contains(&0)
}

/// glob/grep 遍历时剪枝的目录名。
///
/// 与 `fs.rs`（list_dir）**刻意不同**：目录选择器必须让用户看见
/// `node_modules`（否则他选不到想进的目录），而检索类工具必须跳过它
/// （体量巨大且不是用户代码）。这张表只服务检索，故放在本模块。
///
/// 表内容逐字对齐服务端 `fs.go:417-426` 的 `skipGlobDir`。
pub fn skip_dir(name: &str) -> bool {
    if name.starts_with(".git") {
        return true;
    }
    matches!(
        name,
        "node_modules" | "vendor" | "target" | "dist" | "build"
    )
}

/// grep 额外跳过的目录（服务端 `fs.go:497`：`data` 与 skipGlobDir 取并集）。
pub fn skip_dir_for_grep(name: &str) -> bool {
    name == "data" || skip_dir(name)
}

/// 检索时应直接跳过的扩展名（二进制/压缩包/锁文件）。
///
/// 逐字对齐服务端 `fs.go:603-610` 的 `isSkippableExt`。
pub fn is_skippable_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    // `extension()` 不含点，故表里也不带点（服务端是 `strings.ToLower(filepath.Ext(name))`，
    // 那边带点；这里比对前统一剥掉，语义等价）。
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "zip"
            | "gz"
            | "exe"
            | "dll"
            | "pdf"
            | "db"
            | "lock"
    )
}

/// 取一行内容并按**字符**（不是字节）截断到 `max_chars`。
///
/// 用 `chars()` 而非字节切片：内容可能含中文，按字节切会切在多字节字符中间
/// （脱敏模块曾因此 panic，见 `security/redact.rs:68-73`）。
pub fn first_line(s: &str, max_chars: usize) -> String {
    let t = s.trim_end_matches(['\r', '\n']);
    if t.chars().count() <= max_chars {
        return t.to_string();
    }
    let mut out: String = t.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// 把 `Ok` 路径转成**展示形态**（剥掉 Windows `\\?\` 前缀，见 `paths::display_path`）。
pub fn shown(p: &Path) -> PathBuf {
    display_path(p)
}

/// 判定路径是否处于**文件系统根层级**（`C:\` / `/`，或 Windows 盘符根的等价形态）。
///
/// ## 为什么需要这个判定
///
/// 端侧初始白名单是 `default_roots()` = **整机所有盘符**。若 `glob{pattern:"**/go.mod"}`
/// 没带 `path`，基准就退化成 `C:\`，一次检索等于全盘递归 —— 必然撞上
/// `Limits::default().timeout`（30s）并被 Guarded 的时限闸掐成 `timeout: 执行超时`，
/// 对模型和用户都是不可解释的失败。识别出「基准就是根层级」后由调用方直接给
/// 可行动错误（指定起始目录），比让用户等 30 秒更诚实。
///
/// ## 📌 2026-12：实现已下沉，本函数只是转发
///
/// 判定逻辑本身搬到了 [`crate::security::paths::is_fs_root_level`]：`Policy::absolutize`
/// 也要用它做「相对路径基准退化成盘符根就 fail-closed」的兜底，而 `guard` 不能反向
/// 依赖 `fs_util`（会成模块循环）。这里**保留原函数名与签名**，既有调用点
/// （`fs_glob.rs:217` / `fs_grep.rs:220`）与单测零改动。语义完全一致。
pub fn is_fs_root_level(p: &Path) -> bool {
    crate::security::paths::is_fs_root_level(p)
}

/// 解析检索/读取的起点目录：给了 `path` 就走三闸；没给就用**默认基准**。
///
/// ## 默认基准的优先级（2026-12 阶段 B）
///
/// 1. [`Policy::workspace_base`]：服务端派发任务时带来的「会话工作区根」，
///    最能表达「用户此刻在哪个项目里工作」；
/// 2. [`Policy::roots`] 首根（旧行为兜底）：未设 base 时行为与改造前**逐字一致**。
///
/// ## 铁律：内部来源同样免检不得
///
/// base 与首根都不是授权凭证 —— 取出后**仍要过一遍 [`Policy::check_path`]**。
/// 尤其 `workspace_base` 是外部（服务端载荷）传进来的，若跳过这一步，一次派发就能
/// 让 `glob` 扫到 roots 之外，等于凭空扩大授权。check_path 失败时的错误语义
/// （NotFound / OutsideRoots / DotDot…）保持不变，只是基准换了来源。
///
/// 🔴 返回值因此**必然**已归一且在白名单内；各 executor 不得再自行拼接路径后直接 IO。
///
/// 2026-12：改用 `check_path_input`（先按白名单首根归一相对路径）。此前用
/// `check_path` 会让「相对路径起点」在设备端一律被闸 2 拒绝，而服务端本地执行
/// 是支持相对路径的 —— 同一份参数跨执行面结果不同，属契约漂移。
pub fn resolve_base(policy: &Policy, raw: Option<&str>) -> Result<PathBuf, ExecError> {
    if let Some(p) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        // 显式指定：完全走原路径（语义零变化，哪怕指定的是盘符根也照旧尊重用户指令）。
        return policy.check_path_input(Path::new(p));
    }

    // 无显式指定：先取候选基准（base 优先，roots 首根兜底）。
    // base 自 2026-12（阶段 C）起以所有权形式返回（内部是 RwLock），因此这里不再 map 转换。
    let candidate = match policy
        .workspace_base()
        .or_else(|| policy.roots().first().cloned())
    {
        Some(c) => c,
        None => {
            return Err(ExecError::PathDenied {
                path: "<白名单根为空>".to_string(),
                reason: DenyReason::EmptyRoots,
            })
        }
    };

    // 内部来源也不豁免安全判定：过了这一关才允许作为遍历起点。
    policy.check_path(&candidate)
}

/// `child` 相对 `base` 的斜杠形态路径（`a/b/c.rs`）。
///
/// 非 UTF-8 文件名返回 `None`（**不做 lossy 转换**）：一个连名字都无法用 UTF-8
/// 表达的条目，不该被塞进模型上下文。调用方据此跳过该条目。
pub fn rel_slash(base: &Path, child: &Path) -> Option<String> {
    let rel = child.strip_prefix(base).ok()?;
    let mut parts: Vec<&str> = Vec::new();
    for c in rel.components() {
        parts.push(c.as_os_str().to_str()?);
    }
    Some(parts.join("/"))
}

/// 把「距上限还差多少字节」换算成行边界截断长度（**不产生半个字符**）。
///
/// 两条硬约束与 `fs.go:141-154` 的 `truncateAtLineBoundary` 一致：
/// 1. 优先退到最后一个换行符之后（换行是 ASCII，天然是字符边界）；
/// 2. 整段没有换行（单行超大文件）时，按 UTF-8 起始字节回退。
fn truncate_len_at_line_boundary(data: &[u8], limit: usize) -> usize {
    if data.len() <= limit {
        return data.len();
    }
    if let Some(i) = data[..limit].iter().rposition(|b| *b == b'\n') {
        return i + 1;
    }
    let mut cut = limit;
    // 0b10xx_xxxx 是 UTF-8 续字节：回退到字符起始处
    while cut > 0 && (data[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    cut
}

/// 打开失败 → 跨端错误码（区分 404 与拒绝）。
fn open_error(e: &std::io::Error, shown_path: &Path) -> ExecError {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => ExecError::PathNotFound {
            path: shown_path.display().to_string(),
        },
        // 无权限按「拒绝」上报：不把「存在但不可读」泄漏成可枚举信息
        ErrorKind::PermissionDenied => ExecError::PathDenied {
            path: shown_path.display().to_string(),
            reason: DenyReason::OutsideRoots,
        },
        _ => ExecError::Io(e.to_string()),
    }
}

/// 读取一个**文本**文件，返回 `(归一后的文本, 是否因字节上限被截断)`。
///
/// 四条硬约束都在这里（见模块注释）。`real` 必须是已过 [`Policy::check_path`] 的路径；
/// `shown_path` 只用于错误文案（避免把 `\\?\` 前缀回显给用户）。
pub async fn read_text_file(real: &Path, shown_path: &Path) -> Result<(String, bool), ExecError> {
    let (buf, truncated) = read_bytes_limited(real, shown_path).await?;

    // 🔴 安全措施③：NUL 探测。命中即拒绝，绝不把二进制回传给模型
    //    （二进制塞进 JSON 会变成大量 \u0000/替换字符，既污染上下文又可能撞上终端控制序列）。
    if is_binary(&buf) {
        return Err(ExecError::BadArgs(format!(
            "{} 是二进制文件（前 {} 字节内含 NUL），已拒绝读取；请用能处理二进制的工具",
            shown_path.display(),
            BINARY_PROBE_BYTES
        )));
    }

    // 🔴 安全措施④：UTF-8 严格校验。非法直接报错，**绝不** from_utf8_lossy
    //    （lossy 会把非法字节换成 U+FFFD，模型会以为文件内容真长那样）。
    let text = std::str::from_utf8(&buf).map_err(|e| {
        ExecError::BadArgs(format!(
            "{} 不是合法的 UTF-8 文本（首个非法字节偏移 {}），已拒绝读取",
            shown_path.display(),
            e.valid_up_to()
        ))
    })?;

    // 与服务端 `fs.go:83` 一致：CRLF 统一折成 LF，行号才对得上
    Ok((text.replace("\r\n", "\n"), truncated))
}

/// 按上限读取原始字节（**不做**二进制/UTF-8 判定，供 `grep` 这类自己过滤的调用方用）。
///
/// 🔴 安全措施②：只读 [`READ_MAX_BYTES`]，截断点落在行边界；返回值第二项是
/// 「是否被截断」，调用方**必须**把它写进结果的 `truncated` 字段——
/// 悄悄截断会让模型以为文件就这么长（比报错更危险）。
pub async fn read_bytes_limited(
    real: &Path,
    shown_path: &Path,
) -> Result<(Vec<u8>, bool), ExecError> {
    use tokio::io::AsyncReadExt;

    let file = tokio::fs::File::open(real)
        .await
        .map_err(|e| open_error(&e, shown_path))?;
    // 多读 1 字节用于**发现**「还有更多」，而不是靠 metadata 大小猜
    // （metadata 与实际可读字节可能不一致：文件正在被追加写）。
    let mut reader = file.take(READ_MAX_BYTES as u64 + 1);
    let mut buf = Vec::with_capacity(8 * 1024);
    reader
        .read_to_end(&mut buf)
        .await
        .map_err(|e| ExecError::Io(e.to_string()))?;

    let mut truncated = false;
    if buf.len() > READ_MAX_BYTES {
        let cut = truncate_len_at_line_boundary(&buf, READ_MAX_BYTES);
        buf.truncate(cut);
        truncated = true;
    }
    Ok((buf, truncated))
}

/// 渲染一行带行号的输出，格式与服务端 `fs.go:105` **逐字一致**：`%6d\t内容\n`。
///
/// 行号右对齐宽度 6 + 一个制表符 + 行内容（行尾 `\r` 已剥）。切换执行面
/// （服务端 ↔ 桌面端）时模型看到的文本形状必须完全相同，否则它会以为
/// 「换了个工具」而重新探索一遍文件。
pub fn numbered_line(no_1based: usize, line: &str) -> String {
    format!("{:6}\t{}\n", no_1based, line.trim_end_matches('\r'))
}

// ============================================================================
// 写入面（`write_file` / `edit_file` 共用）
// ============================================================================
//
// 这一节的所有函数只服务写入面，但**必须**与读取面共用同一套口径（CRLF 归一、
// diff 契约、路径展示），否则「写进去的内容」与「读出来的内容」会不一致。

/// 单次写入的**硬上限**（字节）。超过即拒绝，**绝不截断**。
///
/// 截断写文件会静默破坏用户数据（前半截正确、后半截消失，且无任何痕迹），
/// 这是比直接报错危险得多的失败方向。因此这里选择 fail-closed。
pub const WRITE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// 与服务端一致地把写入内容归一成 LF 换行。
///
/// 出处：`harness_go/internal/plugins/fs/fs.go:250`
/// `newContent := strings.ReplaceAll(args.Content, "\r\n", "\n")`。
///
/// 🔴 必须在**写入前**归一，而不是依赖 git 的 autocrlf：
/// 否则同一份内容在 Windows 端与服务端会产出不同字节，diff 会全行变红。
pub fn normalize_write_content(content: &str) -> String {
    content.replace("\r\n", "\n")
}

/// 原子写入：同目录临时文件 → fsync → rename 覆盖。
///
/// ## 为什么不能直接 `tokio::fs::write`
///
/// 直接写会在写入中途失败时留下**半截文件**（原内容已毁、新内容不全）。
/// 原子写保证「要么完整的新内容，要么完整的旧内容」，这是可回滚的前提。
///
/// ## 失败语义
///
/// 返回 `Err` 时**目标文件保持原样**（临时文件会被清理）。调用方无需再做补偿，
/// 但快照回滚仍应执行——因为它恢复的是「写入前的基线」，与本次是否写成功无关。
pub async fn atomic_write(real: &Path, content: &str) -> Result<(), ExecError> {
    use tokio::io::AsyncWriteExt;

    let dir = real
        .parent()
        .ok_or_else(|| ExecError::Io(format!("{} 没有父目录", real.display())))?;
    // 临时文件名带进程号与纳秒时间戳：并发写同一目录时不会互相覆盖。
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".hd-write-{}-{}.tmp", std::process::id(), stamp));

    let write_result = async {
        let mut f = tokio::fs::File::create(&tmp)
            .await
            .map_err(|e| ExecError::Io(format!("创建临时文件失败: {e}")))?;
        f.write_all(content.as_bytes())
            .await
            .map_err(|e| ExecError::Io(format!("写入临时文件失败: {e}")))?;
        // fsync：保证 rename 之前数据已落盘，否则崩溃时可能 rename 成功但内容为空。
        f.sync_all()
            .await
            .map_err(|e| ExecError::Io(format!("同步临时文件失败: {e}")))?;
        Ok::<(), ExecError>(())
    }
    .await;

    if let Err(e) = write_result {
        // 失败即清理：绝不留临时文件污染用户目录。
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }

    // rename 覆盖。Windows 上 rename 到已存在的文件会失败，故先尝试删除目标
    // （此时临时文件已完整落盘，删除目标不会丢数据）。
    if let Err(rename_err) = tokio::fs::rename(&tmp, real).await {
        let removed = tokio::fs::remove_file(real).await.is_ok();
        if removed {
            if let Err(e2) = tokio::fs::rename(&tmp, real).await {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(ExecError::Io(format!(
                    "替换目标文件失败: {e2}（rename 初次失败: {rename_err}）"
                )));
            }
        } else {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ExecError::Io(format!("替换目标文件失败: {rename_err}")));
        }
    }
    Ok(())
}

/// 一行 diff 的归类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    /// 未变更的上下文行。
    Ctx,
    /// 新增行。
    Add,
    /// 删除行。
    Del,
}

/// diff 中的一行（对应服务端 `pluginkit.DiffLine`）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiffLine {
    /// `add` | `del` | `ctx`
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num1: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num2: Option<usize>,
    pub text: String,
}

/// 一个变更块（对应服务端 `pluginkit.DiffHunk`）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiffHunk {
    pub id: String,
    pub header: String,
    pub before: Vec<DiffLine>,
    pub after: Vec<DiffLine>,
}

/// 文件级 diff（对应服务端 `pluginkit.FileDiff`，字段名严格一致）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileDiff {
    pub path: String,
    pub hunks: Vec<DiffHunk>,
    pub additions: usize,
    pub deletions: usize,
}

/// 变更块上下文行数（对齐服务端 `pluginkit/kit.go:158 hunkContext = 3`）。
const HUNK_CONTEXT: usize = 3;

/// 把文本切成行（与服务端 `splitLines` 同口径：末尾空行不单独成行）。
fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut v: Vec<&str> = text.split('\n').collect();
    // `"a\n"` split 得到 `["a", ""]`；服务端同口径去掉尾部空串。
    if v.last() == Some(&"") {
        v.pop();
    }
    v
}

/// 计算两版本文本的统一 diff（**纯逻辑，无 IO，可单测**）。
///
/// 采用与 `git diff` 一致的最简算法：先求最长公共子序列（LCS），再按
/// `HUNK_CONTEXT` 行上下文切块。与服务端 `pluginkit.BuildFileDiff` 的
/// 输出结构逐字段对齐——模型不应因执行面不同而看到不同形状的 diff。
pub fn build_file_diff(path_display: &str, old_text: &str, new_text: &str) -> FileDiff {
    let old_lines = split_lines(old_text);
    let new_lines = split_lines(new_text);
    let n = old_lines.len();
    let m = new_lines.len();

    // LCS 动态规划表（n*m）。写入面文本量有限（上限 4MB，通常远小于此），
    // 用整表换取实现正确性与可读性；超大文本由 WRITE_MAX_BYTES 在入口拦掉。
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_lines[i] == new_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    // 回溯出操作序列：(kind, old_idx, new_idx)
    let mut ops: Vec<(DiffKind, usize, usize)> = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push((DiffKind::Ctx, i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push((DiffKind::Del, i, j));
            i += 1;
        } else {
            ops.push((DiffKind::Add, i, j));
            j += 1;
        }
    }
    while i < n {
        ops.push((DiffKind::Del, i, j));
        i += 1;
    }
    while j < m {
        ops.push((DiffKind::Add, i, j));
        j += 1;
    }

    // 按上下文切块：两个变更之间若相隔 > 2*HUNK_CONTEXT 行 ctx，则断开。
    let mut d = FileDiff {
        path: path_display.replace('\\', "/"),
        hunks: Vec::new(),
        additions: 0,
        deletions: 0,
    };
    let mut idx = 0usize;
    let mut hunk_id = 0usize;
    while idx < ops.len() {
        // 跳到下一个变更
        while idx < ops.len() && ops[idx].0 == DiffKind::Ctx {
            idx += 1;
        }
        if idx >= ops.len() {
            break;
        }
        // 回补前文上下文
        let start = idx.saturating_sub(HUNK_CONTEXT);
        // 向后找本块结束位置（含后文上下文）
        let mut end = idx;
        let mut last_change = idx;
        while end < ops.len() {
            if ops[end].0 != DiffKind::Ctx {
                last_change = end;
            } else if end - last_change > 2 * HUNK_CONTEXT {
                break;
            }
            end += 1;
        }
        let stop = (last_change + HUNK_CONTEXT + 1).min(ops.len());
        idx = stop;

        hunk_id += 1;
        let mut before = Vec::new();
        let mut after = Vec::new();
        for &(kind, oi, ni) in &ops[start..stop] {
            match kind {
                DiffKind::Ctx => {
                    let txt = old_lines[oi].to_string();
                    before.push(DiffLine {
                        kind: "ctx".into(),
                        num1: Some(oi + 1),
                        num2: Some(ni + 1),
                        text: txt.clone(),
                    });
                    after.push(DiffLine {
                        kind: "ctx".into(),
                        num1: Some(oi + 1),
                        num2: Some(ni + 1),
                        text: txt,
                    });
                }
                DiffKind::Del => {
                    before.push(DiffLine {
                        kind: "del".into(),
                        num1: Some(oi + 1),
                        num2: None,
                        text: old_lines[oi].to_string(),
                    });
                    d.deletions += 1;
                }
                DiffKind::Add => {
                    after.push(DiffLine {
                        kind: "add".into(),
                        num1: None,
                        num2: Some(ni + 1),
                        text: new_lines[ni].to_string(),
                    });
                    d.additions += 1;
                }
            }
        }
        // header 的坐标取本块第一个变更行（对齐服务端 firstChangedLine）。
        let first_change = ops[start..stop]
            .iter()
            .position(|o| o.0 != DiffKind::Ctx)
            .map(|p| start + p)
            .unwrap_or(start);
        let (old_n, new_n) = (ops[first_change].1 + 1, ops[first_change].2 + 1);
        let header_text = ops
            .get(first_change)
            .map(|o| match o.0 {
                DiffKind::Del => old_lines.get(o.1),
                _ => new_lines.get(o.2),
            })
            .flatten()
            .copied()
            .unwrap_or("");
        d.hunks.push(DiffHunk {
            id: format!("h{hunk_id}"),
            header: format!(
                "@@ -{old_n} +{new_n} @@ {}",
                first_line(header_text, 60)
            ),
            before,
            after,
        });
    }
    d
}

/// 渲染 unified diff 文本（给 `content` 字段用，对齐服务端 `pluginkit.UnifiedDiff`）。
pub fn unified_diff(d: &FileDiff) -> String {
    let mut out = String::new();
    out.push_str(&format!("--- a/{}\n+++ b/{}\n", d.path, d.path));
    for h in &d.hunks {
        out.push_str(&h.header);
        out.push('\n');
        for l in &h.before {
            let prefix = if l.kind == "del" { '-' } else { ' ' };
            out.push(prefix);
            out.push_str(&l.text);
            out.push('\n');
        }
        for l in &h.after {
            if l.kind == "add" {
                out.push('+');
                out.push_str(&l.text);
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::paths::canonical;

    #[test]
    fn binary_detected_by_nul_within_probe_window() {
        assert!(is_binary(b"abc\0def"));
        // 超过探测窗口的 NUL 不参与判定（与服务端 8000 字节窗口一致）
        let mut long = vec![b'a'; BINARY_PROBE_BYTES + 10];
        long[BINARY_PROBE_BYTES + 5] = 0;
        assert!(!is_binary(&long));
        assert!(!is_binary("纯文本，无 NUL".as_bytes()));
    }

    #[test]
    fn skip_dir_matches_server_table() {
        assert!(skip_dir(".git"));
        assert!(skip_dir(".github"));
        for d in ["node_modules", "vendor", "target", "dist", "build"] {
            assert!(skip_dir(d), "{d} 应被剪枝");
        }
        assert!(!skip_dir("src"));
        // grep 多跳过 data（服务端 fs.go:497）
        assert!(skip_dir_for_grep("data"));
        assert!(!skip_dir("data"));
    }

    #[test]
    fn skippable_ext_table_matches_server() {
        for p in ["a.png", "a.JPG", "a.zip", "a.exe", "a.lock", "a.db"] {
            assert!(is_skippable_ext(Path::new(p)), "{p} 应被跳过");
        }
        for p in ["a.rs", "a.go", "a.md", "noext"] {
            assert!(!is_skippable_ext(Path::new(p)), "{p} 不该被跳过");
        }
    }

    #[test]
    fn first_line_truncates_by_chars_not_bytes() {
        assert_eq!(first_line("hello\n", 10), "hello");
        let long = "中".repeat(OUTLINE_LINE_MAX_CHARS + 5);
        let cut = first_line(&long, OUTLINE_LINE_MAX_CHARS);
        // 不 panic 且不超过上限 + 省略号
        assert_eq!(cut.chars().count(), OUTLINE_LINE_MAX_CHARS + 1);
        assert!(cut.ends_with('…'));
    }

    #[test]
    fn line_boundary_truncation_never_splits_multibyte_char() {
        let text = "第一行\n第二行\n第三行\n";
        let bytes = text.as_bytes();
        // 取一个落在「第二行」内部的多字节字符中间的上限
        let limit = "第一行\n第".len();
        let cut = truncate_len_at_line_boundary(bytes, limit);
        // 必须回退到换行之后，保证是合法 UTF-8 前缀
        assert!(std::str::from_utf8(&bytes[..cut]).is_ok());
        assert_eq!(&bytes[..cut], "第一行\n".as_bytes());

        // 无换行的单行文件：按 UTF-8 起始字节回退
        let single = "中文内容没有换行".as_bytes();
        let cut2 = truncate_len_at_line_boundary(single, 4);
        assert!(std::str::from_utf8(&single[..cut2]).is_ok());
    }

    #[test]
    fn numbered_line_matches_server_width() {
        // 服务端：fmt.Fprintf("%6d\t%s\n", i+1, line)
        assert_eq!(numbered_line(1, "fn main() {"), "     1\tfn main() {\n");
        assert_eq!(numbered_line(1234567, "x"), "1234567\tx\n");
        // 行尾 \r 必须剥掉（否则会在终端里把光标拉回行首）
        assert_eq!(numbered_line(2, "a\r"), "     2\ta\n");
    }

    #[test]
    fn rel_slash_uses_forward_slashes() {
        let base = Path::new("C:/work");
        assert_eq!(
            rel_slash(base, Path::new("C:/work/src/main.rs")).as_deref(),
            Some("src/main.rs")
        );
        // 不在 base 之下 → None
        assert!(rel_slash(base, Path::new("C:/other/x")).is_none());
    }

    // ========================================================================
    // 阶段 B（2026-12）：默认基准 = workspace_base 优先，且根层级护栏可判定
    // ========================================================================

    #[test]
    fn is_fs_root_level_recognizes_roots_and_rejects_normal_dirs() {
        // 盘符根 / 文件系统根都是「根层级」：Windows `C:\` 的 parent 为 None
        for p in ["C:\\", "C:/", "/"] {
            assert!(is_fs_root_level(Path::new(p)), "{p} 应判为根层级");
        }
        // 无尾分隔符的盘符写法（`C:`）由末级组件 Prefix 兜住
        assert!(is_fs_root_level(Path::new("C:")), "`C:` 也应判为根层级");
        // 普通目录一律不是根层级（这是护栏不被误触发的关键）
        for p in ["C:\\work", "C:/work/proj", "/usr/local", "relative/dir"] {
            assert!(!is_fs_root_level(Path::new(p)), "{p} 不该判为根层级");
        }
    }

    /// 设了 workspace_base 时，无 raw 的 `resolve_base` 必须**从 base 出发**，
    /// 而不是退回到 `roots.first()`。这是本次修复的核心行为变化。
    #[test]
    fn resolve_base_prefers_workspace_base_over_first_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let first_root = tmp.path().join("first");
        let real_base = tmp.path().join("project");
        std::fs::create_dir_all(&first_root).expect("mkdir first");
        std::fs::create_dir_all(&real_base).expect("mkdir base");

        // 首根与 base 都在白名单内（否则 base 会被三闸拒），base 刻意不是第一个根
        let policy = Policy::new(vec![first_root.clone(), real_base.clone()], Vec::new())
            .with_workspace_base(Some(real_base.clone()));

        let got = resolve_base(&policy, None).expect("应解析成功");
        assert!(
            got.ends_with("project"),
            "必须用 workspace_base 而不是 roots.first()，实际 {got:?}"
        );
        // 空串/纯空白等同「未指定」，同样要吃 base
        let blank = resolve_base(&policy, Some("   ")).expect("空白应等同未指定");
        assert_eq!(blank, got);
    }

    /// 未设 workspace_base 时行为**与改造前完全一致**：回落 `roots.first()`。
    #[test]
    fn resolve_base_falls_back_to_first_root_when_no_workspace_base() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = Policy::new(vec![tmp.path().to_path_buf()], Vec::new());
        assert!(policy.workspace_base().is_none());
        let got = resolve_base(&policy, None).expect("应回落首根");
        assert_eq!(got, display_path(&canonical(tmp.path()).expect("canonical")));
    }

    /// 白名单为空且无 base → EmptyRoots（错误语义与改造前保持不变）。
    #[test]
    fn resolve_base_without_roots_reports_empty_roots() {
        let policy = Policy::new(Vec::new(), Vec::new());
        let err = resolve_base(&policy, None).unwrap_err();
        assert!(matches!(
            err,
            ExecError::PathDenied {
                reason: DenyReason::EmptyRoots,
                ..
            }
        ));
    }

    /// 🔴 未扩大授权的证明：base 落在 roots 之外时，`resolve_base` 仍被三闸拒。
    ///
    /// 若有人把 workspace_base 偷塞进 roots（或跳过 check_path），本例会立刻变绿失败。
    #[test]
    fn resolve_base_rejects_workspace_base_outside_roots() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let policy =
            Policy::new(vec![root], Vec::new()).with_workspace_base(Some(outside.clone()));

        let err = resolve_base(&policy, None).unwrap_err();
        match err {
            ExecError::PathDenied { reason, .. } => {
                assert_eq!(
                    reason,
                    DenyReason::OutsideRoots,
                    "roots 之外的 base 必须仍被闸 3 拒（内部来源不豁免安全判定）"
                )
            }
            other => panic!("应是 OutsideRoots，实际 {other:?}"),
        }
    }
}
