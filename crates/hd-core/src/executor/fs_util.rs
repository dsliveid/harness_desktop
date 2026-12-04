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

use crate::executor::ExecError;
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

/// 解析检索/读取的起点目录：给了 `path` 就走三闸，没给就用白名单第一个根。
///
/// 🔴 返回值来自 [`Policy::check_path`]，因此**必然**已归一且在白名单内；
/// 各 executor 不得再自行拼接路径后直接 IO。
pub fn resolve_base(policy: &Policy, raw: Option<&str>) -> Result<PathBuf, ExecError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => policy.check_path(Path::new(p)),
        None => policy
            .roots()
            .first()
            .cloned()
            .ok_or(ExecError::PathDenied {
                path: "<白名单根为空>".to_string(),
            }),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
