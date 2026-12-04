//! `file_outline` 端侧实现：提取代码文件的结构骨架（类/函数/标题 + 起始行号）。
//!
//! ## 实现策略（**先用正则退化实现**）
//!
//! 🔴 本实现是**正则/缩进启发式**，不是真正的语法解析：
//! - Markdown → 按 `#` 层级提取标题树；
//! - Go / Rust / TS / JS / Java / C 家族 → 用正则识别 `func` / `fn` / `class` /
//!   `struct` / `impl` / `interface` / `enum` / `def` 等声明首行；
//! - 其它（json/yaml/toml…）→ 按缩进层级取节点行。
//!
//! **可替换为语法解析**：若后续要接入 tree-sitter（或 Rust 侧 `syn`），
//! 只需替换 [`outline_lines`] 内部的三条分支，函数的输入（`shown_path` / `text`）
//! 与输出（`Vec<OutlineItem>`）契约不变，executor 与测试无需改动。
//!
//! 正则启发式的已知局限（刻意接受，不是 bug）：
//! - 多行签名（参数跨行）只能拿到首行片段；
//! - 字符串/注释里的 `fn xxx` 会被误判为声明；
//! - 宏生成的符号看不见。
//!
//! ## 与服务端的对齐
//!
//! 输出形态对齐 `harness_go/internal/plugins/fs/outline.go`：
//! `行号:缩进标题`，`outlineIndented` 的缩进取 `Repeat("  ", indent)`、
//! Markdown 取 `Repeat("  ", level-1) + "#"*level`。行号是**文件真实行号**（1 开始），
//! 让模型能直接接 `read_file` 的 `offset_line` 精读。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::executor::fs_read::read_checked;
use crate::executor::fs_util;
use crate::executor::{ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
use crate::security::guard::Policy;

/// 大纲条目数上限。超出的条目被丢弃并标 `truncated`。
///
/// 服务端没有这条上限（服务端文件通常不大、且它不承担端侧内存压力）；
/// 端侧加它是为了防「一个 50 万行的生成文件」把结果 JSON 撑成几十 MB。
pub const MAX_OUTLINE_ITEMS: usize = 500;

/// 大纲条目：行号 + 层级 + 渲染好的行内容。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OutlineItem {
    /// 文件真实行号（1 开始）
    pub line: usize,
    /// 缩进层级（Markdown 标题层级从 1 开始；其它按缩进/嵌套深度）
    pub level: usize,
    /// 该行的渲染文本（已按 [`fs_util::OUTLINE_LINE_MAX_CHARS`] 截断）
    pub text: String,
}

/// 一次 `file_outline` 的结果载荷。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OutlineResult {
    /// 回显路径（展示形态）
    pub path: String,
    /// 条目列表（按行号升序，天然有序）
    pub items: Vec<OutlineItem>,
    /// 渲染好的纯文本大纲（与服务端 `join(lines, "\n")` 同形，模型可直接读）
    pub outline: String,
    /// 条目数是否被 [`MAX_OUTLINE_ITEMS`] 截断
    pub truncated: bool,
    /// 文件内容是否被字节上限截断（意味着大纲可能不完整）
    pub byte_truncated: bool,
}

/// 取小写扩展名（不含点）。无扩展名返回空串。
fn ext_of(path: &str) -> String {
    std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// 是否为「类 C 家族」语言（用声明关键字识别）。
fn is_decl_lang(ext: &str) -> bool {
    matches!(
        ext,
        "go" | "rs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "java"
            | "kt"
            | "kts"
            | "cs"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "hpp"
            | "swift"
            | "scala"
            | "php"
            | "py"
            | "rb"
            | "dart"
            | "proto"
            | "m"
            | "mm"
    )
}

/// 判断一行是否是一条声明，返回其缩进层级（1 开始，按缩进推导）。
///
/// 🔴 纯字符串/正则启发式；见模块注释「可替换为语法解析」。
fn decl_level(line: &str) -> Option<usize> {
    let trimmed = line.trim_start();
    // 注释行与空行不是结构（避免 `// fn foo` 这种被误判）
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
    {
        return None;
    }
    // 剥掉可见性/修饰符，否则 `pub struct Foo` 这类最常见的 Rust 声明会被漏掉
    let mut body = trimmed;
    for prefix in [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "export default ",
        "export ",
        "default ",
        "static ",
        "async ",
        "unsafe ",
        "const ",
    ] {
        if let Some(rest) = body.strip_prefix(prefix) {
            // `const foo = ... => ...` 这类要单独处理，先只剥一次
            body = rest;
            break;
        }
    }

    const CONTAINERS: [&str; 12] = [
        "class ",
        "interface ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "impl<",
        "namespace ",
        "module ",
        "object ",
        "type ",
        "union ",
    ];
    const FUNCS: [&str; 4] = ["fn ", "func ", "def ", "function "];

    let is_decl = body.starts_with("fn ")
        || body.starts_with("func ")
        || body.starts_with("def ")
        || body.starts_with("function ")
        || body.starts_with("fun ")
        || CONTAINERS.iter().any(|k| body.starts_with(k))
        // 成员方法：`bar(x: u8) {` / `void run()` / `public void run()`
        || (body.contains('(')
            && (trimmed.starts_with("public ")
                || trimmed.starts_with("private ")
                || trimmed.starts_with("protected ")
                || trimmed.starts_with("static ")
                || trimmed.starts_with("void ")
                || trimmed.starts_with("suspend ")
                || (body.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                    && FUNCS.iter().any(|k| body.contains(k)))))
        // 箭头函数常量：`foo = (...) => {`
        || trimmed.contains("=>");
    if !is_decl {
        return None;
    }
    // 层级按缩进推导：顶层（0~3 空格或 1 个 tab）为 1，每 4 个空格加一层。
    // 这样顶层 `fn` 与 impl 内的方法在输出里肉眼可分。
    let indent = line.len() - trimmed.len();
    Some(indent / 4 + 1)
}

/// Markdown 标题大纲（对齐服务端 `outlineMarkdown`）。
fn outline_markdown(text: &str) -> Vec<OutlineItem> {
    let mut out = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') {
            continue;
        }
        let level = trimmed.chars().take_while(|c| *c == '#').count();
        // 全是 `#` 而无标题文字的行不成其为标题（如代码块里的 #######）
        if level == 0 || level > 6 {
            continue;
        }
        let title = trimmed[level..].trim();
        if title.is_empty() {
            continue;
        }
        out.push(OutlineItem {
            line: i + 1,
            level,
            // 服务端格式：`%d:%s%s %s` → 行号:缩进 + "#"*level + " " + 标题
            text: format!(
                "{}{} {}",
                "  ".repeat(level.saturating_sub(1)),
                "#".repeat(level),
                fs_util::first_line(title, fs_util::OUTLINE_LINE_MAX_CHARS)
            ),
        });
        if out.len() >= MAX_OUTLINE_ITEMS {
            break;
        }
    }
    out
}

/// 声明关键字大纲（Go/Rust/TS…，服务端 `outlineGo` 的推广版）。
fn outline_decls(text: &str) -> Vec<OutlineItem> {
    let mut out = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let trimmed = line.trim();
        let Some(level) = decl_level(line) else {
            continue;
        };
        out.push(OutlineItem {
            line: i + 1,
            level,
            text: format!(
                "{}{}",
                "  ".repeat(level.saturating_sub(1)),
                fs_util::first_line(trimmed, fs_util::OUTLINE_LINE_MAX_CHARS)
            ),
        });
        if out.len() >= MAX_OUTLINE_ITEMS {
            break;
        }
    }
    out
}

/// 缩进层级大纲（对齐服务端 `outlineIndented`）。
fn outline_indented(text: &str, max_indent: usize) -> Vec<OutlineItem> {
    let mut out = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if indent > max_indent {
            continue;
        }
        out.push(OutlineItem {
            line: i + 1,
            level: indent + 1,
            // 服务端：`%d:%s%s` → 行号:缩进 + trim 后的内容
            text: format!(
                "{}{}",
                "  ".repeat(indent),
                fs_util::first_line(trimmed, fs_util::OUTLINE_LINE_MAX_CHARS)
            ),
        });
        if out.len() >= MAX_OUTLINE_ITEMS {
            break;
        }
    }
    out
}

/// 按扩展名分派到三条分支之一。
///
/// 🔴 **可替换为语法解析**：本函数是唯一的「需要语义」的地方，接入 tree-sitter
/// 时只改这里，返回类型 `Vec<OutlineItem>` 与行号语义（1 开始）保持不变。
pub fn outline_lines(shown_path: &str, text: &str) -> Vec<OutlineItem> {
    let ext = ext_of(shown_path);
    match ext.as_str() {
        "md" | "markdown" => outline_markdown(text),
        "json" | "yaml" | "yml" | "toml" => outline_indented(text, 3),
        e if is_decl_lang(e) => outline_decls(text),
        _ => outline_indented(text, 2),
    }
}

/// 把条目渲染成服务端同形的纯文本（`行号:缩进内容`，换行连接）。
pub fn render_outline(items: &[OutlineItem]) -> String {
    items
        .iter()
        .map(|it| format!("{}:{}", it.line, it.text))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `file_outline` 的 Executor 实现。
pub struct FileOutlineExecutor {
    policy: Arc<Policy>,
}

impl FileOutlineExecutor {
    pub fn new(policy: Arc<Policy>) -> Self {
        Self { policy }
    }
}

#[async_trait]
impl Executor for FileOutlineExecutor {
    fn tool_name(&self) -> &'static str {
        "file_outline"
    }

    fn limits(&self) -> Limits {
        Limits {
            timeout: Duration::from_secs(15),
            ..Limits::default()
        }
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &serde_json::Value,
        _sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        if ctx.is_expired() {
            return Err(ExecError::Timeout);
        }
        let raw_path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::BadArgs("file_outline: path 不能为空".to_string()))?
            .to_string();

        // 与 read_file 共用同一个人口：check_path（三闸）→ 字节上限 → NUL 拒绝 →
        // UTF-8 严格校验。共用而不是复制，是为了让两处的门禁不可能分叉。
        let (shown, text, byte_truncated) = read_checked(&self.policy, &raw_path).await?;
        let shown_str = shown.to_string_lossy().into_owned();

        let mut items = outline_lines(&shown_str, &text);
        let truncated = items.len() >= MAX_OUTLINE_ITEMS;
        if truncated {
            items.truncate(MAX_OUTLINE_ITEMS);
        }

        let outline = if items.is_empty() {
            // 与服务端同语义：空文件/无大纲特征不是错误
            format!("{shown_str}：未识别出结构（空文件或无大纲特征）")
        } else {
            format!(
                "{shown_str} 大纲（{} 项）：\n{}",
                items.len(),
                render_outline(&items)
            )
        };

        Ok(ExecOutput::untrusted(
            serde_json::to_value(OutlineResult {
                path: shown_str,
                items,
                outline,
                truncated,
                byte_truncated,
            })
            .map_err(|e| ExecError::Io(e.to_string()))?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::executor::NoopSink;

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt", "run", Duration::from_secs(15), 0)
    }

    fn exec_of(root: &std::path::Path) -> FileOutlineExecutor {
        FileOutlineExecutor::new(Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new())))
    }

    async fn outline(
        root: &std::path::Path,
        args: serde_json::Value,
    ) -> Result<OutlineResult, ExecError> {
        let out = exec_of(root).execute(&ctx(), &args, &NoopSink).await?;
        Ok(serde_json::from_value(out.result).expect("结果应可解码"))
    }

    #[test]
    fn markdown_headings_carry_line_numbers_and_levels() {
        let text = "# 标题\n\ntext\n\n## 子标题\n### 三级\n";
        let items = outline_lines("a.md", text);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].line, 1);
        assert_eq!(items[0].level, 1);
        assert_eq!(items[0].text, "# 标题");
        assert_eq!(items[1].line, 5);
        // 缩进 = level-1 个两空格
        assert_eq!(items[1].text, "  ## 子标题");
        assert_eq!(items[2].text, "    ### 三级");
    }

    #[test]
    fn rust_and_go_declarations_are_extracted() {
        let rust = "\
use std::path::Path;

pub struct Foo {
    a: u8,
}

impl Foo {
    pub fn bar(&self) -> u8 { 0 }
}

fn free_fn() {}
";
        let items = outline_lines("a.rs", rust);
        let lines: Vec<usize> = items.iter().map(|i| i.line).collect();
        assert!(lines.contains(&3), "struct 应被识别：{items:?}");
        assert!(lines.contains(&7), "impl 应被识别：{items:?}");
        assert!(lines.contains(&8), "fn 应被识别：{items:?}");
        assert!(lines.contains(&11), "free fn 应被识别：{items:?}");
        // use 不是结构
        assert!(!lines.contains(&1), "use 不该被当作结构：{items:?}");

        let go = "package main\n\ntype Server struct {\n\tName string\n}\n\nfunc New() *Server { return nil }\n";
        let g = outline_lines("a.go", go);
        let glines: Vec<usize> = g.iter().map(|i| i.line).collect();
        assert!(glines.contains(&3), "{g:?}");
        assert!(glines.contains(&7), "{g:?}");
    }

    #[test]
    fn comment_lines_are_not_structure() {
        let text = "// fn fake() {}\n# fn alsofake()\nfn real() {}\n";
        let items = outline_lines("a.rs", text);
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0].line, 3);
    }

    #[test]
    fn json_uses_indented_outline() {
        let text = "{\n  \"a\": 1,\n  \"b\": {\n    \"c\": 2\n  }\n}\n";
        let items = outline_lines("a.json", text);
        // max_indent=3：只取缩进 ≤3 的行
        assert!(items.iter().any(|i| i.line == 2), "{items:?}");
        assert!(
            !items.iter().any(|i| i.line == 4),
            "缩进 4 应被过滤：{items:?}"
        );
    }

    #[tokio::test]
    async fn executor_emits_items_and_rendered_outline() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.rs");
        tokio::fs::write(&file, b"struct A;\n\nfn f() {}\n")
            .await
            .expect("write");
        let r = outline(&tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .expect("outline");
        assert_eq!(r.items.len(), 2, "{:?}", r.items);
        assert!(r.outline.contains("大纲（2 项）"), "{}", r.outline);
        assert!(r.outline.contains("1:struct A;"), "{}", r.outline);
        assert!(r.outline.contains("3:fn f() {}"), "{}", r.outline);
        assert!(!r.truncated);
        assert!(!r.byte_truncated);
    }

    #[tokio::test]
    async fn empty_structure_is_explained_not_error() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.txt");
        tokio::fs::write(&file, b"\n\n").await.expect("write");
        let r = outline(&tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .expect("outline");
        assert!(r.items.is_empty());
        assert!(r.outline.contains("未识别出结构"), "{}", r.outline);
    }

    #[tokio::test]
    async fn path_outside_root_is_denied() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside.rs");
        tokio::fs::create_dir_all(&root).await.expect("mkdir");
        tokio::fs::write(&outside, b"fn x() {}\n")
            .await
            .expect("write");
        let err = outline(&root, json!({ "path": outside.to_string_lossy() }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn binary_file_is_rejected() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("b.bin");
        tokio::fs::write(&file, [b'f', 0, b'n'])
            .await
            .expect("write");
        let err = outline(&tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }

    #[tokio::test]
    async fn invalid_utf8_is_rejected() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("bad.rs");
        tokio::fs::write(&file, [b'f', 0xFF]).await.expect("write");
        let err = outline(&tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }

    #[tokio::test]
    async fn empty_path_is_bad_args() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        for args in [json!({}), json!({ "path": "" }), json!({ "path": "  " })] {
            let err = outline(tmp.path(), args.clone()).await.unwrap_err();
            assert!(matches!(err, ExecError::BadArgs(_)), "{args} → {err:?}");
        }
    }

    #[tokio::test]
    async fn missing_file_reports_not_found() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let err = outline(
            tmp.path(),
            json!({ "path": tmp.path().join("ghost.rs").to_string_lossy() }),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ExecError::PathNotFound { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn item_cap_truncates_and_marks() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("many.rs");
        // 造出超过 MAX_OUTLINE_ITEMS 条的声明
        let body: String = (0..MAX_OUTLINE_ITEMS + 20)
            .map(|i| format!("fn f{i}() {{}}\n"))
            .collect();
        tokio::fs::write(&file, body.as_bytes())
            .await
            .expect("write");
        let r = outline(&tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .expect("outline");
        assert_eq!(r.items.len(), MAX_OUTLINE_ITEMS);
        assert!(r.truncated, "超上限必须标截断");
    }

    #[tokio::test]
    async fn expired_ctx_is_timeout() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let expired = ExecCtx {
            deadline: std::time::Instant::now() - Duration::from_secs(1),
            ..ctx()
        };
        let err = exec_of(tmp.path())
            .execute(&expired, &json!({ "path": "x" }), &NoopSink)
            .await
            .unwrap_err();
        assert_eq!(err, ExecError::Timeout);
    }
}
