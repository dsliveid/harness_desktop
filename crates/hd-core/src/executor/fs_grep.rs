//! `grep` 端侧实现：在工作区文件内容里按正则检索，输出 `路径:行号: 内容`。
//!
//! ## 输出契约（与服务端 `fs.go:545-568 formatGrepHit` 逐字一致）
//!
//! - 命中行：`path/to/a.rs:12: 内容`
//! - 带 `context_lines` 时，命中行上方先输出头行，再输出 `  行号| 内容`，
//!   命中行以 `> ` 标记、上下文行以 `  ` 标记。
//!
//! 前端与模型都依赖这个形状，**不得**在端侧发明第二种格式。
//!
//! ## 与安全/资源的边界
//!
//! - 每个文件先过「扩展名跳过表」与「大小上限」，再读内容；
//! - 内容含 NUL（二进制）**直接跳过该文件**（不是报错）：grep 的语义是「尽力检索」，
//!   一个二进制文件不该让整次检索失败（服务端 `fs.go:515` 同样处理）；
//! - 命中行内容按 [`fs_util::HIT_LINE_MAX_CHARS`] 截断（服务端 `FirstLine(x, 200)`）；
//! - `context_lines` 硬性夹在 0~5：上下文是「看清一行周围」，不是「把整个文件搬进上下文」；
//! - 起点的安全性由 `Policy::check_path` 保证（三闸），本文件不自行拼路径做 IO。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use globset::GlobMatcher;
use regex::{Regex, RegexBuilder};

use crate::executor::fs_glob::compile_pattern;
use crate::executor::fs_util;
use crate::executor::{DenyReason, ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
use crate::security::guard::Policy;

/// 默认命中条数上限。逐字对齐服务端 `fs.go:51` 的 `defaultGrepHits = 100`。
pub const DEFAULT_GREP_HITS: usize = 100;

/// 命中条数硬顶（调用方只能调小，不能调大）。
pub const MAX_GREP_HITS: usize = 1000;

/// `context_lines` 上限。对齐服务端 `fs.go:454-456`。
pub const MAX_CONTEXT_LINES: usize = 5;

/// 一次 `grep` 的结果载荷。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GrepResult {
    /// 命中条目（每条是完整渲染好的文本块，与 `formatGrepHit` 同形）
    pub hits: Vec<String>,
    /// 检索起点（展示形态绝对路径）
    pub root: String,
    /// 实际扫描（读过内容）的文件数
    pub scanned: usize,
    /// 是否达到命中上限
    pub truncated: bool,
    /// 是否因遍历深度受限（与 glob 同口径）
    pub depth_limited: bool,
}

/// `grep` 的 Executor 实现。
pub struct GrepExecutor {
    policy: Arc<Policy>,
    max_hits: usize,
}

impl GrepExecutor {
    pub fn new(policy: Arc<Policy>, max_hits: usize) -> Self {
        let max_hits = if max_hits == 0 {
            DEFAULT_GREP_HITS
        } else {
            max_hits.min(MAX_GREP_HITS)
        };
        Self { policy, max_hits }
    }

    /// 解析参数。所有在触达 IO 前可判定的非法都在这里拒绝。
    fn parse_args(&self, args: &serde_json::Value) -> Result<GrepArgs, ExecError> {
        let pattern = args
            .get("pattern")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| ExecError::BadArgs("grep: pattern 不能为空".to_string()))?
            .to_string();

        // literal=true 时把正则元字符全部转义：模型有时只是要找一段带 `(` 的普通文本
        let expr = if args
            .get("literal")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            regex::escape(&pattern)
        } else {
            pattern.clone()
        };
        // 关掉多行模式（默认行内匹配）；`size_limit` 防一句灾难性回溯把内存吃光
        let re = RegexBuilder::new(&expr)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .build()
            .map_err(|e| ExecError::BadArgs(format!("grep: 正则非法: {e}")))?;

        let base = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // include 与 glob 共用一套语法（服务端 fs.go:457-465 同样复用 globsyntax）
        let include = args
            .get("include")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(compile_pattern)
            .transpose()?;

        // 上下文行夹在 0..=5
        let context_lines = args
            .get("context_lines")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
            .clamp(0, MAX_CONTEXT_LINES as i64) as usize;

        let max_hits = args
            .get("max_results")
            .and_then(serde_json::Value::as_i64)
            .filter(|v| *v > 0)
            .map(|v| (v as usize).min(self.max_hits))
            .unwrap_or(self.max_hits);

        Ok(GrepArgs {
            re,
            pattern,
            base,
            include,
            context_lines,
            max_hits,
        })
    }
}

/// 一次性解析完成的检索参数。
struct GrepArgs {
    re: Regex,
    /// 原始 pattern（只用于「无命中」文案回显）
    pattern: String,
    base: Option<String>,
    include: Option<GlobMatcher>,
    context_lines: usize,
    max_hits: usize,
}

/// 渲染一条命中，与服务端 `fs.go:545-568 formatGrepHit` 逐字一致。
pub fn format_hit(rel: &str, line_idx: usize, lines: &[&str], context_lines: usize) -> String {
    let head = format!(
        "{rel}:{}: {}",
        line_idx + 1,
        fs_util::first_line(lines[line_idx], fs_util::HIT_LINE_MAX_CHARS)
    );
    if context_lines == 0 {
        return head;
    }
    let mut out = head;
    let start = line_idx.saturating_sub(context_lines);
    let end = (line_idx + context_lines).min(lines.len().saturating_sub(1));
    for (i, line) in lines.iter().enumerate().take(end + 1).skip(start) {
        let prefix = if i == line_idx { "> " } else { "  " };
        out.push_str(&format!(
            "\n  {prefix}{}| {}",
            i + 1,
            fs_util::first_line(line, fs_util::HIT_LINE_MAX_CHARS)
        ));
    }
    out
}

/// 在一个文件的文本内容里找命中（纯逻辑，脱离 IO 可单测）。
fn hits_in_text(rel: &str, text: &str, args: &GrepArgs, out: &mut Vec<String>) {
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if out.len() >= args.max_hits {
            return;
        }
        if args.re.is_match(line) {
            out.push(format_hit(rel, i, &lines, args.context_lines));
        }
    }
}

#[async_trait]
impl Executor for GrepExecutor {
    fn tool_name(&self) -> &'static str {
        "grep"
    }

    fn limits(&self) -> Limits {
        // 检索可能扫完整棵树：预算比单文件读取宽，但仍早于服务端超时
        Limits {
            timeout: Duration::from_secs(25),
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
        let args = self.parse_args(args)?;
        // 起点走三闸（executor 可能被单独装配，安全判定不依赖 Guarded 的约定）
        let base = fs_util::resolve_base(&self.policy, args.base.as_deref())?;
        let shown = fs_util::shown(&base);

        // 🔴 递归扫描护栏（2026-12，与 fs_glob 同口径）：**未显式指定 path** 且基准退化成
        // 文件系统根层级时，grep 会从盘符根逐文件读内容 —— 比 glob 更贵，且必然跑满时限
        // 被掐成 `timeout: 执行超时`。当场返回可行动错误（指定起始目录）。
        // 显式传了 path 的行为完全不变（尊重用户的明确指令）。
        if args.base.is_none() && fs_util::is_fs_root_level(&base) {
            return Err(ExecError::PathDenied {
                path: shown.to_string_lossy().into_owned(),
                reason: DenyReason::RecursiveTooBroad,
            });
        }

        let mut hits: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        let mut depth_limited = false;

        // 显式栈遍历（理由同 glob：避免异步递归）
        let mut stack: Vec<(PathBuf, usize)> = vec![(base.clone(), 0)];
        'walk: while let Some((dir, depth)) = stack.pop() {
            if hits.len() >= args.max_hits {
                break;
            }
            if depth > crate::executor::fs_glob::MAX_GLOB_DEPTH {
                depth_limited = true;
                continue;
            }
            // 每进一个目录自查一次截止时间：深树里靠外层 timeout 兜底太晚，
            // 主动退出能让模型拿到「已找到的部分结果」而不是一条 Timeout。
            if ctx.is_expired() {
                return Err(ExecError::Timeout);
            }
            let mut entries = match tokio::fs::read_dir(&dir).await {
                Ok(e) => e,
                Err(_) => continue,
            };
            while let Ok(Some(entry)) = entries.next_entry().await {
                if hits.len() >= args.max_hits {
                    break 'walk;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let file_type = match entry.file_type().await {
                    Ok(ft) => ft,
                    Err(_) => continue,
                };
                if file_type.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if file_type.is_dir() {
                    // 与 glob 共用同一张跳过表（服务端 fs.go:495-499 明确要求同口径）
                    if fs_util::skip_dir_for_grep(&name) {
                        continue;
                    }
                    stack.push((path, depth + 1));
                    continue;
                }
                if fs_util::is_skippable_ext(&path) {
                    continue;
                }
                let Some(rel) = fs_util::rel_slash(&base, &path) else {
                    continue;
                };
                if let Some(inc) = &args.include {
                    if !inc.is_match(&rel) {
                        continue;
                    }
                }
                // 先看大小：超过上限直接跳过，不读进内存（对齐服务端 2MB 上限）
                match tokio::fs::metadata(&path).await {
                    Ok(m) if m.len() > fs_util::SEARCH_MAX_FILE_BYTES => continue,
                    Ok(_) => {}
                    Err(_) => continue,
                }

                let buf = match tokio::fs::read(&path).await {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                // 二进制文件跳过而不是报错：grep 是「尽力检索」语义
                if fs_util::is_binary(&buf) {
                    continue;
                }
                // 非法 UTF-8 同样跳过：**不做 lossy**（lossy 会制造假的 U+FFFD 命中）
                let Ok(text) = std::str::from_utf8(&buf) else {
                    continue;
                };
                scanned += 1;
                // CRLF 折成 LF 再按行切，行号才与服务端一致
                let normalized = text.replace("\r\n", "\n");
                hits_in_text(&rel, &normalized, &args, &mut hits);
            }
        }

        let truncated = hits.len() >= args.max_hits;
        if hits.is_empty() {
            // 无命中不是错误：把 pattern 与扫描量回显，模型据此判断「是没搜到还是搜错目录」
            hits.push(format!(
                "无命中（模式 {:?}，扫描 {} 个文件）",
                args.pattern, scanned
            ));
        } else if truncated {
            hits.push(format!("\n…[达到上限 {} 条]", args.max_hits));
        }

        Ok(ExecOutput::untrusted(
            serde_json::to_value(GrepResult {
                hits,
                root: shown.to_string_lossy().into_owned(),
                scanned,
                truncated,
                depth_limited,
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
    use std::path::Path;

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt", "run", Duration::from_secs(25), 0)
    }

    fn exec_of(root: &Path) -> GrepExecutor {
        GrepExecutor::new(
            Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new())),
            0,
        )
    }

    async fn grep(root: &Path, args: serde_json::Value) -> Result<GrepResult, ExecError> {
        let out = exec_of(root).execute(&ctx(), &args, &NoopSink).await?;
        Ok(serde_json::from_value(out.result).expect("结果应可解码"))
    }

    async fn fixture(root: &Path) {
        tokio::fs::create_dir_all(root.join("src"))
            .await
            .expect("mkdir");
        tokio::fs::create_dir_all(root.join("node_modules"))
            .await
            .expect("mkdir");
        tokio::fs::write(root.join("src/a.rs"), b"fn alpha() {}\nfn beta() {}\n")
            .await
            .expect("write");
        tokio::fs::write(root.join("src/b.txt"), b"alpha in text\nplain\n")
            .await
            .expect("write");
        tokio::fs::write(root.join("node_modules/c.js"), b"alpha should be skipped\n")
            .await
            .expect("write");
    }

    #[tokio::test]
    async fn hits_use_server_path_line_format() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        let r = grep(tmp.path(), json!({ "pattern": "alpha" }))
            .await
            .expect("grep");
        // 🔴 逐字对齐服务端 `path:line: 内容`
        assert!(
            r.hits.contains(&"src/a.rs:1: fn alpha() {}".to_string()),
            "{:?}",
            r.hits
        );
        assert!(
            r.hits.contains(&"src/b.txt:1: alpha in text".to_string()),
            "{:?}",
            r.hits
        );
        // node_modules 必须剪枝
        assert!(
            !r.hits.iter().any(|h| h.contains("node_modules")),
            "{:?}",
            r.hits
        );
        assert!(!r.truncated);
    }

    #[tokio::test]
    async fn include_filters_files() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        // `*` 不跨 `/`（与服务端 globsyntax 一致），故跨目录要用 `**/`
        let r = grep(
            tmp.path(),
            json!({ "pattern": "alpha", "include": "**/*.rs" }),
        )
        .await
        .expect("grep");
        assert_eq!(r.hits.len(), 1, "{:?}", r.hits);
        assert!(r.hits[0].starts_with("src/a.rs:"), "{:?}", r.hits);

        // 顶层单星：`*.rs` 只匹配起点下第一层
        let top = grep(tmp.path(), json!({ "pattern": "alpha", "include": "*.rs" }))
            .await
            .expect("grep");
        assert!(top.hits[0].contains("无命中"), "{:?}", top.hits);
    }

    #[tokio::test]
    async fn literal_mode_escapes_regex_metachars() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        tokio::fs::write(tmp.path().join("a.txt"), b"call foo(1)\ncall foo2\n")
            .await
            .expect("write");
        let r = grep(tmp.path(), json!({ "pattern": "foo(1)", "literal": true }))
            .await
            .expect("grep");
        assert_eq!(r.hits.len(), 1, "{:?}", r.hits);
        assert!(r.hits[0].contains("foo(1)"), "{:?}", r.hits);
    }

    #[tokio::test]
    async fn context_lines_render_marked_block() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        tokio::fs::write(tmp.path().join("a.txt"), b"one\ntwo\nthree\n")
            .await
            .expect("write");
        let r = grep(tmp.path(), json!({ "pattern": "two", "context_lines": 1 }))
            .await
            .expect("grep");
        let block = &r.hits[0];
        assert!(block.starts_with("a.txt:2: two"), "{block}");
        // 上下文行 `  ` 前缀，命中行 `> ` 前缀（服务端 fs.go:560-565）
        assert!(block.contains("\n    1| one"), "{block}");
        assert!(block.contains("\n  > 2| two"), "{block}");
        assert!(block.contains("\n    3| three"), "{block}");
    }

    #[tokio::test]
    async fn context_lines_is_clamped_to_five() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let body: String = (0..20).map(|i| format!("line{i}\n")).collect();
        tokio::fs::write(tmp.path().join("a.txt"), body.as_bytes())
            .await
            .expect("write");
        let r = grep(
            tmp.path(),
            json!({ "pattern": "line10", "context_lines": 100 }),
        )
        .await
        .expect("grep");
        let block = &r.hits[0];
        // 头行 1 + (前 5 + 命中 1 + 后 5) = 12 行（与服务端 fs.go:550-566 一致：
        // 循环把命中行也算一段，因此总数是 1 + 2*ctx + 1）
        assert_eq!(
            block.lines().count(),
            1 + 2 * MAX_CONTEXT_LINES + 1,
            "{block}"
        );
    }

    #[tokio::test]
    async fn binary_files_are_skipped_not_fatal() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        tokio::fs::write(tmp.path().join("a.bin"), b"x\0alpha")
            .await
            .expect("write");
        tokio::fs::write(tmp.path().join("b.txt"), b"alpha\n")
            .await
            .expect("write");
        let r = grep(tmp.path(), json!({ "pattern": "alpha" }))
            .await
            .expect("grep");
        // 二进制被跳过（不是报错），文本文件仍命中
        assert_eq!(r.hits.len(), 1, "{:?}", r.hits);
        assert!(r.hits[0].starts_with("b.txt:"), "{:?}", r.hits);
    }

    #[tokio::test]
    async fn invalid_utf8_file_is_skipped_not_lossy() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        tokio::fs::write(
            tmp.path().join("bad.txt"),
            [b'a', 0xFF, b'l', b'p', b'h', b'a'],
        )
        .await
        .expect("write");
        tokio::fs::write(tmp.path().join("ok.txt"), b"alpha\n")
            .await
            .expect("write");
        let r = grep(tmp.path(), json!({ "pattern": "alpha" }))
            .await
            .expect("grep");
        assert_eq!(r.hits.len(), 1, "{:?}", r.hits);
        assert!(r.hits[0].starts_with("ok.txt:"), "{:?}", r.hits);
    }

    #[tokio::test]
    async fn max_results_caps_hits_and_marks_truncated() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let body: String = (0..20).map(|i| format!("alpha {i}\n")).collect();
        tokio::fs::write(tmp.path().join("a.txt"), body.as_bytes())
            .await
            .expect("write");
        let r = grep(tmp.path(), json!({ "pattern": "alpha", "max_results": 3 }))
            .await
            .expect("grep");
        // 3 条命中 + 1 条截断提示
        assert_eq!(r.hits.len(), 4, "{:?}", r.hits);
        assert!(r.truncated);
        assert!(r.hits.last().expect("tail").contains("达到上限 3 条"));
    }

    #[tokio::test]
    async fn no_hits_explains_pattern_and_scan_count() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        tokio::fs::write(tmp.path().join("a.txt"), b"nothing here\n")
            .await
            .expect("write");
        let r = grep(tmp.path(), json!({ "pattern": "zzz" }))
            .await
            .expect("grep");
        assert_eq!(r.hits.len(), 1);
        assert!(r.hits[0].contains("无命中"), "{:?}", r.hits);
        assert!(r.hits[0].contains("扫描 1 个文件"), "{:?}", r.hits);
        assert!(!r.truncated);
    }

    #[tokio::test]
    async fn invalid_regex_is_rejected_before_io() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let err = grep(tmp.path(), json!({ "pattern": "a(" }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(err.to_string().contains("正则"), "{err}");
    }

    #[tokio::test]
    async fn invalid_include_is_rejected() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let err = grep(tmp.path(), json!({ "pattern": "alpha", "include": "a[" }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }

    #[tokio::test]
    async fn empty_pattern_is_bad_args() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        for args in [
            json!({}),
            json!({ "pattern": "" }),
            json!({ "pattern": "   " }),
        ] {
            let err = grep(tmp.path(), args.clone()).await.unwrap_err();
            assert!(matches!(err, ExecError::BadArgs(_)), "{args} → {err:?}");
        }
    }

    #[tokio::test]
    async fn start_path_outside_root_is_denied() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        tokio::fs::create_dir_all(&root).await.expect("mkdir");
        tokio::fs::create_dir_all(&outside).await.expect("mkdir");
        let err = exec_of(&root)
            .execute(
                &ctx(),
                &json!({ "pattern": "x", "path": outside.to_string_lossy() }),
                &NoopSink,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn expired_ctx_is_timeout() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let expired = ExecCtx {
            deadline: std::time::Instant::now() - Duration::from_secs(1),
            ..ctx()
        };
        let err = exec_of(tmp.path())
            .execute(&expired, &json!({ "pattern": "x" }), &NoopSink)
            .await
            .unwrap_err();
        assert_eq!(err, ExecError::Timeout);
    }

    #[tokio::test]
    async fn oversized_file_is_skipped() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        // 造一个略超 2MB 的文本文件：内容含 alpha 但应被跳过
        let mut body = vec![b'a'; (fs_util::SEARCH_MAX_FILE_BYTES + 16) as usize];
        body[0..5].copy_from_slice(b"alpha");
        tokio::fs::write(tmp.path().join("big.txt"), &body)
            .await
            .expect("write");
        let r = grep(tmp.path(), json!({ "pattern": "alpha" }))
            .await
            .expect("grep");
        assert_eq!(r.scanned, 0, "超大文件不应被扫描：{:?}", r.hits);
        assert!(r.hits[0].contains("无命中"), "{:?}", r.hits);
    }

    // ========================================================================
    // 阶段 B（2026-12）：默认基准 workspace_base + 根层级递归护栏（与 glob 同口径）
    // ========================================================================

    #[tokio::test]
    async fn grep_without_path_starts_from_workspace_base() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        // 两个目录都在白名单内，只有 proj 被设为 base
        let other = tmp.path().join("other");
        let proj = tmp.path().join("proj");
        tokio::fs::create_dir_all(&other).await.expect("mkdir");
        tokio::fs::create_dir_all(&proj).await.expect("mkdir");
        tokio::fs::write(other.join("o.txt"), b"needle in other\n")
            .await
            .expect("write");
        tokio::fs::write(proj.join("p.txt"), b"needle in proj\n")
            .await
            .expect("write");

        let exec = GrepExecutor::new(
            Arc::new(
                Policy::new(vec![other, proj.clone()], Vec::new())
                    .with_workspace_base(Some(proj)),
            ),
            0,
        );
        let out = exec
            .execute(&ctx(), &json!({ "pattern": "needle" }), &NoopSink)
            .await
            .expect("grep");
        let r: GrepResult = serde_json::from_value(out.result).expect("decode");
        // 从 base 扫 => 只看见 proj 下的文件，命中路径不含目录前缀
        assert_eq!(r.hits.len(), 1, "{:?}", r.hits);
        assert!(r.hits[0].starts_with("p.txt:"), "{:?}", r.hits);
        assert!(r.root.ends_with("proj"), "root 应是 workspace_base：{}", r.root);
    }

    /// 🔴 递归护栏（grep 侧）：无 path + 基准为根层级时立即拒绝，不进入全盘逐文件读。
    #[tokio::test]
    async fn grep_without_path_at_fs_root_is_rejected_immediately() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let exec = GrepExecutor::new(Arc::new(Policy::new(vec![PathBuf::from(root)], Vec::new())), 0);

        let started = std::time::Instant::now();
        let err = exec
            .execute(&ctx(), &json!({ "pattern": "TODO" }), &NoopSink)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();

        match err {
            ExecError::PathDenied { reason, .. } => assert_eq!(
                reason,
                DenyReason::RecursiveTooBroad,
                "根层级 + 无 path 必须报 RecursiveTooBroad"
            ),
            other => panic!("应是 PathDenied，实际 {other:?}"),
        }
        assert!(
            elapsed < Duration::from_secs(2),
            "护栏必须当场返回，实际耗时 {elapsed:?}"
        );
    }

    /// 回归：显式传 path 时护栏不介入（含显式传起点本身）。
    #[tokio::test]
    async fn explicit_path_is_not_affected_by_recursion_guard() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        tokio::fs::write(tmp.path().join("a.txt"), b"needle\n")
            .await
            .expect("write");
        let out = exec_of(tmp.path())
            .execute(
                &ctx(),
                &json!({ "pattern": "needle", "path": tmp.path().to_string_lossy() }),
                &NoopSink,
            )
            .await
            .expect("显式 path 不该被护栏拦下");
        let r: GrepResult = serde_json::from_value(out.result).expect("decode");
        assert_eq!(r.hits.len(), 1, "{:?}", r.hits);
    }
}
