//! `read_file` 端侧实现（**新增的读取面**，见 [`super::fs_util`] 模块注释）。
//!
//! ## 与 `list_dir` 的根本差异
//!
//! `list_dir` 只 read_dir 元数据，本工具**真的把文件内容回传给模型**。
//! 因此这是本 crate 里唯一「故意打破 `guard.rs:107`『不该 read 内容』不变量」的地方，
//! 五条安全措施必须逐条落实（缺一条就等于把桌面端变成任意文件外泄通道）：
//!
//! | # | 措施 | 落点 |
//! |---|---|---|
//! | ① | 路径过 `Policy::check_path`（三闸：`..` / 绝对路径 / 白名单归属），区分 Denied 与 NotFound | [`ReadFileExecutor::execute`] 的 `check_path` 调用 |
//! | ② | 大小上限截断 + `truncated` 标记（截断点落在行边界，不切半个字符） | [`super::fs_util::read_bytes_limited`] |
//! | ③ | NUL 字节探测，命中即拒绝（不把二进制回传给模型） | [`super::fs_util::read_text_file`] 的 `is_binary` 分支 |
//! | ④ | UTF-8 严格校验，非法直接报错（**严禁** lossy） | [`super::fs_util::read_text_file`] 的 `from_utf8` |
//! | ⑤ | 结果脱敏闸门（`Guarded` 出口统一 `scrub`） | 无需本文件实现，走 `Router::register` 即自动生效 |
//!
//! ## 输出格式必须与服务端逐字一致
//!
//! 行号是 `%6d\t内容`（`fs_util::numbered_line`，出处 `fs.go:105`），尾部提示三种
//! 情况（字节截断 / 行数截断 / 读到末行）的文案也逐字对齐 `fs.go:112-120`。
//! 跨端切换执行面时模型不该感觉到「换了个工具」，否则它会重新探索一遍同一文件。
//!
//! 参数语义：
//! - `path`（必填）：绝对路径，必须落在白名单根内；
//! - `offset_line`（默认 1）：起始行，1 开始；
//! - `max_lines`（默认 1200，硬顶 2000）：本次最多读多少行。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::executor::fs_util::{self, numbered_line, READ_MAX_BYTES};
use crate::executor::{ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
use crate::security::guard::Policy;

/// 默认读取行数。逐字对齐服务端 `fs.go:42` 的 `defaultReadLimit = 1200`。
pub const DEFAULT_READ_LIMIT: usize = 1200;

/// 单次可申请行数的硬顶。对齐服务端 `fs.go:49` 的 `maxReadLimit = 2000`。
///
/// 不设顶端时模型传 `max_lines=100000` 会产出超长输出，被下游截断成首尾碎片：
/// 信息既丢失又无法定位丢了哪段。硬顶把「超量申请」退化成可解释的分段读取。
pub const MAX_READ_LIMIT: usize = 2000;

/// 一次 `read_file` 的结果载荷。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReadFileResult {
    /// 与本地（服务端）执行完全同形的文本：行号 + 尾部提示。
    pub content: String,
    /// 回显路径（展示形态，已剥 `\\?\` 前缀）。
    pub path: String,
    /// 本次实际起始行（1 开始）。
    pub start_line: usize,
    /// 本次实际结束行（含）。
    pub end_line: usize,
    /// 已加载部分的**总行数**（字节被截断时它不等于文件真实行数，见 `truncated`）。
    pub total_lines: usize,
    /// 是否发生截断（字节上限或行数上限任一命中）。模型据此决定要不要续读。
    pub truncated: bool,
    /// 是否因**字节上限**截断（此时 `total_lines` 只是已加载部分的行数）。
    pub byte_truncated: bool,
}

/// `read_file` 的 Executor 实现。
pub struct ReadFileExecutor {
    policy: Arc<Policy>,
    /// 默认行数（构造时即被钳在 [`MAX_READ_LIMIT`] 内）
    default_limit: usize,
}

impl ReadFileExecutor {
    pub fn new(policy: Arc<Policy>, default_limit: usize) -> Self {
        let default_limit = if default_limit == 0 {
            DEFAULT_READ_LIMIT
        } else {
            default_limit.min(MAX_READ_LIMIT)
        };
        Self {
            policy,
            default_limit,
        }
    }

    /// 解析参数：`(path, offset, limit)`。任何缺失/非法都在触达 IO 之前拒绝。
    fn parse_args(&self, args: &serde_json::Value) -> Result<(PathBuf, usize, usize), ExecError> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::BadArgs("read_file: path 不能为空".to_string()))?;

        // offset_line < 1 一律收敛到 1（与服务端 fs.go:86-88 一致，不报错）
        let offset = args
            .get("offset_line")
            .and_then(serde_json::Value::as_i64)
            .filter(|v| *v >= 1)
            .map(|v| v as usize)
            .unwrap_or(1);

        // max_lines <= 0 用默认值，超硬顶按硬顶（与服务端 fs.go:89-95 一致）
        let limit = args
            .get("max_lines")
            .and_then(serde_json::Value::as_i64)
            .filter(|v| *v > 0)
            .map(|v| (v as usize).min(MAX_READ_LIMIT))
            .unwrap_or(self.default_limit);

        Ok((PathBuf::from(path), offset, limit))
    }
}

/// 纯逻辑：把已加载文本渲染成「行号 + 尾部提示」（可脱离 IO 单测）。
pub fn render(
    text: &str,
    offset: usize,
    limit: usize,
    byte_truncated: bool,
) -> (String, usize, usize, bool) {
    let lines: Vec<&str> = text.split('\n').collect();
    let offset = offset.max(1);
    if offset > lines.len() {
        // 与服务端 fs.go:96-98 同文案：越界不是错误，是可解释的空结果
        let msg = format!(
            "共 {} 行，offset {} 越界（文件为空或偏移过大）",
            lines.len(),
            offset
        );
        return (msg, offset, offset.saturating_sub(1), false);
    }
    let end = (offset - 1 + limit).min(lines.len());
    let mut content = String::new();
    for i in (offset - 1)..end {
        content.push_str(&numbered_line(i + 1, lines[i]));
    }

    // 尾部提示三种情况必须严格区分（服务端 fs.go:112-120）：
    // a. 字节上限已截断 → 必须说明「非全文」，否则模型会以为读完了；
    // b. 只是 max_lines 截断 → 文件总行数可信，给出续读 offset；
    // c. 读到末行 → 不加提示。
    if byte_truncated {
        content.push_str(&format!(
            "\n…[文件超过 {} KB，本次仅加载前 {} 行（非全文）；已读 {}-{}，请用 offset_line={} 继续读取后续内容]",
            READ_MAX_BYTES >> 10,
            lines.len(),
            offset,
            end,
            end + 1
        ));
    } else if end < lines.len() {
        content.push_str(&format!(
            "\n…[共 {} 行，已读 {}-{}；用 offset 继续读取]",
            lines.len(),
            offset,
            end
        ));
    }
    let truncated = byte_truncated || end < lines.len();
    (content, offset, end, truncated)
}

#[async_trait]
impl Executor for ReadFileExecutor {
    fn tool_name(&self) -> &'static str {
        // 服务端真源：`internal/plugins/fs/manifest.json` 的 `tools[].name`
        "read_file"
    }

    fn limits(&self) -> Limits {
        // 读文件比列目录重（可能几百 KB），但仍要早于服务端超时失败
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
        let (raw_path, offset, limit) = self.parse_args(args)?;

        // 🔴 安全措施①：三闸路径校验。区分 PathDenied（越界/含 ..）与
        //    PathNotFound（不存在），前端才能区分「没权限」与「打错了」。
        //    executor 自己再校验一次而不是只依赖 Guarded：本工具可能被单独装配
        //    （CLI / 单测），安全判定不能依赖「调用方一定先调过 Guarded」的约定。
        let real = self.policy.check_path_input(&raw_path)?;
        let shown = fs_util::shown(&real);

        // 🔴 措施②③④：大小截断（行边界） / NUL 拒绝 / UTF-8 严格校验
        //    全部收在 fs_util::read_text_file 一个入口里，绕过它写不出第二套。
        let (text, byte_truncated) = fs_util::read_text_file(&real, &shown).await?;

        let (content, start_line, end_line, truncated) =
            render(&text, offset, limit, byte_truncated);
        let total_lines = text.split('\n').count();

        Ok(ExecOutput::untrusted(
            serde_json::to_value(ReadFileResult {
                content,
                path: shown.to_string_lossy().into_owned(),
                start_line,
                end_line,
                total_lines,
                truncated,
                byte_truncated,
            })
            .map_err(|e| ExecError::Io(e.to_string()))?,
        ))
    }
}

/// 供 `file_outline` 复用：把「路径 → (归一文本, 是否截断)」的完整闸门串起来。
///
/// 抽出来是为了让 `file_outline` 不必复制「check_path + 三闸 + 读取」这段，
/// 否则两个工具的门禁迟早出现一处漏写。
pub async fn read_checked(
    policy: &Policy,
    raw_path: &str,
) -> Result<(PathBuf, String, bool), ExecError> {
    let real = policy.check_path_input(Path::new(raw_path))?;
    let shown = fs_util::shown(&real);
    let (text, truncated) = fs_util::read_text_file(&real, &shown).await?;
    Ok((shown, text, truncated))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::executor::NoopSink;

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt", "run", Duration::from_secs(15), 0)
    }

    fn exec_of(root: &Path) -> ReadFileExecutor {
        ReadFileExecutor::new(
            Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new())),
            0,
        )
    }

    async fn read(root: &Path, args: serde_json::Value) -> Result<ReadFileResult, ExecError> {
        let out = exec_of(root).execute(&ctx(), &args, &NoopSink).await?;
        Ok(serde_json::from_value(out.result).expect("结果应可解码"))
    }

    #[tokio::test]
    async fn reads_with_server_line_number_format() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.rs");
        tokio::fs::write(&file, b"fn main() {\n    ok();\n}\n")
            .await
            .expect("write");

        let r = read(tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .expect("读取");
        // 🔴 逐字对齐服务端 `%6d\t内容`。末尾多出的空元素也会渲染成 `     4\t`，
        //    这与服务端 `fs.go:104-106` 的行为一致（它同样对 split 出的空尾行输出一行）。
        assert_eq!(
            r.content,
            "     1\tfn main() {\n     2\t    ok();\n     3\t}\n     4\t\n"
        );
        assert_eq!(r.start_line, 1);
        assert_eq!(r.end_line, 4);
        assert!(!r.truncated);
        assert!(!r.byte_truncated);
    }

    #[tokio::test]
    async fn offset_and_max_lines_segment_the_file() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.txt");
        tokio::fs::write(&file, b"l1\nl2\nl3\nl4\nl5")
            .await
            .expect("write");

        let r = read(
            tmp.path(),
            json!({ "path": file.to_string_lossy(), "offset_line": 3, "max_lines": 2 }),
        )
        .await
        .expect("读取");
        assert!(
            r.content.starts_with("     3\tl3\n     4\tl4\n"),
            "{}",
            r.content
        );
        assert!(r.truncated, "后面还有 l5，必须标截断");
        assert_eq!(r.start_line, 3);
        assert_eq!(r.end_line, 4);
        assert!(
            r.content.contains("共 5 行"),
            "尾部提示须给出总行数：{}",
            r.content
        );
    }

    #[tokio::test]
    async fn max_lines_is_clamped_to_hard_cap() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.txt");
        let body: String = (0..MAX_READ_LIMIT + 50)
            .map(|i| format!("line{i}\n"))
            .collect();
        tokio::fs::write(&file, body.as_bytes())
            .await
            .expect("write");

        let r = read(
            tmp.path(),
            json!({ "path": file.to_string_lossy(), "max_lines": 100000 }),
        )
        .await
        .expect("读取");
        // 硬顶生效：本次最多渲染 MAX_READ_LIMIT 行（末尾空行可能多算一行）
        let rendered = r.end_line - r.start_line + 1;
        assert!(rendered <= MAX_READ_LIMIT + 1, "{rendered}");
        assert!(r.truncated);
    }

    #[tokio::test]
    async fn path_outside_root_is_denied() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside.txt");
        tokio::fs::create_dir_all(&root).await.expect("mkdir");
        tokio::fs::write(&outside, b"secret").await.expect("write");

        let err = read(&root, json!({ "path": outside.to_string_lossy() }))
            .await
            .unwrap_err();
        // 🔴 安全措施①：越界必须是 PathDenied，且带跨端错误码
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert_eq!(err.apperr_code(), Some("fs.path_denied"));
    }

    #[tokio::test]
    async fn dotdot_path_is_denied_before_touching_disk() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let evil = tmp.path().join("a").join("..").join("..").join("etc");
        let err = read(tmp.path(), json!({ "path": evil.to_string_lossy() }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn missing_file_reports_path_not_found() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let missing = tmp.path().join("ghost.txt");
        let err = read(tmp.path(), json!({ "path": missing.to_string_lossy() }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathNotFound { .. }), "{err:?}");
        assert_eq!(err.apperr_code(), Some("fs.path_not_found"));
    }

    #[tokio::test]
    async fn binary_file_with_nul_is_rejected() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("blob.bin");
        tokio::fs::write(&file, b"PNG\0\x01\x02binary")
            .await
            .expect("write");

        let err = read(tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .unwrap_err();
        // 🔴 安全措施③：命中 NUL 即拒绝，绝不把二进制回传给模型
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(err.to_string().contains("二进制"), "{err}");
    }

    #[tokio::test]
    async fn invalid_utf8_is_rejected_not_lossy() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("bad.txt");
        // 0xFF 不是任何 UTF-8 序列的合法起始字节（且不含 NUL，绕过二进制探测）
        tokio::fs::write(&file, [b'a', 0xFF, b'b'])
            .await
            .expect("write");

        let err = read(tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .unwrap_err();
        // 🔴 安全措施④：严格校验，不得 lossy（否则模型会看到 U+FFFD 并以为是真的）
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(err.to_string().contains("UTF-8"), "{err}");
    }

    #[tokio::test]
    async fn oversized_file_is_truncated_and_marked() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("big.txt");
        // 1 行 = 100 字节，造出超过 512KB 的文件
        let line = format!("{}\n", "x".repeat(99));
        let body = line.repeat(READ_MAX_BYTES / 100 + 200);
        tokio::fs::write(&file, body.as_bytes())
            .await
            .expect("write");

        let r = read(tmp.path(), json!({ "path": file.to_string_lossy() }))
            .await
            .expect("读取");
        // 🔴 安全措施②：截断必须显式标记，且尾部文案说明「非全文」
        assert!(r.byte_truncated, "超过 512KB 必须标 byte_truncated");
        assert!(r.truncated);
        assert!(r.content.contains("非全文"), "{}", r.content);
        assert!(r.content.contains("KB"), "{}", r.content);
    }

    #[tokio::test]
    async fn offset_beyond_end_is_explained_not_error() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.txt");
        tokio::fs::write(&file, b"only\n").await.expect("write");
        let r = read(
            tmp.path(),
            json!({ "path": file.to_string_lossy(), "offset_line": 99 }),
        )
        .await
        .expect("读取");
        assert!(r.content.contains("越界"), "{}", r.content);
        assert!(!r.truncated);
    }

    #[tokio::test]
    async fn empty_path_is_bad_args() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        for args in [json!({}), json!({ "path": "" }), json!({ "path": "   " })] {
            let err = read(tmp.path(), args.clone()).await.unwrap_err();
            assert!(matches!(err, ExecError::BadArgs(_)), "{args} → {err:?}");
        }
    }

    #[tokio::test]
    async fn expired_ctx_is_timeout() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.txt");
        tokio::fs::write(&file, b"x").await.expect("write");
        let expired = ExecCtx {
            deadline: std::time::Instant::now() - Duration::from_secs(1),
            ..ctx()
        };
        let err = exec_of(tmp.path())
            .execute(
                &expired,
                &json!({ "path": file.to_string_lossy() }),
                &NoopSink,
            )
            .await
            .unwrap_err();
        assert_eq!(err, ExecError::Timeout);
    }

    #[tokio::test]
    async fn rejects_directory_path() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let sub = tmp.path().join("dir");
        tokio::fs::create_dir(&sub).await.expect("mkdir");
        // 目录能过三闸，但 open 失败 → 必须是错误而不是空内容
        let err = read(tmp.path(), json!({ "path": sub.to_string_lossy() }))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ExecError::Io(_) | ExecError::PathDenied { .. }),
            "{err:?}"
        );
    }
}
