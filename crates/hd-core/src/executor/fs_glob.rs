//! `glob` 端侧实现：按 glob 模式查找文件，返回**相对路径**列表。
//!
//! ## 与 `list_dir` 的边界
//!
//! - 只返回**文件**（不含目录），只返回**相对起点的斜杠路径**（`src/a.rs`）；
//! - 不读文件内容，但**会**遍历大量目录，所以必须有三道自我约束：
//!   1. 深度上限 [`MAX_GLOB_DEPTH`]：防止在超深目录树上把栈/时间吃光；
//!   2. 结果数上限 [`DEFAULT_GLOB_LIMIT`]（可被 `limit` 调小，不可调大）；
//!   3. 剪枝表 [`fs_util::skip_dir`]：`.git*` / `node_modules` / `target` 等直接跳过。
//!
//! ## 与服务端的语义对齐
//!
//! - 模式语法由 `globset` 编译，开 `literal_separator`：`*` 不跨 `/`、`**` 跨目录，
//!   与服务端 `globsyntax.Compile` 的语义一致（服务端自己实现的同一套语义）；
//! - 匹配对象是**相对起点的斜杠路径**，与 `fs.go:399` 的 `pat.Match(filepath.ToSlash(rel))` 一致；
//! - 无匹配不是错误：返回空列表 + `truncated=false`，模型据此判断「该模式确实没有文件」。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use globset::{GlobBuilder, GlobMatcher};

use crate::executor::fs_util;
use crate::executor::{DenyReason, ExecCtx, ExecError, ExecOutput, Executor, Limits, ProgressSink};
use crate::security::guard::Policy;

/// 默认结果条数上限。逐字对齐服务端 `fs.go:50` 的 `defaultGlobLimit = 200`。
pub const DEFAULT_GLOB_LIMIT: usize = 200;

/// 单次 glob 的模式条数/结果条数的硬顶（调用方只能调小）。
pub const MAX_GLOB_LIMIT: usize = 2000;

/// 遍历深度上限（相对起点）。
///
/// 这是一个**保护性**上限而不是业务上限：真实工程里 32 层目录已远超合理结构，
/// 再深几乎必然是符号迷宫或构建产物。超过即停止下探并把 `truncated` 置真，
/// 让模型知道「结果可能不全」，而不是静默返回一个看起来完整的小集合。
pub const MAX_GLOB_DEPTH: usize = 32;

/// 一次 `glob` 的结果载荷。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GlobResult {
    /// 命中的相对路径（斜杠形态，已排序）
    pub matches: Vec<String>,
    /// 遍历起点（展示形态绝对路径）
    pub root: String,
    /// 是否被上限截断（结果数或遍历深度）
    pub truncated: bool,
    /// 是否因**深度上限**截断（与结果数上限区分：前者意味着结果可能漏文件）
    pub depth_limited: bool,
    /// 实际扫描过的文件数（模型可据此判断「是不是扫错目录了」）
    pub scanned: usize,
}

/// `glob` 的 Executor 实现。
pub struct GlobExecutor {
    policy: Arc<Policy>,
    limit: usize,
}

impl GlobExecutor {
    pub fn new(policy: Arc<Policy>, limit: usize) -> Self {
        let limit = if limit == 0 {
            DEFAULT_GLOB_LIMIT
        } else {
            limit.min(MAX_GLOB_LIMIT)
        };
        Self { policy, limit }
    }

    /// 解析参数：`(pattern, 起点原文)`。空 pattern 在触达 IO 之前拒绝。
    fn parse_args(args: &serde_json::Value) -> Result<(String, Option<String>), ExecError> {
        let pattern = args
            .get("pattern")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecError::BadArgs("glob: pattern 不能为空".to_string()))?
            .to_string();
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok((pattern, path))
    }
}

/// 编译 glob 模式（`*` 不跨 `/`，`**` 跨目录，支持 `{a,b}` / `[abc]`）。
///
/// 断言式失败：语法错误必须当场报出（带可用写法提示），而不是跑到一半才发现——
/// 服务端曾因把「语法不支持」混成「文件不存在」，让模型误判项目没有代码。
pub fn compile_pattern(pattern: &str) -> Result<GlobMatcher, ExecError> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .backslash_escape(false)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| {
            ExecError::BadArgs(format!(
                "glob: 模式语法错误: {e}。支持的写法：* / ** / ? / {{a,b}} / [abc]"
            ))
        })
}

/// 遍历 `base`，收集匹配 `matcher` 的**文件**相对路径。
///
/// 用异步递归而不是 `walkdir`：本 crate 的执行面全在 tokio 上，递归里每个目录都是
/// 一次 `await` 的 IO，不会把线程池里的一条 worker 卡在同步 syscall 上。
pub async fn walk_matches(
    base: &Path,
    matcher: &GlobMatcher,
    limit: usize,
) -> (Vec<String>, usize, bool, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut scanned = 0usize;
    let mut depth_limited = false;
    let mut truncated = false;

    // 显式栈代替递归：深度受 MAX_GLOB_DEPTH 约束，但仍避免异步递归的
    // `Box::pin` 噪音，也让「越界下探」在循环里一眼可见。
    let mut stack: Vec<(PathBuf, usize)> = vec![(base.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= limit {
            truncated = true;
            break;
        }
        if depth > MAX_GLOB_DEPTH {
            depth_limited = true;
            continue;
        }
        let mut entries = match tokio::fs::read_dir(&dir).await {
            Ok(e) => e,
            // 单个目录不可读（权限/竞态删除）不该让整次检索失败：
            // 跳过它，让用户拿到其余部分，比整体报错更有用。
            Err(_) => continue,
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            if out.len() >= limit {
                truncated = true;
                break;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let file_type = match entry.file_type().await {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            // 软链一律不跟随：可能成环，也可能指向白名单外（绕过三闸）
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                if fs_util::skip_dir(&name) {
                    continue;
                }
                stack.push((path, depth + 1));
                continue;
            }
            scanned += 1;
            let Some(rel) = fs_util::rel_slash(base, &path) else {
                // 非 UTF-8 文件名不做 lossy 转换，直接跳过
                continue;
            };
            if matcher.is_match(&rel) {
                out.push(rel);
            }
        }
    }
    // 排序保证输出稳定：readdir 顺序与文件系统相关，不排序测试无法断言
    out.sort_unstable();
    (out, scanned, truncated, depth_limited)
}

#[async_trait]
impl Executor for GlobExecutor {
    fn tool_name(&self) -> &'static str {
        "glob"
    }

    fn limits(&self) -> Limits {
        // 可能遍历整棵树：给比单文件读取更宽的预算，但仍早于服务端超时
        Limits {
            timeout: Duration::from_secs(20),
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
        let (pattern, raw_path) = Self::parse_args(args)?;
        // 语法错误必须在触达磁盘前发现
        let matcher = compile_pattern(&pattern)?;

        // 起点同样走三闸（`Guard` 已在参数闸校验过一次，这里再校验一次：
        // executor 可能被单独装配到 CLI/单测，安全判定不能依赖外部约定）
        let base = fs_util::resolve_base(&self.policy, raw_path.as_deref())?;
        let shown = fs_util::shown(&base);

        // 🔴 递归扫描护栏（2026-12）：**未显式指定 path** 且基准退化成文件系统根层级
        // （端侧初始白名单 = default_roots() = 整机所有盘符）时，一次 `**/x` 等于全盘递归，
        // 只会跑满 30s 再被 Guarded 时限闸掐成不可解释的 `timeout: 执行超时`。
        // 这里当场返回可行动错误（请在参数中指定起始目录），比让用户等 30 秒更诚实。
        //
        // 显式传了 path 的行为**完全不变**：哪怕用户明确要求从 `C:\` 扫，也照旧执行
        // ——护栏只针对「默认基准退化」，不限制用户的明确指令。
        if raw_path.is_none() && fs_util::is_fs_root_level(&base) {
            return Err(ExecError::PathDenied {
                path: shown.to_string_lossy().into_owned(),
                reason: DenyReason::RecursiveTooBroad,
            });
        }

        // 支持 `limit` 但只允许调小（与服务端 fs.go:349-352 的语义一致）
        let limit = args
            .get("limit")
            .and_then(serde_json::Value::as_i64)
            .filter(|v| *v > 0)
            .map(|v| (v as usize).min(self.limit))
            .unwrap_or(self.limit);

        let (matches, scanned, truncated, depth_limited) =
            walk_matches(&base, &matcher, limit).await;

        Ok(ExecOutput::untrusted(
            serde_json::to_value(GlobResult {
                matches,
                root: shown.to_string_lossy().into_owned(),
                truncated,
                depth_limited,
                scanned,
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
        ExecCtx::with_timeout("evt", "run", Duration::from_secs(20), 0)
    }

    fn exec_of(root: &Path, limit: usize) -> GlobExecutor {
        GlobExecutor::new(
            Arc::new(Policy::new(vec![root.to_path_buf()], Vec::new())),
            limit,
        )
    }

    async fn glob(root: &Path, args: serde_json::Value) -> Result<GlobResult, ExecError> {
        let out = exec_of(root, 0).execute(&ctx(), &args, &NoopSink).await?;
        Ok(serde_json::from_value(out.result).expect("结果应可解码"))
    }

    /// 造一棵小树：src/a.rs、src/b.ts、src/deep/c.rs、README.md、node_modules/x.js
    async fn fixture(root: &Path) {
        tokio::fs::create_dir_all(root.join("src/deep"))
            .await
            .expect("mkdir");
        tokio::fs::create_dir_all(root.join("node_modules"))
            .await
            .expect("mkdir");
        tokio::fs::write(root.join("src/a.rs"), b"fn a() {}")
            .await
            .expect("write");
        tokio::fs::write(root.join("src/b.ts"), b"const b = 1;")
            .await
            .expect("write");
        tokio::fs::write(root.join("src/deep/c.rs"), b"fn c() {}")
            .await
            .expect("write");
        tokio::fs::write(root.join("README.md"), b"# hi")
            .await
            .expect("write");
        tokio::fs::write(root.join("node_modules/x.js"), b"module.exports={}")
            .await
            .expect("write");
    }

    #[tokio::test]
    async fn double_star_matches_across_directories() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        let r = glob(tmp.path(), json!({ "pattern": "**/*.rs" }))
            .await
            .expect("glob");
        assert_eq!(r.matches, vec!["src/a.rs", "src/deep/c.rs"]);
        assert!(!r.truncated);
        // node_modules 必须被剪枝（否则会在结果里或 scanned 里出现）
        assert!(!r.matches.iter().any(|m| m.contains("node_modules")));
    }

    #[tokio::test]
    async fn single_star_does_not_cross_separator() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        let r = glob(tmp.path(), json!({ "pattern": "*.md" }))
            .await
            .expect("glob");
        assert_eq!(r.matches, vec!["README.md"]);
        let shallow = glob(tmp.path(), json!({ "pattern": "src/*.rs" }))
            .await
            .expect("glob");
        // 只到一层：不含 src/deep/c.rs
        assert_eq!(shallow.matches, vec!["src/a.rs"]);
    }

    #[tokio::test]
    async fn returns_only_files_not_directories() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        let r = glob(tmp.path(), json!({ "pattern": "*" }))
            .await
            .expect("glob");
        // 顶层只有 README.md 是文件；src / node_modules 是目录，不得出现
        assert_eq!(r.matches, vec!["README.md"]);
    }

    #[tokio::test]
    async fn no_match_is_empty_not_error() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        let r = glob(tmp.path(), json!({ "pattern": "**/*.zzz" }))
            .await
            .expect("glob");
        // 无匹配 ≠ 模式非法：必须返回空列表而不是报错
        assert!(r.matches.is_empty());
        assert!(!r.truncated);
    }

    #[tokio::test]
    async fn invalid_pattern_is_rejected_before_io() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let err = glob(tmp.path(), json!({ "pattern": "a[" }))
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
        assert!(err.to_string().contains("语法"), "{err}");
    }

    #[tokio::test]
    async fn empty_pattern_is_bad_args() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        for args in [
            json!({}),
            json!({ "pattern": "" }),
            json!({ "pattern": "  " }),
        ] {
            let err = glob(tmp.path(), args.clone()).await.unwrap_err();
            assert!(matches!(err, ExecError::BadArgs(_)), "{args} → {err:?}");
        }
    }

    #[tokio::test]
    async fn result_limit_truncates_and_marks() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        for i in 0..10 {
            tokio::fs::write(tmp.path().join(format!("f{i}.txt")), b"x")
                .await
                .expect("write");
        }
        let out = exec_of(tmp.path(), 3)
            .execute(&ctx(), &json!({ "pattern": "*.txt" }), &NoopSink)
            .await
            .expect("glob");
        let r: GlobResult = serde_json::from_value(out.result).expect("decode");
        assert_eq!(r.matches.len(), 3);
        assert!(r.truncated, "超过上限必须标截断");
        assert!(!r.depth_limited, "结果数截断不应误标深度限制");
    }

    #[tokio::test]
    async fn limit_argument_cannot_exceed_construction_cap() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        for i in 0..6 {
            tokio::fs::write(tmp.path().join(format!("f{i}.txt")), b"x")
                .await
                .expect("write");
        }
        let out = exec_of(tmp.path(), 2)
            .execute(
                &ctx(),
                &json!({ "pattern": "*.txt", "limit": 9999 }),
                &NoopSink,
            )
            .await
            .expect("glob");
        let r: GlobResult = serde_json::from_value(out.result).expect("decode");
        // 调用方只能调小，不能调大
        assert_eq!(r.matches.len(), 2, "{r:?}");
    }

    #[tokio::test]
    async fn start_path_outside_root_is_denied() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        tokio::fs::create_dir_all(&root).await.expect("mkdir");
        tokio::fs::create_dir_all(&outside).await.expect("mkdir");

        let err = exec_of(&root, 0)
            .execute(
                &ctx(),
                &json!({ "pattern": "*", "path": outside.to_string_lossy() }),
                &NoopSink,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn subdirectory_start_is_relative_to_that_start() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        let r = glob(
            tmp.path(),
            json!({ "pattern": "**/*.rs", "path": tmp.path().join("src").to_string_lossy() }),
        )
        .await
        .expect("glob");
        // 相对路径以起点为基准（与服务端 filepath.Rel(root, path) 语义一致）
        assert_eq!(r.matches, vec!["a.rs", "deep/c.rs"]);
    }

    #[tokio::test]
    async fn expired_ctx_is_timeout() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let expired = ExecCtx {
            deadline: std::time::Instant::now() - Duration::from_secs(1),
            ..ctx()
        };
        let err = exec_of(tmp.path(), 0)
            .execute(&expired, &json!({ "pattern": "*" }), &NoopSink)
            .await
            .unwrap_err();
        assert_eq!(err, ExecError::Timeout);
    }

    // ========================================================================
    // 阶段 B（2026-12）：默认基准 workspace_base + 根层级递归护栏
    // ========================================================================

    #[tokio::test]
    async fn glob_without_path_starts_from_workspace_base() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        // 两个目录都是白名单根，但只有 proj 被设为 base：必须从 proj 扫
        let other = tmp.path().join("other");
        let proj = tmp.path().join("proj");
        tokio::fs::create_dir_all(other.join("deep")).await.expect("mkdir");
        tokio::fs::create_dir_all(proj.join("deep")).await.expect("mkdir");
        tokio::fs::write(other.join("deep/other.rs"), b"fn o() {}")
            .await
            .expect("write");
        tokio::fs::write(proj.join("deep/target.rs"), b"fn t() {}")
            .await
            .expect("write");

        let exec = GlobExecutor::new(
            Arc::new(
                Policy::new(vec![other.clone(), proj.clone()], Vec::new())
                    .with_workspace_base(Some(proj.clone())),
            ),
            0,
        );
        let out = exec
            .execute(&ctx(), &json!({ "pattern": "**/*.rs" }), &NoopSink)
            .await
            .expect("glob");
        let r: GlobResult = serde_json::from_value(out.result).expect("decode");
        // 从 base 扫 => 只看见 proj 下的文件
        assert_eq!(r.matches, vec!["deep/target.rs"], "{r:?}");
        assert!(r.root.ends_with("proj"), "root 应是 workspace_base：{}", r.root);
    }

    /// 🔴 递归护栏：未传 path 且基准是文件系统根层级时必须**立即**返回
    /// `path_denied`（RecursiveTooBroad），绝不能真去全盘递归跑满 20s 超时。
    #[tokio::test]
    async fn glob_without_path_at_fs_root_is_rejected_immediately() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let policy = Arc::new(Policy::new(vec![PathBuf::from(root)], Vec::new()));
        let exec = GlobExecutor::new(policy, 0);

        let started = std::time::Instant::now();
        let err = exec
            .execute(&ctx(), &json!({ "pattern": "**/go.mod" }), &NoopSink)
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
        // 护栏必须在遍历之前生效：给足余量，但绝不能接近 20s 的工具上限
        assert!(
            elapsed < Duration::from_secs(2),
            "护栏必须当场返回，实际耗时 {elapsed:?}"
        );
    }

    /// 回归：**显式**传了 path 时行为完全不变（哪怕显式指定盘符根也照旧执行，
    /// 那是用户的明确指令，不属「默认基准退化」）。
    #[tokio::test]
    async fn explicit_path_is_not_affected_by_recursion_guard() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        fixture(tmp.path()).await;
        // 显式传根本身与显式传子目录都必须正常工作
        for p in [tmp.path().to_path_buf(), tmp.path().join("src")] {
            let r = glob(
                tmp.path(),
                json!({ "pattern": "*.md", "path": p.to_string_lossy() }),
            )
            .await;
            match r {
                Ok(_) => {}
                // src 下没有 md，返回空列表也是成功
                Err(e) => panic!("显式 path 不该被护栏拦下：{p:?} → {e:?}"),
            }
        }
    }
}
