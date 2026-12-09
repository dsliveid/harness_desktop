//! 三闸路径校验 + `Guarded` 包装 + 本地审计（设计文档 §16.2）。
//!
//! **包装而非内联**的原因：安全判定若写在 executor 内部，第二个 executor 就会漏写一次。
//! 这里把它做成「唯一的执行入口」：router 只持有 [`Guarded<E>`]，拿不到裸 `E`，
//! 因此「忘了过闸」不是纪律问题，而是根本编译不出来的一段代码。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tracing::warn;

use crate::executor::{
    DenyReason, ExecCtx, ExecError, ExecOutput, Executor, Limits, PathGate, ProgressSink,
    SourceTrust,
};
use crate::security::paths::{
    canonical, display_path, has_dotdot_segment, is_within,
};
use crate::security::redact::scrub;

/// 参数里被视为「路径」的字段名。收窄成固定清单而不是「凡是字符串都当路径」：
/// 把 `max`、`pattern` 这类值丢进白名单校验只会制造无意义的拒绝。
const PATH_ARG_KEYS: [&str; 5] = ["path", "dir", "cwd", "target", "root"];

/// 本地安全策略：能碰哪些目录、能跑哪些工具。
///
/// 📌 2026-12（阶段 C 最小增量）：`Clone` 改为**手写**，因为 `workspace_base` 变成了
/// `Arc<RwLock<Option<PathBuf>>>`（允许持有 `Arc<Policy>` 的 router 在收到服务端下发的
/// `workspace_root` 时热更默认扫描起点，而不必重建整个 Router）。语义见 `impl Clone`。
#[derive(Debug, Default)]
pub struct Policy {
    /// 白名单根，**全部是 canonicalize 之后的形态**（`\\?\` 前缀已剥掉）。
    roots: Vec<PathBuf>,
    /// 允许执行的工具名；为空表示「不限制」（由 router 侧的能力声明负责）。
    exec_allowlist: Vec<String>,
    /// `glob` / `grep` 这类**递归检索**工具在「调用方没显式传 path」时的默认起点
    /// （同样是 canonicalize 之后的形态，与 [`Self::roots`] 同口径）。
    ///
    /// ## 🔴 红线：**绝不**把 workspace_base 并入 roots 白名单
    ///
    /// 二者语义完全不同，混为一处等于严重越权：
    /// - `roots`  回答「**允许**访问哪里」——是授权集合，闸 3 用它做归属比对；
    /// - `workspace_base` 只回答「没指定时**默认从哪开始扫**」——是建议起点，
    ///   它自己**仍要**过一遍 [`Self::check_path`]，落在 roots 之外一样被拒。
    ///
    /// 若把 base `push` 进 roots，一次任务派发（服务端传 `workspace_root`）就会把整台
    /// 机器上那个目录提升为可读写根，而调用方本意只是「让 glob 从项目目录开始扫」。
    /// 该字段因此是私有且**只能**由 [`Self::with_workspace_base`] / [`Self::set_workspace_base`]
    /// 赋值。
    ///
    /// ## 为什么是 `Arc<RwLock<..>>` 而不是裸 `Option<PathBuf>`
    ///
    /// `glob`/`grep` 这类 executor 在**构建时**就把 `Arc<Policy>` 克隆进了自己（见
    /// `cli::build_tool_router`），`Guarded` 又各自持有一份。若 base 是普通字段，
    /// 「在 dispatch 里派生一份带 base 的新 Policy」不会被这些既有 `Arc` 看到 ——
    /// 改了等于没改。用内部可变性让**同一实例**被所有持有者共享，热更才对全体生效。
    workspace_base: Arc<std::sync::RwLock<Option<PathBuf>>>,
}

/// 手动 `Clone`：**深拷贝** `workspace_base` 的内容，而不是共享同一个 `Arc<RwLock<..>>`。
///
/// ## 为什么不是 `#[derive(Clone)]` 的默认行为
///
/// 默认的 `Arc` clone 会让「克隆体」与「源」指向同一把锁 —— 于是 `set_workspace_base`
/// 在一处被调用，看起来毫无关联的另一处也会跟着变。这属于隐式别名，排查成本极高。
/// 这里恢复**近似值语义**：既有所有 `Policy::clone()` 的调用点行为保持不变
/// （克隆时是什么 base，克隆体就是什么 base，此后各自独立）。
///
/// ## 为什么不是「精确值语义」的 `Option<PathBuf>`
///
/// 因为热更必须对**同一个实例的所有 `Arc` 持有者**生效（executor 各自捕获了一份
/// `Arc<Policy>`）。共享只允许发生在 `Arc<Policy>` 这一层，`Clone` 出来的新 `Policy`
/// 是另一个实例，理应互不影响。
impl Clone for Policy {
    fn clone(&self) -> Self {
        Self {
            roots: self.roots.clone(),
            exec_allowlist: self.exec_allowlist.clone(),
            workspace_base: Arc::new(std::sync::RwLock::new(self.workspace_base())),
        }
    }
}

impl Policy {
    /// 构造策略。无法 canonicalize 的根会被**丢弃并告警**（fail-closed）：
    /// 配置里写错一个根就让「全盘可读」，是最坏的失败方向。
    pub fn new(roots: Vec<PathBuf>, exec_allowlist: Vec<String>) -> Self {
        let mut kept = Vec::with_capacity(roots.len());
        for r in roots {
            match canonical(&r) {
                // canonicalize 会解掉软链与 Windows 重解析点，因此比目录记录下来的
                // 是「真实位置」。若根本身是软链，配置者显然希望的是它指向的目标。
                Some(real) => kept.push(display_path(&real)),
                None => warn!(root = %r.display(), "白名单根无法解析，已丢弃（fail-closed）"),
            }
        }
        Self {
            roots: kept,
            exec_allowlist,
            // 默认不设默认扫描起点：旧宿主/旧调用点行为完全不变（回落到 roots 首根）。
            workspace_base: Arc::new(std::sync::RwLock::new(None)),
        }
    }

    /// 设置「递归检索工具的默认起点」（builder 形态）。
    ///
    /// ## 为什么这里也要 canonicalize + fail-closed
    ///
    /// `workspace_base` 会被直接当作遍历起点交给 `tokio::fs::read_dir`。若它带
    /// `..` 段、是相对路径或指向不存在的目录，猜一个「看起来差不多」的路径就等于
    /// 把扫描范围交给猜测。解析失败时**丢弃并告警**，`resolve_base` 自然回落到
    /// [`Self::roots`] 首根 —— 与「没设过」完全等价，不会有中间态。
    ///
    /// ## 为什么 canonicalize（而不是原样保留）
    ///
    /// 与 roots 同口径：软链/重解析点必须先解开，否则后续 [`Self::check_path`]
    /// 归属比对（组件级）会拿一个「看起来在根内、实际在根外」的路径去比。
    ///
    /// 📌 2026-12：实现改为转调 [`Self::set_workspace_base`]，两条入口共用同一份
    /// 解析/告警逻辑（抄一份必然在某天只被修一处）。签名与语义保持原样。
    pub fn with_workspace_base(self, base: Option<PathBuf>) -> Self {
        self.set_workspace_base(base);
        self
    }

    /// 原地热更「递归检索工具的默认起点」（阶段 C，2026-12）。
    ///
    /// ## 为什么需要非 consuming 的入口
    ///
    /// `Router` 持有的、以及每个 `Guarded`/executor 捕获的都是**同一个** `Arc<Policy>`。
    /// 服务端每次派发都可能带不同的 `workspace_root`（会话切换），若只能 consuming
    /// 地重建，就不得不重建整个 Router（连幂等缓存与已装工具都要重来）。
    /// 这里只改一个字段，且通过共享的 `Arc<RwLock<..>>` 对所有持有者立即生效。
    ///
    /// ## 语义与 [`Self::with_workspace_base`] **完全一致**
    ///
    /// 同样 canonicalize + fail-closed（解析失败即置 `None` 并 warn），
    /// **同样不碰 roots**：base 不是授权，落在 roots 之外依旧过不了三闸。
    pub fn set_workspace_base(&self, base: Option<PathBuf>) {
        let next = match base {
            Some(b) => match canonical(&b) {
                Some(real) => Some(display_path(&real)),
                None => {
                    warn!(
                        base = %b.display(),
                        "workspace_base 无法解析，已丢弃（fail-closed：回落到白名单首根）"
                    );
                    None
                }
            },
            None => None,
        };
        match self.workspace_base.write() {
            Ok(mut w) => *w = next,
            // 锁中毒只可能是别的线程在持锁时 panic。此时**宁可回落到没有 base**
            // （保守：扫描范围回到 roots 首根），也不 panic 掉整个 Runner。
            Err(poisoned) => {
                warn!("workspace_base 锁中毒，已重置为未设置（回落到白名单首根）");
                *poisoned.into_inner() = None;
            }
        }
    }

    /// 白名单根（已是归一形态，可直接用于展示与比对）。
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// 递归检索工具的默认起点；`None` 表示未设置（调用方应回落到 [`Self::roots`] 首根）。
    ///
    /// 取到的值**不是**授权凭证：消费方仍必须过一次 [`Self::check_path`]。
    ///
    /// 返回**所有权数据**（而非 `&Path`）：base 现在活在 `RwLock` 里，返回借用会把
    /// 读锁 guard 的生命周期泄漏给调用方（忘 drop 就会把热更写锁永久卡住）。
    /// 这只是一次 `PathBuf` 克隆，调用频次也仅限「每次 glob/grep 解析基准」。
    pub fn workspace_base(&self) -> Option<PathBuf> {
        match self.workspace_base.read() {
            Ok(r) => r.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// 工具是否在允许清单内。清单为空视为不限（调用方只在明确配置时才受限）。
    pub fn is_tool_allowed(&self, tool_name: &str) -> bool {
        self.exec_allowlist.is_empty() || self.exec_allowlist.iter().any(|t| t == tool_name)
    }

    /// 工具闸：不在清单内直接拒绝，连参数都不看。
    pub fn check_tool(&self, tool_name: &str) -> Result<(), ExecError> {
        if self.is_tool_allowed(tool_name) {
            Ok(())
        } else {
            Err(ExecError::NotAllowed(format!(
                "工具 {tool_name} 未在端侧允许清单内"
            )))
        }
    }

    /// 三道闸路径校验，返回**归一后的绝对路径**（可直接用于 IO）。
    ///
    /// 闸序刻意固定：先拒原始输入里的 `..`，再杜绝相对路径，最后才做白名单归属。
    /// 顺序颠倒就会出现「已经被 clean 抹平的路径看起来很无辜」的漏洞。
    pub fn check_path(&self, p: &Path) -> Result<PathBuf, ExecError> {
        let deny = |reason: DenyReason| ExecError::PathDenied {
            path: p.to_string_lossy().into_owned(),
            reason,
        };

        // 闸 1：显式拒绝含 `..` 段的**原始输入**。
        // 必须在 clean/canonicalize 之前判断，否则 `a/../../../etc` 会被抹平后蒙混过关。
        // 出处：harness_go/internal/api/fs_handler.go:108-119 fsContainsDotDot。
        if has_dotdot_segment(p) {
            return Err(deny(DenyReason::DotDot));
        }

        // 闸 2 的前置：必须绝对路径。相对路径的语义依赖进程 CWD（Runner 的 CWD 不由用户控制，
        // 也可能被后续代码改动），用它做安全判断等于没有判断。对齐 fs_handler.go:148-151。
        //
        // 📌 2026-12：调用方若要传**相对路径**，必须先过 [`Self::absolutize`]（或用
        // [`Self::check_path_input`]），由本模块统一拼上白名单首根。本函数只接受
        // 「已绝对化的输入」，这道闸因此永不放松。
        if !p.is_absolute() {
            return Err(deny(DenyReason::NotAbsolute));
        }

        // 白名单为空 → 一律拒绝（失败即关闭，绝不放行全盘）。
        // 出处：fs_handler.go:154-156「服务端未配置可浏览的目录范围」。
        if self.roots.is_empty() {
            return Err(deny(DenyReason::EmptyRoots));
        }

        // 闸 2：归一化。canonicalize 会解开整条父链上的软链/重解析点，
        // 因此「软链指向白名单外」在这里就变成了「越界」，无需另外写一段软链遍历逻辑。
        let real = match canonical(p) {
            Some(real) => display_path(&real),
            None => {
                // 区分「不存在」与「不给看」：前者是用户输入错误（404），后者是权限问题（拒绝）。
                // 用 metadata 而不是读内容——本 crate 任何地方都不该 read 文件内容。
                return match std::fs::metadata(p) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        Err(ExecError::PathNotFound {
                            path: p.to_string_lossy().into_owned(),
                        })
                    }
                    // 权限不足或其它系统错误：按「拒绝」处理，不回显系统细节（防信息泄漏）
                    Err(_) => Err(deny(DenyReason::OutsideRoots)),
                    // metadata 成功但 canonicalize 失败（极少数竞态）：保守拒绝
                    Ok(_) => Err(deny(DenyReason::OutsideRoots)),
                };
            }
        };

        // 闸 3：组件级归属比对（Windows 大小写不敏感由 paths::is_within 内部处理）。
        // 用组件序列而非字符串前缀，防止 `C:\work-evil` 借 `C:\work` 的前缀混进来。
        if self.roots.iter().any(|root| is_within(root, &real)) {
            Ok(real)
        } else {
            Err(deny(DenyReason::OutsideRoots))
        }
    }

    /// 把用户/模型传来的路径归一成**候选绝对路径**（方案 A，2026-12）。
    ///
    /// ## 它解决什么问题
    ///
    /// 服务端提示词明确告诉模型「文件工具的相对路径都以会话工作区为根」
    /// （`harness_go/internal/service/system_prompt.go:48-50`），因此模型传相对路径是
    /// **合规行为**。此前只有「服务端本地执行」与「能力代理 workspace.invoke」两条通道
    /// 会把它拼成绝对路径，**工具直派 task.dispatch 这条通道漏了这一步** ——
    /// 于是同一个工具调用一旦被路由到设备端，就必然撞上闸 2 被拒。
    ///
    /// ## 铁律：本函数**只构造候选路径，不做任何安全判定**
    ///
    /// 拼接用的基准见下方「基准链」，归属校验、软链解析、组件级比对全部仍由
    /// [`Self::check_path`] / [`Self::check_path_for_write`] 承担。因此
    /// 「靠相对路径绕过白名单」在结构上不可能发生。
    ///
    /// ## 🔴 基准链必须与 `fs_util::resolve_base` **完全同一条**（2026-12 P0 事故）
    ///
    /// 实测事故：同一份提示词下的同一相对路径，`glob`（走 `resolve_base`）正确落到
    /// 会话工作区根 `F:\WorkSpace\Other\harness_go`，而 `list_dir` / `read_file` /
    /// `write_file` / `edit_file`（走本函数）落到 `C:\` —— 于是
    /// `list_dir{"path":"."}` 的 status 是 **ok** 却返回 C 盘根目录列表（`$RECYCLE.BIN` /
    /// `Program Files` / `inetpub`…），模型拿着这份**静默失真**的结果继续推理；
    /// `read_file{"path":"go.mod"}` 则报 `目录不存在：C:\go.mod`。
    ///
    /// 根因就是「两个实现各写一套基准」：`resolve_base` 已经改成
    /// `workspace_base().or_else(roots 首根)`，而这里仍只认 `roots.first()`，
    /// 端侧初始 roots 是整机盘符（A:→Z:），首个恒为 `C:\`。这类事故的**结构性来源**
    /// 就是同一语义有两份实现，所以此处不新写逻辑，直接照抄同一条基准链。
    ///
    /// ## 兜底：基准退化成文件系统根层级时 **fail-closed**
    ///
    /// 未设 `workspace_base` 且首根就是盘符根（`C:\`）时，`root.join(p)` 得到的
    /// `C:\go.mod` 是个**看起来合法但毫无意义**的路径：读它是 404、写它是把文件丢到
    /// C 盘根下（用户完全没指定），`"."` 更是直接列出整盘。与其静默产出错位置，
    /// 不如返回可行动错误（`RecursiveTooBroad`，文案已含「请在参数中指定起始目录」）。
    ///
    /// ⚠️ 分寸：**只**在基准是文件系统根层级时拒绝。首根是普通目录（服务端配了
    /// `D:\projects`，或单测里的 tempdir）时相对路径必须照旧归一，否则既有契约破掉。
    ///
    /// ## 闸 1 必须留在拼接之前
    ///
    /// `root.join("../../etc")` 的 `..` 段一旦被 `Path::join` 之外的逻辑抹平，
    /// 穿越意图就再也看不出来了。故此处**先**判 `..`，再拼接。
    pub fn absolutize(&self, p: &Path) -> Result<PathBuf, ExecError> {
        // 闸 1 前移：相对路径同样可能带穿越段，必须在任何拼接之前拒绝。
        if has_dotdot_segment(p) {
            return Err(ExecError::PathDenied {
                path: p.to_string_lossy().into_owned(),
                reason: DenyReason::DotDot,
            });
        }
        // 已是绝对路径：原样交给后续闸门（绝对化不是本函数的职责）。
        if p.is_absolute() {
            return Ok(p.to_path_buf());
        }

        // 基准链（与 `fs_util::resolve_base` 同源，改动必须两处同步）：
        // `workspace_base` 优先 —— 服务端派发任务时带来的「会话工作区根」最能表达
        // 「用户此刻在哪个项目里工作」；未设时回落白名单首根（旧行为兜底）。
        // 注意两者形态不同：`workspace_base()` 返回所有权 `Option<PathBuf>`
        // （内部是 RwLock，不能把读锁 guard 泄漏出去），`roots().first()` 是
        // `&PathBuf`，故需 `.cloned()` 才能与之对齐。
        let base = self
            .workspace_base()
            .or_else(|| self.roots.first().cloned());

        let base = match base {
            Some(b) => b,
            // 无根可用时不能猜（猜错就是把内容写到用户没指定的地方），直接按
            // 「无可拼接基准」拒绝，交由文案说清是配置问题而不是路径问题。
            None => {
                return Err(ExecError::PathDenied {
                    path: p.to_string_lossy().into_owned(),
                    reason: DenyReason::NotAbsolute,
                })
            }
        };

        // 🚨 这里**绝不能**加「递归扫描护栏」（2026-12 回归事故，勿重犯）：
        //
        // 上一轮曾在此处加过：
        //     if !using_workspace_base && is_fs_root_level(&base) { 拒绝 }
        // 结果把「glob/grep 无 path 时的全盘递归护栏」错放到了**所有文件工具的
        // 公共路径归一入口** —— 于是 list_dir{"."} / list_dir{"web"} /
        // read_file{"go.mod"} 等**一切相对路径**在 base 为 None（回落到盘符根）
        // 时被无条件拒绝，报「未指定起始目录且默认基准为文件系统根」。
        // 实测：hd-cli --once 下相对路径全挂、绝对路径全通。
        //
        // 正确的边界：
        //   - `absolutize` 只负责「把相对路径拼到基准上」，不做任何范围判断；
        //   - 递归护栏属于 glob/grep 的**语义**（「没有起点就全盘递归」），
        //     必须留在 fs_glob.rs / fs_grep.rs 内部，由它们自己判 `raw_path.is_none()`；
        //   - 拼接结果的范围与越界由 `check_path` 三闸负责（本函数之后立即调用）。
        Ok(base.join(p))
    }

    /// 面向**用户输入**的读路径闸门：先 [`Self::absolutize`]，再 [`Self::check_path`]。
    ///
    /// executor 与能力代理一律用这个入口；`check_path` 则保留给「输入本身必须已是
    /// 绝对路径」的严格场景（既有单测 `rejects_relative_path` 锁定该语义，勿改）。
    pub fn check_path_input(&self, p: &Path) -> Result<PathBuf, ExecError> {
        let abs = self.absolutize(p)?;
        self.check_path(&abs)
    }

    /// 面向**用户输入**的写路径闸门：先 [`Self::absolutize`]，再
    /// [`Self::check_path_for_write`]。
    ///
    /// 🔴 **语义未变**：父目录不存在仍报 `PathNotFound`。要让「父目录缺失时自动补建」，
    /// 请显式调用 [`Self::check_path_for_write_input_creating_parents`]。
    pub fn check_path_for_write_input(&self, p: &Path) -> Result<PathBuf, ExecError> {
        let abs = self.absolutize(p)?;
        self.check_path_for_write(&abs)
    }

    /// 面向**用户输入**的写路径闸门（**允许补建缺失的父目录**）：先
    /// [`Self::absolutize`]，再 [`Self::check_path_for_write_creating_parents`]。
    ///
    /// 供 `write_file`（task.dispatch 直连通路）与能力代理 `workspace.invoke` 的
    /// `write_file` 原语共用，保证两条写通路语义一致（2026-12 语义对齐）。
    pub fn check_path_for_write_input_creating_parents(
        &self,
        p: &Path,
    ) -> Result<PathBuf, ExecError> {
        let abs = self.absolutize(p)?;
        self.check_path_for_write_creating_parents(&abs)
    }

    /// 面向**用户输入**的写目标**只读预校验**（零副作用）：先 [`Self::absolutize`]，
    /// 再 [`Self::resolve_existing_ancestor_within_roots`]。
    ///
    /// ## 为什么需要它（与上面那个方法的区别，勿合并）
    ///
    /// [`Self::check_path_for_write_creating_parents`] 会 `create_dir_all` —— 它是
    /// **执行面**的闸门，必须紧随真正的写入动作。但 [`crate::security::guard::Guarded`]
    /// 的「参数路径闸」发生在 `inner.execute()` **之前**，其契约是
    /// 「任何一道闸失败就整体拒绝，inner 根本不会被调用」，因此**绝不能有副作用**
    /// （否则「拒绝」变成了一次动盘）。
    ///
    /// 本方法只回答「这个写入目标**有资格**被写吗」：末级允许不存在，但最近存在的
    /// 祖先必须真实落在白名单根内。它不做任何 `create_dir_all`，也不校验末级是否
    /// 已存在 —— 真正的严格四闸与建目录，仍由 inner（`fs_write` / `workspace_invoke`）
    /// 在自己的执行路径上完成。
    ///
    /// 返回归一后的祖先目录仅供调用方判空，`Guarded` 并不消费它。
    pub fn preview_write_target_input(&self, p: &Path) -> Result<PathBuf, ExecError> {
        let abs = self.absolutize(p)?;
        self.resolve_existing_ancestor_within_roots(&abs)
    }

    /// 两段式写入闸门：允许「父目录尚不存在」的写，但**归属校验严格早于任何建目录动作**。
    ///
    /// ## 为什么必须两段式（2026-12 实测事故）
    ///
    /// [`Self::check_path_for_write`] 的闸 3 要求父目录**已存在**。于是新建项目里
    /// 首次写 `.harness/todo.json` 被 `PathNotFound` 拒掉，治理工具（`todo` /
    /// `create_plan` / `write_file` 落 `.harness/`）在一个崭新工作区里**全部**不可用。
    ///
    /// ## 为什么不能「把 create_dir_all 提到闸门之前」
    ///
    /// 那样等于「调用方给一个白名单外的路径，端侧就替它在白名单外把目录建出来」——
    /// 一次拒绝变成了一次副作用，且副作用发生在授权判定之前。故顺序不可颠倒：
    ///
    /// 1. **归属校验（纯只读、零副作用）**：见内部的
    ///    `resolve_existing_ancestor_within_roots`
    ///    —— 向上找**最近存在的祖先**（遇软链先解再判、遇悬空软链直接拒），
    ///    canonicalize 后必须落在 [`Self::roots`] 之内。不满足立即拒绝，
    ///    此时磁盘上**什么都没有被写过**。
    /// 2. **建目录**：`create_dir_all(父目录)`。第 1 步已证明容器在根内，
    ///    且这些中间段都**尚不存在**（不存在的路径不可能是软链），因此建的每一级
    ///    都必然落在根内。
    /// 3. **复跑严格四闸**：[`Self::check_path_for_write`] **一字不减** ——
    ///    `..`、保留名、ADS 冒号、末级是目录、末级软链指向根外，全部照旧被拒。
    ///    第 1 步只是「允许建目录」的前置条件，不是它的替代品。
    ///
    /// ## 与严格方法的关系
    ///
    /// [`Self::check_path_for_write`] / [`Self::check_path_for_write_input`] 的语义
    /// **完全没变**（单测 `write_rejects_missing_parent_dir` 锁定），本方法是
    /// 「用户输入面」的放宽版，放松的**只有**「父目录必须预先存在」这一条。
    pub fn check_path_for_write_creating_parents(&self, p: &Path) -> Result<PathBuf, ExecError> {
        // 第 1 段：归属校验（只读，绝不产生任何副作用）。失败即返回，磁盘零改动。
        self.resolve_existing_ancestor_within_roots(p)?;

        // 第 2 段：仅在**确实缺目录**时才动盘。父目录已存在（最常见的情形）时
        // 行为与严格闸门完全一致，不产生任何多余的系统调用。
        // 注：这里是同步 `create_dir_all`（Policy 是同步 API，两处共用同一份安全逻辑
        // 才能避免第二份实现漂移）；只在首次新建深层目录时触发，代价是微秒级。
        let parent = match p.parent() {
            Some(parent) => parent,
            // 无父目录（路径以根或 `..` 结尾）：`resolve_..` 已能返回祖先，但这里
            // 没有可写的末级，按越界拒绝（与严格闸门闸 3 同结论）。
            None => {
                return Err(ExecError::PathDenied {
                    path: p.to_string_lossy().into_owned(),
                    reason: DenyReason::OutsideRoots,
                })
            }
        };
        if !parent.is_dir() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return Err(ExecError::Io(format!(
                    "创建父目录 {} 失败：{e}",
                    parent.display()
                )));
            }
        }

        // 第 3 段：复跑严格四闸（不做任何省略）。
        self.check_path_for_write(p)
    }

    /// 向上找出**最近存在且有归属证明**的祖先目录。
    ///
    /// 返回该祖先的 canonical 形态（`\\?\` 前缀已剥），已确认落在 [`Self::roots`] 内。
    ///
    /// ## 判定顺序（每一步都必须在动盘之前完成）
    ///
    /// 1. `..` 段 → 拒绝（与严格闸门闸 1 同判据，且必须早于任何拼接/归一）；
    /// 2. 非绝对路径 → 拒绝（与闸 2 同判据；相对语义请先过 [`Self::absolutize`]）；
    /// 3. 白名单为空 → 拒绝（fail-closed）；
    /// 4. 末级组件非法（NUL / ADS 冒号 / Windows 保留名）→ 拒绝（与闸 3 前的同名检查）；
    /// 5. 从 `p.parent()` 逐级向上：**先用 `symlink_metadata` 分辨软链**
    ///    - 普通目录 → 它就是最近存在祖先，跳出；
    ///    - 软链 → `canonical` 解析：成功且是目录则作为祖先（其真实位置随后判归属，
    ///      因此「软链指向根外」在这里就变成越界）；**悬空软链直接拒绝**
    ///      （否则 `create_dir_all` 会顺着悬空链接在根外造目录）；
    ///    - 存在但不是目录（普通文件等）→ `BadArgs`（无法在其下建文件）；
    ///    - `NotFound` → 继续向上；
    ///    - 其它系统错误 → 拒绝（不回显系统细节）；
    /// 6. 对选中的祖先做 `canonical` + `display_path`，要求 `is_within` 任一白名单根。
    fn resolve_existing_ancestor_within_roots(&self, p: &Path) -> Result<PathBuf, ExecError> {
        let deny = |reason: DenyReason| ExecError::PathDenied {
            path: p.to_string_lossy().into_owned(),
            reason,
        };

        // 闸 1：原始输入含 `..` 段一律拒绝（与 check_path / check_path_for_write 同判据）。
        if has_dotdot_segment(p) {
            return Err(deny(DenyReason::DotDot));
        }
        // 闸 2：必须绝对路径（相对路径请先过 absolutize）。
        if !p.is_absolute() {
            return Err(deny(DenyReason::NotAbsolute));
        }
        if self.roots.is_empty() {
            return Err(deny(DenyReason::EmptyRoots));
        }
        // 末级组件合法性：与严格闸门同一判据（这里提前到动盘之前）。
        if !is_writable_component(p.file_name()) {
            return Err(deny(DenyReason::OutsideRoots));
        }

        // 从父目录逐级向上，找「最近存在的目录」。
        let mut cursor = p.parent();
        let mut found: Option<PathBuf> = None;
        while let Some(dir) = cursor {
            match std::fs::symlink_metadata(dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        // 软链：必须能解到真实目录，否则拒绝（悬空链接是逃逸入口）。
                        match canonical(dir) {
                            Some(real) if real.is_dir() => {
                                found = Some(display_path(&real));
                                break;
                            }
                            _ => return Err(deny(DenyReason::OutsideRoots)),
                        }
                    }
                    if !meta.is_dir() {
                        return Err(ExecError::BadArgs(format!(
                            "{} 不是目录，无法在其下创建文件",
                            dir.display()
                        )));
                    }
                    found = Some(dir.to_path_buf());
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => cursor = dir.parent(),
                // 权限不足等：按拒绝处理，不回显系统细节（防信息泄漏）。
                Err(_) => return Err(deny(DenyReason::OutsideRoots)),
            }
        }

        let ancestor = match found {
            Some(a) => a,
            // 一路到根都没有存在的目录：无从证明归属，保守拒绝。
            None => return Err(deny(DenyReason::OutsideRoots)),
        };

        // 归属判定：祖先必须是真实（解开软链后）落在某个白名单根内的目录。
        let real = match canonical(&ancestor) {
            Some(real) => display_path(&real),
            None => return Err(deny(DenyReason::OutsideRoots)),
        };
        if !self.roots.iter().any(|root| is_within(root, &real)) {
            return Err(deny(DenyReason::OutsideRoots));
        }
        Ok(real)
    }

    /// 目录的上级，若已到白名单根则返回 `None`。
    ///
    /// 前端约定「到根层级 parent 为 null，绝不返回 `..`」（workspaceHost.ts:31）：
    /// 返回 `..` 会让前端把面包屑渲染成可以往上跳，而上一级可能已在白名单外。
    pub fn parent_within_roots(&self, dir: &Path) -> Option<PathBuf> {
        let real = display_path(&canonical(dir)?);
        // 「等于某个根」用双向 is_within 判断，而不是 `root == &real`：
        // Windows 上两边盘符/字母大小写可能不一致，Path 的 == 是字节级比较，
        // 会让「当前已在根」被误判成「还在根下面」，于是根层级也返回了 parent。
        let at_root = self
            .roots
            .iter()
            .any(|root| is_within(root, &real) && is_within(&real, root));
        if at_root {
            return None;
        }
        let parent = real.parent()?;
        if self.roots.iter().any(|root| is_within(root, parent)) {
            Some(parent.to_path_buf())
        } else {
            None
        }
    }

    /// **写入目标**的路径校验，返回归一后的绝对路径（可直接用于创建/覆盖）。
    ///
    /// ## 为什么不复用 [`Policy::check_path`]
    ///
    /// `check_path` 要求路径**已经存在**（`canonicalize` 失败即 NotFound），而
    /// `write_file` 的语义是「创建**或**覆盖」——直接复用会让每个新文件都被判成
    /// 「目录不存在」，功能直接不可用。
    ///
    /// ## 四道闸（顺序不可调换）
    ///
    /// 1. 原始输入含 `..` 段 → 拒绝（必须在 clean 之前判断，否则会被抹平蒙混过关）；
    /// 2. 必须绝对路径（相对路径语义依赖进程 CWD，不可控）；
    /// 3. **父目录**必须已存在、是目录、且落在白名单根内（父目录用 `canonical` 归一，
    ///    因此软链逃逸在这里就变成越界）；末级允许不存在；
    /// 4. 末级若已存在：必须是**普通文件**（目录 → 明确报错；符号链接 → 解析后仍须在
    ///    根内，否则拒绝）。
    ///
    /// 另拒绝 Windows 保留名与 ADS 冒号形态：`CON`、`NUL`、`a.txt:stream` 这类名称
    /// 在 Windows 上会被系统解释成设备或备用数据流，写进去的行为不符合用户预期。
    pub fn check_path_for_write(&self, p: &Path) -> Result<PathBuf, ExecError> {
        let deny = |reason: DenyReason| ExecError::PathDenied {
            path: p.to_string_lossy().into_owned(),
            reason,
        };

        // 闸 1：原始输入含 `..` 段一律拒绝（与 check_path 同一判据，出处 fs_handler.go:108-119）。
        if has_dotdot_segment(p) {
            return Err(deny(DenyReason::DotDot));
        }

        // 闸 2：必须绝对路径（对齐 check_path 与 fs_handler.go:148-151）。
        // 要写**相对路径**请走 [`Self::check_path_for_write_input`]。
        if !p.is_absolute() {
            return Err(deny(DenyReason::NotAbsolute));
        }

        // 白名单为空 → 一律拒绝（失败即关闭）。
        if self.roots.is_empty() {
            return Err(deny(DenyReason::EmptyRoots));
        }

        // 组件名的合法性：拒绝 NUL / ADS 冒号 / Windows 保留名。
        // 这严格说不是「越界」，但属于「这个路径不允许写」，归入
        // `OutsideRoots` 档（`fs.path_denied`）即可；不必为它新增一个 reason ——
        // 用户对这类路径的可行动作与其他拒绝一致（换个路径），分档收益为零。
        if !is_writable_component(p.file_name()) {
            return Err(deny(DenyReason::OutsideRoots));
        }

        // 闸 3：父目录必须存在、是目录、且在根内。
        // 注意 `parent()` 对「根下的直接子项」返回的正是根本身，因此根内写文件天然通过。
        let parent = match p.parent() {
            Some(parent) => parent,
            None => return Err(deny(DenyReason::OutsideRoots)),
        };
        let real_parent = match canonical(parent) {
            Some(real) => display_path(&real),
            None => {
                // 父目录不存在：写入会失败，但错误语义是「路径不对」而非「没权限」。
                return Err(ExecError::PathNotFound {
                    path: parent.to_string_lossy().into_owned(),
                });
            }
        };
        if !self.roots.iter().any(|root| is_within(root, &real_parent)) {
            return Err(deny(DenyReason::OutsideRoots));
        }

        // 闸 4：末级若已存在，必须是普通文件；符号链接须解析后仍在根内。
        match std::fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    // 软链：解到真实位置再判归属，防「链接指向根外」。
                    let real = match canonical(p) {
                        Some(real) => display_path(&real),
                        // 悬空软链：无法确认目标归属，保守拒绝。
                        None => return Err(deny(DenyReason::OutsideRoots)),
                    };
                    if !self.roots.iter().any(|root| is_within(root, &real)) {
                        return Err(deny(DenyReason::OutsideRoots));
                    }
                    if !std::fs::metadata(&real).map(|m| m.is_file()).unwrap_or(false) {
                        return Err(ExecError::BadArgs(format!(
                            "{} 不是普通文件，无法写入",
                            p.to_string_lossy()
                        )));
                    }
                    return Ok(real);
                }
                if !meta.is_file() {
                    // 目录（或其它特殊文件）：明确报错，绝不尝试写。
                    return Err(ExecError::BadArgs(format!(
                        "{} 不是普通文件，无法写入",
                        p.to_string_lossy()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // 末级不存在 = 新建文件，这是合法路径。
            }
            // 权限不足或其它系统错误：按拒绝处理，不回显系统细节（防信息泄漏）。
            Err(_) => return Err(deny(DenyReason::OutsideRoots)),
        }

        Ok(real_parent.join(
            p.file_name()
                .map(std::ffi::OsStr::to_os_string)
                .unwrap_or_default(),
        ))
    }
}

/// 单个路径组件是否可作为**新建文件**的名字。
///
/// 拒绝三类（均为 Windows 语义，非 Windows 上同样拒绝以保持跨端行为一致——
/// 同一份工具在不同平台给出不同结论，会让模型无法形成稳定预期）：
/// - 含 NUL 字节：POSIX 与 Windows 都无法表示该文件名；
/// - 含 `:`：Windows 上表示备用数据流（ADS），写入不会落到用户以为的文件里；
/// - Windows 保留设备名（CON/PRN/AUX/NUL/COM1-9/LPT1-9，含带扩展名形态）。
fn is_writable_component(name: Option<&std::ffi::OsStr>) -> bool {
    let name = match name {
        Some(n) => n.to_string_lossy(),
        // 没有末级组件（例：路径以 `..` 或根结尾）→ 不能作为文件写入目标。
        None => return false,
    };
    if name.is_empty() || name.contains('\0') || name.contains(':') {
        return false;
    }
    // 保留名判定用「第一个点之前的部分」，`CON.txt` 在 Windows 上同样被解释成设备。
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    !RESERVED.contains(&stem.as_str())
}

/// 审计结果分类。用枚举而非错误串，便于本地日志聚合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditOutcome {
    /// 执行成功。
    Success,
    /// 被闸门拦下（未执行）。
    Denied,
    /// 执行了但失败，携带稳定分类名（[`ExecError::kind`]）。
    Failed(String),
}

/// 一条审计记录。
///
/// 只放「谁在什么时候做了什么、结果如何」，**不放参数原文**：
/// 参数里可能有路径甚至凭据，审计日志本身不该成为泄漏源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub tool_event_id: String,
    pub tool_name: String,
    pub outcome: AuditOutcome,
    /// 是否放行（与 outcome 冗余但分开存：Denied 时 allowed=false 一目了然）。
    pub allowed: bool,
}

/// 本地审计出口（不变量 1：端侧不直写 DB，只交给 sink，由上层决定落到哪里）。
pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

/// 什么都不记的 sink：单测与「审计未接入」阶段使用。
#[derive(Debug, Default, Clone, Copy)]
pub struct NullAuditSink;

impl AuditSink for NullAuditSink {
    fn record(&self, _event: AuditEvent) {}
}

/// 唯一的执行入口：安全闸门 + 结果脱敏 + 结果强制标记为不可信。
pub struct Guarded<E: Executor> {
    inner: E,
    policy: Arc<Policy>,
    audit: Arc<dyn AuditSink>,
}

impl<E: Executor> Guarded<E> {
    pub fn new(inner: E, policy: Arc<Policy>, audit: Arc<dyn AuditSink>) -> Self {
        Self {
            inner,
            policy,
            audit,
        }
    }

    /// 暴露策略只为了让 router 组装菜单/根列表；**不提供 inner 的访问器**，
    /// 否则「拿不到裸 executor」这条就在代码里被自己破了。
    pub fn policy(&self) -> &Arc<Policy> {
        &self.policy
    }

    /// 从参数里挑出需要过闸的路径。（只认顶层固定键名，见 [`PATH_ARG_KEYS`]。）
    fn collect_path_args(args: &serde_json::Value) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let serde_json::Value::Object(map) = args {
            for key in PATH_ARG_KEYS {
                if let Some(serde_json::Value::String(s)) = map.get(key) {
                    // 空串等同于「未指定」（前端未定位时会传空串，见 workspaceHost.ts:29）
                    if !s.trim().is_empty() {
                        out.push(PathBuf::from(s));
                    }
                }
            }
        }
        out
    }
}

#[async_trait]
impl<E: Executor> Executor for Guarded<E> {
    fn tool_name(&self) -> &'static str {
        self.inner.tool_name()
    }

    fn limits(&self) -> Limits {
        self.inner.limits()
    }

    /// 必须转发：`Guarded` 可能被再包一层（子 Agent / 测试装配），
    /// 若不转发就会退化成默认的 [`PathGate::Existing`]，让写入类工具重新被
    /// 「末级必须存在」误杀（2026-12 事故的复发路径）。
    fn path_gate(&self) -> PathGate {
        self.inner.path_gate()
    }

    async fn execute(
        &self,
        ctx: &ExecCtx,
        args: &serde_json::Value,
        sink: &dyn ProgressSink,
    ) -> Result<ExecOutput, ExecError> {
        let tool = self.inner.tool_name();

        // ① 工具闸
        if let Err(e) = self.policy.check_tool(tool) {
            self.audit.record(AuditEvent {
                tool_event_id: ctx.tool_event_id.clone(),
                tool_name: tool.to_string(),
                outcome: AuditOutcome::Denied,
                allowed: false,
            });
            return Err(e);
        }

        // ② 参数路径闸：任何一个路径越界就整体拒绝，**inner 根本不会被调用**。
        // 这是「先校验、后执行」与「边做边查」的分界线：后者已经在磁盘上留下了痕迹。
        //
        // 📌 2026-12（阶段 A）：这里必须用 `check_path_input` 而**不是** `check_path`。
        // 服务端提示词承诺「文件工具的相对路径以会话工作区为根」
        // （harness_go/internal/service/system_prompt.go），模型传 `.` / `src` 是合规行为；
        // 而 `check_path` 的闸 2 要求绝对路径，会让每一次端侧调用都死在参数预校验上，
        // 报出 `fs.path_denied: 必须提供绝对路径`。各 executor（fs.rs / fs_read.rs /
        // fs_edit.rs / fs_glob.rs / fs_grep.rs）与 workspace_invoke.rs 早已改用
        // `check_path_input`，本层是唯一的漏网点 —— 口径必须一致。
        //
        // 🚨 2026-12 二次事故（会话 d9763577 新 run：write_file 连挂 4 次）：
        // 「口径一致」这句话当时被理解成「本层只能有一种闸门」，于是 write_file
        // 也被套上 `check_path_input`（**要求末级已存在**）。结果新建 `build.sh` /
        // `run.sh` / `.harness/todo.json` 全部死在预校验，inner 一次都没跑到。
        // 实测报错是完整文件名（`…/novel_remind_mini/build.sh`），而 inner 的写闸门
        // 只可能报 parent —— 「报错粒度不一致」就是缺陷藏在预校验层的指纹。
        // 修法：按 [`Executor::path_gate`] 分派，写入类工具走零副作用的
        // `preview_write_target_input`（末级允许不存在，祖先须在根内，绝不建目录）。
        //
        // 🔒 这不扩大授权：两种闸门都只是「absolutize + 三闸/祖先归属」的只读判定；
        // `absolutize` 构造候选路径但自身不做安全判定，`..` 仍在拼接前被拒。
        // 另外本层**不消费返回值**（只判 Err），归一后的真实路径由 inner 自己再过一次闸
        // 并拿去 IO，因此「预校验放行的路径」与「实际访问的路径」不会出现两个版本。
        let gate = self.inner.path_gate();
        for p in Self::collect_path_args(args) {
            let checked = match gate {
                PathGate::Existing => self.policy.check_path_input(&p),
                PathGate::WriteTarget => self.policy.preview_write_target_input(&p),
            };
            if let Err(e) = checked {
                self.audit.record(AuditEvent {
                    tool_event_id: ctx.tool_event_id.clone(),
                    tool_name: tool.to_string(),
                    outcome: AuditOutcome::Denied,
                    allowed: false,
                });
                return Err(e);
            }
        }

        // ③ 时限闸：取「工具声明上限」与「服务端 deadline 余量」的较小值，executor 无权放宽。
        let budget = self.inner.limits().timeout.min(ctx.remaining());
        if budget.is_zero() {
            self.audit.record(AuditEvent {
                tool_event_id: ctx.tool_event_id.clone(),
                tool_name: tool.to_string(),
                outcome: AuditOutcome::Denied,
                allowed: false,
            });
            return Err(ExecError::Timeout);
        }

        // ④ 执行
        let outcome = tokio::time::timeout(budget, self.inner.execute(ctx, args, sink)).await;

        let (result, audit) = match outcome {
            Ok(Ok(out)) => (
                Ok(out),
                AuditEvent {
                    tool_event_id: ctx.tool_event_id.clone(),
                    tool_name: tool.to_string(),
                    outcome: AuditOutcome::Success,
                    allowed: true,
                },
            ),
            Ok(Err(e)) => {
                let audit = AuditEvent {
                    tool_event_id: ctx.tool_event_id.clone(),
                    tool_name: tool.to_string(),
                    outcome: AuditOutcome::Failed(e.kind().to_string()),
                    allowed: true,
                };
                (Err(e), audit)
            }
            // 超时同样是「执行过」，allowed=true：闸门放行了，只是没跑完
            Err(_elapsed) => (
                Err(ExecError::Timeout),
                AuditEvent {
                    tool_event_id: ctx.tool_event_id.clone(),
                    tool_name: tool.to_string(),
                    outcome: AuditOutcome::Failed("timeout".to_string()),
                    allowed: true,
                },
            ),
        };
        self.audit.record(audit);

        // ⑤ 出口统一处理：脱敏 + 强制 Untrusted。
        // 即便 inner 编造了别的可信度，这一行也会把它覆盖掉——
        // 更何况 SourceTrust 本来就只有 Untrusted 一个变体（双重保证）。
        result.map(|out| ExecOutput {
            result: scrub(out.result),
            source_trust: SourceTrust::Untrusted,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use serde_json::json;

    use super::*;
    use crate::executor::NoopSink;

    /// 记录调用次数与被调参数；同时故意返回「带密钥」的结果，用于验证出口脱敏。
    struct FakeExecutor {
        calls: Arc<AtomicUsize>,
        seen: Arc<Mutex<Vec<serde_json::Value>>>,
    }

    impl FakeExecutor {
        fn new() -> (Self, Arc<AtomicUsize>, Arc<Mutex<Vec<serde_json::Value>>>) {
            let calls = Arc::new(AtomicUsize::new(0));
            let seen = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    calls: Arc::clone(&calls),
                    seen: Arc::clone(&seen),
                },
                calls,
                seen,
            )
        }
    }

    #[async_trait]
    impl Executor for FakeExecutor {
        fn tool_name(&self) -> &'static str {
            "fs.list"
        }

        async fn execute(
            &self,
            _ctx: &ExecCtx,
            args: &serde_json::Value,
            _sink: &dyn ProgressSink,
        ) -> Result<ExecOutput, ExecError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.seen.lock().expect("lock").push(args.clone());
            Ok(ExecOutput::untrusted(json!({
                "path": "C:\\work",
                "token": "hgd_secret_value",
            })))
        }
    }

    /// 模拟**写入类**工具：`path_gate()` 返回 `WriteTarget`。
    ///
    /// 用于锁定 2026-12 二次事故的回归点：`Guarded` 的预校验必须按工具种类
    /// 分派闸门，写入类工具不得被「末级必须存在」误杀。
    struct WriteLikeExecutor {
        calls: Arc<AtomicUsize>,
    }

    impl WriteLikeExecutor {
        fn new() -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    calls: Arc::clone(&calls),
                },
                calls,
            )
        }
    }

    #[async_trait]
    impl Executor for WriteLikeExecutor {
        fn tool_name(&self) -> &'static str {
            "write_file"
        }

        fn path_gate(&self) -> PathGate {
            PathGate::WriteTarget
        }

        async fn execute(
            &self,
            _ctx: &ExecCtx,
            _args: &serde_json::Value,
            _sink: &dyn ProgressSink,
        ) -> Result<ExecOutput, ExecError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(ExecOutput::untrusted(json!({"ok": true})))
        }
    }

    /// 记录审计事件的 sink。
    #[derive(Default)]
    struct RecordingSink {
        events: Mutex<Vec<AuditEvent>>,
    }

    impl AuditSink for RecordingSink {
        fn record(&self, event: AuditEvent) {
            self.events.lock().expect("lock").push(event);
        }
    }

    fn ctx() -> ExecCtx {
        ExecCtx::with_timeout("evt-1", "run-1", Duration::from_secs(5), 0)
    }

    fn policy_for(root: &Path) -> Arc<Policy> {
        Arc::new(Policy::new(
            vec![root.to_path_buf()],
            vec!["fs.list".into()],
        ))
    }

    /// 允许 `write_file` 的策略（与 `policy_for` 同构，仅工具清单不同）。
    ///
    /// `policy_for` 的清单只有 `fs.list`，用它跑写入类用例会先撞工具闸
    /// （`NotAllowed`）而不是路径闸，无法验证本文件要锁定的事实。
    fn policy_for_write(root: &Path) -> Arc<Policy> {
        Arc::new(Policy::new(
            vec![root.to_path_buf()],
            vec!["write_file".into()],
        ))
    }

    #[test]
    fn allows_path_inside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let sub = tmp.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        let policy = policy_for(tmp.path());
        let got = policy.check_path(&sub).expect("应放行");
        // 返回的是归一形态（不存在 `..`、无 `\\?\` 前缀），且仍指向同一目录
        assert!(got.ends_with("sub"));
        assert!(is_within(tmp.path(), &got));
    }

    #[test]
    fn root_itself_is_allowed() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        assert!(policy.check_path(tmp.path()).is_ok());
    }

    #[test]
    fn rejects_dotdot_segment() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        // 即便前半段在根内，含 `..` 就拒（clean 之前判断）
        let evil = tmp.path().join("a").join("..").join("..").join("etc");
        let err = policy.check_path(&evil).unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert_eq!(err.apperr_code(), Some("fs.path_denied"));
    }

    #[test]
    fn rejects_relative_path() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        let err = policy.check_path(Path::new("relative/dir")).unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        // 方案 B：这条路径必须是 NotAbsolute 档，而不是笼统的「不在允许的范围内」。
        // 2026-12 的误判排查就源于两档共用一句话。
        match err {
            ExecError::PathDenied { reason, .. } => {
                assert_eq!(reason, DenyReason::NotAbsolute, "相对路径应报 NotAbsolute")
            }
            other => panic!("期望 PathDenied，得到 {other:?}"),
        }
    }

    // ============ 方案 A：相对路径归一（absolutize / check_path_input） ============
    //
    // 背景（2026-12 实测事故）：服务端提示词承诺「相对路径以会话工作区为根」，
    // 但「工具直派 task.dispatch」这条通道没做归一，于是同一份参数在服务端本地
    // 执行成功、路由到设备端就必然被闸 2 拒绝。以下用例锁定修复后的语义。

    #[test]
    fn absolutize_resolves_relative_against_first_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        let abs = policy
            .absolutize(Path::new("WorkSpace/Other/proj"))
            .expect("相对路径应可归一");
        assert!(
            is_within(tmp.path(), &abs),
            "归一结果必须落在白名单根内：{abs:?}"
        );
        assert!(abs.ends_with("proj"), "{abs:?}");
    }

    /// 复现事故现场：`check_path` 拒绝相对路径，但 `check_path_input` 能正确解析。
    #[test]
    fn check_path_input_accepts_relative_that_check_path_rejects() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        std::fs::create_dir(tmp.path().join("WorkSpace")).expect("mkdir");
        let policy = policy_for(tmp.path());
        let rel = Path::new("WorkSpace");

        // 严格入口仍拒绝（既有语义不许回退）
        assert!(policy.check_path(rel).is_err());
        // 用户输入入口解析成功，且归一后就是「根 / WorkSpace」
        let real = policy.check_path_input(rel).expect("相对路径应放行");
        assert_eq!(real, display_path(&canonical(&tmp.path().join("WorkSpace")).unwrap()));
    }

    // ============ 🔴 基准链一致性（2026-12 P0：absolutize 未用 workspace_base）============
    //
    // 事故现场：`list_dir{"path":"."}` 返回 **C 盘根目录列表**且 status = ok（静默失真）；
    // `read_file{"path":"go.mod"}` 报 `目录不存在：C:\go.mod`；而同一份参数下
    // `glob` 因为走 `resolve_base` 却正确落在 `F:\WorkSpace\Other\harness_go`。
    // 根因是「同一语义两份基准实现」。以下三条用例把口径锁死。

    /// `absolutize` 的基准必须**优先** `workspace_base`，而不是白名单首根。
    #[test]
    fn absolutize_prefers_workspace_base_over_first_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let proj = tmp.path().join("proj");
        std::fs::create_dir(&proj).expect("mkdir proj");
        // roots 首根是 tempdir，base 是其下 proj：两者不同，能区分「用了哪一个」。
        let policy = Arc::new(
            Policy::new(vec![tmp.path().to_path_buf()], vec![])
                .with_workspace_base(Some(proj.clone())),
        );
        let abs = policy
            .absolutize(Path::new("go.mod"))
            .expect("设了 base 时相对路径应可归一");
        let want = display_path(&canonical(&proj).expect("canonical proj")).join("go.mod");
        assert_eq!(abs, want, "必须落到 workspace_base 下而不是白名单首根下");
        // 反向确认：确实不是首根拼接的结果
        assert_ne!(abs, tmp.path().join("go.mod"));
    }

    /// 🔴 口径一致性回归（本缺陷的防复发核心断言）：
    /// 同一 `Policy`、同一相对路径，`absolutize`（list_dir/read_file 走它）与
    /// `fs_util::resolve_base`（glob/grep 走它）的结果**必须相等**。
    /// 这两个实现一旦分叉，就是 2026-12「同一路径两个基准」事故的复发。
    #[test]
    fn absolutize_and_resolve_base_agree_on_same_relative_path() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let proj = tmp.path().join("proj");
        std::fs::create_dir(&proj).expect("mkdir proj");
        std::fs::write(proj.join("go.mod"), b"module x").expect("write go.mod");

        // 场景 A：设了 workspace_base（服务端派发 workspace_root 的正常路径）
        let with_base = Arc::new(
            Policy::new(vec![tmp.path().to_path_buf()], vec![])
                .with_workspace_base(Some(proj.clone())),
        );
        let rel = Path::new("go.mod");
        // resolve_base 的入参是「显式 path 字符串」，`None` 表示「没传 path」→ 用默认基准。
        // 这里模拟的正是「模型只给了相对路径」的场景：absolutize 拼出候选后
        // 仍会过 check_path，而 resolve_base 直接 check_path 默认基准。
        let by_absolutize = with_base.absolutize(rel).expect("absolutize");
        let by_resolve_base = crate::executor::fs_util::resolve_base(&with_base, None)
            .expect("resolve_base")
            .join("go.mod");
        assert_eq!(
            by_absolutize, by_resolve_base,
            "两条通道基准必须完全一致，否则同一相对路径会落到不同目录"
        );

        // 场景 B：未设 base（回落本金首根）—— 仍然是同一条基准链
        let no_base = Arc::new(Policy::new(vec![proj.clone()], vec![]));
        assert_eq!(
            no_base.absolutize(rel).expect("absolutize"),
            crate::executor::fs_util::resolve_base(&no_base, None)
                .expect("resolve_base")
                .join("go.mod"),
            "未设 base 时两条通道仍须一致（都回落首根）"
        );
    }

    /// 🔴 回归防线：`absolutize` **绝不可**应用「递归扫描护栏」。
    ///
    /// 历史事故（2026-12）：曾在此处加过
    /// `if !using_workspace_base && is_fs_root_level(&base) { 拒绝 }`，
    /// 结果 list_dir{"."} / read_file{"go.mod"} 等**一切相对路径**在无
    /// workspace_base 时被无条件拒绝（实测 hd-cli --once：相对路径全挂、
    /// 绝对路径全通），产品侧表现为「所有工具调用都失败」。
    ///
    /// 正确的边界：`absolutize` 只把相对路径拼到基准上；范围与越界由随后的
    /// `check_path` 三闸判定；「没有起点就全盘递归」这个语义护栏只属于
    /// glob/grep（在它们各自的 executor 内按 `raw_path.is_none()` 判定）。
    #[test]
    fn absolutize_never_applies_recursion_guard() {
        // 取当前盘符的根层级（Windows 上是 `C:\` 之类，Unix 上是 `/`），
        // 避免硬编码盘符在不同机器上失效。
        let fs_root = std::env::current_dir()
            .expect("cwd")
            .ancestors()
            .last()
            .expect("root ancestor")
            .to_path_buf();
        assert!(
            crate::security::paths::is_fs_root_level(&fs_root),
            "测试前置：{fs_root:?} 应是根层级"
        );

        let policy = Arc::new(Policy::new(vec![fs_root.clone()], vec![]));
        assert_eq!(
            policy.roots().first().map(|p| p.as_path()),
            Some(fs_root.as_path()),
            "根必须被保留，否则本用例退化为 EmptyRoots"
        );

        // 无 workspace_base、首根是盘符根：相对路径**必须照常归一**，
        // 结果就是 root.join(rel)。这正是 list_dir{"."} 能工作的前提。
        for rel in [".", "go.mod", "web/package.json"] {
            let got = policy
                .absolutize(Path::new(rel))
                .unwrap_or_else(|e| panic!("{rel} 必须能归一（不得应用递归护栏），实际失败: {e:?}"));
            assert_eq!(
                got,
                fs_root.join(rel),
                "{rel} 应拼到基准（盘符根）上，而不是被拒绝"
            );
        }

        // 设了 workspace_base 时仍以 base 优先（基准链语义不变）。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let spelled = Arc::new(
            Policy::new(vec![fs_root], vec![]).with_workspace_base(Some(tmp.path().to_path_buf())),
        );
        let got = spelled
            .absolutize(Path::new("go.mod"))
            .expect("设了 workspace_base 时相对路径必须照旧归一");
        assert!(
            got.starts_with(tmp.path()),
            "应拼到 workspace_base 下，得到 {got:?}"
        );
    }

    /// 递归护栏的**正确位置**验证：glob/grep 在「无显式 path 且基准是盘符根」
    /// 时仍必须拒绝（该逻辑在 fs_glob/fs_grep 内部，不在 absolutize）。
    ///
    /// 本用例只断言 `absolutize` 与护栏是**解耦**的：absolutize 放行 ≠ 允许全盘递归。
    /// glob/grep 侧的护栏由它们自己的单测
    /// （`glob_without_path_at_fs_root_is_rejected_immediately` 等）锁定。
    #[test]
    fn recursion_guard_belongs_to_glob_grep_not_absolutize() {
        let fs_root = std::env::current_dir()
            .expect("cwd")
            .ancestors()
            .last()
            .expect("root ancestor")
            .to_path_buf();
        let policy = Arc::new(Policy::new(vec![fs_root], vec![]));

        // absolutize 放行相对路径 —— 这是「路径归一」的职责边界。
        assert!(
            policy.absolutize(Path::new(".")).is_ok(),
            "absolutize 不得拒绝相对路径（护栏属于 glob/grep）"
        );
    }

    /// 🔴 安全底线：`..` 必须在**拼接之前**拒绝，否则 `root.join("../../etc")`
    /// 归一后看起来就是个普通路径，穿越意图再也看不出来。
    #[test]
    fn absolutize_rejects_dotdot_before_joining() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        for evil in ["../etc", "a/../../etc", r"..\..\windows"] {
            let err = policy.absolutize(Path::new(evil)).unwrap_err();
            match err {
                ExecError::PathDenied { reason, .. } => {
                    assert_eq!(reason, DenyReason::DotDot, "{evil} 应报 DotDot")
                }
                other => panic!("{evil} 期望 PathDenied，得到 {other:?}"),
            }
            // *_input 入口同样不得放行
            assert!(policy.check_path_input(Path::new(evil)).is_err(), "{evil}");
        }
    }

    /// 🔴 安全底线：相对路径归一的基准是**白名单根**，因此无法借此逃出白名单。
    /// 绝对路径仍走原闸门，越界照样拒绝。
    #[test]
    fn check_path_input_still_rejects_absolute_outside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let outside = tempfile::tempdir().expect("outside");
        let policy = policy_for(tmp.path());
        let err = policy
            .check_path_input(outside.path())
            .expect_err("根外绝对路径必须拒绝");
        match err {
            ExecError::PathDenied { reason, .. } => {
                assert_eq!(reason, DenyReason::OutsideRoots, "越界应报 OutsideRoots")
            }
            other => panic!("期望 PathDenied，得到 {other:?}"),
        }
    }

    /// 白名单为空时：相对路径不能凭空猜基准，必须报 EmptyRoots/NotAbsolute，
    /// 而不是「当前目录」——那会把内容写到用户没指定的地方。
    #[test]
    fn absolutize_without_roots_refuses_to_guess() {
        let policy = Policy::new(vec![], vec![]);
        let err = policy.absolutize(Path::new("a/b")).unwrap_err();
        match err {
            ExecError::PathDenied { reason, .. } => assert_eq!(reason, DenyReason::NotAbsolute),
            other => panic!("期望 PathDenied，得到 {other:?}"),
        }
        // 绝对路径在无根时由后续闸门以 EmptyRoots 拒绝。
        // 注意必须用**真正绝对**的形态：Windows 下 `/tmp/x` 没有盘符，`is_absolute()`
        // 返回 false，会走进上面的相对分支（这正是平台差异，不是缺陷）。
        let abs_probe = std::env::temp_dir().join("harness-abs-probe");
        let abs_err = policy.check_path_input(&abs_probe).unwrap_err();
        match abs_err {
            ExecError::PathDenied { reason, .. } => assert_eq!(reason, DenyReason::EmptyRoots),
            other => panic!("期望 PathDenied，得到 {other:?}"),
        }
    }

    /// 写路径同样支持相对路径归一（能力代理写 `.harness/memory/...` 依赖它）。
    #[test]
    fn check_path_for_write_input_accepts_relative() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        // 写闸门要求**父目录已存在**（末级允许不存在），故先建 sub。
        std::fs::create_dir(tmp.path().join("sub")).expect("mkdir");
        let policy = policy_for(tmp.path());
        let real = policy
            .check_path_for_write_input(Path::new("sub/new.txt"))
            .expect("根内相对写路径应放行");
        assert!(is_within(tmp.path(), &real), "{real:?}");
        assert!(real.ends_with("new.txt"), "{real:?}");
        // 但穿越仍拒
        assert!(policy
            .check_path_for_write_input(Path::new("../escape.txt"))
            .is_err());
    }

    #[test]
    fn rejects_path_outside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let other = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&other).expect("mkdir other");
        let policy = policy_for(&root);
        let err = policy.check_path(&other).unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[test]
    fn rejects_prefix_lookalike_sibling_dir() {
        // 关键回归：`work-evil` 与 `work` 共享前缀，但不该被当成「在内」
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let evil = tmp.path().join("work-evil");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&evil).expect("mkdir evil");
        let policy = policy_for(&root);
        assert!(policy.check_path(&root).is_ok());
        assert!(policy.check_path(&evil).is_err(), "work-evil 不该被放行");
    }

    // ============ check_path_for_write（写入面专用闸门）============
    //
    // 核心差异：`check_path` 要求路径已存在，本闸门允许**末级不存在**（新建文件），
    // 但要求父目录存在且在根内。以下用例逐条钉死这个差异带来的每个风险点。

    #[test]
    fn write_allows_new_file_in_existing_dir() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let sub = tmp.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        let policy = policy_for(tmp.path());
        let target = sub.join("new.txt");
        let got = policy.check_path_for_write(&target).expect("新建文件应放行");
        assert!(got.ends_with("new.txt"), "{got:?}");
        assert!(is_within(tmp.path(), &got));
    }

    #[test]
    fn write_allows_overwriting_existing_file() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let file = tmp.path().join("a.txt");
        std::fs::write(&file, b"old").expect("write");
        let policy = policy_for(tmp.path());
        let got = policy.check_path_for_write(&file).expect("覆盖应放行");
        assert!(got.ends_with("a.txt"), "{got:?}");
    }

    #[test]
    fn write_allows_file_directly_under_root() {
        // `parent()` 对「根下直接子项」返回的正是根本身，这条防止把根判成越界。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        assert!(policy.check_path_for_write(&tmp.path().join("x.txt")).is_ok());
    }

    #[test]
    fn write_rejects_missing_parent_dir() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        let err = policy
            .check_path_for_write(&tmp.path().join("nope").join("a.txt"))
            .unwrap_err();
        assert!(
            matches!(err, ExecError::PathNotFound { .. }),
            "父目录不存在应为 NotFound（用户打错路径），而非 Denied：{err:?}"
        );
    }

    // ============ 两段式写入闸门（允许补建缺失父目录）============
    //
    // 安全核心：**归属校验严格早于 create_dir_all**。以下用例逐条钉死
    // 「补建目录不会变成在白名单外造目录」以及「严格版语义未变」。

    /// 空工作区首次写 `.harness/todo.json` 必须成功，且磁盘上真实出现 `.harness`。
    /// 这是 2026-12 事故的直接回归用例（此前被 `PathNotFound` 拒掉）。
    #[test]
    fn creating_parents_allows_harness_todo_in_empty_workspace() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        assert!(!tmp.path().join(".harness").exists(), "前提：目录尚不存在");

        let real = policy
            .check_path_for_write_input_creating_parents(Path::new(".harness/todo.json"))
            .expect("空工作区首次写 .harness/todo.json 应放行");
        assert!(is_within(tmp.path(), &real), "{real:?}");
        assert!(
            tmp.path().join(".harness").is_dir(),
            "闸门返回后 .harness 必须已被创建"
        );
    }

    /// 父目录在**白名单外**：必须拒绝，且**不得**先把目录建出来（拒绝零副作用）。
    #[test]
    fn creating_parents_rejects_outside_roots_without_mkdir() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let policy = policy_for(&root);

        let err = policy
            .check_path_for_write_input_creating_parents(&outside.join("x.txt"))
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert!(!outside.join("x.txt").exists());

        // 更深一层：目标目录根本不存在且祖先在根外 —— 也不许替它建。
        let deep = outside.join("a").join("b").join("x.txt");
        let err = policy
            .check_path_for_write_input_creating_parents(&deep)
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert!(!outside.join("a").exists(), "拒绝时不得先 create_dir_all");
    }

    /// 含 `..` 的越界路径仍被拒绝（两段式不得绕过闸 1）。
    #[test]
    fn creating_parents_rejects_dotdot_segment() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        // 相对形态
        let err = policy
            .check_path_for_write_input_creating_parents(Path::new("../escape/x.txt"))
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        // 绝对形态（已能把 `..` 逃出根）
        let evil = tmp.path().join("sub").join("..").join("x.txt");
        let err = policy
            .check_path_for_write_input_creating_parents(&evil)
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    /// 严格版语义未变：`check_path_for_write_input` 在父目录缺失时仍是 NotFound。
    #[test]
    fn strict_input_gate_still_reports_not_found_for_missing_parent() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        let err = policy
            .check_path_for_write_input(Path::new(".harness/todo.json"))
            .unwrap_err();
        assert!(
            matches!(err, ExecError::PathNotFound { .. }),
            "严格入口不得被放宽：{err:?}"
        );
        assert!(
            !tmp.path().join(".harness").exists(),
            "严格入口不得产生建目录副作用"
        );
    }

    /// 两段式在末级是保留名 / ADS / 已存在目录时仍按严格闸门拒绝（防护一字不减）。
    #[test]
    fn creating_parents_keeps_reserved_name_and_dir_target_rejected() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        std::fs::create_dir(tmp.path().join("sub")).expect("mkdir");
        let policy = policy_for(tmp.path());

        // Windows 保留名作为**末级**文件名：闸 3 前的同名检查在两段式第 1 段就拒。
        let err = policy
            .check_path_for_write_input_creating_parents(Path::new("sub/CON"))
            .expect_err("保留名不得作为写入目标");
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert!(!tmp.path().join("sub").join("CON").exists());

        // ADS 冒号形态。
        let err = policy
            .check_path_for_write_input_creating_parents(Path::new("sub/a.txt:evil"))
            .expect_err("ADS 形态不得写入");
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");

        // 末级是已存在目录：严格闸门报 BadArgs（两段式复跑同一闸门，结论不变）。
        let dir = tmp.path().join("adir");
        std::fs::create_dir(&dir).expect("mkdir");
        let err = policy
            .check_path_for_write_input_creating_parents(&dir)
            .unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }

    #[test]
    fn write_rejects_dotdot_segment() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        let evil = tmp.path().join("a").join("..").join("x.txt");
        let err = policy.check_path_for_write(&evil).unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[test]
    fn write_rejects_relative_path() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        let err = policy
            .check_path_for_write(Path::new("relative/a.txt"))
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[test]
    fn write_rejects_target_outside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let other = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&other).expect("mkdir other");
        let policy = policy_for(&root);
        let err = policy
            .check_path_for_write(&other.join("a.txt"))
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[test]
    fn write_rejects_prefix_lookalike_sibling() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let evil = tmp.path().join("work-evil");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&evil).expect("mkdir evil");
        let policy = policy_for(&root);
        assert!(
            policy
                .check_path_for_write(&evil.join("a.txt"))
                .is_err(),
            "work-evil 下的文件不该被放行"
        );
    }

    #[test]
    fn write_rejects_directory_as_target() {
        // 目标已存在但它是目录 → 必须明确报错（BadArgs），不能尝试写入。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let dir = tmp.path().join("adir");
        std::fs::create_dir(&dir).expect("mkdir");
        let policy = policy_for(tmp.path());
        let err = policy.check_path_for_write(&dir).unwrap_err();
        assert!(matches!(err, ExecError::BadArgs(_)), "{err:?}");
    }

    #[test]
    fn write_rejects_reserved_device_name() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        for name in ["CON", "NUL", "con.txt", "COM1", "lpt9.log"] {
            let err = policy
                .check_path_for_write(&tmp.path().join(name))
                .unwrap_err();
            assert!(
                matches!(err, ExecError::PathDenied { .. }),
                "Windows 保留名 {name} 应被拒绝：{err:?}"
            );
        }
    }

    #[test]
    fn write_rejects_ads_colon() {
        // `a.txt:stream` 在 Windows 上是备用数据流，写入不会落到用户以为的文件里。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        let err = policy
            .check_path_for_write(&tmp.path().join("a.txt:evil"))
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[test]
    fn write_rejects_empty_roots() {
        // 失败即关闭：白名单为空时一切写入都被拒绝。
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = Arc::new(Policy::new(Vec::new(), Vec::new()));
        let err = policy
            .check_path_for_write(&tmp.path().join("a.txt"))
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn write_rejects_symlink_escaping_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let target = outside.join("secret.txt");
        std::fs::write(&target, b"s").expect("write");
        // 根内建一个指向根外的软链，写入它等于写到根外。
        let link = root.join("escape.txt");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let policy = policy_for(&root);
        let err = policy.check_path_for_write(&link).unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_case_insensitive_path_still_allowed() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let sub = tmp.path().join("WorkDir");
        std::fs::create_dir(&sub).expect("mkdir");
        let policy = policy_for(tmp.path());
        // 故意把大小写改掉：Windows 上指向同一目录，必须放行
        let shouty = PathBuf::from(sub.to_string_lossy().to_uppercase());
        assert!(policy.check_path(&shouty).is_ok(), "{shouty:?}");
    }

    #[test]
    fn nonexistent_path_reports_not_found() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let missing = tmp.path().join("nope");
        let policy = policy_for(tmp.path());
        let err = policy.check_path(&missing).unwrap_err();
        assert!(matches!(err, ExecError::PathNotFound { .. }), "{err:?}");
        assert_eq!(err.apperr_code(), Some("fs.path_not_found"));
    }

    #[test]
    fn empty_roots_denies_everything() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = Policy::new(Vec::new(), Vec::new());
        assert!(policy.check_path(tmp.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escaping_root_is_denied() {
        // Unix 才能无权限阻碍地造软链；Windows 建软链需要开发者模式/管理员
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        std::os::unix::fs::symlink(&outside, root.join("link")).expect("symlink");

        let policy = policy_for(&root);
        let err = policy.check_path(&root.join("link")).unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
    }

    /// 🔴 2026-12 二次事故回归（会话 d9763577）：`Guarded` 预校验必须按工具种类分派闸门。
    ///
    /// 缺陷形态：`Guarded` 的「② 参数路径闸」一律用 `check_path_input`（要求**末级已存在**），
    /// 于是 `write_file` **新建**文件（`build.sh` / `run.sh` / `.harness/todo.json`）
    /// 在 inner 执行之前就被 `path_not_found` 拒掉，且报错路径是**完整文件名**
    /// （因为闸门取末级），而 inner 的写闸门只可能报 parent —— 这个「报错粒度不一致」
    /// 就是缺陷藏在预校验层的指纹。
    #[tokio::test]
    async fn guarded_write_like_tool_may_create_missing_leaf() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (inner, calls) = WriteLikeExecutor::new();
        let guarded = Guarded::new(
            inner,
            policy_for_write(tmp.path()),
            Arc::new(RecordingSink::default()) as Arc<dyn AuditSink>,
        );

        // 末级 build.sh 不存在，父目录（= 根）存在 → 必须放行到 inner。
        let out = guarded
            .execute(&ctx(), &json!({"path": "build.sh", "content": "x"}), &NoopSink)
            .await;
        assert!(out.is_ok(), "写入类工具新建文件不得被预校验拒绝：{out:?}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "inner 必须真正被调用（缺陷形态下这里恒为 0）"
        );
    }

    /// 同上，但锁死「放宽末级存在性 ≠ 放宽归属」：
    /// 目标落在白名单**外**时，`WriteTarget` 闸门仍必须拒绝，且 inner 一次都不跑。
    #[tokio::test]
    async fn guarded_write_like_tool_still_rejects_outside_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let (inner, calls) = WriteLikeExecutor::new();
        let guarded = Guarded::new(
            inner,
            policy_for_write(&root),
            Arc::new(RecordingSink::default()) as Arc<dyn AuditSink>,
        );

        let target = outside.join("evil.sh");
        let err = guarded
            .execute(
                &ctx(),
                &json!({"path": target.to_string_lossy(), "content": "x"}),
                &NoopSink,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "白名单外目标绝不允许进入 inner"
        );
    }

    /// 反向锁定：**非写入**工具仍必须用「末级存在」闸门。
    ///
    /// 若有人日后把默认值改成 `WriteTarget` 图省事，read_file 之类工具
    /// 就会开始「放行不存在的目标」，把 `path_not_found` 变成更晚、更难懂的错误。
    #[tokio::test]
    async fn guarded_read_tool_still_requires_existing_target() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (fake, calls, _seen) = FakeExecutor::new();
        let guarded = Guarded::new(
            fake,
            policy_for(tmp.path()),
            Arc::new(RecordingSink::default()) as Arc<dyn AuditSink>,
        );

        let err = guarded
            .execute(&ctx(), &json!({"path": "ghost.txt"}), &NoopSink)
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::PathNotFound { .. }), "{err:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "不存在的目标不得进入 inner");
    }

    #[test]
    fn tool_allowlist_checked() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let policy = policy_for(tmp.path());
        assert!(policy.check_tool("fs.list").is_ok());
        assert!(matches!(
            policy.check_tool("shell.exec").unwrap_err(),
            ExecError::NotAllowed(_)
        ));
        // 空清单 = 不限
        let open = Policy::new(vec![tmp.path().to_path_buf()], Vec::new());
        assert!(open.check_tool("anything").is_ok());
    }

    #[test]
    fn parent_within_roots_stops_at_root() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let sub = root.join("a").join("b");
        std::fs::create_dir_all(&sub).expect("mkdir");
        let policy = policy_for(&root);
        assert_eq!(
            policy
                .parent_within_roots(&sub)
                .map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())),
            Some(Some("a".to_string()))
        );
        // 根层级 → None（绝不返回 ".."）
        assert!(policy.parent_within_roots(&root).is_none());
    }

    #[tokio::test]
    async fn guarded_allows_inside_path_and_scrubs_output() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (fake, calls, _seen) = FakeExecutor::new();
        let audit = Arc::new(RecordingSink::default());
        let guarded = Guarded::new(
            fake,
            policy_for(tmp.path()),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        );

        let args = json!({ "path": tmp.path().to_string_lossy() });
        let out = guarded
            .execute(&ctx(), &args, &NoopSink)
            .await
            .expect("应放行");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // 结果里的 token 字段被脱敏
        assert_eq!(out.result["token"], "***");
        // 可信度被强制为 Untrusted
        assert_eq!(out.source_trust, SourceTrust::Untrusted);

        let events = audit.events.lock().expect("lock");
        assert_eq!(events.len(), 1);
        assert!(events[0].allowed);
        assert_eq!(events[0].outcome, AuditOutcome::Success);
        assert_eq!(events[0].tool_event_id, "evt-1");
    }

    #[tokio::test]
    async fn guarded_never_calls_inner_on_outside_path() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("work");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let (fake, calls, seen) = FakeExecutor::new();
        let audit = Arc::new(RecordingSink::default());
        let guarded = Guarded::new(
            fake,
            policy_for(&root),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        );

        let args = json!({ "path": outside.to_string_lossy() });
        let err = guarded
            .execute(&ctx(), &args, &NoopSink)
            .await
            .expect_err("越界必须被拒");

        assert!(matches!(err, ExecError::PathDenied { .. }), "{err:?}");
        // 核心断言：inner 一次都没被调用，也没看到参数
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(seen.lock().expect("lock").is_empty());

        let events = audit.events.lock().expect("lock");
        assert_eq!(events.len(), 1);
        assert!(!events[0].allowed);
        assert_eq!(events[0].outcome, AuditOutcome::Denied);
    }

    #[tokio::test]
    async fn guarded_rejects_tool_not_in_allowlist_without_calling_inner() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (fake, calls, _seen) = FakeExecutor::new();
        let policy = Arc::new(Policy::new(
            vec![tmp.path().to_path_buf()],
            vec!["shell.exec".into()],
        ));
        let guarded = Guarded::new(fake, policy, Arc::new(NullAuditSink));

        let err = guarded
            .execute(&ctx(), &json!({}), &NoopSink)
            .await
            .expect_err("工具不在清单内");
        assert!(matches!(err, ExecError::NotAllowed(_)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn guarded_times_out_per_deadline() {
        let tmp = tempfile::tempdir().expect("tmpdir");

        struct SlowExecutor;
        #[async_trait]
        impl Executor for SlowExecutor {
            fn tool_name(&self) -> &'static str {
                "fs.list"
            }
            async fn execute(
                &self,
                _ctx: &ExecCtx,
                _args: &serde_json::Value,
                _sink: &dyn ProgressSink,
            ) -> Result<ExecOutput, ExecError> {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(ExecOutput::untrusted(json!({})))
            }
        }

        // deadline 只剩 50ms → 必须在 50ms 左右就返回 Timeout，而不是等 30s
        let short = ExecCtx::with_timeout("evt", "run", Duration::from_millis(50), 0);
        let guarded = Guarded::new(
            SlowExecutor,
            policy_for(tmp.path()),
            Arc::new(NullAuditSink),
        );
        let err = guarded
            .execute(&short, &json!({}), &NoopSink)
            .await
            .expect_err("应超时");
        assert_eq!(err, ExecError::Timeout);
    }

    #[tokio::test]
    async fn guarded_rejects_already_expired_ctx() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (fake, calls, _seen) = FakeExecutor::new();
        let guarded = Guarded::new(fake, policy_for(tmp.path()), Arc::new(NullAuditSink));
        let expired = ExecCtx {
            deadline: std::time::Instant::now() - Duration::from_secs(1),
            ..ctx()
        };
        let err = guarded
            .execute(&expired, &json!({}), &NoopSink)
            .await
            .expect_err("已过期");
        assert_eq!(err, ExecError::Timeout);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    // ========================================================================
    // 阶段 A/B（2026-12）：Guarded 参数闸容忍相对路径 + workspace_base 不并入 roots
    // ========================================================================

    /// 阶段 A 的核心回归：Guarded 层收到相对路径 `.` 时参数闸**必须放行**，inner 要被调到。
    ///
    /// 改造前这里调 `check_path`，闸 2 会让每次端侧调用都死在
    /// `fs.path_denied: 必须提供绝对路径（设备未配置可拼接的工作区根）`，
    /// 而服务端提示词明确承诺「相对路径以会话工作区为根」。
    #[tokio::test]
    async fn guarded_allows_dot_relative_path_and_calls_inner() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (fake, calls, seen) = FakeExecutor::new();
        let guarded = Guarded::new(
            fake,
            policy_for(tmp.path()),
            Arc::new(NullAuditSink), // 审计细节由既有用例覆盖
        );

        let args = json!({ "path": "." });
        guarded
            .execute(&ctx(), &args, &NoopSink)
            .await
            .expect("相对路径 `.` 必须放行（服务端承诺相对路径以工作区为根）");

        // 核心断言：inner 被真正调用过，拿到的是原始参数（Guarded 只校验不消费返回值）
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(seen.lock().expect("lock").as_slice(), &[args]);
    }

    /// 阶段 A：容忍相对路径**不等于**容忍穿越 —— `..` 仍在 `absolutize` 处被拒，
    /// 且绝不能因为「拼到根上就看起来合法」而被抹平。
    #[tokio::test]
    async fn guarded_rejects_dotdot_relative_before_joining() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let (fake, calls, _seen) = FakeExecutor::new();
        let guarded = Guarded::new(fake, policy_for(tmp.path()), Arc::new(NullAuditSink));

        let err = guarded
            .execute(&ctx(), &json!({ "path": "../etc" }), &NoopSink)
            .await
            .expect_err("含 .. 的相对路径必须被拒");

        match err {
            ExecError::PathDenied { reason, .. } => {
                assert_eq!(reason, DenyReason::DotDot, "必须在拼接前按 DotDot 拒绝")
            }
            other => panic!("应是 PathDenied，实际 {other:?}"),
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0, "越界时 inner 不得被调用");
    }

    /// 阶段 B 红线：`workspace_base` **绝不**并入 roots 白名单。
    ///
    /// 二者熔为一处等于「一次任务派发就扩大整机授权」：base 只该是递归检索的默认起点，
    /// 落在 roots 之外的 base 必须**依然**过不了三闸。
    #[test]
    fn workspace_base_never_enters_roots_allowlist() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&root).expect("mkdir root");
        std::fs::create_dir_all(&outside).expect("mkdir outside");

        let policy = Policy::new(vec![root.clone()], Vec::new())
            .with_workspace_base(Some(outside.clone()));

        // 1) roots 长度不变：base 没有混进授权集合
        assert_eq!(policy.roots().len(), 1, "base 不得被 push 进 roots");
        assert!(is_within(&root, &policy.roots()[0]));
        // 2) base 以 canonical 形态被保存（与 roots 同口径）
        let expect = display_path(&canonical(&outside).expect("canonical"));
        assert_eq!(policy.workspace_base(), Some(expect), "base 应以 canonical 形态被保存");
        // 3) 但直接访问 base 仍被三闸拒 —— 证明没有扩大授权
        let err = policy.check_path(&outside).unwrap_err();
        match err {
            ExecError::PathDenied { reason, .. } => {
                assert_eq!(reason, DenyReason::OutsideRoots)
            }
            other => panic!("应是 OutsideRoots，实际 {other:?}"),
        }
    }

    /// 阶段 B：无法 canonicalize 的 base 必须**丢弃**（fail-closed），
    /// 绝不把不可解析路径当基准 —— 其后 `resolve_base` 自然回落到 roots 首根。
    #[test]
    fn unparseable_workspace_base_is_dropped() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let ghost = tmp.path().join("does-not-exist");
        let policy = Policy::new(vec![tmp.path().to_path_buf()], Vec::new())
            .with_workspace_base(Some(ghost));
        assert!(
            policy.workspace_base().is_none(),
            "不可解析的 base 必须被丢弃（否则等于让猜测决定扫描范围）"
        );
    }

    /// 阶段 C（2026-12）：`set_workspace_base` 与 `with_workspace_base` **语义一致**
    /// （同样的 canonical 化、同样的 fail-closed），且对**同一个 `Arc` 实例的所有持有者**
    /// 立即可见 —— 这正是 Router 能在每次派发热更默认扫描起点的前提。
    #[test]
    fn set_workspace_base_hot_updates_all_shared_holders() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        std::fs::create_dir_all(&a).expect("mkdir a");
        std::fs::create_dir_all(&b).expect("mkdir b");

        let policy = Arc::new(Policy::new(vec![a.clone(), b.clone()], Vec::new()));
        // 模拟 executor / Guarded 各自捕获一份 Arc（它们指向同一实例）
        let captured = Arc::clone(&policy);
        assert!(captured.workspace_base().is_none());

        policy.set_workspace_base(Some(b.clone()));
        let expect_b = display_path(&canonical(&b).expect("canonical"));
        assert_eq!(
            captured.workspace_base(),
            Some(expect_b),
            "热更必须对本 Arc 的所有持有者可见（派生新 Policy 做不到这一点）"
        );

        // 再设一个不可解析的值 → 丢弃（fail-closed），不是 panic 也不是保留旧值
        policy.set_workspace_base(Some(tmp.path().join("ghost")));
        assert!(
            captured.workspace_base().is_none(),
            "不可解析时必须回落到『未设置』而不是保留上一个值"
        );

        // 显式清空
        policy.set_workspace_base(Some(a.clone()));
        policy.set_workspace_base(None);
        assert!(captured.workspace_base().is_none());

        // 🔴 全程不动 roots：base 永远不是授权
        assert_eq!(policy.roots().len(), 2);
    }

    /// 阶段 C：`Policy::clone()` 是**近似值语义** —— 克隆体拿到当时的 base，
    /// 此后与源**互不影响**。若这条挂了，说明 `workspace_base` 的 `Arc` 被浅拷贝，
    /// 一处热更会静默波及另一处，属于最难排查的一类 bug。
    #[test]
    fn cloned_policy_does_not_share_workspace_base() {
        let tmp = tempfile::tempdir().expect("tmpdir");
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        std::fs::create_dir_all(&a).expect("mkdir a");
        std::fs::create_dir_all(&b).expect("mkdir b");

        let src = Policy::new(vec![a.clone(), b.clone()], Vec::new())
            .with_workspace_base(Some(a.clone()));
        let cloned = src.clone();
        assert_eq!(cloned.workspace_base(), src.workspace_base(), "克隆时应带上当时的 base");

        // 改源不影响克隆体
        src.set_workspace_base(Some(b.clone()));
        assert_eq!(
            cloned.workspace_base(),
            Some(display_path(&canonical(&a).expect("canonical"))),
            "克隆体不得跟随源的后续热更（否则是隐式别名）"
        );
    }
}
