//! Windows 进程树回收：Job Object（内核级容器）。
//!
//! ## 为什么不能用 `taskkill /T /F /PID`（实测否决，非推断）
//!
//! 第一版实现用 `taskkill /T`，被集成测试 `killing_tree_stops_grandchild_writes`
//! 当场抓出失败：marker 文件在被"杀干净"之后仍从 21 字节长到 54 字节。
//!
//! 根因：`/T` 靠**遍历父子关系**找子孙进程。而 `cmd /c start /b powershell ...`
//! 这种结构里，`start` 会经由 ShellExecute 让 powershell **脱离** cmd 的父子树
//! （这是 `start` 的固有语义，不是 bug）。父子链路一断，`/T` 就追不到。
//!
//! 服务端侧文件头注释早已记录同一结论：
//! `harness_go/internal/tools/hostimpl/proctree_windows.go:7-12`
//! > taskkill /T 依赖遍历父子关系，父子链路一旦断裂（中间进程已退出）就漏杀；
//! > Job Object 是内核级容器，AssignProcessToJobObject 之后整个树被内核追踪。
//!
//! ## Job Object 的正确性
//!
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`：只要 Job 句柄全部关闭，内核就杀掉 Job 内
//! **所有**成员进程 —— 不管它们的父子关系是否已经断裂，也不管中间进程是否已退出。
//!
//! ## 依赖说明
//!
//! `windows-sys` 已在工作区依赖树内（多版本由 tauri/wry 传递引入），
//! 本 crate 声明它**不新增任何传递依赖**。
//!
//! 0.52 版的 API 形状（与更高版本不同，勿凭记忆写）：
//! - `HANDLE = isize`（**不是**指针），判空用 `== 0`；
//! - `BOOL = i32`，成功为 `!= 0`；
//! - `CreateJobObjectW` 需要 `Win32_Security` feature。

#![allow(clippy::not_unsafe_ptr_arg_deref)]

use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
};

/// 无效句柄值（`windows-sys` 0.52 里 HANDLE 是 isize）。
const NULL_HANDLE: HANDLE = 0;

/// 判断 Win32 `BOOL` 是否成功。
#[inline]
fn ok(b: BOOL) -> bool {
    b != 0
}

/// 一个 Job Object 句柄的 RAII 包装。
///
/// 关闭即触发内核杀掉 Job 内所有进程（因为设了 `KILL_ON_JOB_CLOSE`）。
pub struct JobHandle {
    handle: HANDLE,
}

// SAFETY: Win32 句柄可以跨线程传递（内核对象本身是进程级的）；
// `Drop` 里只做 `CloseHandle`，是线程安全的。
unsafe impl Send for JobHandle {}
unsafe impl Sync for JobHandle {}

impl JobHandle {
    /// 创建一个「句柄关闭即杀光成员」的 Job Object。
    pub fn create() -> std::io::Result<Self> {
        // SAFETY: 传 null 安全属性 + null 名字（匿名 Job），均合法。
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle == NULL_HANDLE {
            return Err(std::io::Error::last_os_error());
        }

        // 设 KILL_ON_JOB_CLOSE：这是「整棵树一起死」的关键。
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info 是栈上的合法结构，长度按 Win32 约定传入。
        let success = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                std::ptr::addr_of!(info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if !ok(success) {
            let e = std::io::Error::last_os_error();
            // SAFETY: handle 有效且此刻未交出。
            unsafe { CloseHandle(handle) };
            return Err(e);
        }
        Ok(Self { handle })
    }

    /// 把一个已启动的进程加入 Job。
    ///
    /// ## 为什么用 `OpenProcess` 而不是 `Child::as_raw_handle`
    ///
    /// `AssignProcessToJobObject` 需要带 `PROCESS_SET_QUOTA | PROCESS_TERMINATE`
    /// 权限的句柄。std/tokio 给出的子进程句柄权限不保证含这两项，
    /// 按需重新打开最稳妥（代价仅一次系统调用）。
    pub fn assign_pid(&self, pid: u32) -> std::io::Result<()> {
        // SAFETY: 标准 OpenProcess 调用；pid 来自刚启动的子进程。
        let phandle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if phandle == NULL_HANDLE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: 两个句柄均有效（phandle 刚创建，self.handle 由 Self 持有）。
        let success = unsafe { AssignProcessToJobObject(self.handle, phandle) };
        let e = std::io::Error::last_os_error();
        // SAFETY: phandle 是本次调用创建的，必须关闭（Job 已持有该进程引用）。
        unsafe { CloseHandle(phandle) };
        if !ok(success) {
            return Err(e);
        }
        Ok(())
    }

    /// 立刻杀掉 Job 内全部进程。
    ///
    /// 走 `TerminateJobObject` 而不是「等 Drop 关句柄」：后者虽然也有效
    /// （`KILL_ON_JOB_CLOSE`），但句柄可能被结构体生命周期拖到很久以后才关，
    /// 超时场景需要**立刻**停。
    pub fn terminate_all(&self) {
        if self.handle == NULL_HANDLE {
            return;
        }
        // SAFETY: handle 由 Self 持有且有效；exit code 取 1 表示异常终止。
        unsafe {
            TerminateJobObject(self.handle, 1);
        }
    }

    /// 显式关闭（Drop 会做，但调用点有时需要确定性时机）。
    pub fn close(&mut self) {
        if self.handle != NULL_HANDLE {
            // SAFETY: handle 由 Self 独占持有，后置为 0 避免二次关闭。
            unsafe { CloseHandle(self.handle) };
            self.handle = NULL_HANDLE;
        }
    }
}

impl Drop for JobHandle {
    fn drop(&mut self) {
        self.close();
    }
}

/// 兜底：直接按 pid 强杀（Job 终止有极短延迟时补一刀）。
pub fn terminate_pid(pid: u32) {
    // SAFETY: 标准 OpenProcess + TerminateProcess；pid 无效时返回 0，已判空。
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h != NULL_HANDLE {
            TerminateProcess(h, 1);
            CloseHandle(h);
        }
    }
}
