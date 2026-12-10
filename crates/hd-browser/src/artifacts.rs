//! # 截图资产中台（CAS 内容寻址 + 缩略图 + 滚动配额淘汰）
//!
//! ## 为什么需要它（设计缺陷修复，2026-12）
//!
//! `browser_screenshot` 原先把 PNG 直接写进**用户项目目录**（模型传 `path=shots/login.png`
//! 就落到工作区里）。截图是 Agent 看页面用的**中间产物**，不是用户代码，不该进仓库；
//! 更糟的是 `hd_core` 的 `skip_dir` 剪枝表里没有 `shots`，于是 Agent 自己的
//! `glob("**/*.png")` 会把历次截图全部扫回来，白吃 token。
//!
//! 本模块把截图搬进**会话隔离域**`<data_dir>/sessions/<session_id>/artifacts/`，
//! 并顺手做了三件事：同内容只存一份（CAS）、给前端长列表一张 240px 缩略图、超额滚动淘汰。
//!
//! ## 🔴 存储根必须落在工作区白名单之外（本模块的第一条红线）
//!
//! 数据目录由**宿主**用 `hd-runner` 的 `installer::default_cap_dir().parent()` 派生
//! （与 `snapshots/write` 快照仓库同一套逻辑，见 `hd-runner/src/cli.rs`）。
//! 若不这样，Agent 自己的 glob/grep 会把资产当项目文件扫出来 —— 那正是本次要修的缺陷。
//! 本模块**不自行**猜测数据目录，只接受调用方传入的 `data_dir`（`default_data_dir()`）
//! 仅作为 CLI / 本地一次性派发等**无宿主注入**场景的兜底。
//!
//! ## 依赖与体积权衡（为什么只开 png 特性）
//!
//! `image` crate 会显著拉大端侧分发包，但 240px 缩略图没有可行的自研替代
//! （手写 PNG 解码 + 重采样会引入比引入箱子更大的风险面）。故：
//! - `default-features = false`，**只开 `png`** —— 端侧截图恒为 PNG（CDP
//!   `Page.captureScreenshot` 的 `format: "png"`），JPEG/WebP/GIF 解码器一律不编进来；
//! - 缩略图**恒以 PNG 编码**（不按原图扩展名走），避免为 jpeg 编码器再拖一个依赖树；
//! - `uuid` **不引入**：old 版本用 v4 UUID，端侧分发包体积是硬指标，
//!   这里用 `"{created_at_millis}-{hash 前 8 位}"`，在单会话单机范围内唯一性足够
//!   （内容相同 = 同一个 CAS 对象，本来就该同 id）。
#![deny(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 会话二进制资产元数据（对齐老版本 `harness_mini` 的 `SessionArtifact`）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionArtifact {
    /// 唯一标识（`<created_at_millis>-<hash[..8]>`，不引 uuid，见模块注释）。
    pub id: String,
    /// 归属的会话 ID。
    pub session_id: String,
    /// 全量 SHA-256 内容寻址哈希（hex）。
    pub hash: String,
    /// 语义化展示文件名（如 `browser_0af81c9b.png`）。
    pub file_name: String,
    /// 物理高清原图绝对路径。
    pub original_path: PathBuf,
    /// 物理轻量缩略图绝对路径（生成失败为 `None`）。
    pub thumbnail_path: Option<PathBuf>,
    /// MIME 类型（如 `image/png`）。
    pub mime_type: String,
    /// 原始字节大小。
    pub byte_size: u64,
    /// 是否为受滚动配额治理的临时快照（截图恒 `true`）。
    pub is_ephemeral: bool,
    /// 创建时间（毫秒时间戳）。
    pub created_at: i64,
}

/// 资产中台：全部方法都是无状态的关联函数（没有需要持有的配置）。
pub struct ArtifactManager;

impl ArtifactManager {
    /// 单个会话内保留的最大瞬态快照数量（超额按 mtime 先进先出淘汰）。
    pub const DEFAULT_MAX_SNAPSHOTS: usize = 20;

    /// 缩略图长边上限（px）。对齐老版本 `img.thumbnail(240, 240)`。
    pub const THUMBNAIL_MAX_EDGE: u32 = 240;

    /// 会话资产根：`<data_dir>/sessions/<session_id>/artifacts`。
    ///
    /// 单独暴露成函数（而非在 `store_screenshot` 里内联拼接）是为了让
    /// `purge_session` / 单测 / 未来的列举接口共用**唯一**拓扑定义。
    #[must_use]
    pub fn session_artifacts_root(data_dir: &Path, session_id: &str) -> PathBuf {
        data_dir.join("sessions").join(session_id).join("artifacts")
    }

    /// 存储一张截图（CAS 去重 + 旁路缩略图 + 滚动淘汰）。
    ///
    /// 拓扑：
    /// - 原图 `blobs/<hash 前 2 位>/<sha256>.<ext>`
    /// - 缩略图 `thumbs/<hash 前 2 位>/<sha256>.png`
    ///
    /// 若目标文件已存在则**跳过写盘**（物理零冗余，且不改 mtime ——
    /// mtime 是滚动淘汰的排序键，改写会让「老截图」被误认为「新截图」）。
    pub async fn store_screenshot(
        data_dir: &Path,
        session_id: &str,
        bytes: &[u8],
        step_tag: Option<&str>,
    ) -> Result<SessionArtifact, String> {
        if bytes.is_empty() {
            return Err("无法存储空字节图像快照".to_string());
        }
        // 会话 ID 直接参与路径拼接：空串会让资产落到 `sessions/artifacts`（与任何会话都不互属），
        // `..` / 分隔符会造成目录穿越。调用方本该给合法键，这里 fail-closed 兜一层。
        if session_id.is_empty()
            || session_id.contains("..")
            || session_id.contains('/')
            || session_id.contains('\\')
        {
            return Err(format!("非法的会话标识，拒绝落盘资产: {session_id}"));
        }

        // 1. 内容寻址哈希
        let hash_hex = format!("{:x}", Sha256::digest(bytes));
        // ascii-safe：sha256 hex 恒 ASCII，按字节切片不会切坏 UTF-8。
        let short_hash = if hash_hex.len() >= 12 {
            hash_hex[..12].to_string()
        } else {
            hash_hex.clone()
        };

        // 2. 规范物理存储拓扑（会话隔离域，绝不落在工作区）
        let artifacts_root = Self::session_artifacts_root(data_dir, session_id);
        let sub_dir_name = if hash_hex.len() >= 2 {
            &hash_hex[..2]
        } else {
            "00"
        };
        let blob_dir = artifacts_root.join("blobs").join(sub_dir_name);
        let thumb_dir = artifacts_root.join("thumbs").join(sub_dir_name);

        tokio::fs::create_dir_all(&blob_dir)
            .await
            .map_err(|e| format!("创建快照目录失败: {e}"))?;
        tokio::fs::create_dir_all(&thumb_dir)
            .await
            .map_err(|e| format!("创建缩略图目录失败: {e}"))?;

        let (mime_type, ext) = detect_image_mime_and_ext(bytes).unwrap_or(("image/png", "png"));
        let blob_path = blob_dir.join(format!("{hash_hex}.{ext}"));
        // 缩略图恒 PNG：只编 png 编码器（见模块注释的体积权衡）。
        let thumb_path = thumb_dir.join(format!("{hash_hex}.png"));

        // 3. CAS 去重写入
        let mut thumb_created = thumb_path.exists();
        if !blob_path.exists() {
            tokio::fs::write(&blob_path, bytes)
                .await
                .map_err(|e| format!("写入快照文件失败: {e}"))?;
            if Self::generate_thumbnail(bytes, &thumb_path).await.is_ok() {
                thumb_created = true;
            }
        } else if !thumb_created {
            // 原图在、缩略图缺（上次生成失败或被人删了）：补生成，仍然不碰 mtime。
            if Self::generate_thumbnail(bytes, &thumb_path).await.is_ok() {
                thumb_created = true;
            }
        }

        // 4. 滚动配额淘汰（治理失败不该让「截图已经存好了」变成失败）
        let _ = Self::apply_retention_policy(&artifacts_root, Self::DEFAULT_MAX_SNAPSHOTS).await;

        let created_at = now_millis();
        let tag = step_tag.unwrap_or("shot");
        // ascii-safe：hash 恒为 hex
        let id_hash = hash_hex[..8].to_string();
        Ok(SessionArtifact {
            id: format!("{created_at}-{id_hash}"),
            session_id: session_id.to_string(),
            hash: hash_hex,
            file_name: format!("{tag}_{short_hash}.{ext}"),
            original_path: blob_path,
            thumbnail_path: if thumb_created { Some(thumb_path) } else { None },
            mime_type: mime_type.to_string(),
            byte_size: bytes.len() as u64,
            is_ephemeral: true,
            created_at,
        })
    }

    /// 生成 240px 缩略图（**旁路**：失败只让 `thumbnail_path` 为 `None`，绝不影响截图本身）。
    ///
    /// 解码/缩放/编码都是 CPU 密集的同步操作，放 `spawn_blocking` 里，
    /// 不阻塞 Runner 的 async 执行器（这台机器同时在跑 WS 心跳）。
    async fn generate_thumbnail(bytes: &[u8], target_path: &Path) -> Result<(), String> {
        let bytes_vec = bytes.to_vec();
        let target = target_path.to_path_buf();

        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let img = image::load_from_memory(&bytes_vec)
                .map_err(|e| format!("解析图片格式失败: {e}"))?;
            let thumb = img.thumbnail(Self::THUMBNAIL_MAX_EDGE, Self::THUMBNAIL_MAX_EDGE);
            // 显式指定 PNG 编码器而不是 `save()`（后者按扩展名猜格式，
            // 猜错就变成运行时失败；这里格式与扩展名由同一处决定）。
            thumb
                .write_to(
                    &mut std::io::BufWriter::new(
                        std::fs::File::create(&target)
                            .map_err(|e| format!("创建缩略图文件失败: {e}"))?,
                    ),
                    image::ImageFormat::Png,
                )
                .map_err(|e| format!("保存缩略图失败: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("生成缩略图任务中断: {e}"))?
    }

    /// 会话级滚动配额淘汰：最多保留 `max_retain` 份原图，其余按 mtime **正序**（最早的先删）。
    ///
    /// 删原图时**联动删对应缩略图**；否则 `thumbs/` 会随会话寿命无界增长，
    /// 而缩略图恰恰是给前端长列表用的（不删等于把「省显存」变成「省显存但漏磁盘」）。
    pub async fn apply_retention_policy(
        artifacts_root: &Path,
        max_retain: usize,
    ) -> Result<(), String> {
        let blobs_base = artifacts_root.join("blobs");
        if !blobs_base.exists() {
            return Ok(());
        }

        let mut files: Vec<(PathBuf, SystemTime)> = Vec::new();
        let mut subdirs = match tokio::fs::read_dir(&blobs_base).await {
            Ok(s) => s,
            // 目录读不动 = 无法判定超额，直接放行（治理是尽力而为，不是正确性前提）。
            Err(_) => return Ok(()),
        };

        while let Ok(Some(subdir)) = subdirs.next_entry().await {
            if let Ok(file_type) = subdir.file_type().await {
                if file_type.is_dir() {
                    if let Ok(mut entries) = tokio::fs::read_dir(subdir.path()).await {
                        while let Ok(Some(entry)) = entries.next_entry().await {
                            if let Ok(meta) = entry.metadata().await {
                                if meta.is_file() {
                                    let modified = meta.modified().unwrap_or(UNIX_EPOCH);
                                    files.push((entry.path(), modified));
                                }
                            }
                        }
                    }
                }
            }
        }

        if files.len() > max_retain {
            files.sort_by_key(|k| k.1); // 正序：最早的排前面
            let excess = files.len() - max_retain;
            for (old_blob, _) in files.into_iter().take(excess) {
                let _ = tokio::fs::remove_file(&old_blob).await;
                if let Some(stem) = old_blob.file_stem().and_then(|s| s.to_str()) {
                    if stem.len() >= 2 {
                        // ascii-safe：stem 来自 sha256 hex
                        let thumb_dir = artifacts_root.join("thumbs").join(&stem[..2]);
                        let _ = tokio::fs::remove_file(thumb_dir.join(format!("{stem}.png"))).await;
                        // 老版本可能留下 jpg 缩略图（历史数据），一并清掉
                        let _ = tokio::fs::remove_file(thumb_dir.join(format!("{stem}.jpg"))).await;
                    }
                }
            }
        }

        Ok(())
    }

    /// 会话删除/归档时的联动物理清空：删 `artifacts` 目录；若会话目录已空则一并删。
    pub async fn purge_session(data_dir: &Path, session_id: &str) -> Result<(), String> {
        let session_dir = data_dir.join("sessions").join(session_id);
        let session_artifacts = session_dir.join("artifacts");
        if session_artifacts.exists() {
            let _ = tokio::fs::remove_dir_all(&session_artifacts).await;
        }
        // 只在**真的空了**的时候删会话目录：新版本还要往里放别的资产时，
        // 无条件 `remove_dir` 会失败（无害）但更可能误删未来新增的兄弟目录结构。
        if session_dir.exists() {
            if let Ok(mut rd) = tokio::fs::read_dir(&session_dir).await {
                if rd.next_entry().await.ok().flatten().is_none() {
                    let _ = tokio::fs::remove_dir(&session_dir).await;
                }
            }
        }
        Ok(())
    }
}

/// 数据目录兜底派生（**仅在宿主未注入时使用**）。
///
/// 派生顺序与 `hd-runner` 的 `installer::default_cap_dir()` 完全一致，
/// 再取其 `parent()`（即 `<data>`，`capabilities` 的上一级），最终资产落在
/// `<data>/sessions/<sid>/artifacts` —— 与快照仓库 `<data>/snapshots/write` 同域、
/// **都在工作区白名单之外**。
///
/// ## 为什么这里复制了一份逻辑而不直接调 `hd-runner`
///
/// 依赖方向是 `hd-runner → hd-browser`（见 hd-runner/Cargo.toml），反向调用会**成环**。
/// 生产装配永远走 `hd-runner` 显式注入（`BrowserScreenshotExecutor::with_data_dir`），
/// 本函数只服务 `--once` 本地派发与单测这类「没有宿主」的场景。
#[must_use]
pub fn default_data_dir() -> PathBuf {
    // 与 hd-runner::installer::CAP_DIR_ENV 同名的环境变量（测试与便携部署用）。
    if let Ok(dir) = std::env::var("HD_CAPABILITIES_DIR") {
        if !dir.trim().is_empty() {
            return cap_dir_parent(PathBuf::from(dir));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("harness_desktop");
        }
    }
    if let Ok(data) = std::env::var("XDG_DATA_HOME") {
        if !data.trim().is_empty() {
            return PathBuf::from(data).join("harness_desktop");
    }
    }
    // 最后兜底：临时目录下的固定子目录（仍然不在任何工作区白名单内）。
    std::env::temp_dir().join("harness_desktop")
}

fn cap_dir_parent(cap_dir: PathBuf) -> PathBuf {
    cap_dir
        .parent()
        .map(Path::to_path_buf)
        // cap_dir 是根目录（`/` 或 `C:\`）时 parent 为 None：宁可用它本身也不要 panic。
        .unwrap_or(cap_dir)
}

/// 按魔数判定图片 MIME 与扩展名（只覆盖截图会遇到的四种，认不出按 PNG 处理）。
fn detect_image_mime_and_ext(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(("image/png", "png"));
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.len() > 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    if bytes.starts_with(b"GIF8") {
        return Some(("image/gif", "gif"));
    }
    None
}

/// 当前毫秒时间戳；系统时钟回拨（早于 epoch）时退化为 0 而不是 panic。
fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一张 `w*h` 的纯色 PNG（宽高足够大，缩略图才会**真的**比原图小）。
    fn png_of(width: u32, height: u32, color: [u8; 4]) -> Vec<u8> {
        let mut img = image::RgbaImage::new(width, height);
        for (x, y, px) in img.enumerate_pixels_mut() {
            // 加一点梯度，避免整块纯色被 PNG 压缩得比缩略图还小
            *px = image::Rgba([
                color[0].wrapping_add((x % 251) as u8),
                color[1].wrapping_add((y % 241) as u8),
                color[2],
                255,
            ]);
        }
        let mut buf = std::io::Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    fn tmp_root(tag: &str) -> PathBuf {
        // 不用 tempfile 以免新增 dev-dep；用 pid + 毫秒 + tag 保证并发隔离。
        let dir = std::env::temp_dir().join(format!(
            "hd_artifacts_test_{}_{}_{}",
            std::process::id(),
            now_millis(),
            tag
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /* ---------------- 1. CAS 去重 ---------------- */

    #[tokio::test]
    async fn cas_dedup_same_bytes_same_path_and_mtime_untouched() {
        let data = tmp_root("cas");
        let png = png_of(320, 320, [10, 20, 30, 255]);

        let a1 = ArtifactManager::store_screenshot(&data, "sess-cas", &png, Some("browser"))
            .await
            .expect("第一次写入必须成功");
        assert!(a1.original_path.exists(), "原图必须存在");
        assert!(a1.thumbnail_path.is_some(), "缩略图必须生成");
        assert!(a1.thumbnail_path.as_ref().unwrap().exists());
        assert!(a1.file_name.starts_with("browser_"), "{}", a1.file_name);
        assert!(a1.is_ephemeral);
        assert!(a1.session_id == "sess-cas");

        let mtime1 = tokio::fs::metadata(&a1.original_path)
            .await
            .unwrap()
            .modified()
            .unwrap();

        // mtime 分辨率：Windows NTFS 约 100ns，但 sleep 10ms 更稳（防文件系统懒更新）
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let a2 = ArtifactManager::store_screenshot(&data, "sess-cas", &png, Some("browser"))
            .await
            .expect("第二次写入必须成功（去重不是失败）");
        assert_eq!(a1.hash, a2.hash, "同内容必须同 hash");
        assert_eq!(a1.original_path, a2.original_path, "同内容必须同物理路径");

        let mtime2 = tokio::fs::metadata(&a2.original_path)
            .await
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime1, mtime2, "命中 CAS 必须跳过写盘，不更新 mtime");
    }

    /* ---------------- 2. 缩略图 ---------------- */

    #[tokio::test]
    async fn thumbnail_exists_and_is_smaller() {
        let data = tmp_root("thumb");
        // 1600x1200 大图：缩略图 240 长边后文件体积必然明显更小
        let png = png_of(1600, 1200, [120, 60, 10, 255]);
        let art = ArtifactManager::store_screenshot(&data, "sess-thumb", &png, None)
            .await
            .expect("写入必须成功");

        let thumb_path = art.thumbnail_path.expect("缩略图必须生成");
        assert!(art.original_path.exists());
        assert!(thumb_path.exists());
        let orig_len = std::fs::metadata(&art.original_path).unwrap().len();
        let thumb_len = std::fs::metadata(&thumb_path).unwrap().len();
        assert!(thumb_len < orig_len, "缩略图 {thumb_len} 必须小于原图 {orig_len}");
        assert_eq!(thumb_path.extension().unwrap(), "png", "缩略图恒 PNG");
        // 拓扑校验：blobs/<h2>/<hash>.png 与 thumbs/<h2>/<hash>.png
        let h2 = &art.hash[..2];
        assert!(art.original_path.ends_with(format!("blobs/{h2}/{}.png", art.hash)));
        assert!(thumb_path.ends_with(format!("thumbs/{h2}/{}.png", art.hash)));
    }

    /* ---------------- 3. 滚动淘汰 ---------------- */

    #[tokio::test]
    async fn retention_keeps_latest_and_removes_oldest() {
        let data = tmp_root("retain");
        let sid = "sess-retain";
        // 写 25 张不同内容的图（内容不同 → hash 不同 → 25 个 CAS 对象）
        let mut all = Vec::new();
        for i in 0..25u32 {
            let png = png_of(64 + i, 64 + i, [i as u8, 7, 9, 255]);
            let art = ArtifactManager::store_screenshot(&data, sid, &png, Some("shot"))
                .await
                .expect("写入必须成功");
            all.push(art);
            // 让 mtime 单调可分（否则同毫秒内 25 次写入排序不稳定）
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        }

        let root = ArtifactManager::session_artifacts_root(&data, sid);
        let blobs = collect_files(&root.join("blobs"));
        assert_eq!(
            blobs.len(),
            ArtifactManager::DEFAULT_MAX_SNAPSHOTS,
            "必须只剩 20 张（实际 {}）",
            blobs.len()
        );

        // 最早的 5 张必须被删；且其缩略图被联动删除
        for art in all.iter().take(5) {
            assert!(!art.original_path.exists(), "最早的原图必须被淘汰: {:?}", art.original_path);
            if let Some(t) = &art.thumbnail_path {
                assert!(!t.exists(), "缩略图必须联动删除: {t:?}");
            }
        }
        // 最新的 5 张必须还在
        for art in all.iter().rev().take(5) {
            assert!(art.original_path.exists(), "最新的原图必须保留: {:?}", art.original_path);
        }
    }

    /// 递归收集某目录下的全部文件（仅两层：`<base>/<h2>/<file>`）。
    fn collect_files(base: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(base) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    if let Ok(inner) = std::fs::read_dir(e.path()) {
                        for f in inner.flatten() {
                            if f.path().is_file() {
                                out.push(f.path());
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /* ---------------- 4. 缩略图失败不阻断 ---------------- */

    #[tokio::test]
    async fn broken_image_bytes_do_not_block_storage() {
        let data = tmp_root("broken");
        // 认得出是 PNG 头（所以 ext 判定为 png），但主体是垃圾 → 解码必然失败
        let mut junk = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        junk.extend(std::iter::repeat(0xDEu8).take(64));

        let art = ArtifactManager::store_screenshot(&data, "sess-broken", &junk, None)
            .await
            .expect("缩略图失败绝不能让截图本身失败");
        assert!(art.original_path.exists(), "原图仍必须落盘");
        assert!(art.thumbnail_path.is_none(), "缩略图失败时必须为 None");
        assert_eq!(art.byte_size, junk.len() as u64);
    }

    /* ---------------- 5. purge_session ---------------- */

    #[tokio::test]
    async fn purge_session_removes_artifacts_and_empty_session_dir() {
        let data = tmp_root("purge");
        let sid = "sess-purge";
        let png = png_of(80, 80, [1, 2, 3, 255]);
        ArtifactManager::store_screenshot(&data, sid, &png, None)
            .await
            .unwrap();

        let root = ArtifactManager::session_artifacts_root(&data, sid);
        assert!(root.exists());

        ArtifactManager::purge_session(&data, sid).await.unwrap();
        assert!(!root.exists(), "artifacts 目录必须被删");
        assert!(
            !data.join("sessions").join(sid).exists(),
            "会话目录已空时必须一并删除"
        );
        // 幂等：再调一次不报错
        ArtifactManager::purge_session(&data, sid).await.unwrap();
    }

    /* ---------------- 6. 非法会话键 / 空字节 ---------------- */

    #[tokio::test]
    async fn rejects_empty_bytes_and_path_traversal_session_id() {
        let data = tmp_root("reject");
        assert!(ArtifactManager::store_screenshot(&data, "s", &[], None)
            .await
            .is_err());
        for bad in ["", "../evil", "a/b", "a\\b"] {
            assert!(
                ArtifactManager::store_screenshot(&data, bad, b"x", None)
                    .await
                    .is_err(),
                "必须拒绝非法会话键: {bad}"
            );
        }
    }

    #[test]
    fn data_dir_is_derived_from_cap_dir_parent() {
        // 有 HD_CAPABILITIES_DIR 时，data_dir 必须是它的父目录（与 snapshots 同域）
        let prev = std::env::var_os("HD_CAPABILITIES_DIR");
        std::env::set_var(
            "HD_CAPABILITIES_DIR",
            std::path::Path::new("D:/data/harness").join("capabilities"),
        );
        let got = default_data_dir();
        assert_eq!(got, std::path::PathBuf::from("D:/data/harness"));
        match prev {
            Some(v) => std::env::set_var("HD_CAPABILITIES_DIR", v),
            None => std::env::remove_var("HD_CAPABILITIES_DIR"),
        }
    }

    #[test]
    fn mime_detection_by_magic() {
        assert_eq!(
            detect_image_mime_and_ext(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
            Some(("image/png", "png"))
        );
        assert_eq!(
            detect_image_mime_and_ext(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(("image/jpeg", "jpg"))
        );
        assert_eq!(detect_image_mime_and_ext(b"not an image"), None);
    }
}
