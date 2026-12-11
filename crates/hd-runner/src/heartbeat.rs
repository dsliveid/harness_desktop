//! 心跳调度（纯逻辑，不碰网络，便于单测）。
//!
//! ## 为什么单独抽出来
//!
//! 心跳周期来自服务端 `welcome.heartbeat_s`，**绝不能硬编码 15s**。
//! 服务端调整节奏时，硬编码的端侧会被误判离线（`gateway.go:228` 的读超时是
//! `offline_after + heartbeat`）。把「间隔从哪来、超时留多少余量」做成纯函数，
//! 才能在不连网络的情况下把这条约束钉死在测试里。

use std::time::Duration;

/// 服务端下发的心跳节奏。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatPolicy {
    /// 发 ping 的间隔。
    pub interval: Duration,
    /// 服务端认可的离线判定时长（用于端侧自检：多久没收到任何帧就认为连接已死）。
    pub offline_after: Duration,
}

impl HeartbeatPolicy {
    /// 从 `welcome` 的两个字段构造。
    ///
    /// `heartbeat_s <= 0` 时回退到 15s（与服务端 `gateway.go:91` 的默认值一致），
    /// 避免服务端传 0 导致端侧疯狂发 ping 打爆连接。
    pub fn from_welcome(heartbeat_s: i32, offline_after_s: i32) -> Self {
        let hb = if heartbeat_s > 0 {
            heartbeat_s as u64
        } else {
            15
        };
        let offline = if offline_after_s > 0 {
            offline_after_s as u64
        } else {
            45
        };
        Self {
            interval: Duration::from_secs(hb),
            offline_after: Duration::from_secs(offline),
        }
    }

    /// 端侧读超时：多久没收到任何帧就判定连接已死并触发重连。
    ///
    /// 取 `offline_after + interval`，与服务端 `readLoop` 的读超时口径一致
    /// （`gateway.go:228`）。比它短会导致端侧在服务端仍认为在线时先断开。
    pub fn read_timeout(&self) -> Duration {
        self.offline_after + self.interval
    }
}

impl Default for HeartbeatPolicy {
    fn default() -> Self {
        Self::from_welcome(0, 0)
    }
}

// ---------------------------------------------------------------------------
// 心跳控制行：Runner → 宿主 的「这条链路此刻真的通」证据
// ---------------------------------------------------------------------------
//
// ## 为什么需要它
//
// 宿主此前只能观测「子进程还活着」，无法区分下面两种截然不同的现场：
//   ① Runner 进程在，且与服务端心跳正常 → 真正在线；
//   ② Runner 进程在，但已连不上服务端（断网 / 网关重启 / 令牌失效）→ 实际已离线。
// 两者在宿主视角下都是「进程在跑」，于是 `device_status` 的 `last_heartbeat_ms == 0`
// 乐观分支会把 ② 也报成在线，故障在 UI 上完全不可见。
//
// ## 为什么要走 stdout 而不是日志
//
// stderr 是 tracing 日志通道，`{"op":"heartbeat"}` 混进去会变成一条用户可见的日志。
// 因此控制行走 **stdout**（本 crate 此前 stdout 完全空置），宿主侧在 `pump_lines`
// 里于进入 `LogSink` **之前**拦下它：既打点，又不污染 UI 日志面板。
//
// 行格式刻意与 stdin 侧的 `{"op":"auth"}` / `{"op":"shutdown"}` 保持一致，
// 便于人阅读与排障，也便于将来扩展其它控制事件。

/// 心跳控制行的 `op` 值。
pub const OP_HEARTBEAT: &str = "heartbeat";

/// 握手（welcome）控制行的 `op` 值。
///
/// ## 为什么需要它（2026-12 修的真实缺陷）
///
/// `SupervisorEvent::Connected` 只发给 `SupervisorObserver`，而宿主拉起的 Runner 走
/// `run_cli` → `NoopObserver`，事件**被直接丢弃**。后果有两个，且都在真机日志里可见：
/// - 宿主的 `device_status.device_id` 永远填不上 → 界面上「设备 ID 未上报」；
/// - 端侧**没有任何**「握手成功」的磁盘证据（实测 `runner.log` 启动后一片空白，
///   服务端到底连上没有只能靠反推）。
///
/// 复用既有的 stdout 控制行通道把 welcome 回传，宿主即可拿到 `device_id` 与心跳节奏，
/// 并写下一行 host.log，让「配对后到底连上没有」成为可自证的事实。
///
/// 行内**只含 device_id 与心跳秒数**，绝不含令牌。
pub const OP_WELCOME: &str = "welcome";

/// 当前 Unix 毫秒。时钟回拨（早于 1970）时退化为 0，绝不 panic。
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 构造一行心跳控制行（**不含**换行符）。
///
/// 纯函数：格式能被钉死在单测里，而不必真连一次服务端。
pub fn heartbeat_control_line(at_ms: u64) -> String {
    format!("{{\"op\":\"{OP_HEARTBEAT}\",\"at_ms\":{at_ms}}}")
}

/// 判定一行是否为心跳控制行。
///
/// 宿主侧复用本函数而不是自己拼字符串字面量：两侧**共用一份实现**，
/// 才不会出现「Runner 改了字段名、宿主还在按旧名字匹配」的静默失配。
///
/// 判定刻意严格：必须是合法 JSON 对象且 `op` 字段值**恰好**等于
/// [`OP_HEARTBEAT`]。这样 `{"op":"heartbeat_typo"}`、纯文本日志、
/// 以及带心跳字样的普通输出都不会误触发打点。
pub fn is_heartbeat_control_line(line: &str) -> bool {
    let trimmed = line.trim();
    // 快速排除：绝大多数日志行不是 JSON，不必进解析器。
    if !trimmed.starts_with('{') {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| {
            v.get("op")
                .and_then(|op| op.as_str())
                .map(|op| op == OP_HEARTBEAT)
        })
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// 握手（welcome）控制行：Runner → 宿主 的「握手成功 + 我是哪台设备」回传
// ---------------------------------------------------------------------------
//
// 与心跳控制行**同族、同通道**（stdout），因此两侧共用同一份判定风格，
// 宿主不会因为「新 op 忘了处理」而把它当普通日志刷进 UI 面板。

/// 构造一行握手控制行（**不含**换行符）。
///
/// 只携带 `device_id` 与心跳节奏（秒）：
/// - `device_id` 让宿主的 `device_status.device_id` 有值可报（修「设备 ID 未上报」）；
/// - `heartbeat_s` 让宿主能在日志里记下**实际生效**的节奏，与服务端对账。
///
/// 🔴 绝不携带令牌：这是 stdout 明文通道，令牌只走 stdin 首行 auth。
pub fn welcome_control_line(device_id: &str, heartbeat_s: u64) -> String {
    // 手拼而非 serde_json：与控制行的既有风格一致（字段少、格式需被单测钉死）。
    // device_id 由服务端分配（十六进制串），但仍做一次最小转义以防未来格式变化。
    let id = device_id.replace('\\', "\\\\").replace('"', "\\\"");
    format!("{{\"op\":\"{OP_WELCOME}\",\"device_id\":\"{id}\",\"heartbeat_s\":{heartbeat_s}}}")
}

/// 解析握手控制行；不是握手行或者结构不合法都返回 `None`（绝不 panic）。
///
/// 返回 `(device_id, heartbeat_s)`。`device_id` 允许为空串（服务端未回传时宿主
/// 至少能记下「握手成功」这个事实），但**不允许缺失字段** —— 缺失说明格式漂移，
/// 宁可返回 `None` 让它当普通日志，也不要把半条事实写进宿主状态。
pub fn parse_welcome_control_line(line: &str) -> Option<(String, u64)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let v = serde_json::from_str::<serde_json::Value>(trimmed).ok()?;
    if v.get("op").and_then(|op| op.as_str()) != Some(OP_WELCOME) {
        return None;
    }
    let device_id = v.get("device_id")?.as_str()?.to_string();
    // heartbeat_s 缺失按 0 处理（宿主只用于展示，不该因这个可选字段丢掉握手事实）
    let heartbeat_s = v
        .get("heartbeat_s")
        .and_then(|n| n.as_u64())
        .unwrap_or(0);
    Some((device_id, heartbeat_s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_server_provided_interval_not_hardcoded() {
        // 🔴 核心约束：间隔必须来自 welcome，而非硬编码 15s
        let p = HeartbeatPolicy::from_welcome(3, 30);
        assert_eq!(p.interval, Duration::from_secs(3));
        assert_eq!(p.offline_after, Duration::from_secs(30));
        assert_eq!(p.read_timeout(), Duration::from_secs(33));
    }

    #[test]
    fn falls_back_to_server_defaults_when_invalid() {
        // 服务端传 0/负数时应回退到 gateway.go 的默认 15/45
        let p = HeartbeatPolicy::from_welcome(0, 0);
        assert_eq!(p.interval, Duration::from_secs(15));
        assert_eq!(p.offline_after, Duration::from_secs(45));

        let neg = HeartbeatPolicy::from_welcome(-5, -1);
        assert_eq!(neg.interval, Duration::from_secs(15));
        assert_eq!(neg.offline_after, Duration::from_secs(45));
    }

    #[test]
    fn read_timeout_matches_server_side_formula() {
        // 服务端读超时 = offline_after + heartbeat（gateway.go:228）
        let p = HeartbeatPolicy::from_welcome(15, 45);
        assert_eq!(p.read_timeout(), Duration::from_secs(60));
    }

    // ---------- 心跳控制行：格式与判定 ----------

    #[test]
    fn heartbeat_control_line_is_valid_json_with_op_and_at_ms() {
        // 线上形状必须与 stdin 侧的 `{"op":"auth"}` 同构，宿主才能用同一个解析器拦。
        let line = heartbeat_control_line(1_731_000_000_123);
        assert_eq!(line, r#"{"op":"heartbeat","at_ms":1731000000123}"#);

        let v: serde_json::Value = serde_json::from_str(&line).expect("必须是合法 JSON");
        assert_eq!(v["op"], "heartbeat");
        assert_eq!(v["at_ms"], 1_731_000_000_123u64);
    }

    #[test]
    fn heartbeat_control_line_round_trips_through_detector() {
        // 构造与判定必须自洽：改了任一侧而另一侧没跟，这条立刻红。
        assert!(is_heartbeat_control_line(&heartbeat_control_line(1)));
        assert!(is_heartbeat_control_line(&heartbeat_control_line(u64::MAX)));
    }

    #[test]
    fn detector_rejects_non_heartbeat_lines() {
        // 宿主侧「不误触发打点」的底层保证。逐类列举真实会出现在 stdout 的行：
        // tracing 日志（理论上走 stderr，但防御性覆盖）、其它 op、名字相近的诱饵。
        for line in [
            "",
            "   ",
            "[runner:out] hello",
            "auth 已通过 stdin 写入",
            r#"{"op":"auth","token":"hgd_x","ws_url":"wss://h/ws"}"#,
            r#"{"op":"shutdown"}"#,
            r#"{"op":"reload_policy","roots":[]}"#,
            // 名字相近的诱饵：必须**严格**匹配才算，不能靠 contains("heartbeat")
            r#"{"op":"heartbeat_typo"}"#,
            r#"{"op":"HEARTBEAT"}"#,
            r#"{"op":"preheartbeat"}"#,
            // 只有 at_ms 没有 op
            r#"{"at_ms":123}"#,
            // op 不是字符串
            r#"{"op":123}"#,
            // 非 JSON 但含心跳字样
            "heartbeat ok",
        ] {
            assert!(
                !is_heartbeat_control_line(line),
                "不该被识别为心跳控制行：{line:?}"
            );
        }
    }

    #[test]
    fn detector_accepts_whitespace_padded_and_extra_fields() {
        // 容忍前后空白（管道传输不应因空格失配），也容忍将来追加字段。
        assert!(is_heartbeat_control_line("  {\"op\":\"heartbeat\"}  "));
        assert!(is_heartbeat_control_line(
            r#"{"op":"heartbeat","at_ms":9,"seq":1}"#
        ));
    }

    // ---------- 握手（welcome）控制行：格式、往返与解析 ----------

    #[test]
    fn welcome_control_line_shape_is_stable() {
        // 线上形状被钉死：宿主 `pump_lines` 靠它把「握手成功」变成可自证的事实。
        let line = welcome_control_line("226eff4dce5d369cd029351f30bbb088", 15);
        assert_eq!(
            line,
            r#"{"op":"welcome","device_id":"226eff4dce5d369cd029351f30bbb088","heartbeat_s":15}"#
        );
        // 必须是合法 JSON（宿主用 serde 解析，不是字符串拼接）
        let v: serde_json::Value = serde_json::from_str(&line).expect("必须是合法 JSON");
        assert_eq!(v["op"], "welcome");
    }

    #[test]
    fn welcome_control_line_round_trips_through_parser() {
        // 🔴 构造与解析自洽：两侧任一方改了字段名，这条立刻红。
        let (id, hb) = parse_welcome_control_line(&welcome_control_line("dev-1", 15)).unwrap();
        assert_eq!(id, "dev-1");
        assert_eq!(hb, 15);
        // 前后空白同样容忍（管道传输）
        let (id2, _) = parse_welcome_control_line(&format!("  {}  ", welcome_control_line("d", 3)))
            .unwrap();
        assert_eq!(id2, "d");
    }

    #[test]
    fn welcome_parser_escapes_quotes_in_device_id() {
        // device_id 由服务端分配，但仍要防「含引号把 JSON 拼坏」导致宿主解析失败。
        let weird = r#"a"b\c"#;
        let line = welcome_control_line(weird, 15);
        let (id, _) = parse_welcome_control_line(&line).expect("转义后必须仍可解析");
        assert_eq!(id, weird);
    }

    #[test]
    fn welcome_parser_rejects_non_welcome_lines() {
        // 绝不能把心跳行/日志行/诱饵当成握手，否则宿主会写入错误的 device_id。
        for line in [
            "",
            "   ",
            "[runner:out] hello",
            r#"{"op":"heartbeat","at_ms":1}"#,
            r#"{"op":"welcome_typo","device_id":"x"}"#,
            r#"{"op":"WELCOME","device_id":"x"}"#,
            // 缺 device_id 字段：说明格式漂移，宁可当普通日志
            r#"{"op":"welcome","heartbeat_s":15}"#,
            // device_id 类型不对
            r#"{"op":"welcome","device_id":123}"#,
            "welcome ok",
        ] {
            assert!(
                parse_welcome_control_line(line).is_none(),
                "不该被解析为握手控制行：{line:?}"
            );
        }
    }

    #[test]
    fn welcome_parser_tolerates_missing_heartbeat_seconds() {
        // heartbeat_s 只是展示字段，缺失不该丢掉「握手成功」这个更有价值的事实。
        let (id, hb) = parse_welcome_control_line(r#"{"op":"welcome","device_id":"dev-2"}"#).unwrap();
        assert_eq!(id, "dev-2");
        assert_eq!(hb, 0);
    }

    #[test]
    fn welcome_parser_accepts_empty_device_id() {
        // 空 id 仍代表「握手成功」，宿主据此至少能打心跳点并落日志。
        let (id, hb) = parse_welcome_control_line(&welcome_control_line("", 15)).unwrap();
        assert_eq!(id, "");
        assert_eq!(hb, 15);
    }
}
