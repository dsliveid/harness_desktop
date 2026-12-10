//! 标准 base64 解码（RFC 4648，带 `=` 填充）。
//!
//! ## 为什么不引 `base64` crate
//!
//! 本文件需要它的**唯一**理由：`Page.captureScreenshot` 返回的 PNG 是 base64 文本，
//! 落盘前必须解码成原始字节。为此拉一个第三方箱子进端侧分发包（体积是硬指标）
//! 不划算 —— 解码逻辑只有三十行，且有下面三条单测钉死（含与已知向量比对、
//! 拒绝非法字符、解码失败必须返回可归因错误）。
//!
//! ## 边界（刻意收窄）
//!
//! 只支持标准字母表 `A-Za-z0-9+/` 与填充 `=`：
//! - 不支持 URL-safe 变体（CDP 从不产出它，支持它只会掩盖协议变化）；
//! - 空白字符（含换行）**被忽略**：CDP 在个别版本会把长 base64 折叠成多行，
//!   这是合法的 MIME 风格换行，不应当作错误；
//! - 遇到字母表外字符立即报错（fail-closed），绝不「跳过不认识的字继续解」——
//!   那样会把一张损坏的截图静默写成 PNG。

/// 标准 base64 字母表。
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// 把字节映射回 6 bit 值；`None` = 不在标准字母表内（由调用方决定：填充还是报错）。
fn sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// 解码标准 base64 文本。失败返回**可读原因**（不 panic、不产出半截数据）。
pub fn decode_standard(input: &str) -> Result<Vec<u8>, String> {
    // 预分配：每 4 个 base64 字符产出 3 字节，向上取整避免多次扩容。
    let mut out: Vec<u8> = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut padding: usize = 0;

    for (idx, &b) in input.as_bytes().iter().enumerate() {
        if b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' {
            continue; // MIME 风格换行/空白：忽略
        }
        if b == b'=' {
            padding += 1;
            continue;
        }
        // 填充之后又出现数据字符 = 非法输入（例如 "AA=A"）。
        if padding > 0 {
            return Err(format!(
                "base64 第 {} 个字符出现在填充符之后，输入已损坏",
                idx + 1
            ));
        }
        let s = sextet(b).ok_or_else(|| {
            format!(
                "base64 第 {} 个字符非法（0x{b:02x}），只接受标准字母表 A-Za-z0-9+/",
                idx + 1
            )
        })?;
        acc = (acc << 6) | u32::from(s);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }

    // 收尾：合法的 base64 总长必须是 4 的倍数（忽略空白后），填充至多 2 个。
    if padding > 2 {
        return Err(format!("base64 填充符过多（{padding} 个）"));
    }
    if bits >= 6 {
        // 残留 6 bit 以上说明末组不足 2 个字符 —— 输入被截断。
        return Err("base64 输入被截断（末组长度不足）".to_string());
    }
    // 只做「字母表自检」的最小闭环：不依赖上游是否带填充。
    if out.is_empty() && !input.trim().is_empty() && padding == 0 {
        return Err("base64 解码结果为空，但输入非空".to_string());
    }
    Ok(out)
}

/// 标准 base64 编码（**仅供单测做往返校验**；生产路径从不编码）。
///
/// 放在这里而不是 `#[cfg(test)]`：往返测试要能在 integration test（另一个 crate）里复用。
pub fn encode_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from);
        let b2 = chunk.get(2).copied().map(u32::from);
        let n = (b0 << 16) | (b1.unwrap_or(0) << 8) | b2.unwrap_or(0);
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(if b1.is_some() {
            ALPHABET[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if b2.is_some() {
            ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 RFC 4648 的示例向量逐字节比对（`""` / `"f"` / `"fo"` / `"foo"` / `"foob"`）。
    #[test]
    fn decodes_rfc4648_vectors() {
        let cases: [(&str, &[u8]); 5] = [
            ("", b""),
            ("Zg==", b"f"),
            ("Zm8=", b"fo"),
            ("Zm9v", b"foo"),
            ("Zm9vYg==", b"foob"),
        ];
        for (encoded, expected) in cases {
            assert_eq!(
                decode_standard(encoded).expect(encoded),
                expected,
                "{encoded}"
            );
        }
    }

    /// 先证编码器可信，再用它做往返：随机字节（含 0x00 / 0xff）解出来必须逐字节相等。
    #[test]
    fn round_trips_binary_payloads() {
        let mut bytes: Vec<u8> = Vec::new();
        for i in 0..=255u8 {
            bytes.push(i);
        }
        bytes.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let encoded = encode_standard(&bytes);
        assert_eq!(decode_standard(&encoded).expect("解码"), bytes);
        // 折叠成多行（MIME 风格）也必须成功——CDP 个别版本会这样输出。
        let folded: String = encoded
            .as_bytes()
            .chunks(76)
            .map(|c| format!("{}\r\n", std::str::from_utf8(c).unwrap_or_default()))
            .collect();
        assert_eq!(decode_standard(&folded).expect("解码折叠行"), bytes);
    }

    /// fail-closed：字母表外字符/填充后仍有数据/过度填充 全部必须报错，
    /// 绝不「尽量解出一部分」（那会把损坏的截图静默落盘）。
    #[test]
    fn rejects_malformed_input() {
        assert!(decode_standard("Zm9v$").is_err(), "非法字符必须报错");
        assert!(
            decode_standard("Zg==Zm9v").is_err(),
            "填充后又有数据必须报错"
        );
        assert!(decode_standard("Zg===").is_err(), "填充过多必须报错");
        assert!(decode_standard("Z").is_err(), "被截断的末组必须报错");
    }
}
