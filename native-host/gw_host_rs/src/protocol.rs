//! Chrome Native Messaging 协议帧编解码：4 字节小端无符号长度前缀 + UTF-8 JSON。

use serde_json::Value;
use std::io::{self, Read, Write};

/// 单条消息最大 1MB，防止恶意或损坏长度前缀引发 OOM。
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum FrameRead {
    /// 成功读取并解析一条 JSON 消息。
    Message(Value),
    /// 对端正常关闭管道（EOF 或头部截断），宿主进程应干净退出。
    Eof,
    /// 协议长度超限（流已无法继续对齐），应返回错误响应后退出。
    FatalError(String),
    /// Payload 解码/JSON 解析失败（长度已消费完，流仍对齐），应返回错误响应并继续循环。
    RecoverableError(String),
}

/// 从二进制输入流读取一帧 Native Messaging 消息。
pub fn read_frame<R: Read>(reader: &mut R) -> FrameRead {
    let mut len_buf = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        match reader.read(&mut len_buf[filled..]) {
            Ok(0) => return FrameRead::Eof,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return FrameRead::Eof,
        }
    }

    let msg_len = u32::from_le_bytes(len_buf) as usize;
    if msg_len == 0 {
        return FrameRead::RecoverableError("空消息体（len=0）".to_string());
    }
    if msg_len > MAX_MESSAGE_BYTES {
        return FrameRead::FatalError(format!(
            "消息体长度超限: {} 字节（上限 {} 字节）",
            msg_len, MAX_MESSAGE_BYTES
        ));
    }

    let mut payload = vec![0u8; msg_len];
    let mut read_total = 0;
    while read_total < msg_len {
        match reader.read(&mut payload[read_total..]) {
            Ok(0) => return FrameRead::Eof,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return FrameRead::Eof,
        }
    }

    let text = match String::from_utf8(payload) {
        Ok(s) => s,
        Err(e) => return FrameRead::RecoverableError(format!("非合法 UTF-8: {}", e)),
    };

    match serde_json::from_str::<Value>(&text) {
        Ok(val) => FrameRead::Message(val),
        Err(e) => FrameRead::RecoverableError(format!("非合法 JSON: {}", e)),
    }
}

/// 向二进制输出流写入一帧 Native Messaging 消息并立即 flush。
pub fn write_frame<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("响应体积超过 1MB 上限: {}", bytes.len()),
        ));
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn test_roundtrip_single_and_multi_frames() {
        let mut buf = Vec::new();
        let m1 = json!({"action": "status", "req_id": 1});
        let m2 = json!({"action": "token", "channel": "b", "req_id": "abc-2"});
        write_frame(&mut buf, &m1).unwrap();
        write_frame(&mut buf, &m2).unwrap();

        let mut cursor = Cursor::new(buf);
        match read_frame(&mut cursor) {
            FrameRead::Message(v) => assert_eq!(v, m1),
            other => panic!("expected Message, got {:?}", other),
        }
        match read_frame(&mut cursor) {
            FrameRead::Message(v) => assert_eq!(v, m2),
            other => panic!("expected Message, got {:?}", other),
        }
        assert!(matches!(read_frame(&mut cursor), FrameRead::Eof));
    }

    #[test]
    fn test_oversized_frame_rejected() {
        let oversized = (MAX_MESSAGE_BYTES as u32) + 1;
        let mut cursor = Cursor::new(oversized.to_le_bytes().to_vec());
        assert!(matches!(read_frame(&mut cursor), FrameRead::FatalError(_)));
    }

    #[test]
    fn test_invalid_json_is_recoverable() {
        let bad = b"{not-json";
        let mut raw = Vec::new();
        raw.extend_from_slice(&(bad.len() as u32).to_le_bytes());
        raw.extend_from_slice(bad);
        let good = json!({"action": "status"});
        write_frame(&mut raw, &good).unwrap();

        let mut cursor = Cursor::new(raw);
        assert!(matches!(
            read_frame(&mut cursor),
            FrameRead::RecoverableError(_)
        ));
        match read_frame(&mut cursor) {
            FrameRead::Message(v) => assert_eq!(v, good),
            other => panic!("expected Message after recovery, got {:?}", other),
        }
    }
}
