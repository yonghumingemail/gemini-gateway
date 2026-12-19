use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use flate2::read::ZlibDecoder;

use crate::git_native::{resolve_local_git_dirs, resolve_ref_hash};
use crate::redact_native::redact_secrets_cow;

const MAX_FILE_SIZE: usize = 2 * 1024 * 1024;
const MAX_DELTA_SIZE: usize = 2 * 1024 * 1024;
const MAX_DELTA_DEPTH: u8 = 16;

const OBJ_COMMIT: u8 = 1;
const OBJ_BLOB: u8 = 3;
const OBJ_OFS_DELTA: u8 = 6;
const OBJ_REF_DELTA: u8 = 7;

enum LooseResult {
    Found(u8, Vec<u8>),
    NotFound,
    Unsupported,
}

struct PackIndex {
    idx_data: Vec<u8>,
    pack_path: PathBuf,
    fanout: [u32; 256],
    num_objects: usize,
}

impl PackIndex {
    fn load(idx_path: &Path) -> Option<Self> {
        let pack_path = idx_path.with_extension("pack");
        let mut pack_hdr = [0u8; 12];
        File::open(&pack_path)
            .ok()?
            .read_exact(&mut pack_hdr)
            .ok()?;
        if &pack_hdr[0..4] != b"PACK" || read_be_u32(&pack_hdr, 4)? != 2 {
            return None;
        }

        let idx_data = fs::read(idx_path).ok()?;
        if idx_data.len() < 8 + 256 * 4 + 40 {
            return None;
        }
        if &idx_data[0..4] != b"\xfftOc" || read_be_u32(&idx_data, 4)? != 2 {
            return None;
        }

        let mut fanout = [0u32; 256];
        let mut prev = 0u32;
        for (i, slot) in fanout.iter_mut().enumerate() {
            let v = read_be_u32(&idx_data, 8 + i * 4)?;
            if v < prev {
                return None;
            }
            *slot = v;
            prev = v;
        }

        let num_objects = fanout[255] as usize;
        let min_len = 1032usize
            .checked_add(num_objects.checked_mul(28)?)?
            .checked_add(40)?;
        if idx_data.len() < min_len {
            return None;
        }

        Some(Self {
            idx_data,
            pack_path,
            fanout,
            num_objects,
        })
    }

    fn find_offset(&self, oid: &[u8; 20]) -> Option<u64> {
        let first = oid[0] as usize;
        let mut lo = if first == 0 {
            0
        } else {
            self.fanout[first - 1] as usize
        };
        let mut hi = self.fanout[first] as usize;
        let sha_base = 1032usize;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = sha_base + mid * 20;
            let entry = &self.idx_data[off..off + 20];
            match entry.cmp(oid.as_slice()) {
                std::cmp::Ordering::Equal => {
                    let off4_base = 1032 + self.num_objects * 24;
                    let raw_off = read_be_u32(&self.idx_data, off4_base + mid * 4)?;
                    if (raw_off & 0x8000_0000) == 0 {
                        return Some(raw_off as u64);
                    }
                    let large_idx = (raw_off & 0x7FFF_FFFF) as usize;
                    let off8_base = 1032 + self.num_objects * 28;
                    let large_pos = off8_base.checked_add(large_idx.checked_mul(8)?)?;
                    return read_be_u64(&self.idx_data, large_pos);
                }
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }
}

struct ObjectReader {
    common_dir: PathBuf,
    packs: OnceLock<Option<Vec<PackIndex>>>,
}

impl ObjectReader {
    fn new(common_dir: PathBuf) -> Self {
        Self {
            common_dir,
            packs: OnceLock::new(),
        }
    }

    fn load_packs(&self) -> Option<&[PackIndex]> {
        self.packs
            .get_or_init(|| {
                let pack_dir = self.common_dir.join("objects").join("pack");
                let entries = match fs::read_dir(&pack_dir) {
                    Ok(e) => e,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
                    Err(_) => return None,
                };

                let mut indices = Vec::new();
                for entry_res in entries {
                    let entry = entry_res.ok()?;
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("idx") {
                        indices.push(PackIndex::load(&path)?);
                    }
                }
                Some(indices)
            })
            .as_deref()
    }

    fn read_commit(&self, oid: &[u8; 20]) -> Option<Vec<u8>> {
        let (obj_type, data) = self.read_object_typed(oid, 0)?;
        if obj_type != OBJ_COMMIT || data.len() > MAX_FILE_SIZE {
            return None;
        }
        Some(data)
    }

    fn read_object_typed(&self, oid: &[u8; 20], depth: u8) -> Option<(u8, Vec<u8>)> {
        match self.read_loose_object(oid) {
            LooseResult::Found(obj_type, data) => return Some((obj_type, data)),
            LooseResult::Unsupported => return None,
            LooseResult::NotFound => {}
        }

        let packs = self.load_packs()?;
        for pack in packs {
            if let Some(offset) = pack.find_offset(oid) {
                return self.read_pack_object(pack, offset, depth);
            }
        }
        None
    }

    fn read_loose_object(&self, oid: &[u8; 20]) -> LooseResult {
        let hex = oid_to_hex(oid);
        let obj_path = self
            .common_dir
            .join("objects")
            .join(&hex[..2])
            .join(&hex[2..]);

        let file = match File::open(&obj_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LooseResult::NotFound,
            Err(_) => return LooseResult::Unsupported,
        };

        let mut decoder = ZlibDecoder::new(BufReader::new(file)).take((MAX_FILE_SIZE + 64) as u64);
        let mut buf = Vec::new();
        if decoder.read_to_end(&mut buf).is_err() {
            return LooseResult::Unsupported;
        }

        let Some(nul_pos) = buf.iter().position(|&b| b == 0) else {
            return LooseResult::Unsupported;
        };
        let header = &buf[..nul_pos];
        let (obj_type, len_slice) = if let Some(rest) = header.strip_prefix(b"blob ") {
            (OBJ_BLOB, rest)
        } else if let Some(rest) = header.strip_prefix(b"commit ") {
            (OBJ_COMMIT, rest)
        } else {
            return LooseResult::Unsupported;
        };

        let Ok(len_str) = std::str::from_utf8(len_slice) else {
            return LooseResult::Unsupported;
        };
        let Ok(expected_len) = len_str.parse::<usize>() else {
            return LooseResult::Unsupported;
        };
        let payload = &buf[nul_pos + 1..];
        if expected_len > MAX_FILE_SIZE || payload.len() != expected_len {
            return LooseResult::Unsupported;
        }

        LooseResult::Found(obj_type, payload.to_vec())
    }

    fn read_pack_object(
        &self,
        pack: &PackIndex,
        pack_offset: u64,
        depth: u8,
    ) -> Option<(u8, Vec<u8>)> {
        let file = File::open(&pack.pack_path).ok()?;
        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(pack_offset)).ok()?;

        let first = read_u8(&mut reader)?;
        let obj_type = (first >> 4) & 0x07;
        let mut size: usize = (first & 0x0F) as usize;
        let mut shift: u32 = 4;
        let mut byte = first;
        while (byte & 0x80) != 0 {
            if shift >= 60 {
                return None;
            }
            byte = read_u8(&mut reader)?;
            size |= ((byte & 0x7F) as usize) << shift;
            shift += 7;
        }

        match obj_type {
            OBJ_COMMIT | OBJ_BLOB => {
                if size > MAX_FILE_SIZE {
                    return None;
                }
                let data = zlib_decompress_exact(&mut reader, size)?;
                Some((obj_type, data))
            }
            OBJ_OFS_DELTA => {
                if depth >= MAX_DELTA_DEPTH || size > MAX_DELTA_SIZE {
                    return None;
                }
                let mut c = read_u8(&mut reader)?;
                let mut neg_offset: u64 = (c & 0x7F) as u64;
                while (c & 0x80) != 0 {
                    c = read_u8(&mut reader)?;
                    neg_offset = neg_offset.checked_add(1)?;
                    neg_offset = neg_offset.checked_shl(7)?;
                    neg_offset |= (c & 0x7F) as u64;
                }
                let base_offset = pack_offset.checked_sub(neg_offset)?;
                let delta = zlib_decompress_exact(&mut reader, size)?;
                drop(reader);

                let (base_type, base_data) =
                    self.read_pack_object(pack, base_offset, depth + 1)?;
                let out = apply_git_delta(&base_data, &delta)?;
                Some((base_type, out))
            }
            OBJ_REF_DELTA => {
                if depth >= MAX_DELTA_DEPTH || size > MAX_DELTA_SIZE {
                    return None;
                }
                let mut base_oid = [0u8; 20];
                reader.read_exact(&mut base_oid).ok()?;
                let delta = zlib_decompress_exact(&mut reader, size)?;
                drop(reader);

                let (base_type, base_data) = self.read_object_typed(&base_oid, depth + 1)?;
                let out = apply_git_delta(&base_data, &delta)?;
                Some((base_type, out))
            }
            _ => None,
        }
    }
}

fn apply_git_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let src_size = read_delta_varint(delta, &mut pos)?;
    if src_size != base.len() {
        return None;
    }

    let dst_size = read_delta_varint(delta, &mut pos)?;
    if dst_size > MAX_FILE_SIZE {
        return None;
    }

    let mut out = Vec::with_capacity(dst_size);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;

        if (cmd & 0x80) != 0 {
            let mut cp_off: usize = 0;
            let mut cp_size: usize = 0;

            if (cmd & 0x01) != 0 {
                cp_off |= *delta.get(pos)? as usize;
                pos += 1;
            }
            if (cmd & 0x02) != 0 {
                cp_off |= (*delta.get(pos)? as usize) << 8;
                pos += 1;
            }
            if (cmd & 0x04) != 0 {
                cp_off |= (*delta.get(pos)? as usize) << 16;
                pos += 1;
            }
            if (cmd & 0x08) != 0 {
                cp_off |= (*delta.get(pos)? as usize) << 24;
                pos += 1;
            }
            if (cmd & 0x10) != 0 {
                cp_size |= *delta.get(pos)? as usize;
                pos += 1;
            }
            if (cmd & 0x20) != 0 {
                cp_size |= (*delta.get(pos)? as usize) << 8;
                pos += 1;
            }
            if (cmd & 0x40) != 0 {
                cp_size |= (*delta.get(pos)? as usize) << 16;
                pos += 1;
            }
            if cp_size == 0 {
                cp_size = 0x10000;
            }

            let end = cp_off.checked_add(cp_size)?;
            if end > base.len() || out.len().checked_add(cp_size)? > dst_size {
                return None;
            }
            out.extend_from_slice(&base[cp_off..end]);
        } else if cmd != 0 {
            let ins_len = cmd as usize;
            let end = pos.checked_add(ins_len)?;
            if end > delta.len() || out.len().checked_add(ins_len)? > dst_size {
                return None;
            }
            out.extend_from_slice(&delta[pos..end]);
            pos = end;
        } else {
            return None;
        }
    }

    if out.len() != dst_size {
        return None;
    }
    Some(out)
}

fn read_delta_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let mut result: usize = 0;
    let mut shift: u32 = 0;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        if shift >= 63 {
            return None;
        }
        result |= ((b & 0x7F) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
}

fn zlib_decompress_exact<R: Read>(reader: R, expected_size: usize) -> Option<Vec<u8>> {
    let mut decoder = ZlibDecoder::new(reader).take((expected_size as u64).saturating_add(1));
    let mut out = Vec::with_capacity(expected_size.min(64 * 1024));
    decoder.read_to_end(&mut out).ok()?;
    if out.len() != expected_size {
        return None;
    }
    Some(out)
}

fn oid_to_hex(oid: &[u8; 20]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(40);
    for &b in oid {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn read_u8<R: Read>(reader: &mut R) -> Option<u8> {
    let mut b = [0u8; 1];
    reader.read_exact(&mut b).ok()?;
    Some(b[0])
}

fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let slice = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let slice = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[derive(Debug, Clone)]
pub struct NativeCommit {
    pub hash: String,
    pub summary: String,
    pub author: String,
    pub time: String,
}

type CommitCache = RwLock<HashMap<(PathBuf, String), Vec<NativeCommit>>>;
static COMMIT_LOG_CACHE: OnceLock<CommitCache> = OnceLock::new();

fn commit_log_cache() -> &'static CommitCache {
    COMMIT_LOG_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn hex_to_oid(hex: &str) -> Option<[u8; 20]> {
    let bytes = hex.as_bytes();
    if bytes.len() < 40 {
        return None;
    }
    let mut out = [0u8; 20];
    for i in 0..20 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
            _ => return None,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
            _ => return None,
        };
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn format_git_iso8601(unix_secs: i64, tz_raw: &str) -> String {
    let tz_clean = tz_raw.trim();
    let (tz_sign, tz_h, tz_m, tz_label) = if tz_clean.is_ascii() && tz_clean.len() == 5
        && (tz_clean.starts_with('+') || tz_clean.starts_with('-'))
    {
        let sign: i64 = if tz_clean.starts_with('-') { -1 } else { 1 };
        let hh: i64 = tz_clean[1..3].parse().unwrap_or(0);
        let mm: i64 = tz_clean[3..5].parse().unwrap_or(0);
        let label = format!("{}{:02}:{:02}", &tz_clean[0..1], hh, mm);
        (sign, hh, mm, label)
    } else {
        (1, 0, 0, "Z".to_string())
    };
    let local_secs = unix_secs.saturating_add(tz_sign * (tz_h * 3600 + tz_m * 60));
    let days = local_secs.div_euclid(86400);
    let rem = local_secs.rem_euclid(86400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}{tz_label}")
}

fn parse_commit_object(sha_hex: &str, raw: &[u8]) -> (NativeCommit, Option<String>) {
    let text = String::from_utf8_lossy(raw);
    let (header_part, body_part) = match text.find("\n\n") {
        Some(pos) => (&text[..pos], &text[pos + 2..]),
        None => (text.as_ref(), ""),
    };

    let mut first_parent: Option<String> = None;
    let mut author = String::new();
    let mut time_iso = String::new();

    for line in header_part.lines() {
        if first_parent.is_none() {
            if let Some(p) = line.strip_prefix("parent ") {
                let p_trim = p.trim();
                if p_trim.is_ascii() && p_trim.len() >= 40 {
                    first_parent = Some(p_trim[..40].to_string());
                }
            }
        }
        if author.is_empty() {
            if let Some(a_line) = line.strip_prefix("author ") {
                if let Some(lt_pos) = a_line.find('<') {
                    author = redact_secrets_cow(a_line[..lt_pos].trim()).into_owned();
                }
                if let Some(gt_pos) = a_line.rfind('>') {
                    let tail = a_line[gt_pos + 1..].trim();
                    let mut parts = tail.split_whitespace();
                    if let Some(ts_str) = parts.next() {
                        if let Ok(ts) = ts_str.parse::<i64>() {
                            let tz = parts.next().unwrap_or("+0000");
                            time_iso = format_git_iso8601(ts, tz);
                        }
                    }
                }
            }
        }
    }

    let raw_summary = body_part
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let summary = redact_secrets_cow(raw_summary).into_owned();

    (
        NativeCommit {
            hash: sha_hex.to_string(),
            summary,
            author,
            time: time_iso,
        },
        first_parent,
    )
}

/// 进程内零子进程读取最近 N 条 Git 提交日志（loose + packfile v2 均支持，按 HEAD SHA 不可变缓存）
pub fn git_recent_log_fast_impl(root: &Path, limit: usize) -> Option<Vec<NativeCommit>> {
    let cap = limit.clamp(1, 100);
    let (git_dir, common_dir) = resolve_local_git_dirs(root)?;
    let head_raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head_trim = head_raw.trim();
    let head_sha = if let Some(sym) = head_trim.strip_prefix("ref:") {
        resolve_ref_hash(&git_dir, &common_dir, sym.trim())?
    } else if head_trim.len() >= 40 && head_trim.bytes().take(40).all(|b| b.is_ascii_hexdigit()) {
        head_trim[..40].to_string()
    } else {
        return None;
    };

    let cache_key = (common_dir.clone(), head_sha.clone());
    if let Ok(guard) = commit_log_cache().read() {
        if let Some(cached) = guard.get(&cache_key) {
            if cached.len() >= cap {
                return Some(cached[..cap].to_vec());
            }
        }
    }

    let reader = ObjectReader::new(common_dir);
    let mut commits: Vec<NativeCommit> = Vec::with_capacity(cap.min(32));
    let mut cur_sha = Some(head_sha);

    while commits.len() < cap {
        let Some(sha) = cur_sha.take() else {
            break;
        };
        let oid = hex_to_oid(&sha)?;
        let Some(raw) = reader.read_commit(&oid) else {
            if commits.is_empty() {
                return None;
            }
            // shallow clone boundary: return what we collected
            break;
        };
        let (commit, parent) = parse_commit_object(&sha, &raw);
        commits.push(commit);
        cur_sha = parent;
    }

    if !commits.is_empty() {
        if let Ok(mut guard) = commit_log_cache().write() {
            if guard.len() >= 64 {
                guard.clear();
            }
            let should_insert = guard
                .get(&cache_key)
                .map(|old| old.len() < commits.len())
                .unwrap_or(true);
            if should_insert {
                guard.insert(cache_key, commits.clone());
            }
        }
    }

    Some(commits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_parent_and_timezone_never_split_utf8() {
        let raw = format!("parent {}汉\nauthor user <test> 0 +1汉\n\nmsg", "a".repeat(39));
        let (commit, parent) = parse_commit_object("head", raw.as_bytes());
        assert!(parent.is_none());
        assert_eq!(commit.time, "1970-01-01T00:00:00Z");
    }
}
