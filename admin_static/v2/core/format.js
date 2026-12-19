// 常用格式化与剪贴板工具

export function fmtBytes(bytes) {
  const num = Number(bytes);
  if (!Number.isFinite(num) || num < 0) return "0 B";
  if (num < 1024) return `${Math.round(num)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = num / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function fmtDuration(seconds) {
  const s = Number(seconds);
  if (!Number.isFinite(s) || s < 0) return "0s";
  if (s < 60) return `${Math.round(s)}s`;
  const m = Math.floor(s / 60);
  const remS = Math.round(s % 60);
  if (m < 60) return remS > 0 ? `${m}m ${remS}s` : `${m}m`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return remM > 0 ? `${h}h ${remM}m` : `${h}h`;
}

export function fmtRelativeTime(input, nowMs = Date.now()) {
  if (input === null || input === undefined || input === "") return "-";
  const targetMs = typeof input === "number" ? (input < 1e12 ? input * 1000 : input) : Date.parse(String(input));
  if (!Number.isFinite(targetMs)) return "-";
  const diffSec = Math.round((nowMs - targetMs) / 1000);
  if (Math.abs(diffSec) < 5) return "刚刚";
  if (diffSec > 0) {
    if (diffSec < 60) return `${diffSec} 秒前`;
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
    return `${Math.floor(diffSec / 86400)} 天前`;
  }
  const ahead = Math.abs(diffSec);
  if (ahead < 60) return `${ahead} 秒后`;
  if (ahead < 3600) return `${Math.floor(ahead / 60)} 分钟后`;
  return `${Math.floor(ahead / 3600)} 小时后`;
}

export async function copyText(text) {
  const str = String(text === undefined || text === null ? "" : text);
  const clip = typeof navigator !== "undefined" ? navigator.clipboard : null;
  if (!clip || typeof clip.writeText !== "function") {
    return { ok: false, error: "当前环境不支持剪贴板 API" };
  }
  try {
    await clip.writeText(str);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : "剪贴板写入被拒绝" };
  }
}
