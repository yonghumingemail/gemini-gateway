# === FILE: workflow_parser.py ===
"""独立工作流 JSONL 事件流解析器与 Usage & Speed 指标引擎。

从 agent_dispatch.py 抽离，负责：
- 统一解析 agy / codex / claude / qodercli / gemini JSONL 事件流；
- 维护增量流式解析器 _WorkflowLogParser 与按 task_id 缓存的 _WorkflowCheckpoint；
- 计算单步与会话级 Token 用量、缓存命中率、TPS、TTFT 及基于 _MODEL_PRICING_PER_1M 的费用估算。
"""
from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import deque
from datetime import datetime
from typing import Any

from redact import redact_secrets

_TERMINAL_TASK_STATES = frozenset({
    "succeeded",
    "failed",
    "cancelled",
    "timed_out",
    "orphaned",
    "verify_failed",
    "scope_violation",
})

# Usage & Speed Monitor 统计口径常量（对齐 Antigravity Usage & Speed Monitor）
MIN_SPEED_DURATION_SECONDS = 0.5
MIN_MEAN_OUTPUT_TOKENS = 50
_WORKFLOW_CACHE_MAX_ITEMS = 64
_WORKFLOW_READ_CHUNK_BYTES = 64 * 1024  # 工作流日志增量流式分块大小（64KB）
_WORKFLOW_MAX_LINE_CARRY_BYTES = 1024 * 1024  # 单行残余字节保护上限（1MB）
_WORKFLOW_STEP_OUTPUT_MAX_CHARS = 4000
_WORKFLOW_STEP_TEXT_MAX_CHARS = 8000
_WORKFLOW_PARAM_VALUE_MAX_CHARS = 1200
_WORKFLOW_MAX_DETAILED_STEPS = 2000  # 单任务工作流保留详细载荷的步骤上限

# 轻量常见模型静态单价表（USD / 1M tokens: (input_rate, cache_read_rate, output_rate)）
# 按前缀最长优先匹配；未命中模型返回 cost_known=False, cost_usd=None
_MODEL_PRICING_PER_1M: tuple[tuple[str, tuple[float, float, float]], ...] = (
    # Claude 系列
    ("claude-opus-5", (15.0, 1.5, 75.0)),
    ("claude-opus-4", (15.0, 1.5, 75.0)),
    ("claude-3-opus", (15.0, 1.5, 75.0)),
    ("claude-sonnet-5", (3.0, 0.3, 15.0)),
    ("claude-sonnet-4", (3.0, 0.3, 15.0)),
    ("claude-3-7-sonnet", (3.0, 0.3, 15.0)),
    ("claude-3-5-sonnet", (3.0, 0.3, 15.0)),
    ("claude-haiku-4", (0.8, 0.08, 4.0)),
    ("claude-3-5-haiku", (0.8, 0.08, 4.0)),
    # Gemini 系列
    ("gemini-3-pro", (2.0, 0.2, 12.0)),
    ("gemini-3-flash", (0.5, 0.05, 3.0)),
    ("gemini-2.5-pro", (1.25, 0.125, 10.0)),
    ("gemini-2.5-flash", (0.3, 0.03, 2.5)),
    ("gemini-2.0-flash", (0.1, 0.025, 0.4)),
    # OpenAI GPT / o 系列
    ("gpt-5.3-codex", (2.0, 0.2, 10.0)),
    ("gpt-5.2-codex", (2.0, 0.2, 10.0)),
    ("gpt-5-mini", (0.25, 0.025, 2.0)),
    ("gpt-5", (1.25, 0.125, 10.0)),
    ("gpt-4.1-mini", (0.4, 0.1, 1.6)),
    ("gpt-4.1", (2.0, 0.5, 8.0)),
    ("gpt-4o-mini", (0.15, 0.075, 0.6)),
    ("gpt-4o", (2.5, 1.25, 10.0)),
    ("o4-mini", (1.1, 0.275, 4.4)),
    ("o3-mini", (1.1, 0.55, 4.4)),
    ("o3", (2.0, 0.5, 8.0)),
    # DeepSeek 系列
    ("deepseek-reasoner", (0.55, 0.14, 2.19)),
    ("deepseek-r1", (0.55, 0.14, 2.19)),
    ("deepseek-v4", (0.28, 0.07, 1.1)),
    ("deepseek-v3", (0.27, 0.07, 1.1)),
    ("deepseek-chat", (0.27, 0.07, 1.1)),
    ("deepseek-flash", (0.14, 0.035, 0.55)),
)

_WORKFLOW_PARAM_SUMMARY_KEYS = (
    "CommandLine",
    "command",
    "cmd",
    "AbsolutePath",
    "TargetFile",
    "FilePath",
    "path",
    "rel_path",
    "file_path",
    "Query",
    "query",
    "pattern",
    "SearchPath",
    "DirectoryPath",
    "url",
)


def _lookup_model_pricing(model: str) -> tuple[float, float, float] | None:
    """按模型名归一化前缀匹配静态单价（USD / 1M tokens），未命中返回 None。"""
    m = str(model or "").strip().lower()
    m = m.rsplit("/", 1)[-1]
    return next((rates for prefix, rates in _MODEL_PRICING_PER_1M if m.startswith(prefix)), None)


def _parse_event_timestamp(raw: Any) -> float | None:
    """将 ISO8601 字符串或 Unix 秒/毫秒时间戳统一解析为 float 秒。"""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        if not math.isfinite(val) or val <= 0:
            return None
        # 毫秒级时间戳归一化为秒
        return val / 1000.0 if val > 1e12 else val
    s = str(raw).strip()
    if not s:
        return None
    try:
        num = float(s)
        if math.isfinite(num) and num > 0:
            return num / 1000.0 if num > 1e12 else num
    except ValueError:
        pass
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return None


def _to_nonneg_int(raw: Any) -> int:
    if raw is None or isinstance(raw, bool):
        return 0
    try:
        val = int(raw)
        return val if val > 0 else 0
    except (TypeError, ValueError):
        return 0


def _to_nonneg_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
        if math.isfinite(val) and val >= 0:
            return val
    except (TypeError, ValueError):
        pass
    return None


def _mapping(value, fallback=None):
    return value if isinstance(value, dict) else ({} if fallback is None else fallback)


def _first_value(values: dict, *names):
    """字段别名按顺序取首个非 None 值；0、空字符串和空对象均不能被后备值替换。"""
    return next((values[name] for name in names if values.get(name) is not None), None)


_TOKEN_FIELDS = ("input_tokens", "cache_read_tokens", "output_tokens", "thinking_tokens")
_USAGE_KEYS = {
    "input_tokens": ("input_tokens", "prompt_tokens", "promptTokenCount"),
    "cache_read_tokens": ("cache_read_tokens", "cache_read_input_tokens", "cached_input_tokens",
                          "cached_tokens", "cachedContentTokenCount"),
    "cache_creation_tokens": ("cache_creation_input_tokens", "cache_creation_tokens"),
    "output_tokens": ("output_tokens", "completion_tokens", "candidatesTokenCount"),
    "thinking_tokens": ("thinking_tokens", "reasoning_tokens", "thoughtsTokenCount"),
    "total_tokens": ("total_tokens", "totalTokenCount"),
}


def _extract_usage_fields(usage: Any) -> dict[str, Any]:
    """统一提取 agy / Claude / Codex / Gemini 各类 usage 字段。"""
    usage = _mapping(usage)
    raw = {key: _first_value(usage, *names) for key, names in _USAGE_KEYS.items()}
    if raw["cache_read_tokens"] is None:
        raw["cache_read_tokens"] = _mapping(usage.get("prompt_tokens_details")).get("cached_tokens")
    if raw["thinking_tokens"] is None:
        raw["thinking_tokens"] = _mapping(usage.get("completion_tokens_details")).get("reasoning_tokens")
    tokens = {k: _to_nonneg_int(v) for k, v in raw.items()}
    inp, cached, output, thinking = (tokens[k] for k in _TOKEN_FIELDS)
    created = tokens["cache_creation_tokens"]
    # Anthropic 的 input_tokens 不含缓存读取和写入量。
    excludes = usage.get("cache_read_input_tokens") is not None or created > 0 or cached > inp
    if not tokens["total_tokens"]:
        tokens["total_tokens"] = inp + output + thinking + (cached + created if excludes else 0)
    return {"has_usage": any(tokens.values()), **tokens, "input_excludes_cache": excludes}


def _total_input(input_tokens, cache_read_tokens, *, cache_creation_tokens=0, input_excludes_cache=False):
    """Normalize inclusive and exclusive input counts once for cost, cache, and session totals."""
    if input_excludes_cache or cache_read_tokens > input_tokens:
        return input_tokens + cache_read_tokens + cache_creation_tokens
    return input_tokens


def _compute_cache_hit_pct(
    input_tokens: int,
    cache_read_tokens: int,
    *,
    cache_creation_tokens: int = 0,
    input_excludes_cache: bool = False,
) -> float | None:
    denom = _total_input(input_tokens, cache_read_tokens, cache_creation_tokens=cache_creation_tokens,
                         input_excludes_cache=input_excludes_cache)
    if denom <= 0:
        return None
    pct = min(100.0, max(0.0, (cache_read_tokens / denom) * 100.0))
    return round(pct, 1)


def _compute_usage_cost_usd(
    model: str,
    input_tokens: int,
    cache_read_tokens: int,
    output_tokens: int,
    thinking_tokens: int,
    *,
    cache_creation_tokens: int = 0,
    input_excludes_cache: bool = False,
) -> float | None:
    rates = _lookup_model_pricing(model)
    if rates is None:
        return None
    in_rate, cache_rate, out_rate = rates
    non_cached_in = _total_input(input_tokens, cache_read_tokens, cache_creation_tokens=cache_creation_tokens,
                                 input_excludes_cache=input_excludes_cache) - cache_read_tokens
    billable_out = output_tokens + thinking_tokens
    cost = (
        (non_cached_in * in_rate)
        + (cache_read_tokens * cache_rate)
        + (billable_out * out_rate)
    ) / 1_000_000.0
    return round(cost, 6)


def _truncate_text(val: Any, max_chars: int) -> str:
    s = redact_secrets(str(val or ""))
    if len(s) > max_chars:
        return s[:max_chars] + f"\n... [已截断，原文共 {len(s)} 字符]"
    return s


def _sanitize_workflow_params(params: Any) -> Any:
    if params is None:
        return None
    if isinstance(params, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(params.items()):
            if idx >= 30:
                out["_truncated_keys"] = len(params) - 30
                break
            ks = str(k)[:80]
            if isinstance(v, str):
                out[ks] = _truncate_text(v, _WORKFLOW_PARAM_VALUE_MAX_CHARS)
            elif isinstance(v, (int, float, bool)) or v is None:
                out[ks] = v
            else:
                out[ks] = _truncate_text(
                    json.dumps(v, ensure_ascii=False, default=str),
                    _WORKFLOW_PARAM_VALUE_MAX_CHARS,
                )
        return out
    if isinstance(params, str):
        return _truncate_text(params, _WORKFLOW_PARAM_VALUE_MAX_CHARS)
    return _truncate_text(
        json.dumps(params, ensure_ascii=False, default=str),
        _WORKFLOW_PARAM_VALUE_MAX_CHARS,
    )


def _summarize_workflow_params(params: Any, max_len: int = 160) -> str:
    if isinstance(params, dict):
        for k in _WORKFLOW_PARAM_SUMMARY_KEYS:
            v = params.get(k)
            if isinstance(v, str) and v.strip():
                cleaned = re.sub(r"\s+", " ", redact_secrets(v.strip()))
                return cleaned[:max_len]
        try:
            raw = redact_secrets(json.dumps(params, ensure_ascii=False, default=str))
            return raw[:max_len]
        except Exception:
            return ""
    if isinstance(params, str) and params.strip():
        return re.sub(r"\s+", " ", redact_secrets(params.strip()))[:max_len]
    return ""


def _normalize_step_state(raw_state: Any, *, is_error: bool = False) -> str:
    if is_error:
        return "error"
    s = str(raw_state or "").strip().lower()
    if s in ("error", "failed", "fail", "timed_out", "timeout"):
        return "error"
    if s in ("done", "completed", "complete", "success", "succeeded", "finished"):
        return "done"
    return "running"


def _normalize_subagents_list(raw_subs: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_subs, list):
        return []
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_subs[:32]):
        if not isinstance(item, dict):
            continue
        raw_st = str(item.get("state") or item.get("status") or "ACTIVE").strip()
        norm_st = _normalize_step_state(raw_st)
        dur = _to_nonneg_float(item.get("duration_s"))
        if dur is None:
            dur_ms = _to_nonneg_float(item.get("duration_ms"))
            if dur_ms is not None:
                dur = round(dur_ms / 1000.0, 3)
        out.append({
            "id": str(item.get("id") or item.get("subagent_id") or f"sub_{idx + 1}")[:64],
            "name": str(item.get("name") or item.get("agent_name") or item.get("role") or f"Subagent {idx + 1}")[:80],
            "state": norm_st,
            "model": str(item.get("model") or "")[:80],
            "task": _truncate_text(
                item.get("task") or item.get("prompt") or item.get("description") or "",
                300,
            ),
            "output": _truncate_text(
                item.get("output") or item.get("summary") or item.get("result") or "",
                800,
            ),
            "duration_s": round(dur, 3) if dur is not None else None,
        })
    return out


def _make_empty_step(
    *,
    step_index: int,
    step_key: str,
    kind: str,
    title: str,
    state: str = "running",
    model: str = "",
    ts: float | None = None,
) -> dict[str, Any]:
    return {
        "step_index": step_index, "step_key": step_key, "kind": kind, "state": state,
        "title": title, "model": model, "tool_name": "", "params": None, "params_summary": "",
        "output": "", "subagents": [], "text": "", "duration_s": None, "ttft_s": None, "tps": None,
        **dict.fromkeys(_TOKEN_FIELDS, 0),
        "cache_hit_pct": None, "cost_usd": None, "anomaly_kind": None, "ts": ts,
        # 内部跟踪字段不在 _STEP_KEYS 中，不会作为步骤详情返回。
        "_first_ts": ts, "_first_token_ts": None, "_last_ts": ts, "_cache_creation_tokens": 0,
        "_input_excludes_cache": False, "_has_usage": False,
    }


_SESSION_STARTS = {
    "agy_init": ("会话初始化", "permission_mode", 120),
    "thread.started": ("Codex 会话初始化", "thread_id", 80),
    "system": ("会话初始化", "subtype", 120),
}
_TEXT_STEPS = {
    "thinking": ("thinking", "深度思考"), "agent_response": ("agent", "Agent 回复"),
    "reasoning": ("thinking", "Codex 推理思考"),
    "agent_message": ("agent", "Codex 回复"), "message": ("agent", "Codex 回复"),
}
_STEP_KEYS = (
    "step_index", "step_key", "kind", "state", "title", "model", "tool_name", "params",
    "params_summary", "output", "subagents", "text", "duration_s", "ttft_s", "tps", *_TOKEN_FIELDS,
    "cache_hit_pct", "cost_usd", "anomaly_kind", "ts",
)


def _exit_failed(code):
    return isinstance(code, int) and not isinstance(code, bool) and code != 0


def _step_time(obj):
    return _parse_event_timestamp(_first_value(obj, "timestamp", "ts"))


class _WorkflowLogParser:
    """增量流式工作流事件解析器（支持 byte_offset 分块续读，零全量重扫）。"""

    def __init__(
        self,
        *,
        default_model: str = "",
        max_detailed_steps: int = _WORKFLOW_MAX_DETAILED_STEPS,
    ) -> None:
        self.steps_order: list[str] = []
        self.steps_by_key: dict[str, dict[str, Any]] = {}
        self.tool_id_to_key: dict[str, str] = {}
        self.is_stream_json: bool = False
        self.detected_model: str = str(default_model or "").strip()
        self.explicit_session_cost: float | None = None
        self.explicit_session_duration: float | None = None
        self.first_event_ts: float | None = None
        self.last_event_ts: float | None = None
        self.codex_turn_start_ts: float | None = None
        self.last_gen_step_key: str | None = None
        self.next_auto_idx: int = 1
        self._byte_carry: bytes = b""
        self._max_detailed_steps: int = max(1, int(max_detailed_steps or _WORKFLOW_MAX_DETAILED_STEPS))
        self.steps_truncated: bool = False
        self._pruned_cursor: int = 0
        self._unpruned_running_keys: set[str] = set()

    def has_partial_bytes(self) -> bool:
        return bool(self._byte_carry)

    def feed_bytes(self, chunk: bytes) -> None:
        if not chunk:
            return
        buf = self._byte_carry + chunk
        parts = buf.split(b"\n")
        carry = parts.pop()
        for raw_b in parts:
            if raw_b:
                self.feed_line(raw_b.decode("utf-8", errors="replace"))
        if len(carry) > _WORKFLOW_MAX_LINE_CARRY_BYTES:
            self.feed_line(carry[:_WORKFLOW_MAX_LINE_CARRY_BYTES].decode("utf-8", errors="replace"))
            self._byte_carry = b""
        else:
            self._byte_carry = carry

    def flush_partial(self) -> None:
        if self._byte_carry:
            tail = self._byte_carry
            self._byte_carry = b""
            self.feed_line(tail.decode("utf-8", errors="replace"))

    def _upsert(
        self,
        step_key: str,
        *,
        step_index: int | None = None,
        kind: str,
        title_str: str,
        step_state: str = "running",
        model: str = "",
        ts: float | None = None,
    ) -> dict[str, Any]:
        if step_key not in self.steps_by_key:
            idx = step_index if step_index is not None else self.next_auto_idx
            if idx >= self.next_auto_idx:
                self.next_auto_idx = idx + 1
            st = _make_empty_step(
                step_index=idx,
                step_key=step_key,
                kind=kind,
                title=title_str,
                state=step_state,
                model=model or self.detected_model,
                ts=ts,
            )
            self.steps_order.append(step_key)
            self.steps_by_key[step_key] = st
            self._prune_old_step_payloads()
            return st
        st = self.steps_by_key[step_key]
        if title_str and (not st["title"] or kind == "tool" or kind == "subagent"):
            st["title"] = title_str
        st["state"] = step_state
        if model:
            st["model"] = model
        elif not st["model"] and self.detected_model:
            st["model"] = self.detected_model
        if ts is not None:
            if st["_first_ts"] is None:
                st["_first_ts"] = ts
                st["ts"] = ts
            st["_last_ts"] = ts
        if step_state != "running" and step_key in self._unpruned_running_keys:
            self._unpruned_running_keys.discard(step_key)
            self._prune_step_payload(st)
        return st

    @staticmethod
    def _prune_step_payload(st: dict[str, Any]) -> None:
        if st.get("_payload_pruned"):
            return
        st["output"] = ""
        st["text"] = ""
        st["params"] = None
        if st.get("subagents"):
            st["subagents"] = [
                {
                    "id": s.get("id", ""),
                    "name": s.get("name", ""),
                    "model": s.get("model", ""),
                    "state": s.get("state", "done"),
                    "task": "",
                    "duration_s": s.get("duration_s"),
                }
                for s in st["subagents"]
            ]
        st["_payload_pruned"] = True

    def _prune_old_step_payloads(self) -> None:
        """超过详细步骤上限时，折叠最旧已完成步骤的 output/text/params 载荷，游标单调推进保证均摊 O(N)。"""
        excess = len(self.steps_order) - self._max_detailed_steps
        if excess <= 0:
            return
        self.steps_truncated = True
        idx = self._pruned_cursor
        while idx < excess:
            k = self.steps_order[idx]
            idx += 1
            st = self.steps_by_key.get(k)
            if st is None:
                continue
            if st.get("state") == "running":
                self._unpruned_running_keys.add(k)
                continue
            self._prune_step_payload(st)
        self._pruned_cursor = idx

    @staticmethod
    def _apply_step_timing_and_usage(
        st: dict[str, Any],
        container: dict[str, Any],
        outer: dict[str, Any] | None = None,
    ) -> None:
        # 优先直属字段，再回退 timing；每层均优先秒，其次毫秒。
        for name in ("duration", "ttft"):
            for source in (container, _mapping(container.get("timing"))):
                seconds = _to_nonneg_float(source.get(name + "_s"))
                if seconds is None:
                    ms = _to_nonneg_float(source.get(name + "_ms"))
                    if ms is None:
                        continue
                    seconds = ms / 1000.0
                st[name + "_s"] = round(seconds, 3)
                break

        usage_obj = container.get("usage")
        if usage_obj is None and isinstance(outer, dict):
            usage_obj = outer.get("usage")
        u = _extract_usage_fields(usage_obj)
        if u["has_usage"]:
            st["_has_usage"] = True
            st.update({field: u[field] for field in _TOKEN_FIELDS})
            st["_cache_creation_tokens"] = u["cache_creation_tokens"]
            st["_input_excludes_cache"] = u["input_excludes_cache"]

        step_cost = _to_nonneg_float(container.get("cost_usd"))
        if step_cost is not None:
            st["cost_usd"] = round(step_cost, 6)

    def _model(self, name):
        model = str(name or "").strip()
        if model:
            self.detected_model = model
        return model

    def _tool(self, key, name, params, output, state, ts, **extra):
        st = self._upsert(key, kind="tool", title_str=f"工具调用 · {name}", step_state=state, ts=ts, **extra)
        st["tool_name"] = name
        if params is not None:
            st["params"] = _sanitize_workflow_params(params)
            st["params_summary"] = _summarize_workflow_params(params)
        if output is not None and str(output) != "":
            st["output"] = _truncate_text(output, _WORKFLOW_STEP_OUTPUT_MAX_CHARS)
        if state == "error":
            st["anomaly_kind"] = "tool_error"
        return st

    def _item(self, obj, event, ts, *, agy):
        item = obj["step_update" if agy else "item"]
        kind = str(item.get("step_type" if agy else "type") or "").strip().lower()
        extra = {}
        if agy:
            if kind in ("user_input", "system_message"):
                return
            # 未知 AGY 步骤不渲染，但仍可能声明后续步骤使用的模型。
            model = self._model(item.get("model"))
            if kind not in ("tool", "subagent", "thinking", "agent_response"):
                return
            idx = item.get("step_index")
            idx = int(idx) if isinstance(idx, int) and not isinstance(idx, bool) else None
            key = f"step_{idx}" if idx is not None else f"step_auto_{self.next_auto_idx}"
            extra = {"step_index": idx, "model": model}
            ts = _step_time(item) or ts
            info = _mapping(item.get("tool_info"))
            error = kind == "tool" and (info.get("is_error") is True or _exit_failed(info.get("exit_code")))
            state = _normalize_step_state(item.get("state"), is_error=error)
        else:
            item_id = str(item.get("id") or f"item_{self.next_auto_idx}")
            key = f"codex_{item_id}"
            status = item.get("status") or ("completed" if event == "item.completed" else "running")
            error = str(status).lower() in ("failed", "error") or _exit_failed(item.get("exit_code"))
            state = _normalize_step_state(status, is_error=error)

        if kind in (("thinking", "agent_response") if agy else ("reasoning", "agent_message", "message")):
            category, title = _TEXT_STEPS[kind]
            st = self._upsert(key, kind=category, title_str=title, step_state=state, ts=ts, **extra)
            delta = str(item.get("text_delta") or item.get("thinking_delta") or "") if agy else ""
            full = str(item.get("text") or item.get("thinking") or "") if agy else item.get("text")
            if delta or full:
                if st["_first_token_ts"] is None and ts is not None:
                    st["_first_token_ts"] = ts
                if not delta or len(st["text"]) < _WORKFLOW_STEP_TEXT_MAX_CHARS:
                    st["text"] = _truncate_text(st["text"] + delta if delta else full, _WORKFLOW_STEP_TEXT_MAX_CHARS)
            self.last_gen_step_key = key
        elif kind == "subagent":
            source = _mapping(item.get("subagent_info")) if agy else item
            subs = _normalize_subagents_list(source.get("subagents"))
            if agy and subs and state == "running" and all(s["state"] in ("done", "error") for s in subs):
                state = "error" if any(s["state"] == "error" for s in subs) else "done"
            title = f"子代理协作 ({len(subs)})" if subs else "子代理协作"
            st = self._upsert(key, kind="subagent", title_str=title, step_state=state, ts=ts, **extra)
            if subs or not agy:
                st["subagents"] = subs
            if agy and subs:
                active = sum(s["state"] == "running" for s in subs)
                st["params_summary"] = f"{active}/{len(subs)} 运行中" if active else f"共 {len(subs)} 个子代理"
        elif agy:
            name = str(item.get("tool_name") or info.get("name") or "tool").strip()
            st = self._tool(key, name, info.get("parameters"), info.get("output"), state, ts, **extra)
        else:
            name = str(item.get("tool") or item.get("name") or kind or "tool").strip()
            params = item.get("arguments")
            if params is None:
                params = next(({k: item[k]} for k in ("command", "changes") if item.get(k) is not None), None)
            output = _first_value(item, "aggregated_output", "output", "result")
            st = self._tool(key, name, params, output, state, ts)
        self._apply_step_timing_and_usage(st, item, obj)

    def _result(self, obj, ts, *, agy):
        if agy:
            result = _mapping(obj.get("result"), obj)
            status = str(result.get("status") or obj.get("status") or "").strip().upper()
            error = status == "ERROR"
            model = self._model(result.get("model"))
            text = result.get("error") or result.get("response") or result.get("message")
            summary = result.get("finished_reason")
        else:
            result = obj
            error = obj.get("is_error") is True or str(obj.get("subtype") or "").lower() == "error"
            model, text, summary = "", obj.get("result"), obj.get("subtype")
        title = ("执行异常 (ERROR)" if agy else "执行异常") if error else "执行完成"
        st = self._upsert("result", kind="result", title_str=title,
                          step_state="error" if error else "done", model=model, ts=ts)
        if text:
            st["text"] = _truncate_text(text, _WORKFLOW_STEP_TEXT_MAX_CHARS)
        st["params_summary"] = str(summary or "")[:120]
        self._apply_step_timing_and_usage(st, result, obj if agy else None)
        cost = _to_nonneg_float(result.get("total_cost_usd") or result.get("cost_usd"))
        if cost is not None:
            self.explicit_session_cost = round(cost, 6)
        if st["duration_s"] is not None:
            self.explicit_session_duration = st["duration_s"]

    def _assistant(self, obj, ts):
        msg = _mapping(obj.get("message"), obj)
        model = self._model(msg.get("model") or obj.get("model"))
        content = msg.get("content")
        if isinstance(content, str) and content.strip():
            content = [{"type": "text", "text": content}]
        if not isinstance(content, list):
            return
        steps = []
        for block in content:
            if not isinstance(block, dict):
                continue
            kind = str(block.get("type") or "").strip().lower()
            if kind == "tool_use":
                ident = str(block.get("id") or f"tool_{self.next_auto_idx}")
                key = f"tool_use_{ident}"
                name = str(block.get("name") or "tool").strip()
                st = self._tool(key, name, block.get("input"), None, "running", ts, model=model)
                self.tool_id_to_key[ident] = key
            elif kind in ("thinking", "text"):
                thinking = kind == "thinking"
                category, title = _TEXT_STEPS["thinking" if thinking else "agent_response"]
                key = f"asst_{'think' if thinking else 'text'}_{self.next_auto_idx}"
                st = self._upsert(key, kind=category, title_str=title, step_state="done", model=model, ts=ts)
                text = block.get("thinking") if thinking else None
                st["text"] = _truncate_text(text or block.get("text") or "", _WORKFLOW_STEP_TEXT_MAX_CHARS)
            else:
                continue
            steps.append(st)
        if steps:
            # 单条消息的 usage 只挂到最后一个生成步；纯工具消息挂末步。
            primary = next((s for s in reversed(steps) if s["kind"] in ("agent", "thinking")), steps[-1])
            self._apply_step_timing_and_usage(primary, msg, obj)
            self.last_gen_step_key = primary["step_key"]

    def _tool_results(self, obj, ts):
        content = _mapping(obj.get("message"), obj).get("content")
        if not isinstance(content, list):
            return
        for block in content:
            if not isinstance(block, dict) or str(block.get("type") or "").strip().lower() != "tool_result":
                continue
            key = self.tool_id_to_key.get(str(block.get("tool_use_id") or ""))
            if not key or key not in self.steps_by_key:
                continue
            st = self.steps_by_key[key]
            error = block.get("is_error") is True
            st["state"] = "error" if error else "done"
            if error:
                st["anomaly_kind"] = "tool_error"
            raw = block.get("content")
            if isinstance(raw, list):
                raw = "\n".join(str(x.get("text") or "") if isinstance(x, dict) else str(x) for x in raw)
            st["output"] = _truncate_text(raw or "", _WORKFLOW_STEP_OUTPUT_MAX_CHARS)
            if ts is not None:
                st["_last_ts"] = ts
            if key in self._unpruned_running_keys:
                self._unpruned_running_keys.discard(key)
                self._prune_step_payload(st)

    def _turn_result(self, obj, ts, failed):
        target = self.steps_by_key.get(self.last_gen_step_key) if self.last_gen_step_key else None
        attach = target is not None and not target["_has_usage"] and isinstance(obj.get("usage"), dict)
        if attach:
            self._apply_step_timing_and_usage(target, obj)
            start = self.codex_turn_start_ts
            if target["duration_s"] is None and start is not None and ts is not None and ts >= start:
                target["duration_s"] = round(ts - start, 3)
        st = self._upsert(
            f"turn_result_{self.next_auto_idx}", kind="result", title_str="Turn 失败" if failed else "Turn 完成",
            step_state="error" if failed else "done", ts=ts,
        )
        if obj.get("error"):
            st["text"] = _truncate_text(obj.get("error"), _WORKFLOW_STEP_TEXT_MAX_CHARS)
        if not attach:
            self._apply_step_timing_and_usage(st, obj)
        self.last_gen_step_key = self.codex_turn_start_ts = None

    def feed_line(self, raw_line: str) -> None:
        line = raw_line.strip()
        if not line or not line.startswith("{") or not line.endswith("}"):
            return
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError):
            return
        if not isinstance(obj, dict):
            return

        ts = _step_time(obj)
        if ts is not None:
            if self.first_event_ts is None:
                self.first_event_ts = ts
            self.last_event_ts = ts
        event = str(obj.get("event") or "").strip().lower()
        typ = str(obj.get("type") or "").strip().lower()
        # agy 的 event 优先于其他 CLI 的 type；未知事件只贡献首尾时间戳。
        if event == "init":
            start, source = "agy_init", _mapping(obj.get("init"))
        elif event == "step_update" and isinstance(obj.get("step_update"), dict):
            self.is_stream_json = True
            return self._item(obj, event, ts, agy=True)
        elif event == "result" or (not event and not typ and "status" in obj):
            self.is_stream_json = True
            return self._result(obj, ts, agy=True)
        elif typ in ("system", "thread.started"):
            start, source = typ, obj
        else:
            if typ == "turn.started":
                self.codex_turn_start_ts = ts
                self.last_gen_step_key = None
            elif typ in ("item.started", "item.updated", "item.completed") and isinstance(obj.get("item"), dict):
                self._item(obj, typ, ts, agy=False)
            elif typ in ("turn.completed", "turn.failed"):
                self._turn_result(obj, ts, typ == "turn.failed")
            elif typ == "assistant":
                self._assistant(obj, ts)
            elif typ == "user":
                self._tool_results(obj, ts)
            elif typ == "result":
                self._result(obj, ts, agy=False)
            else:
                return
            self.is_stream_json = True
            return

        self.is_stream_json = True
        title, field, limit = _SESSION_STARTS[start]
        self._model(source.get("model"))
        if self.detected_model:
            title += f" · {self.detected_model}"
        st = self._upsert("init", step_index=0, kind="init", title_str=title,
                          step_state="done", model=self.detected_model, ts=ts)
        fallback = source.get("session_id") if start == "system" else ""
        st["params_summary"] = str(source.get(field) or fallback or "")[:limit]

    @staticmethod
    def _activity(steps, state, duration, now):
        active, tool, elapsed = [], "", duration
        if state in _TERMINAL_TASK_STATES:
            phase = "done"
            label = {
                "succeeded": "任务执行完成", "failed": "任务执行失败", "timed_out": "任务执行超时",
                "cancelled": "任务已取消", "verify_failed": "自动验收未通过",
                "scope_violation": "触发写边界/红线拦截", "orphaned": "网关重启导致任务中止",
            }.get(state, f"任务结束 ({state})")
        else:
            running = [s for s in steps if s["state"] == "running"]
            active = [
                {key: sub[key] for key in ("id", "name", "model", "task")}
                for step in running if step["kind"] == "subagent"
                for sub in step["subagents"] if sub["state"] == "running"
            ]
            current = running[-1] if running else {}
            kind = current.get("kind")
            if current.get("_first_ts") is not None:
                elapsed = round(max(0.0, now - current["_first_ts"]), 1)
            if active or kind == "subagent":
                phase = "subagent"
                label = f"子代理并行执行中 ({len(active)} 个活跃)" if active else current["title"]
            elif kind == "tool":
                phase, tool = "tool", current["tool_name"]
                label = f"正在执行工具 · {tool}" if tool else "正在执行工具"
            elif kind in ("thinking", "agent"):
                phase = "thinking"
                label = "模型深度思考中" if kind == "thinking" else "正在生成回复"
            else:
                phase = "idle"
                label = "等待下一步输出" if steps else "正在启动代理进程"
        return {"phase": phase, "label": label, "tool_name": tool, "elapsed_s": elapsed, "active_subagents": active}

    def _duration(self, terminal, created, finished, now):
        if created is not None and created > 0:
            if not terminal:
                return round(max(0.0, now - created), 2)
            if finished is not None and finished >= created:
                return round(finished - created, 2)
        if self.explicit_session_duration is not None:
            return round(self.explicit_session_duration, 2)
        first, last = self.first_event_ts, self.last_event_ts
        return round(last - first, 2) if first is not None and last is not None and last >= first else 0.0

    def build_workflow(
        self,
        *,
        task_id: str,
        preset: str,
        state: str,
        project: str,
        channel: str,
        title: str,
        default_model: str = "",
        created_at: float | None = None,
        finished_at: float | None = None,
    ) -> dict[str, Any]:
        """基于当前累积的解析状态无副作用构造工作流响应快照。"""
        detected_model = self.detected_model or str(default_model or "").strip()
        ordered_steps = [dict(self.steps_by_key[k]) for k in self.steps_order if k in self.steps_by_key]
        is_terminal = state in _TERMINAL_TASK_STATES

        totals = dict.fromkeys(_TOKEN_FIELDS, 0)
        cache_denom = tools = tool_errors = subagents = 0
        tps_series, ttft_samples = deque(maxlen=24), []
        mean_tokens = mean_samples = 0
        mean_duration = 0.0
        latest_cache = latest_cost = None
        cost_sum = 0.0
        reason = "no_usage_data"
        # 仅会话级 result 可能重复计费；Codex 的 turn_result_* 始终是单轮增量。
        has_step_usage = any(s["_has_usage"] for s in ordered_steps if s["kind"] != "result")
        for st in ordered_steps:
            if is_terminal and st["state"] == "running":
                st["state"] = "error" if state in ("failed", "timed_out", "cancelled", "orphaned") else "done"
            for field, last in (("duration_s", "_last_ts"), ("ttft_s", "_first_token_ts")):
                first = st["_first_ts"]
                if st[field] is None and first is not None and st[last] is not None and st[last] > first:
                    st[field] = round(st[last] - first, 3)
            if st["kind"] == "tool":
                tools += 1
                tool_errors += st["state"] == "error"
            elif st["kind"] == "subagent":
                subagents += max(1, len(st["subagents"]))
            if not st["model"] and detected_model:
                st["model"] = detected_model
            duplicate = has_step_usage and st["kind"] == "result" and not str(st.get("step_key") or "").startswith("turn_result_")
            if st["_has_usage"]:
                inp, cached, output, thinking = (st[k] for k in _TOKEN_FIELDS)
                options = {"cache_creation_tokens": st["_cache_creation_tokens"],
                           "input_excludes_cache": st["_input_excludes_cache"]}
                st["cache_hit_pct"] = _compute_cache_hit_pct(inp, cached, **options)
                if st["cost_usd"] is None:
                    st["cost_usd"] = _compute_usage_cost_usd(st["model"], inp, cached, output, thinking, **options)
                if not duplicate:
                    for field in _TOKEN_FIELDS:
                        totals[field] += st[field]
                    cache_denom += _total_input(inp, cached, **options)
                    if st["cache_hit_pct"] is not None:
                        latest_cache = st["cache_hit_pct"]
                    if st["cost_usd"] is not None:
                        latest_cost = st["cost_usd"]
                        cost_sum += latest_cost

            ttft, duration = st["ttft_s"], st["duration_s"]
            if ttft is not None:
                ttft_samples.append(ttft)
            generated = st["output_tokens"] + st["thinking_tokens"]
            if generated <= 0 or duplicate:
                continue
            if duration is None:
                if reason == "no_usage_data":
                    reason = "no_timing_data"
                continue
            if ttft is not None and duration > ttft:
                duration -= ttft
            if duration < MIN_SPEED_DURATION_SECONDS:
                reason = "duration_too_short"
                continue
            st["tps"] = round(generated / duration, 1)
            tps_series.append(st["tps"])
            if generated >= MIN_MEAN_OUTPUT_TOKENS:
                mean_tokens += generated
                mean_duration += duration
                mean_samples += 1

        cache_pct = None
        if cache_denom > 0:
            cache_pct = round(min(100.0, max(0.0, totals["cache_read_tokens"] / cache_denom * 100.0)), 1)
        cost = self.explicit_session_cost
        if cost is None and latest_cost is not None:
            cost = round(cost_sum, 6)
        now = time.time()
        duration_s = self._duration(is_terminal, created_at, finished_at, now)
        metrics = {
            "tps": tps_series[-1] if tps_series else None, "tps_reason": "ok" if tps_series else reason,
            "avg_tps": round(mean_tokens / mean_duration, 1) if mean_samples and mean_duration > 0 else None,
            "avg_tps_samples": mean_samples, "ttft_s": round(ttft_samples[-1], 2) if ttft_samples else None,
            "avg_ttft_s": round(sum(ttft_samples) / len(ttft_samples), 2) if ttft_samples else None,
            "cache_hit_pct": latest_cache, "session_cache_hit_pct": cache_pct, **totals,
            "total_tokens": cache_denom + totals["output_tokens"] + totals["thinking_tokens"],
            "step_cost_usd": latest_cost, "session_cost_usd": cost, "cost_known": cost is not None,
            "duration_s": duration_s, "step_count": len(ordered_steps), "tool_count": tools,
            "tool_error_count": tool_errors, "subagent_count": subagents, "tps_series": list(tps_series),
        }
        # 全量步骤参与统计，仅投影最近的详细步骤，对外字段显式列出。
        visible = ordered_steps[-self._max_detailed_steps:]
        return {
            "ok": True, "task_id": task_id, "preset": preset, "model": detected_model, "state": state,
            "project": project, "channel": channel, "title": title, "is_stream_json": self.is_stream_json,
            "steps_truncated": bool(self.steps_truncated or len(visible) < len(ordered_steps)),
            "live_activity": self._activity(ordered_steps, state, duration_s, now), "metrics": metrics,
            "steps": [{key: step[key] for key in _STEP_KEYS} for step in visible],
        }


class _WorkflowCheckpoint:
    """按 task_id 维护的工作流增量解析检查点（记录 path/inode/mtime_ns/byte_offset 与累积解析状态）。"""

    __slots__ = (
        "path",
        "inode",
        "mtime_ns",
        "byte_offset",
        "state",
        "parser",
        "snapshot",
        "flushed_partial",
        "lock",
    )

    def __init__(
        self,
        *,
        path: str,
        inode: int,
        mtime_ns: int,
        byte_offset: int,
        state: str,
        parser: _WorkflowLogParser,
        snapshot: dict[str, Any],
        flushed_partial: bool = False,
    ) -> None:
        self.path = path
        self.inode = inode
        self.mtime_ns = mtime_ns
        self.byte_offset = byte_offset
        self.state = state
        self.parser = parser
        self.snapshot = snapshot
        self.flushed_partial = flushed_partial
        self.lock = threading.Lock()


def _parse_task_workflow_log(
    raw_lines: list[str],
    *,
    task_id: str,
    preset: str,
    state: str,
    project: str,
    channel: str,
    title: str,
    default_model: str = "",
    created_at: float | None = None,
    finished_at: float | None = None,
) -> dict[str, Any]:
    """统一解析 agy / codex / claude / qodercli / gemini JSONL 事件流并计算 Usage & Speed 指标。"""
    parser = _WorkflowLogParser(default_model=default_model)
    for raw_line in raw_lines:
        parser.feed_line(raw_line)
    return parser.build_workflow(
        task_id=task_id,
        preset=preset,
        state=state,
        project=project,
        channel=channel,
        title=title,
        default_model=default_model,
        created_at=created_at,
        finished_at=finished_at,
    )
