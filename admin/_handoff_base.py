"""File publication, durable receipts and original-key status polling for Dot."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from pathlib import Path
import re
import threading

import fs_tools
import win_platform
from admin.projects_store import load_projects, lookup_project_entry, project_write_target_enabled
from admin.web_fs_access import execution_blocked
from path_guard import resolve_safe_path

logger = logging.getLogger("gateway.admin")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _result_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate result field")
    return obj


class HandoffBase:
    async def prepare(self) -> bool:
        # 仅在真正产生不可逆磁盘副作用（task.json 与收据落盘成功）后才置位 prepared，
        # 避免 prepare 失败返回 False 时内存 receipts 残留僵尸收据。
        ok = await asyncio.to_thread(self.owner._prepare, self.entry, self)
        if ok:
            self.prepared = True
        return ok

    async def release_parent_claim(self) -> None:
        # Release the parent reservation only if the task was never published.
        key = self.claimed_parent
        if not key:
            return
        self.claimed_parent = ""
        await asyncio.to_thread(self.owner._release_parent_claim, key, self.entry["attempt_id"])


class AccessBase:
    def __init__(self, ctx, peer):
        self.ctx = ctx
        self.peer = peer
        self.generation = 0
        self.receipts: dict[str, dict] = {}
        # The event worker and status readers can access receipts on different threads.
        self._receipts_lock = threading.Lock()
        self.lock = asyncio.Lock()

    @staticmethod
    def _copy_entry(entry: dict) -> dict:
        snap = dict(entry)
        if isinstance(entry.get("paths"), dict):
            snap["paths"] = dict(entry["paths"])
        return snap

    def _snapshot_entry(self, entry: dict) -> dict:
        with self._receipts_lock:
            return self._copy_entry(entry)

    def resolve_project(self, alias: str, entries=None):
        """双通道必须登记同一规范项目名与同一物理根目录，且各自独立允许写。"""
        name = alias.strip()
        if not name or not self._writes_on() or not self.peer.get("projects_path"):
            return None
        if entries is None:
            entries = load_projects(self.ctx.projects_path).get("projects") or {}
        other = load_projects(self.peer["projects_path"]).get("projects") or {}
        targets = []
        for config, registry in ((self.ctx.config, entries), (self.peer["config"], other)):
            canonical, root, error = lookup_project_entry(name, registry, config=config)
            if error or not root or not project_write_target_enabled(config, canonical, root):
                return None
            targets.append((canonical, root))
        return targets[0] if targets[0] == targets[1] else None

    def _db(self):
        db = (self.ctx.v3_runtime or {}).get("state_db")
        if db is None:
            raise RuntimeError("No local settings store")
        return db

    @classmethod
    def _identity(cls, project, root, client_id, key):
        attempt = cls._direction + "_" + _digest(json.dumps([project, client_id, key]))[:32]
        return cls._attempt_identity(project, root, attempt)

    @staticmethod
    def _attempt_identity(project, root, attempt):
        prefix = f".agent_workspace/web_handoff/{attempt}/"
        paths = {"task_rel_path": prefix + "task.json", "result_rel_path": prefix + "result.json"}
        return {"attempt_id": attempt, "project": project, "root": root, "paths": paths}

    def _record_fields(self, entry):
        return {k: entry[k] for k in self._receipt_fields if k in entry}

    def _save(self, entry):
        # No user text, paths, credentials or answers.
        record = self._record_fields(entry)
        record["root_hash"] = _digest(str(entry["root"]))
        self._db().set_meta_json(self._record + entry["attempt_id"], record)

    def _interrupted_path(self, attempt):
        return Path(self.ctx.config.data_dir) / "handoff_interrupted" / (_digest(attempt) + ".json")

    def _lookup(self, identity, *, durable=False):
        attempt = identity["attempt_id"]
        if not durable:
            with self._receipts_lock:
                entry = self.receipts.get(attempt)
                if entry:
                    return self._copy_entry(entry) if entry["root"] == identity["root"] else self._deny()
        raw = self._db().get_meta(self._record + attempt)
        interrupted_path = None
        if raw is None:
            interrupted_path = self._interrupted_path(attempt)
            try:
                raw = interrupted_path.read_text(encoding="utf-8")
            except FileNotFoundError:
                return None
        saved = json.loads(raw)
        root_hash = _digest(str(identity["root"]))
        if not isinstance(saved, dict) or not self._valid_record(saved, root_hash):
            return self._deny()
        if interrupted_path is not None:
            # 兜底文件仅允许承载发布中断态，防止异常文件伪造正常事件收据。
            if saved.get("delivery") != "failed" or saved.get("error_code") != "DOT_PUBLICATION_INTERRUPTED":
                return self._deny()
            # SQLite 恢复可写后自动回填白名单字段并清理兜底文件，仍不可写时保留原文件。
            try:
                clean_record = {**self._record_fields(saved), "root_hash": root_hash}
                self._db().set_meta_json(self._record + attempt, clean_record)
                interrupted_path.unlink(missing_ok=True)
            except Exception:
                pass
        return {**identity, **self._record_fields(saved)}

    _max_wait_s: int = 20

    async def _poll_status(self, project, key, wait_s):
        scope = self._direction.upper()
        if (
            isinstance(wait_s, bool)
            or not isinstance(wait_s, int)
            or not 0 <= wait_s <= self._max_wait_s
            or not re.fullmatch(r"[0-9a-f]{32}", key)
        ):
            return self._deny(f"INVALID_{scope}_QUERY", 400)
        loop = asyncio.get_running_loop()
        until = loop.time() + wait_s
        while True:
            # Recheck access before every read; waiting must not hold up revocation.
            async with self.lock:
                try:
                    target = await self._target(project)
                    if not target:
                        return self._deny()
                    identity = self._identity(*target[:3], key)
                    entry = await asyncio.to_thread(self._lookup, identity)
                    if not entry:
                        return self._deny(self._not_found, 404)
                    if not entry.get("attempt_id"):
                        return entry
                    result = await asyncio.to_thread(self._receipt, entry, True, status=True)
                except Exception:
                    return self._deny(f"{scope}_STATUS_UNAVAILABLE", 503)
            remaining = until - loop.time()
            if result["terminal"] or remaining <= 0:
                return result
            await asyncio.sleep(min(1.0, remaining))

    def _validate_task(self, key, text, parent):
        scope = self._direction.upper()
        if not re.fullmatch(r"[0-9a-f]{32}", key):
            return self._deny(f"INVALID_{scope}_KEY", 400)
        if not text.strip() or "\x00" in text:
            return self._deny(f"INVALID_{scope}_TASK", 400)
        if parent is not None and (not re.fullmatch(r"[0-9a-f]{32}", parent) or parent == key):
            return self._deny("INVALID_CONTINUATION", 400)
        return None

    async def _preflight(self, identity, request_hash, project, runtime):
        scope = self._direction.upper()
        try:
            old = await asyncio.to_thread(self._lookup, identity)
        except Exception:
            return self._deny(f"{scope}_STATUS_UNAVAILABLE", 503)
        if old:
            if not old.get("attempt_id"):
                return old
            if old["request_hash"] != request_hash:
                return self._deny(f"{scope}_KEY_CONFLICT", 409)
            return await asyncio.to_thread(self._receipt, old, True)
        # Preserve prior receipts; a new handoff still requires valid execution authorization.
        policy = runtime.get("web_fs_access")
        try:
            retired_locator = isinstance(project, str) and project.strip().lower().startswith("drive:")
            if retired_locator or (policy is not None and execution_blocked(await policy.current())):
                return self._deny("WEB_FS_EXEC_DISABLED", 403)
        except Exception:
            return self._deny(f"{scope}_AUTH_UNAVAILABLE", 503)
        return None

    def _pending_receipt(self, identity, binding, request_hash, data, limit, **metadata):
        payload = json.dumps(data, ensure_ascii=False)
        if len(payload) > limit:
            return None, self._deny(f"{self._direction.upper()}_TASK_TOO_LARGE", 400)
        entry = {
            **identity, **binding, "generation": self.generation, **metadata,
            "request_hash": request_hash, "code_hash": _digest(data["review_code"]),
            "payload": payload, "delivery": "pending",
        }
        # Exclusive task creation still prevents replay after eviction or restart.
        with self._receipts_lock:
            if len(self.receipts) >= 1024:
                victim = next((k for k, v in self.receipts.items() if v["delivery"] != "pending"), None)
                if victim is None:
                    return None, self._deny("WAKEUP_IN_FLIGHT", 429)
                self.receipts.pop(victim, None)
            self.receipts[entry["attempt_id"]] = entry
        return entry, None

    def _release_parent_claim(self, key: str, attempt_id: str) -> None:
        if not key:
            return
        try:
            self._db().release_meta_once(key, attempt_id)
        except Exception:
            logger.warning("释放 %s 父会话占坑失败: attempt_id=%s", self._direction, attempt_id, exc_info=True)

    def _prepare(self, entry, handoff=None):
        claimed_key = ""
        attempt_id = entry["attempt_id"]
        try:
            for rel in entry["paths"].values():
                target = resolve_safe_path(entry["root"], rel)
                if target != entry["root"] / rel or target.exists():
                    return False
            parent = entry.get("parent_attempt_id")
            if parent:
                db = self._db()
                # Never release a reserved parent after ambiguous delivery or crash.
                if not db.claim_meta_once(self._successor + parent, attempt_id):
                    return False
                claimed_key = self._successor + parent
            with self._receipts_lock:
                payload = entry.pop("payload", None)
            if payload is None or not fs_tools.write_file(
                entry["root"], entry["paths"]["task_rel_path"], payload,
                overwrite=False, data_dir=self.ctx.config.data_dir,
            ).get("ok", False):
                if claimed_key:
                    self._release_parent_claim(claimed_key, attempt_id)
                return False
            try:
                self._save(self._snapshot_entry(entry))
            except Exception:
                # 任务文件已经发布，保留父会话占用和原键，禁止再次派发。
                claimed_key = ""
                with self._receipts_lock:
                    entry.update(delivery="failed", error_code="DOT_PUBLICATION_INTERRUPTED",
                                 status_code=503, user_action_required=True)
                    entry.pop("event_request", None)
                    interrupted = self._record_fields(entry)
                interrupted["root_hash"] = _digest(str(entry["root"]))
                try:
                    self._db().set_meta_json(self._record + attempt_id, interrupted)
                except Exception:
                    # 持续的 SQLite 写故障不能让内存淘汰或重启丢掉原键状态。
                    try:
                        win_platform.atomic_write_text(self._interrupted_path(attempt_id), json.dumps(interrupted))
                    except OSError:
                        logger.error("发布中断收据仅保留在内存: attempt_id=%s", attempt_id)
                return False
            if handoff is not None and claimed_key:
                handoff.claimed_parent = claimed_key
            return True
        except Exception:
            if claimed_key:
                self._release_parent_claim(claimed_key, attempt_id)
            # Never schedule an event without a durable receipt.
            return False

    @staticmethod
    def _receipt_body(entry, duplicate, delivery, state, ok):
        public = ("error_code", "status_code", "retry_after_s", "user_action_required", "recovery_warning")
        return {"ok": ok, "attempt_id": entry["attempt_id"], **entry["paths"],
                "delivery": delivery, "duplicate": duplicate, "result_ready": state == "ready",
                **{key: entry[key] for key in public if key in entry}}
