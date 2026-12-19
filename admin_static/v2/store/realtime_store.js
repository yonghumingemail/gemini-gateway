// RealtimeStore：fetch SSE 流式引擎 + Last-Event-ID 续传 + resync 补拉 + Leader 选举 + 指数退避抖动重连
import { apiFetch } from "../core/http.js";

export const SSE_TOPICS = [
  "live_state",
  "tasks",
  "processes",
  "global_logs",
  "projects",
  "backups",
  "verify_profiles_updated",
];

function computeBackoffDelay(attempt, baseDelayMs, maxDelayMs, jitterRatio, randomFn) {
  const exp = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, Math.max(0, attempt - 1)));
  const spread = exp * jitterRatio;
  const offset = (randomFn() * 2 - 1) * spread;
  return Math.max(50, Math.round(exp + offset));
}

export class RealtimeStore {
  constructor(options = {}) {
    this._channel = options.channel || "gemini";
    this._baseUrl = options.baseUrl || "";
    this._baseDelayMs = options.baseDelayMs ?? 1000;
    this._maxDelayMs = options.maxDelayMs ?? 30000;
    this._jitterRatio = options.jitterRatio ?? 0.3;
    this._random = typeof options.random === "function" ? options.random : Math.random;
    this._enableLeaderElection = options.enableLeaderElection !== false;
    this._onAuthError = typeof options.onAuthError === "function" ? options.onAuthError : null;
    this._fetchImpl = typeof options.fetchImpl === "function" ? options.fetchImpl : null;

    this._subscribers = new Map();
    this._running = false;
    this._isLeader = false;
    this._connectionState = "idle";
    this._epoch = null;
    this._seq = null;
    this._lastEventId = null;
    this._reconnectAttempts = 0;
    this._reconnectTimer = null;
    this._sseAbort = null;
    this._lockAbort = null;
    this._bc = null;

    this._refreshAbort = null;
    this._resetData();
  }

  _resetData() {
    this._data = {
      live_state: null,
      tasks: [],
      processes: [],
      global_logs: [],
      projects: null,
      backups: [],
      verify_profiles: {},
    };
  }

  getState() {
    return {
      channel: this._channel,
      running: this._running,
      isLeader: this._isLeader,
      connectionState: this._connectionState,
      epoch: this._epoch,
      seq: this._seq,
      lastEventId: this._lastEventId,
      data: {
        ...this._data,
        tasks: Array.isArray(this._data.tasks) ? [...this._data.tasks] : [],
        processes: Array.isArray(this._data.processes) ? [...this._data.processes] : [],
        global_logs: Array.isArray(this._data.global_logs) ? [...this._data.global_logs] : [],
        backups: Array.isArray(this._data.backups) ? [...this._data.backups] : [],
      },
    };
  }

  subscribe(topic, fn) {
    if (typeof fn !== "function") return () => {};
    const key = String(topic || "*");
    if (!this._subscribers.has(key)) {
      this._subscribers.set(key, new Set());
    }
    this._subscribers.get(key).add(fn);
    return () => {
      const set = this._subscribers.get(key);
      if (set) {
        set.delete(fn);
        if (set.size === 0) {
          this._subscribers.delete(key);
        }
      }
    };
  }

  _emit(topic, payload) {
    const exact = this._subscribers.get(topic);
    if (exact) {
      for (const fn of Array.from(exact)) {
        fn(payload, topic);
      }
    }
    if (topic !== "*") {
      const wildcard = this._subscribers.get("*");
      if (wildcard) {
        for (const fn of Array.from(wildcard)) {
          fn(payload, topic);
        }
      }
    }
  }

  _setConnectionState(next) {
    if (this._connectionState === next) return;
    this._connectionState = next;
    this._emit("connection", {
      connectionState: next,
      isLeader: this._isLeader,
      channel: this._channel,
      lastEventId: this._lastEventId,
    });
  }

  _accepts(channel) {
    return !channel || this._channel === "all" || channel === "all" || channel === this._channel;
  }

  _applyEnvelope(envelope, fromBroadcast = false) {
    if (!envelope || typeof envelope !== "object" || !this._accepts(envelope.channel)) return;
    if (envelope.epoch !== undefined) this._epoch = envelope.epoch;
    if (envelope.seq !== undefined) this._seq = envelope.seq;
    if (this._epoch !== null && this._seq !== null) {
      this._lastEventId = `${this._epoch}:${this._seq}`;
    }

    const topic = envelope.topic;
    const op = envelope.op;
    const data = envelope.data;

    if (topic === "live_state" && data && typeof data === "object") {
      this._refreshAbort?.abort();
      if (op === "patch" && this._data.live_state) {
        this._data.live_state = { ...this._data.live_state, ...data };
      } else {
        this._data.live_state = { ...data };
      }
    } else if (topic === "projects" && data) {
      this._data.projects = data;
    } else if (topic === "backups" && data) {
      this._data.backups = Array.isArray(data.recent_backups) ? data.recent_backups : [];
    } else if (topic === "global_logs" && data) {
      if (op === "reset") {
        this._data.global_logs = Array.isArray(data.lines) ? [...data.lines] : [];
      } else if (Array.isArray(data.lines)) {
        this._data.global_logs = [...this._data.global_logs, ...data.lines].slice(-1000);
      }
    } else if (topic === "tasks" && data) {
      if (op === "snapshot" && Array.isArray(data.tasks)) {
        this._data.tasks = [...data.tasks];
      } else if (op === "upsert" && data.task_id) {
        const idx = this._data.tasks.findIndex((t) => t.task_id === data.task_id);
        if (idx >= 0) this._data.tasks[idx] = { ...this._data.tasks[idx], ...data };
        else this._data.tasks.unshift(data);
      } else if (op === "remove" && data.task_id) {
        this._data.tasks = this._data.tasks.filter((t) => t.task_id !== data.task_id);
      }
    } else if (topic === "processes" && data) {
      if (op === "snapshot" && Array.isArray(data.processes)) {
        this._data.processes = [...data.processes];
      } else if (op === "upsert" && data.job_id) {
        const idx = this._data.processes.findIndex((p) => p.job_id === data.job_id);
        if (idx >= 0) this._data.processes[idx] = { ...this._data.processes[idx], ...data };
        else this._data.processes.unshift(data);
      } else if (op === "remove" && data.job_id) {
        this._data.processes = this._data.processes.filter((p) => p.job_id !== data.job_id);
      }
    } else if (topic === "verify_profiles_updated" && data && data.name) {
      if (op === "remove") {
        const next = { ...this._data.verify_profiles };
        delete next[data.name];
        this._data.verify_profiles = next;
      } else {
        this._data.verify_profiles = { ...this._data.verify_profiles, [data.name]: data };
      }
    }

    if (topic) {
      this._emit(topic, envelope);
    }

    if (!fromBroadcast && this._isLeader && this._bc) {
      try {
        this._bc.postMessage({ type: "sse_envelope", envelope });
      } catch (_err) {
        // 忽略已关闭频道
      }
    }
  }

  async refreshLiveState() {
    this._refreshAbort?.abort();
    const controller = new AbortController();
    this._refreshAbort = controller;
    const channel = this._channel;
    const url = `${this._baseUrl}/admin/live_state?channel=${encodeURIComponent(channel)}`;
    let snapshot;
    try {
      snapshot = await apiFetch(url, { method: "GET", signal: controller.signal });
      if (controller.signal.aborted || channel !== this._channel || !this._accepts(snapshot?.channel)) return;
    } finally {
      if (this._refreshAbort === controller) this._refreshAbort = null;
    }
    this._data.live_state = snapshot;
    const envelope = {
      v: 1,
      channel: this._channel,
      epoch: this._epoch ?? 0,
      seq: this._seq ?? 0,
      ts: Date.now() / 1000,
      topic: "live_state",
      op: "snapshot",
      data: snapshot,
    };
    this._emit("live_state", envelope);
    return snapshot;
  }

  _handleSseFrame(eventType, eventId, rawData) {
    if (!rawData && eventType !== "resync") return;

    let parsed = null;
    if (rawData) {
      try {
        parsed = JSON.parse(rawData);
      } catch (_err) {
        parsed = { raw: rawData };
      }
    }

    if (!this._accepts(parsed?.channel)) return;
    // 初始快照是裸数据，续传游标仅存在于 SSE id 行。
    const id = /^(\d+):(\d+)$/.exec(eventId);
    if (id) {
      this._epoch = Number(id[1]);
      this._seq = Number(id[2]);
      this._lastEventId = eventId;
    }

    if (eventType === "resync" || (parsed && (parsed.topic === "resync" || parsed.op === "resync"))) {
      this._emit("resync", parsed || {});
      this.refreshLiveState().catch(() => {});
      return;
    }

    if (parsed && typeof parsed === "object") {
      if (eventType === "snapshot" && !parsed.topic) {
        this._applyEnvelope(
          {
            v: 1,
            channel: this._channel,
            epoch: this._epoch ?? 0,
            seq: this._seq ?? 0,
            ts: Date.now() / 1000,
            topic: "live_state",
            op: "snapshot",
            data: parsed,
          },
          false
        );
        return;
      }
      if (!parsed.topic && eventType && eventType !== "message") {
        parsed.topic = eventType;
      }
      this._applyEnvelope(parsed, false);
    }
  }

  async _connectSseLoop() {
    if (!this._running || !this._isLeader) return;
    this._setConnectionState("connecting");

    const controller = new AbortController();
    this._sseAbort = controller;

    const headers = {
      "X-Gateway-CSRF": "1",
      Accept: "text/event-stream",
    };
    if (this._lastEventId) {
      headers["Last-Event-ID"] = this._lastEventId;
    }

    const url = `${this._baseUrl}/admin/events?channel=${encodeURIComponent(this._channel)}`;
    const doFetch = this._fetchImpl || fetch;

    try {
      const res = await doFetch(url, {
        method: "GET",
        headers,
        credentials: "same-origin",
        signal: controller.signal,
      });

      if (controller.signal.aborted) return;
      if (res.status === 401 || res.status === 403) {
        this._setConnectionState("auth_error");
        this._running = false;
        this._isLeader = false;
        // 先广播鉴权失效再释放 Web Lock，避免 Follower 抢占锁后重复触发 401/403
        try {
          this._bc?.postMessage({ type: "auth_error", status: res.status });
        } catch (_err) {
          // 忽略已关闭频道的广播异常
        }
        this._lockAbort?.abort();
        this._lockAbort = null;
        if (this._onAuthError) {
          this._onAuthError(res.status);
        }
        return;
      }

      if (!res.ok || !res.body || typeof res.body.getReader !== "function") {
        throw new Error(`SSE 握手失败: HTTP ${res.status}`);
      }

      this._reconnectAttempts = 0;
      this._setConnectionState("connected");

      const reader = res.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";
      let curEvent = "message";
      let curId = "";
      let curDataLines = [];

      const flushFrame = () => {
        if (curDataLines.length === 0 && curEvent === "message" && !curId) {
          return;
        }
        const dataStr = curDataLines.join("\n");
        const evName = curEvent;
        const evId = curId;
        curEvent = "message";
        curId = "";
        curDataLines = [];
        if (!controller.signal.aborted) this._handleSseFrame(evName, evId, dataStr);
      };

      while (this._running && !controller.signal.aborted) {
        const { value, done } = await reader.read();
        if (controller.signal.aborted) return;
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() ?? "";

        for (const line of lines) {
          if (line === "") {
            flushFrame();
          } else if (line.startsWith(":")) {
            // SSE 心跳注释行
          } else if (line.startsWith("event:")) {
            curEvent = line.slice(6).trim() || "message";
          } else if (line.startsWith("id:")) {
            curId = line.slice(3).trim();
          } else if (line.startsWith("data:")) {
            curDataLines.push(line.slice(5).replace(/^ /, ""));
          }
        }
      }
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
    } finally {
      if (this._sseAbort === controller) {
        this._sseAbort = null;
      }
    }

    if (!controller.signal.aborted && this._running && this._isLeader) {
      this._scheduleReconnect();
    }
  }

  _scheduleReconnect() {
    if (!this._running || !this._isLeader || this._reconnectTimer !== null) return;
    this._reconnectAttempts += 1;
    this._setConnectionState("reconnecting");
    const delay = computeBackoffDelay(
      this._reconnectAttempts,
      this._baseDelayMs,
      this._maxDelayMs,
      this._jitterRatio,
      this._random
    );
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      if (this._running && this._isLeader) {
        this._connectSseLoop();
      }
    }, delay);
  }

  _setupChannelAndElection() {
    const canBroadcast = this._enableLeaderElection && typeof BroadcastChannel === "function";
    const canLock =
      canBroadcast &&
      typeof navigator !== "undefined" &&
      navigator.locks &&
      typeof navigator.locks.request === "function";

    if (canBroadcast) {
      this._bc = new BroadcastChannel(`gw_v2_sse_${this._channel}`);
      const bc = this._bc;
      bc.onmessage = (ev) => {
        if (bc !== this._bc) return;
        const msg = ev && ev.data;
        if (!msg || typeof msg !== "object") return;
        if (msg.type === "auth_error") {
          if (!this._running && this._connectionState === "auth_error") return;
          this._running = false;
          this._isLeader = false;
          if (this._reconnectTimer !== null) {
            clearTimeout(this._reconnectTimer);
            this._reconnectTimer = null;
          }
          this._sseAbort?.abort();
          this._sseAbort = null;
          this._lockAbort?.abort();
          this._lockAbort = null;
          this._setConnectionState("auth_error");
          this._onAuthError?.(msg.status);
          return;
        }
        if (msg.type === "sse_envelope" && !this._isLeader) {
          this._applyEnvelope(msg.envelope, true);
        }
      };
    }

    if (!canLock) {
      this._isLeader = true;
      this._connectSseLoop();
      return;
    }

    // 多标签页 Leader 选举：先尝试非阻塞探测，若已被占用则进入 Follower 并排队等待接班
    this._isLeader = false;
    this._setConnectionState("follower");
    if (!this._data.live_state) {
      // 晚开 Follower 标签页首帧兜底拉取 live_state，避免 Leader 静默期间顶栏长期空态
      this.refreshLiveState().catch(() => {});
    }
    const lockCtrl = new AbortController();
    this._lockAbort = lockCtrl;
    const lockName = `gw_v2_sse_leader_${this._channel}`;

    navigator.locks
      .request(lockName, { signal: lockCtrl.signal }, () => {
        if (!this._running || lockCtrl.signal.aborted) return;
        this._isLeader = true;
        this._connectSseLoop();
        return new Promise((resolve) => {
          lockCtrl.signal.addEventListener("abort", resolve, { once: true });
        });
      })
      .catch(() => {
        // 锁被中止或不可用时由 stop() 清理
      });
  }

  start() {
    if (this._running) return;
    this._running = true;
    this._reconnectAttempts = 0;
    this._setupChannelAndElection();
  }

  stop() {
    this._refreshAbort?.abort();
    this._refreshAbort = null;
    this._running = false;
    this._isLeader = false;
    if (this._reconnectTimer !== null) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    if (this._sseAbort) {
      this._sseAbort.abort();
      this._sseAbort = null;
    }
    if (this._lockAbort) {
      this._lockAbort.abort();
      this._lockAbort = null;
    }
    if (this._bc) {
      try {
        this._bc.close();
      } catch (_err) {
        // 忽略关闭异常
      }
      this._bc = null;
    }
    this._setConnectionState("stopped");
  }

  switchChannel(nextChannel) {
    if (!nextChannel || nextChannel === this._channel) return;
    const wasRunning = this._running;
    this.stop();
    this._resetData();
    this._channel = nextChannel;
    this._lastEventId = null;
    this._epoch = null;
    this._seq = null;
    if (wasRunning) {
      this.start();
    }
  }
}
