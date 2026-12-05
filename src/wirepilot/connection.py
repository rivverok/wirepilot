"""A Connection is an open transport plus a background reader, a timestamped traffic log
and the receive buffer that read/transact consume from. ConnectionManager keeps them by id."""

from __future__ import annotations

import itertools
import json
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

from .transports import Frame, Transport, TransportError, make_transport
from .util import render


class Connection:
    def __init__(self, cid: str, transport: Transport, name: str = "", log_size: int = 50000):
        self.id = cid
        self.name = name or cid
        self.transport = transport
        self.created = time.time()
        self.events: deque[dict[str, Any]] = deque(maxlen=log_size)
        self._seq = itertools.count(1)
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._rx = bytearray()  # unread stream bytes
        self._rx_frames: deque[Frame] = deque(maxlen=10000)  # unread frames (CAN/UDP)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.stats = {"rx_bytes": 0, "tx_bytes": 0, "rx_frames": 0, "tx_frames": 0, "errors": 0}
        self.last_error: str | None = None
        self.paused = False
        #: Whether this line returns our own transmissions (2-wire RS-485 adapters). None = not known yet.
        self.echo: bool | None = None

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self.transport.open()
        self._stop.clear()
        self._thread = threading.Thread(target=self._reader, name=f"reader-{self.id}", daemon=True)
        self._thread.start()
        self._log("info", b"", {"text": f"opened {self.transport.describe()}"})

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        try:
            self.transport.close()
        finally:
            self._log("info", b"", {"text": "closed"})

    @property
    def is_open(self) -> bool:
        return self.transport.is_open and not self._stop.is_set()

    def _reader(self) -> None:
        while not self._stop.is_set():
            if self.paused:
                time.sleep(0.05)
                continue
            try:
                frames = self.transport.read(0.05)
            except TransportError as e:
                self.last_error = str(e)
                self.stats["errors"] += 1
                self._log("error", b"", {"text": str(e)})
                if not self.transport.is_open:
                    self._stop.set()
                    return
                time.sleep(0.2)
                continue
            except Exception as e:  # keep the reader alive on backend surprises
                self.last_error = repr(e)
                self.stats["errors"] += 1
                self._log("error", b"", {"text": repr(e)})
                time.sleep(0.2)
                continue
            if not frames:
                continue
            with self._cond:
                for f in frames:
                    self._log("rx", f.data, f.meta)
                    if self.transport.framed:
                        self._rx_frames.append(f)
                        self.stats["rx_frames"] += 1
                    else:
                        self._rx.extend(f.data)
                    self.stats["rx_bytes"] += len(f.data)
                self._cond.notify_all()

    def _log(self, direction: str, data: bytes, meta: dict[str, Any] | None = None) -> dict[str, Any]:
        ev = {"seq": next(self._seq), "t": time.time(), "dir": direction, "data": bytes(data), "meta": dict(meta or {})}
        with self._lock:
            self.events.append(ev)
        return ev

    # ------------------------------------------------------------------ I/O
    def write(self, data: bytes, **meta: Any) -> None:
        self.transport.write(data, **meta)
        self.stats["tx_bytes"] += len(data)
        if self.transport.framed:
            self.stats["tx_frames"] += 1
        self._log("tx", data, meta)

    def note(self, text: str) -> None:
        """Put a marker in the traffic log (shown in captures and the web view)."""
        self._log("info", b"", {"text": text})

    def flush_input(self) -> int:
        with self._cond:
            n = len(self._rx) + len(self._rx_frames)
            self._rx.clear()
            self._rx_frames.clear()
            return n

    def read(self, max_bytes: int | None = None, timeout: float = 1.0, until: bytes | None = None, idle: float | None = None) -> bytes:
        """Consume received stream bytes.

        Returns when: `until` is seen (included in the result), `max_bytes` are available,
        data arrived and then the line stayed quiet for `idle` seconds, or `timeout` expires.
        """
        deadline = time.monotonic() + timeout
        last_len = -1
        last_change = time.monotonic()
        with self._cond:
            while True:
                now = time.monotonic()
                if len(self._rx) != last_len:
                    last_len = len(self._rx)
                    last_change = now
                if until and until in self._rx:
                    end = self._rx.index(until) + len(until)
                    return self._take(end)
                if max_bytes and len(self._rx) >= max_bytes:
                    return self._take(max_bytes)
                if idle is not None and self._rx and now - last_change >= idle:
                    return self._take(len(self._rx) if not max_bytes else min(max_bytes, len(self._rx)))
                if now >= deadline:
                    return self._take(len(self._rx) if not max_bytes else min(max_bytes, len(self._rx)))
                wait = deadline - now
                if idle is not None and self._rx:
                    wait = min(wait, idle - (now - last_change))
                self._cond.wait(max(min(wait, 0.05), 0.001))

    def _take(self, n: int) -> bytes:
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out

    def exchange_frame(self, data: bytes, timeout: float = 1.0, match: Callable[[Frame], bool] | None = None, flush: bool = True, **meta: Any) -> Frame | None:
        """Request/response on framed links (UDP, CAN): send one frame, return the first received
        frame for which `match(frame)` is true (any frame when match is None), or None on timeout.
        Frames that do not match are kept for later reads."""
        with self._cond:
            if flush:
                self._rx_frames.clear()
            self.write(data, **meta)
            deadline = time.monotonic() + timeout
            while True:
                for i, f in enumerate(self._rx_frames):
                    if match is None or match(f):
                        del self._rx_frames[i]
                        return f
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._cond.wait(min(remaining, 0.02))

    def read_frames(self, max_frames: int = 100, timeout: float = 1.0, can_id: int | None = None) -> list[Frame]:
        deadline = time.monotonic() + timeout
        out: list[Frame] = []
        with self._cond:
            while True:
                keep: deque[Frame] = deque()
                while self._rx_frames and len(out) < max_frames:
                    f = self._rx_frames.popleft()
                    if can_id is None or f.meta.get("can_id") == can_id:
                        out.append(f)
                    else:
                        keep.append(f)
                self._rx_frames.extendleft(reversed(keep))
                if out or time.monotonic() >= deadline:
                    return out
                self._cond.wait(min(0.05, max(deadline - time.monotonic(), 0.001)))

    def transact(
        self,
        data: bytes,
        timeout: float = 1.0,
        complete: Callable[[bytes], bool] | None = None,
        until: bytes | None = None,
        idle: float | None = 0.05,
        flush: bool = True,
        strip_echo: bool = True,
        **meta: Any,
    ) -> dict[str, Any]:
        """Send `data` and collect the reply.

        Completion, first match wins: `complete(buf)` returns True, `until` is seen,
        or the line goes quiet for `idle` seconds after the first byte (with
        `complete`/`until` given, a reply that stops arriving ends after 0.25 s).

        Echo handling (`strip_echo`): 2-wire RS-485 adapters without echo suppression
        return a copy of every request. The connection learns this: a reply that starts
        with the request and is longer than it marks the line as echoing
        (`self.echo = True`); a reply that does not start with the request marks it as
        not echoing. While echo is unknown or on, a buffer that is still a prefix of the
        request is not judged complete until the line goes quiet.
        """
        q = max(idle or 0.05, 0.05)
        with self._cond:
            if flush:
                self._rx.clear()
            t0 = time.monotonic()
            self.write(data, **meta)
            deadline = t0 + timeout
            echo_stripped = False
            last_len = -1
            last_change = t0
            first_byte_ms = None
            while True:
                now = time.monotonic()
                buf = bytes(self._rx)
                if len(buf) != last_len:
                    last_len = len(buf)
                    last_change = now
                if buf and first_byte_ms is None:
                    first_byte_ms = round((now - t0) * 1000, 1)
                watch_echo = strip_echo and self.echo is not False and not echo_stripped
                if watch_echo and len(buf) > len(data) and buf.startswith(data):
                    del self._rx[: len(data)]
                    echo_stripped = True
                    self.echo = True
                    continue
                if watch_echo and buf and data.startswith(buf):
                    # Could be an echo in progress, or a reply identical to the request (FC 5/6/8).
                    if now - last_change >= q:
                        if buf == data and self.echo is True:
                            del self._rx[:]
                            echo_stripped = True
                            break  # only our own echo came back
                        break
                else:
                    if strip_echo and buf and not echo_stripped and not data.startswith(buf[: len(data)]) and self.echo is None:
                        self.echo = False
                    if complete and buf and complete(buf):
                        break
                    if until and until in buf:
                        break
                    if idle is not None and buf and now - last_change >= (max(idle, 0.25) if (complete or until) else idle):
                        break
                if now >= deadline:
                    break
                self._cond.wait(0.005)
            if until and until in self._rx:
                rx = self._take(self._rx.index(until) + len(until))
            else:
                rx = self._take(len(self._rx))
        elapsed = round((time.monotonic() - t0) * 1000, 1)
        return {"rx": rx, "echo_stripped": echo_stripped, "elapsed_ms": elapsed, "first_byte_ms": first_byte_ms}

    # ------------------------------------------------------------------ log access
    def events_since(self, seq: int = 0, limit: int = 500, directions: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
        with self._lock:
            evs = [e for e in self.events if e["seq"] > seq and (directions is None or e["dir"] in directions)]
        return evs[:limit] if seq else evs[-limit:]

    def rx_bytes_window(self, seconds: float | None = None, last_n: int | None = None) -> bytes:
        """All received stream bytes in the log, optionally limited to the last `seconds`."""
        cutoff = time.time() - seconds if seconds else 0
        with self._lock:
            chunks = [e["data"] for e in self.events if e["dir"] == "rx" and e["t"] >= cutoff]
        data = b"".join(chunks)
        return data[-last_n:] if last_n else data

    def summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "open": self.is_open,
            "transport": self.transport.describe(),
            "framed": self.transport.framed,
            "stats": dict(self.stats),
            "unread_bytes": len(self._rx),
            "unread_frames": len(self._rx_frames),
            "last_error": self.last_error,
            "echo": self.echo,
            "log_events": len(self.events),
            "opened_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.created)),
        }

    def save_capture(self, path: str | Path) -> Path:
        """Write the traffic log as JSON Lines (one event per line, data in hex)."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            evs = list(self.events)
        with path.open("w", encoding="utf-8") as fh:
            fh.write(json.dumps({"capture": "wirepilot", "connection": self.summary()}, default=str) + "\n")
            for e in evs:
                fh.write(json.dumps({"seq": e["seq"], "t": e["t"], "dir": e["dir"], "hex": e["data"].hex(), "meta": e["meta"]}, default=str) + "\n")
        return path


def event_to_json(e: dict[str, Any], fmt: str = "both") -> dict[str, Any]:
    out = {"seq": e["seq"], "t": round(e["t"], 4), "dir": e["dir"]}
    if e["data"]:
        out.update(render(e["data"], fmt))
    if e["meta"]:
        out["meta"] = e["meta"]
    return out


def load_capture(path: str | Path) -> list[dict[str, Any]]:
    events = []
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            if "capture" in obj:
                continue
            events.append({"seq": obj["seq"], "t": obj["t"], "dir": obj["dir"], "data": bytes.fromhex(obj["hex"]), "meta": obj.get("meta", {})})
    return events


class ConnectionManager:
    def __init__(self) -> None:
        self._conns: dict[str, Connection] = {}
        self._lock = threading.Lock()
        self._n = itertools.count(1)

    def open(self, kind: str, name: str = "", **params: Any) -> Connection:
        transport = make_transport(kind, **params)
        with self._lock:
            cid = f"{kind}{next(self._n)}"
        conn = Connection(cid, transport, name=name)
        conn.start()
        with self._lock:
            self._conns[cid] = conn
        return conn

    def get(self, cid: str) -> Connection:
        try:
            return self._conns[cid]
        except KeyError:
            known = ", ".join(self._conns) or "none open"
            raise KeyError(f"no connection {cid!r} (open: {known})") from None

    def close(self, cid: str) -> None:
        conn = self.get(cid)
        conn.stop()
        with self._lock:
            del self._conns[cid]

    def close_all(self) -> None:
        for cid in list(self._conns):
            try:
                self.close(cid)
            except Exception:
                pass

    def list(self) -> list[dict[str, Any]]:
        return [c.summary() for c in self._conns.values()]

    def find_by_port(self, port: str) -> Connection | None:
        for c in self._conns.values():
            if c.transport.describe().get("port") == port:
                return c
        return None
