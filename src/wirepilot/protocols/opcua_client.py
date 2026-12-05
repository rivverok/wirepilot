"""OPC UA client operations using the optional `asyncua` library (pip install asyncua, or the
suggested extra `wirepilot[opcua]`).

asyncua is asynchronous; the toolbox is synchronous. All coroutines run on one private event
loop in a daemon worker thread (started on first use); callers block on the result with a
timeout. asyncua is imported inside functions so the rest of the package works without it.

Security: the default is SecurityPolicy None, anonymous or username/password. For
Basic256Sha256 pass a security string in asyncua's format:
    "Basic256Sha256,SignAndEncrypt,<client_cert.der>,<client_key.pem>[,<server_cert.der>]"
The client certificate must be trusted on the server (most servers put a rejected certificate
in a "rejected" folder for an administrator to move to "trusted"). Its application URI should
match the certificate's subjectAltName URI.
"""

from __future__ import annotations

import asyncio
import enum
import itertools
import threading
from datetime import datetime
from typing import Any, Coroutine

from . import ProtocolError


class OpcUaError(ProtocolError):
    pass


_loop: asyncio.AbstractEventLoop | None = None
_loop_lock = threading.Lock()


def _ensure_asyncua():
    try:
        import asyncua  # noqa: F401
    except ImportError as e:
        raise OpcUaError("the asyncua library is not installed: pip install asyncua (or the 'opcua' extra)") from e
    return asyncua


def run(coro: Coroutine[Any, Any, Any], timeout: float = 30.0) -> Any:
    """Run a coroutine on the worker loop and wait for its result."""
    global _loop
    with _loop_lock:
        if _loop is None or not _loop.is_running():
            loop = asyncio.new_event_loop()
            started = threading.Event()

            def worker() -> None:
                asyncio.set_event_loop(loop)
                loop.call_soon(started.set)
                loop.run_forever()

            threading.Thread(target=worker, name="opcua-loop", daemon=True).start()
            started.wait(5)
            _loop = loop
    fut = asyncio.run_coroutine_threadsafe(coro, _loop)
    try:
        return fut.result(timeout)
    except TimeoutError as e:
        fut.cancel()
        raise OpcUaError(f"OPC UA operation timed out after {timeout} s") from e


def _jsonable(v: Any) -> Any:
    """Turn OPC UA values into JSON-friendly ones."""
    if isinstance(v, enum.Enum):
        return v.name
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, bytearray)):
        return v.hex(" ")
    if isinstance(v, datetime):
        return v.isoformat()
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if hasattr(v, "Text") and hasattr(v, "Locale"):  # LocalizedText
        return v.Text
    if hasattr(v, "to_string"):  # NodeId, QualifiedName
        try:
            return v.to_string()
        except Exception:
            pass
    if hasattr(v, "__dataclass_fields__"):
        return {k: _jsonable(getattr(v, k)) for k in v.__dataclass_fields__}
    return str(v)


def _err(e: Exception, url: str, connecting: bool = False) -> OpcUaError:
    name = type(e).__name__
    msg = str(e) or name
    hint = ""
    low = msg.lower()
    if isinstance(e, (ConnectionRefusedError, OSError)) and not isinstance(e, TimeoutError):
        hint = " (is the server running and listening on that host/port? default port 4840; firewall?)"
    elif connecting and ("BadUserAccessDenied" in msg or "BadIdentityToken" in msg):
        hint = " (check username/password, and that the endpoint allows that user token type)"
    elif "BadUserAccessDenied" in msg:
        hint = " (this user may not do that on this node: read-only, insufficient rights, or the node does not exist)"
    elif "BadSecurity" in msg or "certificate" in low:
        hint = " (security policy/mode mismatch or untrusted certificate: check opcua_endpoints and the server's trusted certificate list)"
    elif "BadNodeIdUnknown" in msg:
        hint = " (node id does not exist: browse from i=85 Objects to find it)"
    elif "BadNotWritable" in msg:
        hint = " (node is read-only for this user)"
    elif "BadTypeMismatch" in msg:
        hint = " (value type does not match the variable's data type: pass data_type)"
    return OpcUaError(f"OPC UA {name} on {url}: {msg}{hint}")


class Session:
    _ids = itertools.count(1)

    def __init__(self, url: str, client: Any, user: str | None):
        self.id = f"ua{next(self._ids)}"
        self.url = url
        self.client = client
        self.user = user


async def _connect(url: str, username: str | None, password: str | None, security: str | None, timeout: float) -> Any:
    from asyncua import Client

    c = Client(url, timeout=timeout)
    c.name = "WirePilot"
    c.description = "WirePilot OPC UA client"
    if username:
        c.set_user(username)
        c.set_password(password or "")
    if security:
        await c.set_security_string(security)
    await c.connect()
    return c


def connect(url: str, username: str | None = None, password: str | None = None, security: str | None = None, timeout: float = 5.0) -> Session:
    _ensure_asyncua()
    try:
        client = run(_connect(url, username, password, security, timeout), timeout + 10)
    except OpcUaError:
        raise
    except Exception as e:
        raise _err(e, url, connecting=True) from e
    return Session(url, client, username)


def disconnect(s: Session) -> None:
    try:
        run(s.client.disconnect(), 10)
    except Exception:
        pass


async def _server_info(c: Any) -> dict[str, Any]:
    from asyncua import ua

    out: dict[str, Any] = {}
    try:
        out["namespaces"] = await c.get_namespace_array()
    except Exception as e:
        out["namespaces_error"] = str(e)
    try:
        node = c.get_node(ua.ObjectIds.Server_ServerStatus_BuildInfo)
        bi = await node.read_value()
        out["build_info"] = {"product": bi.ProductName, "manufacturer": bi.ManufacturerName, "version": bi.SoftwareVersion, "build": bi.BuildNumber}
    except Exception:
        pass
    try:
        st = await c.get_node(ua.ObjectIds.Server_ServerStatus_State).read_value()
        out["state"] = _jsonable(st)
    except Exception:
        pass
    return out


def server_info(s: Session) -> dict[str, Any]:
    try:
        return _jsonable(run(_server_info(s.client)))
    except Exception as e:
        raise _err(e, s.url) from e


async def _endpoints(url: str, timeout: float) -> list[dict[str, Any]]:
    from asyncua import Client

    c = Client(url, timeout=timeout)
    eps = await c.connect_and_get_server_endpoints()
    out = []
    for ep in eps:
        tokens = [_jsonable(t.TokenType) for t in (ep.UserIdentityTokens or [])]
        out.append(
            {
                "endpoint_url": ep.EndpointUrl,
                "security_mode": _jsonable(ep.SecurityMode),
                "security_policy": (ep.SecurityPolicyUri or "").rsplit("#", 1)[-1],
                "user_tokens": tokens,
                "security_level": ep.SecurityLevel,
                "server_application": _jsonable(ep.Server.ApplicationName) if ep.Server else None,
                "server_certificate_bytes": len(ep.ServerCertificate or b""),
            }
        )
    return out


def endpoints(url: str, timeout: float = 5.0) -> list[dict[str, Any]]:
    _ensure_asyncua()
    try:
        return run(_endpoints(url, timeout), timeout + 10)
    except OpcUaError:
        raise
    except Exception as e:
        raise _err(e, url) from e


async def _browse(c: Any, node_id: str, max_children: int, with_values: bool) -> dict[str, Any]:
    from asyncua import ua

    node = c.get_node(node_id)
    out: dict[str, Any] = {"node_id": node_id}
    try:
        out["browse_name"] = _jsonable(await node.read_browse_name())
    except Exception:
        pass
    children = []
    for ch in (await node.get_children())[:max_children]:
        item: dict[str, Any] = {"node_id": ch.nodeid.to_string()}
        try:
            item["browse_name"] = _jsonable(await ch.read_browse_name())
            item["display_name"] = _jsonable(await ch.read_display_name())
            nc = await ch.read_node_class()
            item["node_class"] = nc.name
            if with_values and nc == ua.NodeClass.Variable:
                dv = await ch.read_data_value(raise_on_bad_status=False)
                item["value"] = _jsonable(dv.Value.Value if dv.Value is not None else None)
                item["data_type"] = dv.Value.VariantType.name if dv.Value is not None else None
        except Exception as e:
            item["error"] = str(e)
        children.append(item)
    out["children"] = children
    out["count"] = len(children)
    return out


def browse(s: Session, node_id: str = "i=85", max_children: int = 200, with_values: bool = True) -> dict[str, Any]:
    try:
        return run(_browse(s.client, node_id, max_children, with_values))
    except Exception as e:
        raise _err(e, s.url) from e


ATTRIBUTES = ["Value", "DataType", "BrowseName", "DisplayName", "NodeClass", "Description", "AccessLevel", "UserAccessLevel"]


async def _read(c: Any, node_id: str, attributes: list[str]) -> dict[str, Any]:
    from asyncua import ua

    node = c.get_node(node_id)
    out: dict[str, Any] = {"node_id": node_id}
    for a in attributes:
        aid = getattr(ua.AttributeIds, a, None)
        if aid is None:
            out[a] = f"(unknown attribute; use {ATTRIBUTES})"
            continue
        dv = await node.read_attribute(aid, raise_on_bad_status=False)
        if dv.StatusCode is not None and not dv.StatusCode.is_good():
            out[a] = f"({dv.StatusCode.name})"
            continue
        val = dv.Value.Value if dv.Value is not None else None
        if a == "Value":
            out["value"] = _jsonable(val)
            out["variant_type"] = dv.Value.VariantType.name if dv.Value is not None else None
            out["status"] = dv.StatusCode.name if dv.StatusCode is not None else "Good"
            if dv.SourceTimestamp:
                out["source_timestamp"] = dv.SourceTimestamp.isoformat()
            if dv.ServerTimestamp:
                out["server_timestamp"] = dv.ServerTimestamp.isoformat()
        elif a == "DataType":
            out["data_type"] = _jsonable(val)
            try:
                out["data_type_name"] = _jsonable(await c.get_node(val).read_browse_name())
            except Exception:
                pass
        elif a in ("AccessLevel", "UserAccessLevel"):
            out[a] = {"raw": val, "readable": bool(val & 1), "writable": bool(val & 2)} if isinstance(val, int) else _jsonable(val)
        else:
            out[a] = _jsonable(val)
    return out


def read(s: Session, node_id: str, attributes: list[str] | None = None) -> dict[str, Any]:
    try:
        return run(_read(s.client, node_id, attributes or ["Value", "DataType", "DisplayName"]))
    except Exception as e:
        raise _err(e, s.url) from e


async def _write(c: Any, node_id: str, value: Any, data_type: str | None) -> dict[str, Any]:
    from asyncua import ua

    node = c.get_node(node_id)
    if data_type:
        vt = getattr(ua.VariantType, data_type, None)
        if vt is None:
            raise OpcUaError(f"unknown data_type {data_type!r}; use an OPC UA variant type name such as Boolean, Int16, Int32, UInt16, Float, Double, String")
    else:
        vt = await node.read_data_type_as_variant_type()
    before = await node.read_data_value(raise_on_bad_status=False)
    if vt in (ua.VariantType.Float, ua.VariantType.Double):
        value = float(value)
    elif vt == ua.VariantType.Boolean:
        value = value if isinstance(value, bool) else str(value).lower() in ("1", "true", "on", "yes")
    elif vt.name.startswith(("Int", "UInt", "SByte", "Byte")) and not isinstance(value, list):
        value = int(value)
    elif vt == ua.VariantType.String:
        value = str(value)
    await node.write_value(ua.DataValue(ua.Variant(value, vt)))
    after = await node.read_data_value(raise_on_bad_status=False)
    return {
        "node_id": node_id,
        "variant_type": vt.name,
        "before": _jsonable(before.Value.Value if before.Value is not None else None),
        "after": _jsonable(after.Value.Value if after.Value is not None else None),
    }


def write(s: Session, node_id: str, value: Any, data_type: str | None = None) -> dict[str, Any]:
    try:
        return run(_write(s.client, node_id, value, data_type))
    except OpcUaError:
        raise
    except Exception as e:
        raise _err(e, s.url) from e
