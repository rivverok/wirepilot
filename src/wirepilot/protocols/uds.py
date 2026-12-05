"""UDS (ISO 14229-1) client over ISO-TP.

Implemented: DiagnosticSessionControl 0x10, ECUReset 0x11, ClearDiagnosticInformation 0x14,
ReadDTCInformation 0x19 (sub 0x01 count, 0x02 by status mask, 0x0A supported), ReadDataByIdentifier
0x22, SecurityAccess 0x27 (raw seed/key exchange only: no key algorithms), TesterPresent 0x3E,
and raw requests. Negative response 0x7F with NRC names; NRC 0x78 (response pending) extends the
wait to P2* as the standard requires.

Service ids, NRCs and DIDs follow ISO 14229-1:2013 as used by udsoncan (open source).
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from . import isotp

if TYPE_CHECKING:
    from ..connection import Connection

SERVICES = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x14: "ClearDiagnosticInformation",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x23: "ReadMemoryByAddress",
    0x24: "ReadScalingDataByIdentifier",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x29: "Authentication",
    0x2A: "ReadDataByPeriodicIdentifier",
    0x2C: "DynamicallyDefineDataIdentifier",
    0x2E: "WriteDataByIdentifier",
    0x2F: "InputOutputControlByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x35: "RequestUpload",
    0x36: "TransferData",
    0x37: "RequestTransferExit",
    0x38: "RequestFileTransfer",
    0x3D: "WriteMemoryByAddress",
    0x3E: "TesterPresent",
    0x83: "AccessTimingParameter",
    0x84: "SecuredDataTransmission",
    0x85: "ControlDTCSetting",
    0x86: "ResponseOnEvent",
    0x87: "LinkControl",
}

NRC = {
    0x10: "generalReject",
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x14: "responseTooLong",
    0x21: "busyRepeatRequest",
    0x22: "conditionsNotCorrect",
    0x24: "requestSequenceError",
    0x25: "noResponseFromSubnetComponent",
    0x26: "failurePreventsExecutionOfRequestedAction",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x36: "exceededNumberOfAttempts",
    0x37: "requiredTimeDelayNotExpired",
    0x70: "uploadDownloadNotAccepted",
    0x71: "transferDataSuspended",
    0x72: "generalProgrammingFailure",
    0x73: "wrongBlockSequenceCounter",
    0x78: "requestCorrectlyReceived-ResponsePending",
    0x7E: "subFunctionNotSupportedInActiveSession",
    0x7F: "serviceNotSupportedInActiveSession",
    0x81: "rpmTooHigh",
    0x82: "rpmTooLow",
    0x83: "engineIsRunning",
    0x84: "engineIsNotRunning",
    0x85: "engineRunTimeTooLow",
    0x86: "temperatureTooHigh",
    0x87: "temperatureTooLow",
    0x88: "vehicleSpeedTooHigh",
    0x89: "vehicleSpeedTooLow",
    0x8A: "throttle/PedalTooHigh",
    0x8B: "throttle/PedalTooLow",
    0x8C: "transmissionRangeNotInNeutral",
    0x8D: "transmissionRangeNotInGear",
    0x8F: "brakeSwitch(es)NotClosed",
    0x90: "shifterLeverNotInPark",
    0x91: "torqueConverterClutchLocked",
    0x92: "voltageTooHigh",
    0x93: "voltageTooLow",
}

NRC_HINTS = {
    0x11: "the ECU does not implement this service",
    0x12: "wrong sub-function for this ECU",
    0x13: "request length/format wrong",
    0x22: "preconditions not met (engine state, session, speed)",
    0x31: "identifier/parameter not supported or out of range",
    0x33: "needs SecurityAccess first",
    0x7E: "switch session first (uds_session extended=3)",
    0x7F: "switch session first (uds_session extended=3)",
}

SESSIONS = {1: "default", 2: "programming", 3: "extended diagnostic", 4: "safety system diagnostic"}
RESETS = {1: "hard reset", 2: "key off/on reset", 3: "soft reset", 4: "enable rapid power shutdown", 5: "disable rapid power shutdown"}

DIDS = {
    0xF180: ("boot software identification", "ascii"),
    0xF181: ("application software identification", "ascii"),
    0xF182: ("application data identification", "ascii"),
    0xF183: ("boot software fingerprint", "hex"),
    0xF184: ("application software fingerprint", "hex"),
    0xF186: ("active diagnostic session", "u8"),
    0xF187: ("manufacturer spare part number", "ascii"),
    0xF188: ("manufacturer ECU software number", "ascii"),
    0xF189: ("manufacturer ECU software version", "ascii"),
    0xF18A: ("system supplier identifier", "ascii"),
    0xF18B: ("ECU manufacturing date", "hex"),
    0xF18C: ("ECU serial number", "ascii"),
    0xF18E: ("manufacturer kit assembly part number", "ascii"),
    0xF190: ("VIN", "ascii"),
    0xF191: ("manufacturer ECU hardware number", "ascii"),
    0xF192: ("system supplier ECU hardware number", "ascii"),
    0xF193: ("system supplier ECU hardware version", "ascii"),
    0xF194: ("system supplier ECU software number", "ascii"),
    0xF195: ("system supplier ECU software version", "ascii"),
    0xF197: ("system name or engine type", "ascii"),
    0xF198: ("repair shop code / tester serial number", "ascii"),
    0xF199: ("programming date", "hex"),
    0xF19D: ("ECU installation date", "hex"),
    0xF19E: ("ODX file", "ascii"),
}
COMMON_DIDS = [0xF190, 0xF18C, 0xF187, 0xF189, 0xF18A, 0xF191, 0xF195, 0xF197]

DTC_STATUS_BITS = [
    "testFailed",
    "testFailedThisOperationCycle",
    "pendingDTC",
    "confirmedDTC",
    "testNotCompletedSinceLastClear",
    "testFailedSinceLastClear",
    "testNotCompletedThisOperationCycle",
    "warningIndicatorRequested",
]


class UdsError(ProtocolError):
    pass


class NegativeResponse(UdsError):
    def __init__(self, service: int, code: int):
        self.service = service
        self.code = code
        name = NRC.get(code, "unknown NRC")
        hint = NRC_HINTS.get(code)
        super().__init__(f"negative response to {SERVICES.get(service, f'service 0x{service:02X}')}: 0x{code:02X} {name}" + (f" ({hint})" if hint else ""))


def decode_did_value(did: int, data: bytes) -> Any:
    kind = DIDS.get(did, ("", "hex"))[1]
    if kind == "ascii":
        text = data.decode("latin-1").rstrip("\x00 ").strip()
        printable = all(32 <= ord(c) < 127 for c in text)
        return text if printable else data.hex(" ")
    if kind == "u8" and data:
        return {"value": data[0], "session": SESSIONS.get(data[0], "")}
    return data.hex(" ")


def decode_dtc3(b: bytes) -> dict[str, Any]:
    """3-byte UDS DTC. Formatted in SAE J2012 style (first two bytes) plus the failure type byte;
    that reading applies to ISO 15031-6 / J2012 DTC format ECUs (ReadDTC response DTCFormat 0x00 or 0x01)."""
    letter = "PCBU"[b[0] >> 6]
    code = f"{letter}{(b[0] >> 4) & 3}{b[0] & 0xF:X}{b[1]:02X}"
    return {"dtc": f"0x{int.from_bytes(b[:3], 'big'):06X}", "code": code, "failure_type": f"0x{b[2]:02X}", "text": f"{code}-{b[2]:02X}"}


def decode_status(s: int) -> list[str]:
    return [n for i, n in enumerate(DTC_STATUS_BITS) if s & (1 << i)]


class UdsClient:
    """UDS over one ISO-TP link. p2: normal response timeout; p2_star: after NRC 0x78."""

    def __init__(self, conn: "Connection", cfg: isotp.IsoTpConfig, p2: float = 1.0, p2_star: float = 5.0):
        self.conn = conn
        self.cfg = cfg
        self.p2 = p2
        self.p2_star = p2_star

    def request(self, payload: bytes, raise_nrc: bool = True, suppress_response: bool = False) -> bytes:
        """Send a request; return the positive response (or the negative one when raise_nrc=False)."""
        if not payload:
            raise UdsError("empty UDS request")
        sid = payload[0]
        self.conn.flush_input()
        isotp.send(self.conn, self.cfg, payload)
        if suppress_response:
            return b""
        wait = self.p2
        deadline_total = time.monotonic() + max(self.p2_star * 6, 30)
        while True:
            try:
                rsp = isotp.receive(self.conn, self.cfg, timeout=wait)
            except isotp.IsoTpError as e:
                if "no reply" in str(e):
                    raise UdsError(
                        f"no UDS reply to {SERVICES.get(sid, f'0x{sid:02X}')} from 0x{self.cfg.rx_id:X} within {wait} s "
                        "(check tx/rx ids, 11 vs 29-bit, bitrate, ignition on, and that the ECU speaks UDS rather than KWP2000/OBD only)"
                    ) from e
                raise
            if len(rsp) >= 3 and rsp[0] == 0x7F and rsp[1] == sid:
                if rsp[2] == 0x78:
                    wait = self.p2_star
                    if time.monotonic() > deadline_total:
                        raise UdsError("ECU kept answering 'response pending' (0x78) for too long")
                    continue
                if raise_nrc:
                    raise NegativeResponse(sid, rsp[2])
                return rsp
            if rsp and rsp[0] == sid + 0x40:
                return rsp
            if rsp and rsp[0] == 0x7F:
                continue  # NRC to some other service (old request), keep waiting
            raise UdsError(f"unexpected UDS response {rsp.hex(' ')} to request {payload.hex(' ')}")

    # ------------------------------------------------------------------ services
    def session(self, session: int = 1) -> dict[str, Any]:
        rsp = self.request(bytes([0x10, session]))
        out: dict[str, Any] = {"session": session, "name": SESSIONS.get(session, "vendor specific"), "raw": rsp.hex(" ")}
        if len(rsp) >= 6:
            out["p2_server_max_ms"] = int.from_bytes(rsp[2:4], "big")
            out["p2_star_server_max_ms"] = int.from_bytes(rsp[4:6], "big") * 10
            self.p2_star = max(self.p2_star, out["p2_star_server_max_ms"] / 1000 + 0.5)
        return out

    def ecu_reset(self, reset_type: int = 1) -> dict[str, Any]:
        rsp = self.request(bytes([0x11, reset_type]))
        out: dict[str, Any] = {"reset_type": reset_type, "name": RESETS.get(reset_type, "vendor specific"), "raw": rsp.hex(" ")}
        if reset_type == 4 and len(rsp) >= 3:
            out["power_down_time_s"] = rsp[2]
        return out

    def read_did(self, did: int) -> dict[str, Any]:
        rsp = self.request(bytes([0x22]) + did.to_bytes(2, "big"))
        if len(rsp) < 3 or int.from_bytes(rsp[1:3], "big") != did:
            raise UdsError(f"response does not echo DID 0x{did:04X}: {rsp.hex(' ')}")
        data = rsp[3:]
        return {"did": f"0x{did:04X}", "name": DIDS.get(did, ("",))[0], "value": decode_did_value(did, data), "raw": data.hex(" ")}

    def read_dtcs(self, sub: int = 0x02, status_mask: int = 0xFF) -> dict[str, Any]:
        if sub == 0x01:
            rsp = self.request(bytes([0x19, 0x01, status_mask]))
            fmt = {0: "ISO15031-6", 1: "ISO14229-1", 2: "SAE J1939-73", 3: "ISO11992-4", 4: "SAE J2012-DA WWH-OBD"}
            return {"availability_mask": f"0x{rsp[2]:02X}", "format": fmt.get(rsp[3], f"0x{rsp[3]:02X}"), "count": int.from_bytes(rsp[4:6], "big")}
        req = bytes([0x19, sub, status_mask]) if sub == 0x02 else bytes([0x19, sub])
        if sub not in (0x02, 0x0A):
            raise ValueError("sub must be 0x01, 0x02 or 0x0A")
        rsp = self.request(req)
        avail = rsp[2] if len(rsp) > 2 else 0
        recs = []
        body = rsp[3:]
        for i in range(0, len(body) - 3, 4):
            d = decode_dtc3(body[i : i + 3])
            d["status"] = f"0x{body[i + 3]:02X}"
            d["status_bits"] = decode_status(body[i + 3])
            recs.append(d)
        return {"sub_function": f"0x{sub:02X}", "availability_mask": f"0x{avail:02X}", "dtcs": recs, "count": len(recs)}

    def clear_dtcs(self, group: int = 0xFFFFFF) -> dict[str, Any]:
        rsp = self.request(bytes([0x14]) + group.to_bytes(3, "big"))
        return {"cleared_group": f"0x{group:06X}", "raw": rsp.hex(" ")}

    def tester_present(self, suppress: bool = False) -> dict[str, Any]:
        rsp = self.request(bytes([0x3E, 0x80 if suppress else 0x00]), suppress_response=suppress)
        return {"ok": True, "raw": rsp.hex(" ")}

    def security_access(self, level: int, key: bytes | None = None) -> dict[str, Any]:
        """level odd = requestSeed; even = sendKey (pass key). No key computation here."""
        if level % 2 == 0 and key is None:
            raise ValueError("sendKey (even level) needs the key bytes")
        rsp = self.request(bytes([0x27, level]) + (key or b""))
        out: dict[str, Any] = {"level": level, "raw": rsp.hex(" ")}
        if level % 2 == 1:
            seed = rsp[2:]
            out["seed"] = seed.hex(" ")
            out["already_unlocked"] = bool(seed) and not any(seed)
        else:
            out["unlocked"] = True
        return out
