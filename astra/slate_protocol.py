"""SpaceX Starlink Slate Sharing UDP IPC Protocol Dissector & Reassembler.

Implements the packed big-endian SlateHeader and service_directory / struct
schema decoder documented in Starlink User Terminal firmware research.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

SLATE_MAGIC = 0x00000120
SLATE_HEADER_STRUCT = struct.Struct(">IIqI")  # BwpType(4), Crc(4), Seq(8), Frame(4) = 20 bytes
DEFAULT_MTU_PAYLOAD = 1480

TYPE_FORMATS: Dict[str, Tuple[str, int]] = {
    "bool": ("?", 1),
    "uint8": ("B", 1),
    "int8": ("b", 1),
    "uint16": (">H", 2),
    "int16": (">h", 2),
    "uint32": (">I", 4),
    "int32": (">i", 4),
    "uint64": (">Q", 8),
    "int64": (">q", 8),
    "float32": (">f", 4),
    "float64": (">d", 8),
}

KNOWN_SERVICES: Dict[int, Dict[str, Any]] = {
    6500: {"name": "control_to_frontend", "sender": "user_terminal_control", "receiver": "user_terminal_frontend", "crc": 0xBCAA3F2F},
    6501: {"name": "frontend_to_control", "sender": "user_terminal_frontend", "receiver": "user_terminal_control", "crc": 0x9E41C218},
    27012: {"name": "software_update_to_control", "sender": "software_update", "receiver": "user_terminal_control", "crc": 0x44A10E92},
    27013: {"name": "control_to_software_update", "sender": "user_terminal_control", "receiver": "software_update", "crc": 0x7719B304},
}

FRONTEND_TO_CONTROL_SCHEMA: List[Tuple[str, str]] = [
    ("app_reboot", "bool"),
    ("tilt_to_stowed", "bool"),
    ("start_dish_cable_test_requests", "uint32"),
    ("if_loopback_test_enabled", "bool"),
    ("now", "int64"),
    ("starlink_wifi_last_connected", "int64"),
]


@dataclass
class SlateHeader:
    bwp_type: int
    crc: int
    seq: int
    frame: int

    @property
    def magic_valid(self) -> bool:
        return self.bwp_type == SLATE_MAGIC

    def pack(self) -> bytes:
        return SLATE_HEADER_STRUCT.pack(self.bwp_type, self.crc, self.seq, self.frame)

    @classmethod
    def unpack(cls, data: bytes) -> "SlateHeader":
        if len(data) < SLATE_HEADER_STRUCT.size:
            raise ValueError(f"Packet too short for SlateHeader: {len(data)} < {SLATE_HEADER_STRUCT.size}")
        bwp_type, crc, seq, frame = SLATE_HEADER_STRUCT.unpack_from(data, 0)
        return cls(bwp_type=bwp_type, crc=crc, seq=seq, frame=frame)


@dataclass
class SlatePacket:
    header: SlateHeader
    payload: bytes
    port: int = 6501
    service_name: str = "frontend_to_control"
    decoded_fields: Dict[str, Any] = field(default_factory=dict)
    anomalies: List[str] = field(default_factory=list)


def encode_struct(schema: List[Tuple[str, str]], values: Dict[str, Any]) -> bytes:
    buf = bytearray()
    for fname, ftype in schema:
        fmt, _ = TYPE_FORMATS[ftype]
        buf.extend(struct.pack(fmt, values[fname]))
    return bytes(buf)


def decode_struct(schema: List[Tuple[str, str]], payload: bytes) -> Dict[str, Any]:
    offset = 0
    out: Dict[str, Any] = {}
    for fname, ftype in schema:
        fmt, size = TYPE_FORMATS[ftype]
        if offset + size > len(payload):
            raise ValueError(f"Truncated Slate payload at field '{fname}' (need {offset + size}, got {len(payload)})")
        (val,) = struct.unpack_from(fmt, payload, offset)
        out[fname] = val
        offset += size
    return out


class SlateDissector:
    """Decodes, reassembles fragmented UDP Slate frames, and detects anomalies."""

    def __init__(self) -> None:
        self._fragments: Dict[Tuple[int, int], Dict[int, bytes]] = {}
        self._last_seq: Dict[int, int] = {}

    def dissect(self, raw: bytes, port: int = 6501, schema: Optional[List[Tuple[str, str]]] = None) -> SlatePacket:
        hdr = SlateHeader.unpack(raw)
        body = raw[SLATE_HEADER_STRUCT.size:]
        svc = KNOWN_SERVICES.get(port, {"name": f"udp_{port}", "crc": hdr.crc})
        anomalies: List[str] = []

        if not hdr.magic_valid:
            anomalies.append(f"INVALID_MAGIC: expected 0x{SLATE_MAGIC:08x}, got 0x{hdr.bwp_type:08x}")
        if hdr.crc != svc.get("crc", hdr.crc):
            anomalies.append(f"CRC_MISMATCH: expected 0x{svc['crc']:08x}, got 0x{hdr.crc:08x}")
        if hdr.seq < 0:
            anomalies.append(f"NEGATIVE_SEQ: {hdr.seq}")

        prev_seq = self._last_seq.get(port)
        if prev_seq is not None:
            if hdr.seq <= prev_seq and hdr.frame == 0:
                anomalies.append(f"SEQ_REPLAY_OR_REORDER: prev={prev_seq}, curr={hdr.seq}")
            elif hdr.seq > prev_seq + 1:
                anomalies.append(f"SEQ_GAP: missed {hdr.seq - prev_seq - 1} frame(s)")
        self._last_seq[port] = hdr.seq

        decoded: Dict[str, Any] = {}
        if schema and hdr.frame == 0 and not anomalies:
            try:
                decoded = decode_struct(schema, body)
            except ValueError as exc:
                anomalies.append(f"SCHEMA_TRUNCATION: {exc}")

        return SlatePacket(
            header=hdr,
            payload=body,
            port=port,
            service_name=svc["name"],
            decoded_fields=decoded,
            anomalies=anomalies,
        )

    def reassemble(self, packets: List[bytes], port: int = 6501, schema: Optional[List[Tuple[str, str]]] = None) -> Tuple[bytes, Dict[str, Any]]:
        frames: Dict[int, bytes] = {}
        seq_ref: Optional[int] = None
        for raw in packets:
            hdr = SlateHeader.unpack(raw)
            if not hdr.magic_valid:
                raise ValueError(f"Invalid Slate magic 0x{hdr.bwp_type:08x}")
            if seq_ref is None:
                seq_ref = hdr.seq
            elif hdr.seq != seq_ref:
                raise ValueError(f"Mixed sequence numbers during reassembly: {seq_ref} vs {hdr.seq}")
            frames[hdr.frame] = raw[SLATE_HEADER_STRUCT.size:]

        expected = list(range(len(frames)))
        if sorted(frames.keys()) != expected:
            raise ValueError(f"Missing fragment(s): got {sorted(frames.keys())}, expected {expected}")

        full_payload = b"".join(frames[i] for i in expected)
        decoded = decode_struct(schema, full_payload) if schema else {}
        return full_payload, decoded

    @staticmethod
    def diff_states(prev: Dict[str, Any], curr: Dict[str, Any]) -> Dict[str, Tuple[Any, Any]]:
        diffs: Dict[str, Tuple[Any, Any]] = {}
        for k in set(prev.keys()) | set(curr.keys()):
            if prev.get(k) != curr.get(k):
                diffs[k] = (prev.get(k), curr.get(k))
        return diffs
