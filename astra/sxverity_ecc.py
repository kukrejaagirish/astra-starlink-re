"""SpaceX Starlink Firmware Integrity (sxverity + unecc) & Boot-Chain Analyzer."""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Dict, List, Tuple

SXVERITY_MAGIC = b"sxverity"
SXVERITY_HEADER_STRUCT = struct.Struct(">8sII32s32s64s")  # magic, version, flags, root_hash, pubkey, ed25519_sig (144 bytes)

EMMC_PARTITIONS: List[Dict[str, str]] = [
    {"slot": "bootfip0..3", "offset": "0x0000_0000", "size": "1 MB x4", "protection": "ARM TF-A Root of Trust (ROM)"},
    {"slot": "fip a.0 / b.0", "offset": "0x0060_0000", "size": "1 MB x2", "protection": "ARM TF-A FIP (BL2/BL31/BL33 U-Boot)"},
    {"slot": "linux a / b", "offset": "0x0100_0000", "size": "32 MB x2", "protection": "FIT Image + Custom Reed-Solomon ECC + U-Boot Sig"},
    {"slot": "sx (runtime)", "offset": "0x0500_0000", "size": "A/B SquashFS", "protection": "sxverity (dm-verity + ED25519 4x header)"},
    {"slot": "dish_cfg / edr", "offset": "dynamic", "size": "RW persistent", "protection": "LUKS Encrypted Block Device"},
]


@dataclass
class SxVerityHeader:
    magic: bytes
    version: int
    flags: int
    root_hash: bytes
    public_key: bytes
    signature: bytes

    @property
    def valid_magic(self) -> bool:
        return self.magic == SXVERITY_MAGIC

    def pack(self) -> bytes:
        return SXVERITY_HEADER_STRUCT.pack(
            self.magic, self.version, self.flags, self.root_hash, self.public_key, self.signature
        )

    @classmethod
    def unpack(cls, data: bytes) -> "SxVerityHeader":
        if len(data) < SXVERITY_HEADER_STRUCT.size:
            raise ValueError(f"sxverity header too short: {len(data)} < {SXVERITY_HEADER_STRUCT.size}")
        magic, ver, flags, rhash, pub, sig = SXVERITY_HEADER_STRUCT.unpack_from(data, 0)
        return cls(magic=magic, version=ver, flags=flags, root_hash=rhash, public_key=pub, signature=sig)


def build_ecc_stream(payload: bytes, block_size: int = 64) -> bytes:
    """Constructs a synthetic SpaceX ECC-framed stream (* data blocks, $ final block, footer MD5)."""
    out = bytearray()
    out.extend(b"SXECCv1\x00")  # Header block (a)
    chunks = [payload[i:i + block_size] for i in range(0, len(payload), block_size)] or [b""]
    for idx, chunk in enumerate(chunks):
        marker = b"$" if idx == len(chunks) - 1 else b"*"
        padded = chunk.ljust(block_size, b"\x00")
        ecc_tag = hashlib.sha256(padded).digest()[:8]
        out.extend(marker + struct.pack(">H", len(chunk)) + padded + ecc_tag)
    md5_digest = hashlib.md5(payload).digest()
    out.extend(b"F" + struct.pack(">I", len(payload)) + md5_digest)
    return bytes(out)


def strip_ecc_stream(stream: bytes, block_size: int = 64) -> Tuple[bytes, bool]:
    """Strips SpaceX ECC framing and verifies reconstructed payload MD5."""
    if not stream.startswith(b"SXECCv1\x00"):
        raise ValueError("Invalid ECC header magic")
    pos = 8
    recovered = bytearray()
    record_len = 1 + 2 + block_size + 8
    while pos < len(stream):
        marker = stream[pos:pos + 1]
        if marker in (b"*", b"$"):
            (chunk_len,) = struct.unpack_from(">H", stream, pos + 1)
            chunk = stream[pos + 3:pos + 3 + chunk_len]
            recovered.extend(chunk)
            pos += record_len
            if marker == b"$":
                break
        else:
            raise ValueError(f"Unexpected ECC block marker at {pos}: {marker!r}")

    if stream[pos:pos + 1] != b"F":
        raise ValueError("Missing ECC footer block")
    (expected_size,) = struct.unpack_from(">I", stream, pos + 1)
    expected_md5 = stream[pos + 5:pos + 21]
    payload = bytes(recovered[:expected_size])
    md5_ok = hashlib.md5(payload).digest() == expected_md5
    return payload, md5_ok
