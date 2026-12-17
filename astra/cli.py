"""A.S.T.R.A. CLI - SpaceX Starlink User Terminal Reverse-Engineering & Protocol Auditor."""
from __future__ import annotations

import argparse
import hashlib
import json

from astra.fuzzer import run_fuzz_campaign
from astra.grpc_auditor import GrpcSurfaceAuditor
from astra.slate_protocol import (
    FRONTEND_TO_CONTROL_SCHEMA,
    SLATE_MAGIC,
    SlateDissector,
    SlateHeader,
    encode_struct,
)
from astra.sxverity_ecc import EMMC_PARTITIONS, SXVERITY_MAGIC, SxVerityHeader, build_ecc_stream, strip_ecc_stream


def cmd_slate_decode() -> None:
    print("========================================================================")
    print(" A.S.T.R.A. v1.0.0 | Starlink Slate Sharing UDP IPC Protocol Dissector")
    print(" Target: user_terminal_frontend -> user_terminal_control (127.0.0.1:6501)")
    print("========================================================================")
    dissector = SlateDissector()
    body1 = encode_struct(FRONTEND_TO_CONTROL_SCHEMA, {
        "app_reboot": False,
        "tilt_to_stowed": False,
        "start_dish_cable_test_requests": 0,
        "if_loopback_test_enabled": True,
        "now": 1765961340,
        "starlink_wifi_last_connected": 1765961200,
    })
    body2 = encode_struct(FRONTEND_TO_CONTROL_SCHEMA, {
        "app_reboot": False,
        "tilt_to_stowed": True,
        "start_dish_cable_test_requests": 1,
        "if_loopback_test_enabled": True,
        "now": 1765961345,
        "starlink_wifi_last_connected": 1765961344,
    })
    pkt1 = SlateHeader(SLATE_MAGIC, 0x9E41C218, 1041, 0).pack() + body1
    pkt2 = SlateHeader(SLATE_MAGIC, 0x9E41C218, 1042, 0).pack() + body2

    r1 = dissector.dissect(pkt1, port=6501, schema=FRONTEND_TO_CONTROL_SCHEMA)
    r2 = dissector.dissect(pkt2, port=6501, schema=FRONTEND_TO_CONTROL_SCHEMA)
    print(f"[+] Frame #1 | BwpType=0x{r1.header.bwp_type:08x} | Crc=0x{r1.header.crc:08x} | Seq={r1.header.seq} | Frame={r1.header.frame}")
    print(f"    Service: {r1.service_name} (UDP:{r1.port}) | Anomalies: {r1.anomalies or 'NONE'}")
    print(f"    Decoded: {json.dumps(r1.decoded_fields)}")
    print(f"[+] Frame #2 | BwpType=0x{r2.header.bwp_type:08x} | Crc=0x{r2.header.crc:08x} | Seq={r2.header.seq} | Frame={r2.header.frame}")
    diffs = dissector.diff_states(r1.decoded_fields, r2.decoded_fields)
    print(f"[!] State Delta Detected ({len(diffs)} fields changed):")
    for k, (old, new) in diffs.items():
        print(f"    - {k}: {old} -> {new}")

    # Fragmented MTU reassembly demo
    frag0 = SlateHeader(SLATE_MAGIC, 0x9E41C218, 1043, 0).pack() + body2[:12]
    frag1 = SlateHeader(SLATE_MAGIC, 0x9E41C218, 1043, 1).pack() + body2[12:]
    full, dec = dissector.reassemble([frag0, frag1], port=6501, schema=FRONTEND_TO_CONTROL_SCHEMA)
    print(f"[+] Multi-Frame MTU Reassembly (Seq=1043, 2 fragments -> {len(full)}B): tilt_to_stowed={dec['tilt_to_stowed']}")


def cmd_grpc_audit() -> None:
    print("========================================================================")
    print(" A.S.T.R.A. v1.0.0 | SpaceX.API.Device.Device/Handle gRPC Surface Audit")
    print("========================================================================")
    report = GrpcSurfaceAuditor().audit(plaintext_lan_exposed=True, reflection_enabled=True)
    print(f"Target: {report['target']} | Reflection: {report['reflection_enabled']}")
    print(f"Severity Summary: {report['severity_counts']}")
    print("-" * 72)
    for f in report["findings"]:
        print(f"[{f['severity']:<8}] ID={f['field_id']} {f['rpc']:<24} | {f['status']:<18} | Auth={f['auth']}")
        print(f"           Impact: {f['impact']}")


def cmd_sxverity_inspect() -> None:
    print("========================================================================")
    print(" A.S.T.R.A. v1.0.0 | sxverity & Reed-Solomon ECC Firmware Inspector")
    print("========================================================================")
    root_hash = hashlib.sha256(b"starlink-sx-runtime-squashfs-v2026").digest()
    hdr = SxVerityHeader(
        magic=SXVERITY_MAGIC,
        version=2,
        flags=0x0001,
        root_hash=root_hash,
        public_key=b"\xAA" * 32,
        signature=b"\xBB" * 64,
    )
    parsed = SxVerityHeader.unpack(hdr.pack())
    print(f"[+] sxverity Header | Magic={parsed.magic.decode()} | Valid={parsed.valid_magic} | Ver={parsed.version} | Flags=0x{parsed.flags:04x}")
    print(f"    RootHash (SHA-256): {parsed.root_hash.hex()[:32]}...")
    sample_fit = b"FIT_UIMAGE_KERNEL_HEADER_" + b"PAYLOAD_" * 14
    ecc_stream = build_ecc_stream(sample_fit, block_size=64)
    recovered, md5_ok = strip_ecc_stream(ecc_stream, block_size=64)
    print(f"[+] unecc Stripping | RawECC={len(ecc_stream)}B -> CleanFIT={len(recovered)}B | MD5 Verified={md5_ok}")
    print("[+] eMMC A/B Secure Boot & Partition Map:")
    for part in EMMC_PARTITIONS:
        print(f"    - {part['slot']:<16} @ {part['offset']:<12} ({part['size']:<13}) -> {part['protection']}")


def cmd_fuzz_sim() -> None:
    print("========================================================================")
    print(" A.S.T.R.A. v1.0.0 | Slate & sxverity Mutation Fuzzer + Scorecard")
    print("========================================================================")
    rep = run_fuzz_campaign(seed=47, iterations=250)
    print(f"[+] Total Mutated Cases : {rep.total_cases}")
    print(f"[+] Valid Frames Passed : {rep.accepted_valid}")
    print(f"[+] Malformed Rejected  : {rep.rejected_malformed}")
    print(f"[+] Unhandled Crashes   : {rep.unhandled_crashes}")
    print(f"[+] Security Scorecard  : {rep.score}/100 (Grade {rep.grade}) | Gate: {rep.gate}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="astra", description="A.S.T.R.A. Starlink Terminal RE & Protocol Auditor")
    parser.add_argument("command", choices=["slate-decode", "grpc-audit", "sxverity-inspect", "fuzz-sim"])
    args = parser.parse_args()
    if args.command == "slate-decode":
        cmd_slate_decode()
    elif args.command == "grpc-audit":
        cmd_grpc_audit()
    elif args.command == "sxverity-inspect":
        cmd_sxverity_inspect()
    elif args.command == "fuzz-sim":
        cmd_fuzz_sim()


if __name__ == "__main__":
    main()
