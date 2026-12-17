"""Deterministic Slate & sxverity Parser Mutation Fuzzer + Security Scorecard."""
from __future__ import annotations

import os
import random
from dataclasses import dataclass
from typing import Dict, List

from astra.slate_protocol import SLATE_MAGIC, SlateDissector, SlateHeader, FRONTEND_TO_CONTROL_SCHEMA, encode_struct
from astra.sxverity_ecc import SxVerityHeader, SXVERITY_MAGIC


@dataclass
class FuzzReport:
    total_cases: int
    rejected_malformed: int
    accepted_valid: int
    unhandled_crashes: int
    score: int
    grade: str
    gate: str
    findings: List[str]


def run_fuzz_campaign(seed: int = 47, iterations: int = 250) -> FuzzReport:
    rng = random.Random(seed)
    dissector = SlateDissector()
    base_body = encode_struct(FRONTEND_TO_CONTROL_SCHEMA, {
        "app_reboot": False,
        "tilt_to_stowed": False,
        "start_dish_cable_test_requests": 1,
        "if_loopback_test_enabled": True,
        "now": 1765961340,
        "starlink_wifi_last_connected": 1765961300,
    })

    rejected = 0
    accepted = 0
    crashes = 0
    findings: List[str] = []

    for i in range(iterations):
        mode = i % 5
        if mode == 0:
            pkt = SlateHeader(SLATE_MAGIC, 0x9E41C218, i + 1, 0).pack() + base_body
        elif mode == 1:
            pkt = SlateHeader(rng.randint(0, 0xFFFFFFFF), 0x9E41C218, i + 1, 0).pack() + base_body
        elif mode == 2:
            pkt = SlateHeader(SLATE_MAGIC, 0xDEADBEEF, -rng.randint(1, 9999), 0).pack() + base_body
        elif mode == 3:
            pkt = SlateHeader(SLATE_MAGIC, 0x9E41C218, i + 1, 0).pack() + base_body[:rng.randint(1, 10)]
        else:
            pkt = os.urandom(rng.randint(4, 19))

        try:
            res = dissector.dissect(pkt, port=6501, schema=FRONTEND_TO_CONTROL_SCHEMA)
            if res.anomalies:
                rejected += 1
            else:
                accepted += 1
        except ValueError:
            rejected += 1
        except Exception as exc:
            crashes += 1
            findings.append(f"Unhandled crash at iter {i}: {exc}")

    # Test sxverity malformed header rejection
    try:
        bad_sx = SxVerityHeader(b"badmagic", 1, 0, b"\x00" * 32, b"\x00" * 32, b"\x00" * 64)
        if not bad_sx.valid_magic:
            rejected += 1
    except Exception as exc:
        crashes += 1
        findings.append(f"sxverity crash: {exc}")

    total = iterations + 1
    score = 100 if crashes == 0 else max(0, 100 - crashes * 15)
    grade = "A+" if score >= 95 else ("B" if score >= 80 else "C")
    gate = "PASS" if crashes == 0 else "BLOCKED"
    return FuzzReport(
        total_cases=total,
        rejected_malformed=rejected,
        accepted_valid=accepted,
        unhandled_crashes=crashes,
        score=score,
        grade=grade,
        gate=gate,
        findings=findings,
    )
