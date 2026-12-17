import hashlib
import unittest

from astra.fuzzer import run_fuzz_campaign
from astra.grpc_auditor import GrpcSurfaceAuditor
from astra.slate_protocol import (
    FRONTEND_TO_CONTROL_SCHEMA,
    SLATE_MAGIC,
    SlateDissector,
    SlateHeader,
    encode_struct,
)
from astra.sxverity_ecc import SXVERITY_MAGIC, SxVerityHeader, build_ecc_stream, strip_ecc_stream


class TestAstraStarlinkRE(unittest.TestCase):
    def test_slate_header_pack_unpack(self):
        hdr = SlateHeader(SLATE_MAGIC, 0x9E41C218, 42, 0)
        raw = hdr.pack()
        self.assertEqual(len(raw), 20)
        unpacked = SlateHeader.unpack(raw)
        self.assertTrue(unpacked.magic_valid)
        self.assertEqual(unpacked.seq, 42)

    def test_slate_struct_decode_and_diff(self):
        d = SlateDissector()
        b1 = encode_struct(FRONTEND_TO_CONTROL_SCHEMA, {
            "app_reboot": False, "tilt_to_stowed": False,
            "start_dish_cable_test_requests": 0, "if_loopback_test_enabled": False,
            "now": 1000, "starlink_wifi_last_connected": 900,
        })
        b2 = encode_struct(FRONTEND_TO_CONTROL_SCHEMA, {
            "app_reboot": True, "tilt_to_stowed": True,
            "start_dish_cable_test_requests": 1, "if_loopback_test_enabled": False,
            "now": 1005, "starlink_wifi_last_connected": 900,
        })
        p1 = d.dissect(SlateHeader(SLATE_MAGIC, 0x9E41C218, 1, 0).pack() + b1, schema=FRONTEND_TO_CONTROL_SCHEMA)
        p2 = d.dissect(SlateHeader(SLATE_MAGIC, 0x9E41C218, 2, 0).pack() + b2, schema=FRONTEND_TO_CONTROL_SCHEMA)
        diffs = d.diff_states(p1.decoded_fields, p2.decoded_fields)
        self.assertIn("app_reboot", diffs)
        self.assertIn("tilt_to_stowed", diffs)

    def test_slate_fragment_reassembly(self):
        d = SlateDissector()
        body = encode_struct(FRONTEND_TO_CONTROL_SCHEMA, {
            "app_reboot": False, "tilt_to_stowed": True,
            "start_dish_cable_test_requests": 3, "if_loopback_test_enabled": True,
            "now": 2000, "starlink_wifi_last_connected": 1999,
        })
        f0 = SlateHeader(SLATE_MAGIC, 0x9E41C218, 99, 0).pack() + body[:10]
        f1 = SlateHeader(SLATE_MAGIC, 0x9E41C218, 99, 1).pack() + body[10:]
        full, dec = d.reassemble([f0, f1], schema=FRONTEND_TO_CONTROL_SCHEMA)
        self.assertEqual(full, body)
        self.assertTrue(dec["tilt_to_stowed"])

    def test_slate_anomaly_detection(self):
        d = SlateDissector()
        bad = SlateHeader(0xDEADBEEF, 0x11111111, -5, 0).pack() + b"\x00" * 24
        res = d.dissect(bad)
        self.assertTrue(any("INVALID_MAGIC" in a for a in res.anomalies))
        self.assertTrue(any("NEGATIVE_SEQ" in a for a in res.anomalies))

    def test_grpc_auditor_flags_critical_sw_update(self):
        rep = GrpcSurfaceAuditor().audit(plaintext_lan_exposed=True)
        sw = [f for f in rep["findings"] if f["rpc"] == "SoftwareUpdateRequest"][0]
        self.assertEqual(sw["severity"], "CRITICAL")
        self.assertEqual(sw["status"], "EXPOSED_PLAINTEXT")

    def test_grpc_auditor_mtls_protection(self):
        rep = GrpcSurfaceAuditor().audit()
        ctx = [f for f in rep["findings"] if f["rpc"] == "DishGetContextRequest"][0]
        self.assertEqual(ctx["status"], "PROTECTED_MTLS")

    def test_sxverity_header_roundtrip(self):
        rh = hashlib.sha256(b"test").digest()
        hdr = SxVerityHeader(SXVERITY_MAGIC, 2, 1, rh, b"\x01" * 32, b"\x02" * 64)
        parsed = SxVerityHeader.unpack(hdr.pack())
        self.assertTrue(parsed.valid_magic)
        self.assertEqual(parsed.root_hash, rh)

    def test_ecc_strip_and_md5_verification(self):
        data = b"STARLINK_FIT_KERNEL_" * 10
        stream = build_ecc_stream(data, block_size=64)
        recovered, ok = strip_ecc_stream(stream, block_size=64)
        self.assertTrue(ok)
        self.assertEqual(recovered, data)

    def test_fuzz_campaign_zero_crashes(self):
        rep = run_fuzz_campaign(seed=47, iterations=250)
        self.assertEqual(rep.unhandled_crashes, 0)
        self.assertEqual(rep.gate, "PASS")
        self.assertEqual(rep.score, 100)

    def test_short_header_raises(self):
        with self.assertRaises(ValueError):
            SlateHeader.unpack(b"\x00\x01\x02")


if __name__ == "__main__":
    unittest.main()
