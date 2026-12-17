# A.S.T.R.A. v1.0.0 — SpaceX Starlink User Terminal Reverse-Engineering & Protocol Auditor

**Author:** Mr. Girish Ramesh Kukreja, Cybersecurity Researcher  
**Zero-dependency Python 3** protocol dissector, gRPC attack surface auditor, `sxverity`/ECC firmware inspector, and deterministic mutation fuzzer for SpaceX Starlink User Terminal (UT) internals.

---

## Architecture & Reverse-Engineered Surfaces

1. **Slate Sharing UDP IPC Dissector (`astra/slate_protocol.py`)**
   - Decodes SpaceX's packed big-endian 20-byte `SlateHeader` (`BwpType` magic `0x00000120`, `Crc`, `Seq`, `Frame`).
   - Maps `service_directory` loopback channels (`control_to_frontend:6500`, `frontend_to_control:6501`, `software_update_to_control:27012`, `control_to_software_update:27013`).
   - Reassembles multi-frame fragmented UDP messages across 1500-byte MTU boundaries, detects sequence replays/gaps, and diffs consecutive `FrontendToControl` state snapshots.

2. **`SpaceX.API.Device.Device/Handle` gRPC Surface Auditor (`astra/grpc_auditor.py`)**
   - Audits plaintext LAN gRPC exposure (`192.168.100.1:9200`) vs mutual-TLS + `AuthenticateRequest` protected channels.
   - Flags unauthenticated reachable RPCs (`SoftwareUpdateRequest` [CRITICAL], `FactoryResetRequest`, `RebootRequest`, `DishStowRequest` [HIGH]) vs mTLS-gated (`DishGetContextRequest`, `DishGetEmcRequest`) and stubbed (`SetTrustedKeysRequest`, `GetHeapDumpRequest`) handlers.

3. **`sxverity` & Reed-Solomon ECC Firmware Inspector (`astra/sxverity_ecc.py`)**
   - Parses `sxverity` dm-verity headers (`sxverity` magic, version, flags, SHA-256 root hash, ED25519 public key & signature).
   - Strips custom SpaceX ECC framing (`*` data blocks, `$` terminal block, `F` footer with MD5 verification) to recover clean FIT/kernel payloads.
   - Maps eMMC A/B secure boot partitions (`bootfip0..3`, `fip a.0/b.0`, `linux a/b`, `sx runtime`, `dish_cfg`/`edr` LUKS).

4. **Deterministic Mutation Fuzzer & Security Scorecard (`astra/fuzzer.py`)**
   - Runs 251 mutated `SlateHeader`, truncated struct, and `sxverity` test cases to verify zero unhandled parser crashes (`100/100`, Grade `A+`, `PASS` gate).

---

## Live Operational Terminal Screenshots

### 1. Slate Sharing UDP IPC Protocol Dissector & MTU Reassembly
![Slate Dissector](docs/images/01_slate_dissector.png)

### 2. `SpaceX.API.Device.Device/Handle` gRPC Attack Surface Audit
![gRPC Surface Audit](docs/images/02_grpc_surface_audit.png)

### 3. `sxverity` & Reed-Solomon ECC Firmware Inspector
![sxverity ECC Inspector](docs/images/03_sxverity_ecc_inspector.png)

### 4. Mutation Fuzzer Scorecard & Unit Tests (`10/10` Passing)
![Fuzzer and Unit Tests](docs/images/04_fuzz_scorecard_tests.png)

---

## Quick Start

```bash
git clone https://github.com/kukrejaagirish/astra-starlink-re.git
cd astra-starlink-re

# 1. Dissect Starlink Slate IPC frames & reassemble MTU fragments
python3 -m astra.cli slate-decode

# 2. Audit SpaceX.API.Device.Device/Handle gRPC exposure
python3 -m astra.cli grpc-audit

# 3. Inspect sxverity header, strip ECC framing, and map eMMC A/B slots
python3 -m astra.cli sxverity-inspect

# 4. Run deterministic mutation fuzzer & unit tests
python3 -m astra.cli fuzz-sim
python3 -m unittest -v tests/test_astra.py
```

---

## Research References
- Quarkslab Starlink User Terminal Firmware & Runtime Research (`starlink-tools`, `SlateHeader`, `sxverity`, `unecc`)
- `SpaceX.API.Device.Device` gRPC Protobuf Specifications
- KU Leuven COSIC Starlink User Terminal Boot Chain Analysis

*Built for defensive protocol analysis, embedded firmware auditing, and authorized security research.*
