"""SpaceX.API.Device.Device/Handle gRPC Surface & Auth Boundary Auditor."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class GrpcMethodSpec:
    field_id: int
    name: str
    implemented: bool
    requires_mtls: bool
    requires_app_auth: bool
    impact: str
    severity: str
    notes: str


STARLINK_GRPC_SURFACE: List[GrpcMethodSpec] = [
    GrpcMethodSpec(1004, "GetStatusRequest", True, False, False, "Telemetry disclosure (uptime, SNR, obstruction, GPS)", "LOW", "Exposed on plaintext 192.168.100.1:9200 for Starlink mobile app"),
    GrpcMethodSpec(1008, "GetDeviceInfoRequest", True, False, False, "Hardware revision, software version, country code, ID", "LOW", "Exposed on plaintext gRPC reflection & app channel"),
    GrpcMethodSpec(1001, "RebootRequest", True, False, False, "Unauthenticated remote dish reboot (DoS)", "HIGH", "Reachable on LAN plaintext channel without AuthenticateRequest"),
    GrpcMethodSpec(1011, "FactoryResetRequest", True, False, False, "Unauthenticated factory reset wiping router/dish state", "HIGH", "Reachable on plaintext channel; destructive state reset"),
    GrpcMethodSpec(2002, "DishStowRequest", True, False, False, "Physical actuator stow disrupting satellite link", "HIGH", "Unauthenticated plaintext RPC on user_terminal_frontend"),
    GrpcMethodSpec(1033, "SoftwareUpdateRequest", True, False, False, "Triggers firmware/software update bundle ingestion", "CRITICAL", "Implemented & reachable without mTLS; primary fuzz/RCE target"),
    GrpcMethodSpec(1010, "SetTrustedKeysRequest", False, True, True, "SSH/agent trusted public key injection", "INFO", "Defined in SpaceX.API.Device.Request; stubbed/unimplemented in UT binary"),
    GrpcMethodSpec(1012, "GetHeapDumpRequest", False, True, True, "Process heap memory exfiltration", "INFO", "Defined in protobuf; unimplemented in user_terminal_frontend"),
    GrpcMethodSpec(2003, "DishGetContextRequest", True, True, True, "Low-level RF & terminal operational context", "MEDIUM", "Gated behind mutual TLS + AuthenticateRequest"),
    GrpcMethodSpec(2009, "DishGetEmcRequest", True, True, True, "EMC regulatory & calibration parameters", "MEDIUM", "Gated behind mutual TLS + AuthenticateRequest"),
]


class GrpcSurfaceAuditor:
    """Audits SpaceX.API.Device.Device/Handle exposure across plaintext vs mTLS."""

    def audit(self, plaintext_lan_exposed: bool = True, reflection_enabled: bool = True) -> Dict[str, object]:
        findings: List[Dict[str, object]] = []
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        for spec in STARLINK_GRPC_SURFACE:
            if spec.implemented and not spec.requires_mtls and plaintext_lan_exposed:
                status = "EXPOSED_PLAINTEXT"
            elif spec.implemented and spec.requires_mtls:
                status = "PROTECTED_MTLS"
            else:
                status = "UNIMPLEMENTED_STUB"

            severity_counts[spec.severity] += 1
            findings.append({
                "field_id": spec.field_id,
                "rpc": spec.name,
                "status": status,
                "severity": spec.severity,
                "auth": "NONE" if not spec.requires_mtls else "mTLS+AppAuth",
                "impact": spec.impact,
                "notes": spec.notes,
            })

        return {
            "service": "SpaceX.API.Device.Device/Handle",
            "target": "user_terminal_frontend (192.168.100.1:9200)",
            "reflection_enabled": reflection_enabled,
            "plaintext_lan_exposed": plaintext_lan_exposed,
            "severity_counts": severity_counts,
            "findings": findings,
        }
