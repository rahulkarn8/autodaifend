"""
AttackTreeGenerator v2 – Audit-Safe, Deterministic
=================================================

Design principles:
- Deterministic (NO AI decision making)
- Stable, traceable node IDs
- ISO 21434 semantic tagging
- UNECE R155 CSMS evidence ready
- Self-healing aware (kill / isolate / rollback hooks)
"""

from __future__ import annotations
from typing import Dict, Any, List
import hashlib

from app.models.threat import Threat, AttackTree, ThreatLevel


# ==========================================================
# Utilities
# ==========================================================

def _stable_node_id(threat_id: str, name: str) -> str:
    """Generate deterministic, namespaced node ID"""
    base = f"{threat_id}:{name}"
    return hashlib.sha256(base.encode()).hexdigest()[:16]


def _base_node(
    threat: Threat,
    name: str,
    label: str,
    node_type: str,
    *,
    cwe: List[str] | None = None,
    iso21434_tags: List[str] | None = None,
    mitigated_by: List[str] | None = None,
    response_actions: List[str] | None = None
) -> Dict[str, Any]:
    """Standardized attack tree node schema"""
    return {
        "id": _stable_node_id(threat.threat_id, name),
        "label": label,
        "type": node_type,
        "cwe": cwe or [],
        "iso21434_tags": iso21434_tags or [],
        "mitigated_by": mitigated_by or [],
        "response_actions": response_actions or [],
        "children": []
    }


# ==========================================================
# AttackTreeGenerator v2
# ==========================================================

class AttackTreeGenerator:
    """
    Attack tree generator (audit-safe).

    Output is consumed by:
    - Cybersecurity Case generator
    - ISO 21434 traceability matrix
    - UNECE R155 CSMS evidence pack
    - AutoDaifend self-healing planner
    """

    GENERATOR_ID = "attack_tree_generator_v2"
    GENERATION_METHOD = "deterministic"

    # ------------------------------------------------------
    # Public API
    # ------------------------------------------------------

    def generate_attack_tree(self, threat: Threat) -> AttackTree:
        root = _base_node(
            threat,
            name="ROOT",
            label=threat.title,
            node_type="OR",
            iso21434_tags=["ThreatScenario", "RiskAssessment"]
        )

        attack_vector = (threat.attack_vector or "").lower()

        if "can" in attack_vector:
            root["children"] = self._can_tree(threat)
        elif "ota" in attack_vector:
            root["children"] = self._ota_tree(threat)
        elif "v2x" in attack_vector:
            root["children"] = self._v2x_tree(threat)
        else:
            root["children"] = self._generic_tree(threat)

        return AttackTree(
            name=f"Attack Tree – {threat.threat_id}",
            description=f"Deterministic attack tree for {threat.title}",
            root_node=root,
            generated_by=self.GENERATOR_ID,
            generation_method=self.GENERATION_METHOD,
            ai_assisted=False
        )

    # ------------------------------------------------------
    # CAN BUS
    # ------------------------------------------------------

    def _can_tree(self, threat: Threat) -> List[Dict[str, Any]]:
        physical_access = _base_node(
            threat,
            "CAN_PHYSICAL_ACCESS",
            "Gain physical access to CAN bus",
            "AND",
            iso21434_tags=["AttackPath"],
            response_actions=["ISOLATE"]
        )

        physical_access["children"] = [
            _base_node(threat, "CAN_INTERIOR", "Access vehicle interior", "LEAF"),
            _base_node(threat, "CAN_LOCATE", "Locate CAN wiring or port", "LEAF"),
            _base_node(threat, "CAN_CONNECT", "Connect to CAN bus", "LEAF")
        ]

        inject = _base_node(
            threat,
            "CAN_INJECT",
            "Inject malicious CAN messages",
            "LEAF",
            cwe=["CWE-306"],
            iso21434_tags=["ThreatScenario"],
            mitigated_by=["CTRL-CAN-AUTH", "CTRL-CAN-IDS"],
            response_actions=["ISOLATE"]
        )

        return [physical_access, inject]

    # ------------------------------------------------------
    # OTA
    # ------------------------------------------------------

    def _ota_tree(self, threat: Threat) -> List[Dict[str, Any]]:
        compromise = _base_node(
            threat,
            "OTA_COMPROMISE",
            "Compromise OTA delivery path",
            "OR",
            iso21434_tags=["AttackPath"],
            response_actions=["KILL", "ROLLBACK"]
        )

        compromise["children"] = [
            _base_node(
                threat,
                "OTA_SERVER",
                "Compromise OTA server",
                "LEAF",
                cwe=["CWE-306", "CWE-798"],
                mitigated_by=["CTRL-OTA-SERVER-HARDENING"]
            ),
            _base_node(
                threat,
                "OTA_MITM",
                "Man-in-the-middle attack",
                "LEAF",
                cwe=["CWE-319"],
                mitigated_by=["CTRL-TLS-ENFORCEMENT"]
            ),
            _base_node(
                threat,
                "OTA_CLIENT",
                "Exploit OTA client vulnerability",
                "LEAF",
                mitigated_by=["CTRL-CLIENT-HARDENING"]
            )
        ]

        bypass = _base_node(
            threat,
            "OTA_BYPASS",
            "Bypass firmware authenticity checks",
            "OR",
            iso21434_tags=["ThreatScenario"],
            response_actions=["KILL", "ROLLBACK"]
        )

        bypass["children"] = [
            _base_node(
                threat,
                "OTA_KEY",
                "Steal signing key",
                "LEAF",
                cwe=["CWE-798"],
                mitigated_by=["CTRL-HSM", "CTRL-KEY-ROTATION"]
            ),
            _base_node(
                threat,
                "OTA_SIG",
                "Exploit signature verification bug",
                "LEAF",
                cwe=["CWE-345"],
                mitigated_by=["CTRL-SIGNATURE-VERIFICATION"]
            )
        ]

        deploy = _base_node(
            threat,
            "OTA_DEPLOY",
            "Deploy malicious firmware",
            "LEAF",
            iso21434_tags=["Impact"],
            response_actions=["ROLLBACK", "ISOLATE"]
        )

        return [compromise, bypass, deploy]

    # ------------------------------------------------------
    # V2X
    # ------------------------------------------------------

    def _v2x_tree(self, threat: Threat) -> List[Dict[str, Any]]:
        access = _base_node(
            threat,
            "V2X_ACCESS",
            "Obtain V2X communication capability",
            "LEAF",
            iso21434_tags=["AttackPath"]
        )

        bypass = _base_node(
            threat,
            "V2X_BYPASS",
            "Bypass V2X trust mechanisms",
            "OR",
            response_actions=["KILL"]
        )

        bypass["children"] = [
            _base_node(
                threat,
                "V2X_CERT",
                "Use compromised certificate",
                "LEAF",
                cwe=["CWE-295"],
                mitigated_by=["CTRL-PKI-VALIDATION"]
            ),
            _base_node(
                threat,
                "V2X_VALIDATION",
                "Exploit message validation weakness",
                "LEAF",
                cwe=["CWE-345"],
                mitigated_by=["CTRL-MSG-INTEGRITY"]
            )
        ]

        inject = _base_node(
            threat,
            "V2X_INJECT",
            "Transmit spoofed or malicious V2X messages",
            "LEAF",
            iso21434_tags=["Impact"],
            response_actions=["KILL"]
        )

        return [access, bypass, inject]

    # ------------------------------------------------------
    # Generic
    # ------------------------------------------------------

    def _generic_tree(self, threat: Threat) -> List[Dict[str, Any]]:
        return [
            _base_node(threat, "GEN_ACCESS", "Gain initial access", "LEAF"),
            _base_node(threat, "GEN_EXPLOIT", "Exploit vulnerability", "LEAF"),
            _base_node(threat, "GEN_IMPACT", "Achieve attacker objective", "LEAF")
        ]
