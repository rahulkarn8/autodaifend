"""
V2X Threat Module (Production-Grade, Drop-in Replacement)
=========================================================
Replaces your existing V2XThreatModule with:

✅ Applies V2X_VULNERABILITY_PATTERNS to scan results + vulnerabilities
✅ Produces scored Threat objects (or dict fallback if model differs)
✅ Outputs audit-ready evidence artifacts (JSON + Markdown)
✅ Uses ISO21434 tags + configurable clause mapping (no hardcoded subclause risks)
✅ Keeps your scenario catalog but hardens relevance + scoring

Design notes:
- This module does NOT "detect" code issues by itself; it correlates existing ScanResult/Vulnerability
  evidence into V2X threat scenarios and generates TARA-ready outputs.
- ISO 21434 mapping uses tags/work-products by default (safer for OEM audits), with optional customer clause mapping.

Configuration usage (optional):
identify_threats(..., configuration={
  "output_dir": "./scan_evidence_v2x",
  "org_clause_map": {
      "ISO21434:TARA": ["6.x.y"],  # your org/customer mapping if you want
  },
  "min_score": 0.35,
  "enable_artifacts": True
})

Artifacts written (if enabled):
- v2x_threats.json
- v2x_threats.md
- v2x_match_evidence.json
- v2x_attack_trees.json
- v2x_mitigation_plan.md
"""

from __future__ import annotations

from typing import List, Dict, Any, Optional, Tuple, Union
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
import os
import re
import json
import hashlib

from app.models.threat import Threat, ThreatLevel  # used if available
from app.models.vulnerability import Vulnerability
from app.models.scan import ScanResult


# =========================
# Utilities
# =========================

def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def _safe_mkdir(p: str) -> None:
    os.makedirs(p, exist_ok=True)

def _sha256_obj(o: Any) -> str:
    s = json.dumps(o, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()

def _safe_str(v: Any, max_len: int = 2000) -> str:
    if v is None:
        return ""
    if not isinstance(v, str):
        v = str(v)
    return v.strip()[:max_len]

def _lower(v: Any) -> str:
    return _safe_str(v).lower()

def _get_attr(obj: Any, name: str, default=None):
    try:
        return getattr(obj, name, default)
    except Exception:
        return default


# =========================
# Evidence Writer
# =========================

class EvidenceWriter:
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        _safe_mkdir(self.output_dir)

    def write_json(self, filename: str, data: Any) -> str:
        path = os.path.join(self.output_dir, filename)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, default=str)
        os.replace(tmp, path)
        return path

    def write_text(self, filename: str, text: str) -> str:
        path = os.path.join(self.output_dir, filename)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
        return path


# =========================
# Data Model (portable)
# =========================

@dataclass
class ThreatScore:
    likelihood: float
    impact: float
    risk: float
    confidence: float

@dataclass
class ThreatEvidenceRef:
    kind: str  # "vulnerability" | "scan_result"
    id: Optional[str]
    title: str
    file_path: Optional[str]
    rule_id: Optional[str]
    severity: Optional[str]
    cwe_id: Optional[str]
    evidence_hash: str
    details: Dict[str, Any]

@dataclass
class V2XThreatFinding:
    threat_id: str                 # unique output id
    scenario_id: str               # V2X-00X
    title: str
    description: str
    attack_vector: str
    attacker_profile: str
    damage_scenario: str
    score: ThreatScore
    matched_patterns: List[str]
    matched_cwes: List[str]
    iso21434_tags: List[str]
    iso21434_clauses: List[str]    # optional mapped clause references (config)
    unece_r155_controls: List[str] # internal control ids (config or catalog)
    related_evidence: List[ThreatEvidenceRef]
    mitigations: List[str]
    attack_tree: Dict[str, Any]


# =========================
# Module
# =========================

class V2XThreatModule:
    """Comprehensive V2X threat analysis module (production-grade)."""

    # -------------------------
    # Scenario Catalog (safe mappings: TAGS not clause numbers)
    # -------------------------
    V2X_THREAT_SCENARIOS = [
        {
            "id": "V2X-001",
            "title": "V2X Message Spoofing Attack",
            "description": "Attacker forges V2X messages (e.g., BSM/EEBL/TIM) to mislead vehicles and trigger unsafe behavior.",
            "attack_vector": "V2X Communication",
            "attacker_profile": "Remote attacker with V2X radio (DSRC/C-V2X)",
            "damage_scenario": "False emergency alerts, phantom vehicles, safety function disruption, denial-of-service",
            "risk_factors": ["critical", "high"],
            "cwe_mappings": ["CWE-345", "CWE-306", "CWE-290"],
            "iso21434_tags": ["ISO21434:TARA", "ISO21434:SecurityConcept", "ISO21434:VerificationValidation"],
            "unece_r155_controls": ["CSMS-2.1", "CSMS-4.1"],
        },
        {
            "id": "V2X-002",
            "title": "V2X Privacy Violation",
            "description": "Attacker tracks vehicle location and behavior by analyzing V2X broadcasts and correlating identifiers.",
            "attack_vector": "V2X Communication",
            "attacker_profile": "Remote attacker with V2X receiver",
            "damage_scenario": "Privacy breach, stalking, surveillance, long-term location tracking",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-200", "CWE-359"],
            "iso21434_tags": ["ISO21434:TARA", "ISO21434:CybersecurityGovernance"],
            "unece_r155_controls": ["CSMS-2.1"],
        },
        {
            "id": "V2X-003",
            "title": "V2X Certificate Authority Compromise",
            "description": "Attacker compromises V2X PKI/CA infrastructure to issue fraudulent certificates and undermine trust.",
            "attack_vector": "V2X PKI Infrastructure",
            "attacker_profile": "Sophisticated attacker with CA access",
            "damage_scenario": "System-wide trust breakdown, undetectable spoofing, widespread compromise",
            "risk_factors": ["critical"],
            "cwe_mappings": ["CWE-295", "CWE-345", "CWE-798"],
            "iso21434_tags": ["ISO21434:CybersecurityGovernance", "ISO21434:ProductDevelopment"],
            "unece_r155_controls": ["CSMS-2.1", "CSMS-2.2"],
        },
        {
            "id": "V2X-004",
            "title": "V2X Message Replay Attack",
            "description": "Attacker replays legitimate V2X messages out of context to induce unsafe decisions.",
            "attack_vector": "V2X Communication",
            "attacker_profile": "Remote attacker with V2X receiver/transmitter",
            "damage_scenario": "Outdated or false alerts, confusion, unsafe maneuvers",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-294", "CWE-345"],
            "iso21434_tags": ["ISO21434:TARA", "ISO21434:VerificationValidation"],
            "unece_r155_controls": ["CSMS-2.1"],
        },
        {
            "id": "V2X-005",
            "title": "V2X Denial of Service (DoS)",
            "description": "Attacker floods V2X channels with traffic to degrade safety message processing.",
            "attack_vector": "V2X Communication",
            "attacker_profile": "Remote attacker with V2X transmitter",
            "damage_scenario": "Communication disruption, delayed processing, safety feature degradation",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-400", "CWE-770"],
            "iso21434_tags": ["ISO21434:SecurityMonitoring", "ISO21434:VerificationValidation"],
            "unece_r155_controls": ["CSMS-4.1", "CSMS-5.1"],
        },
        {
            "id": "V2X-006",
            "title": "V2X Pseudonym Certificate Tracking",
            "description": "Attacker correlates pseudonym certificates to track a vehicle across time and locations.",
            "attack_vector": "V2X Privacy System",
            "attacker_profile": "Sophisticated attacker with V2X analysis capabilities",
            "damage_scenario": "Long-term vehicle tracking, privacy violation, identity exposure",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-359", "CWE-200"],
            "iso21434_tags": ["ISO21434:TARA", "ISO21434:CybersecurityGovernance"],
            "unece_r155_controls": ["CSMS-2.1"],
        },
        {
            "id": "V2X-007",
            "title": "V2X Message Injection via Compromised RSU",
            "description": "Compromised RSU injects malicious V2X messages to influence many vehicles at scale.",
            "attack_vector": "V2X Infrastructure (RSU)",
            "attacker_profile": "Attacker with RSU access (physical or remote)",
            "damage_scenario": "Large-scale message manipulation, traffic disruption, safety risks",
            "risk_factors": ["critical", "high"],
            "cwe_mappings": ["CWE-306", "CWE-345", "CWE-798"],
            "iso21434_tags": ["ISO21434:TARA", "ISO21434:ProductDevelopment", "ISO21434:SecurityMonitoring"],
            "unece_r155_controls": ["CSMS-2.1", "CSMS-2.2", "CSMS-4.1"],
        },
        {
            "id": "V2X-008",
            "title": "V2X Message Integrity Violation",
            "description": "Attacker modifies V2X message contents without detection due to missing integrity controls.",
            "attack_vector": "V2X Message Integrity",
            "attacker_profile": "Remote attacker with V2X manipulation capabilities",
            "damage_scenario": "False information propagation, safety system compromise",
            "risk_factors": ["critical", "high"],
            "cwe_mappings": ["CWE-345", "CWE-306"],
            "iso21434_tags": ["ISO21434:TARA", "ISO21434:SecurityConcept", "ISO21434:VerificationValidation"],
            "unece_r155_controls": ["CSMS-2.1", "CSMS-2.2"],
        },
        {
            "id": "V2X-009",
            "title": "V2X Key Management Failure",
            "description": "Weak key lifecycle management enables key leakage, message forgery, and systemic compromise.",
            "attack_vector": "V2X Key Management",
            "attacker_profile": "Attacker with key or key-system access",
            "damage_scenario": "System-wide message forgery, breach of trust, long-lived compromise",
            "risk_factors": ["critical"],
            "cwe_mappings": ["CWE-798", "CWE-321", "CWE-326"],
            "iso21434_tags": ["ISO21434:CybersecurityGovernance", "ISO21434:ProductDevelopment"],
            "unece_r155_controls": ["CSMS-2.1", "CSMS-2.2"],
        },
        {
            "id": "V2X-010",
            "title": "V2X Message Timing Attack",
            "description": "Attacker manipulates timing/freshness assumptions to induce desynchronization or unsafe decisions.",
            "attack_vector": "V2X Timing",
            "attacker_profile": "Remote attacker with V2X timing manipulation",
            "damage_scenario": "Safety desynchronization, false collision warnings, degraded decision-making",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-367", "CWE-345"],
            "iso21434_tags": ["ISO21434:TARA", "ISO21434:VerificationValidation"],
            "unece_r155_controls": ["CSMS-2.1"],
        },
    ]

    # -------------------------
    # Pattern Catalog (applied to ScanResult + Vulnerability text)
    # -------------------------
    V2X_VULNERABILITY_PATTERNS: Dict[str, Dict[str, Any]] = {
        "V2X-AUTH-001": {
            "pattern": r"\b(v2x|bsm|eebl|tim|spat|map|cam|denm)\b.*\b(sign|verify|authenticate|signature)\b",
            "description": "V2X message authentication absent/weak (signature verification, identity binding).",
            "severity": "critical",
            "cwe_id": "CWE-306",
            "iso21434_tags": ["ISO21434:SecureCoding", "ISO21434:VerificationValidation"],
            "remediation": "Implement standards-compliant V2X message signing and verification (e.g., IEEE 1609.2 / ETSI ITS profiles) and enforce certificate validation.",
        },
        "V2X-ENCRYPT-001": {
            "pattern": r"\b(v2x|bsm|eebl|tim|spat|map)\b.*\b(encrypt|decrypt|aes|ecies|tls)\b",
            "description": "Weak or missing confidentiality/encryption control in V2X-related codepaths.",
            "severity": "high",
            "cwe_id": "CWE-327",
            "iso21434_tags": ["ISO21434:SecureCoding"],
            "remediation": "Use approved cryptographic profiles; ensure confidentiality where applicable; protect sensitive payloads and key material.",
        },
        "V2X-CERT-001": {
            "pattern": r"\b(certificate|cert|pki|ca|ocsp|crl)\b.*\b(v2x|1609\.2|etsi)\b",
            "description": "Improper certificate validation or lifecycle management for V2X PKI.",
            "severity": "critical",
            "cwe_id": "CWE-295",
            "iso21434_tags": ["ISO21434:ProductDevelopment", "ISO21434:VerificationValidation"],
            "remediation": "Implement chain validation, revocation checking (CRL/OCSP), expiry/freshness checks, and secure key storage (HSM) where required.",
        },
        "V2X-PRIVACY-001": {
            "pattern": r"\b(pseudonym|privacy|identity|linkability|tracking)\b.*\b(v2x|bsm|cam|denm)\b",
            "description": "Privacy mechanisms missing or bypassable (pseudonym rotation, linkability controls).",
            "severity": "high",
            "cwe_id": "CWE-359",
            "iso21434_tags": ["ISO21434:CybersecurityGovernance", "ISO21434:TARA"],
            "remediation": "Implement pseudonym rotation strategies, mix-zones, minimize broadcast identifiers, and reduce linkability across messages.",
        },
        "V2X-REPLAY-001": {
            "pattern": r"\b(timestamp|nonce|freshness|replay|sequence)\b.*\b(v2x|bsm|cam|denm|tim)\b",
            "description": "Replay protection absent (freshness window, nonce/sequence validation).",
            "severity": "high",
            "cwe_id": "CWE-294",
            "iso21434_tags": ["ISO21434:SecureCoding", "ISO21434:VerificationValidation"],
            "remediation": "Implement freshness validation, nonce/sequence checks, and replay-window enforcement based on system timing requirements.",
        },
    }

    # Keyword hints (used for weak matches)
    V2X_KEYWORDS = [
        "v2x", "v2v", "v2i", "v2n", "bsm", "eebl", "tim", "spat", "map", "cam", "denm",
        "dsrc", "c-v2x", "cv2x", "1609.2", "etsi", "rsu", "obu", "pki", "pseudonym"
    ]

    # Severity weights
    SEV_W = {"critical": 1.0, "high": 0.8, "medium": 0.55, "low": 0.3, "info": 0.15}

    def __init__(self) -> None:
        # precompile patterns
        self._compiled_patterns: Dict[str, re.Pattern] = {}
        for pid, p in self.V2X_VULNERABILITY_PATTERNS.items():
            self._compiled_patterns[pid] = re.compile(p["pattern"], flags=re.IGNORECASE)

    # =========================================================
    # Public API
    # =========================================================

    def identify_threats(
        self,
        vulnerabilities: Optional[List[Vulnerability]] = None,
        scan_results: Optional[List[ScanResult]] = None,
        configuration: Optional[Dict[str, Any]] = None
    ) -> List[Union[Threat, Dict[str, Any]]]:
        """
        Correlate input findings into V2X threats.

        Returns:
          - Threat objects if your Threat model constructor matches,
          - else dict fallback with full details.
        """
        cfg = configuration or {}
        min_score = float(cfg.get("min_score", 0.35))
        enable_artifacts = bool(cfg.get("enable_artifacts", True))
        output_dir = cfg.get("output_dir") or "./scan_evidence_v2x"

        org_clause_map = cfg.get("org_clause_map") or {}  # e.g., {"ISO21434:TARA": ["6.x.y"]}
        ew = EvidenceWriter(output_dir) if enable_artifacts else None

        vulns = vulnerabilities or []
        results = scan_results or []

        # Evidence extraction
        vuln_evidence, vuln_pattern_hits = self._match_vulnerabilities(vulns)
        scan_evidence, scan_pattern_hits = self._match_scan_results(results)

        # All evidence refs
        all_evidence = vuln_evidence + scan_evidence

        # Scenario correlation + scoring
        correlated: List[V2XThreatFinding] = []
        match_evidence_dump: Dict[str, Any] = {
            "generated_at_utc": _utc_now_iso(),
            "vulnerability_pattern_hits": vuln_pattern_hits,
            "scan_result_pattern_hits": scan_pattern_hits,
        }

        for scenario in self.V2X_THREAT_SCENARIOS:
            scenario_id = scenario["id"]
            scenario_cwes = set(scenario.get("cwe_mappings", []))

            # Select evidence that matches scenario by CWE or keyword/pattern
            matched_refs, matched_patterns, matched_cwes = self._select_evidence_for_scenario(
                scenario=scenario,
                evidence=all_evidence,
                scenario_cwes=scenario_cwes
            )

            # If no evidence at all, still allow proactive modeling
            proactive = (not vulns and not results)
            if not matched_refs and not proactive:
                continue

            # Score the scenario relevance and risk
            score = self._score_scenario(
                scenario=scenario,
                matched_refs=matched_refs,
                proactive=proactive,
                matched_patterns=matched_patterns
            )

            if score.risk < min_score and not proactive:
                continue

            iso_tags = scenario.get("iso21434_tags", [])
            iso_clauses = self._map_iso_tags_to_clauses(iso_tags, org_clause_map)

            mitigations = self.get_mitigation_strategies(scenario_id)
            attack_tree = self.get_attack_tree(scenario_id)

            threat_finding = V2XThreatFinding(
                threat_id=f"{scenario_id}:{_sha256_obj({'scenario': scenario_id, 'evidence': [r.evidence_hash for r in matched_refs]})[:12]}",
                scenario_id=scenario_id,
                title=scenario["title"],
                description=scenario["description"],
                attack_vector=scenario["attack_vector"],
                attacker_profile=scenario["attacker_profile"],
                damage_scenario=scenario["damage_scenario"],
                score=score,
                matched_patterns=sorted(list(matched_patterns)),
                matched_cwes=sorted(list(matched_cwes)),
                iso21434_tags=iso_tags,
                iso21434_clauses=iso_clauses,
                unece_r155_controls=scenario.get("unece_r155_controls", []),
                related_evidence=matched_refs,
                mitigations=mitigations,
                attack_tree=attack_tree,
            )
            correlated.append(threat_finding)

        # Write artifacts
        if ew:
            ew.write_json("v2x_match_evidence.json", match_evidence_dump)
            ew.write_json("v2x_attack_trees.json", {t.scenario_id: t.attack_tree for t in correlated})
            ew.write_json("v2x_threats.json", {
                "generated_at_utc": _utc_now_iso(),
                "min_score": min_score,
                "threats": [self._to_export_dict(t) for t in correlated],
            })
            ew.write_text("v2x_threats.md", self._to_markdown(correlated))
            ew.write_text("v2x_mitigation_plan.md", self._mitigation_plan_md(correlated))

        # Convert to Threat objects if feasible, else dict
        out: List[Union[Threat, Dict[str, Any]]] = []
        for t in correlated:
            obj = self._to_threat_model_or_dict(t)
            out.append(obj)

        return out

    # =========================================================
    # Evidence Matching
    # =========================================================

    def _match_vulnerabilities(self, vulns: List[Vulnerability]) -> Tuple[List[ThreatEvidenceRef], Dict[str, Any]]:
        refs: List[ThreatEvidenceRef] = []
        hits: Dict[str, Any] = {"count": 0, "items": []}

        for v in vulns:
            title = _safe_str(_get_attr(v, "title", ""))
            desc = _safe_str(_get_attr(v, "description", ""))
            file_path = _safe_str(_get_attr(v, "file_path", "")) or None
            cwe_id = _safe_str(_get_attr(v, "cwe_id", "")) or None
            vid = _safe_str(_get_attr(v, "id", "")) or None
            severity = _safe_str(_get_attr(v, "severity", "")) or None

            blob = " ".join([title, desc, file_path or ""]).lower()

            matched_patterns = []
            for pid, rx in self._compiled_patterns.items():
                if rx.search(blob):
                    matched_patterns.append(pid)

            # keyword hint
            kw_hit = any(k in blob for k in self.V2X_KEYWORDS)

            if matched_patterns or kw_hit or (cwe_id and cwe_id.startswith("CWE-")):
                ev = {
                    "title": title,
                    "description": desc[:800],
                    "matched_patterns": matched_patterns,
                    "keyword_hint": kw_hit,
                }
                evidence_hash = _sha256_obj({"kind": "vulnerability", "id": vid, "ev": ev, "cwe": cwe_id, "file": file_path})
                refs.append(ThreatEvidenceRef(
                    kind="vulnerability",
                    id=vid,
                    title=title or "Vulnerability",
                    file_path=file_path,
                    rule_id=None,
                    severity=severity,
                    cwe_id=cwe_id,
                    evidence_hash=evidence_hash,
                    details=ev
                ))
                if matched_patterns:
                    hits["items"].append({"vuln_id": vid, "file_path": file_path, "patterns": matched_patterns, "cwe_id": cwe_id})
        hits["count"] = len(hits["items"])
        return refs, hits

    def _match_scan_results(self, results: List[ScanResult]) -> Tuple[List[ThreatEvidenceRef], Dict[str, Any]]:
        refs: List[ThreatEvidenceRef] = []
        hits: Dict[str, Any] = {"count": 0, "items": []}

        for r in results:
            rid = _safe_str(_get_attr(r, "rule_id", "")) or None
            rname = _safe_str(_get_attr(r, "rule_name", "")) or ""
            msg = _safe_str(_get_attr(r, "message", "")) or ""
            file_path = _safe_str(_get_attr(r, "file_path", "")) or None
            severity = _safe_str(_get_attr(r, "severity", "")) or None
            raw = _get_attr(r, "raw_data", {}) or {}
            cwe_id = _safe_str(raw.get("cwe_id")) or None

            # build text blob
            raw_line = _safe_str(raw.get("line", "")) or ""
            blob = " ".join([rid or "", rname, msg, file_path or "", raw_line]).lower()

            matched_patterns = []
            for pid, rx in self._compiled_patterns.items():
                if rx.search(blob):
                    matched_patterns.append(pid)

            kw_hit = any(k in blob for k in self.V2X_KEYWORDS)

            # only keep if v2x related by pattern/keyword/cwe
            if matched_patterns or kw_hit or (cwe_id and cwe_id.startswith("CWE-")):
                ev = {
                    "rule_id": rid,
                    "rule_name": rname[:200],
                    "message": msg[:800],
                    "raw_line": raw_line[:400],
                    "matched_patterns": matched_patterns,
                    "keyword_hint": kw_hit,
                    "raw_cwe_id": cwe_id,
                }
                evidence_hash = _sha256_obj({"kind": "scan_result", "rule_id": rid, "file": file_path, "msg": msg[:200], "cwe": cwe_id, "patterns": matched_patterns})
                refs.append(ThreatEvidenceRef(
                    kind="scan_result",
                    id=None,
                    title=f"{rid or 'SCAN'}: {rname}".strip(),
                    file_path=file_path,
                    rule_id=rid,
                    severity=severity,
                    cwe_id=cwe_id,
                    evidence_hash=evidence_hash,
                    details=ev
                ))
                if matched_patterns:
                    hits["items"].append({"file_path": file_path, "rule_id": rid, "patterns": matched_patterns, "cwe_id": cwe_id})
        hits["count"] = len(hits["items"])
        return refs, hits

    def _select_evidence_for_scenario(
        self,
        scenario: Dict[str, Any],
        evidence: List[ThreatEvidenceRef],
        scenario_cwes: set
    ) -> Tuple[List[ThreatEvidenceRef], set, set]:
        matched_refs: List[ThreatEvidenceRef] = []
        matched_patterns: set = set()
        matched_cwes: set = set()

        sid = scenario["id"]
        title_kw = set(_lower(scenario.get("title")).split())
        desc_kw = set(_lower(scenario.get("description")).split())

        for ref in evidence:
            # CWE match (strong)
            cwe = ref.cwe_id
            cwe_hit = cwe in scenario_cwes if cwe else False

            # Pattern match (strong) if any scenario-relevant pattern was hit
            patterns = ref.details.get("matched_patterns") or []
            for p in patterns:
                matched_patterns.add(p)

            # Keyword match (medium)
            blob = _lower(ref.title) + " " + _lower(ref.details.get("description", "")) + " " + _lower(ref.details.get("message", "")) + " " + _lower(ref.file_path or "")
            kw_hit = any(k in blob for k in self.V2X_KEYWORDS)

            # Scenario semantic hint (light): overlap with scenario title/desc words
            overlap = 0
            if blob:
                words = set(re.findall(r"[a-z0-9\-\.]+", blob))
                overlap = len(words.intersection(title_kw)) + len(words.intersection(desc_kw))

            # Decide inclusion
            if cwe_hit or patterns or kw_hit or overlap >= 2:
                matched_refs.append(ref)
                if cwe_hit and cwe:
                    matched_cwes.add(cwe)

        return matched_refs, matched_patterns, matched_cwes

    # =========================================================
    # Scoring
    # =========================================================

    def _score_scenario(
        self,
        scenario: Dict[str, Any],
        matched_refs: List[ThreatEvidenceRef],
        proactive: bool,
        matched_patterns: set
    ) -> ThreatScore:
        """
        Produces a normalized risk score (0..1) using:
          - severity of evidence
          - strength of match (pattern/CWE/keyword)
          - scenario risk_factors (critical/high/medium)
          - proactive mode penalty (if no evidence)
        """
        # Base impact from scenario risk factors
        rf = [r.lower() for r in (scenario.get("risk_factors") or [])]
        base_impact = 0.55
        if "critical" in rf:
            base_impact = 0.9
        elif "high" in rf:
            base_impact = 0.75
        elif "medium" in rf:
            base_impact = 0.6

        # Likelihood from evidence strength
        if proactive and not matched_refs:
            # If no evidence, keep likelihood modest (threat modeling)
            likelihood = 0.35
            confidence = 0.35
        else:
            # Score evidence contribution
            sev_vals = []
            for r in matched_refs:
                s = (_lower(r.severity) or "medium")
                sev_vals.append(self.SEV_W.get(s, 0.55))

            sev_strength = max(sev_vals) if sev_vals else 0.45

            # Pattern hits increase confidence/likelihood
            pattern_boost = 0.15 if matched_patterns else 0.0
            count_boost = min(0.15, 0.03 * max(0, len(matched_refs) - 1))

            likelihood = min(1.0, 0.35 + sev_strength * 0.45 + pattern_boost + count_boost)
            confidence = min(1.0, 0.45 + (0.15 if matched_patterns else 0.0) + min(0.25, 0.05 * len(matched_refs)))

        impact = base_impact
        risk = max(0.0, min(1.0, likelihood * impact))

        return ThreatScore(
            likelihood=round(likelihood, 3),
            impact=round(impact, 3),
            risk=round(risk, 3),
            confidence=round(confidence, 3),
        )

    # =========================================================
    # ISO 21434 mapping (tags -> optional clause numbers)
    # =========================================================

    def _map_iso_tags_to_clauses(self, iso_tags: List[str], org_clause_map: Dict[str, List[str]]) -> List[str]:
        clauses: List[str] = []
        for t in iso_tags or []:
            mapped = org_clause_map.get(t)
            if mapped and isinstance(mapped, list):
                clauses.extend([_safe_str(x, 64) for x in mapped if _safe_str(x, 64)])
        # de-dupe preserve order
        seen = set()
        out = []
        for c in clauses:
            if c not in seen:
                out.append(c)
                seen.add(c)
        return out

    # =========================================================
    # Threat model conversion / exports
    # =========================================================

    def _to_export_dict(self, t: V2XThreatFinding) -> Dict[str, Any]:
        d = asdict(t)
        # flatten score dataclass
        d["score"] = asdict(t.score)
        # evidence refs need dict conversion
        d["related_evidence"] = [asdict(e) for e in t.related_evidence]
        return d

    def _to_threat_model_or_dict(self, t: V2XThreatFinding) -> Union[Threat, Dict[str, Any]]:
        """
        Best-effort conversion to app.models.threat.Threat.
        If your Threat model signature differs, we return a dict.
        """
        payload = self._to_export_dict(t)

        # Derive a ThreatLevel (best effort)
        level = "medium"
        if t.score.risk >= 0.8:
            level = "critical"
        elif t.score.risk >= 0.6:
            level = "high"
        elif t.score.risk >= 0.35:
            level = "medium"
        else:
            level = "low"

        try:
            # Some implementations use ThreatLevel enum; try mapping
            tl = None
            try:
                tl = getattr(ThreatLevel, level.upper())
            except Exception:
                tl = level  # fallback

            # Try common Threat constructor shapes
            try:
                return Threat(
                    threat_id=t.threat_id,
                    title=t.title,
                    description=t.description,
                    level=tl,
                    metadata=payload
                )
            except Exception:
                try:
                    return Threat(
                        id=t.threat_id,
                        title=t.title,
                        description=t.description,
                        threat_level=tl,
                        raw_data=payload
                    )
                except Exception:
                    return payload
        except Exception:
            return payload

    # =========================================================
    # Mitigations + Attack Trees (keep your originals, tuned wording)
    # =========================================================

    def get_mitigation_strategies(self, threat_id: str) -> List[str]:
        scenario = next((s for s in self.V2X_THREAT_SCENARIOS if s["id"] == threat_id), None)
        if not scenario:
            return []

        strategies: List[str] = []
        tid = threat_id.lower()

        if "001" in threat_id or "spoof" in tid:
            strategies.extend([
                "Use standards-compliant message signing & verification (IEEE 1609.2 / ETSI ITS profiles).",
                "Enforce certificate chain validation and revocation checking (CRL/OCSP) as applicable.",
                "Harden RSU/OBU trust boundaries; isolate compromised participants quickly.",
                "Use secure key storage (HSM/TPM) for private keys and signing operations.",
                "Monitor for abnormal topic/message rates and signature failures.",
            ])

        if "002" in threat_id or "006" in threat_id or "privacy" in tid:
            strategies.extend([
                "Implement pseudonym certificate rotation per system design requirements.",
                "Reduce linkability (minimize stable identifiers in broadcasts).",
                "Apply privacy engineering controls (mix-zones / correlation resistance).",
                "Limit data elements to least-necessary to support safety functions.",
            ])

        if "003" in threat_id or "certificate" in tid or "pki" in tid:
            strategies.extend([
                "Protect CA private keys with HSM and strong operational controls.",
                "Segment PKI infrastructure and enforce least privilege.",
                "Continuously audit certificate issuance and anomaly patterns.",
                "Implement robust certificate lifecycle management and incident response.",
            ])

        if "004" in threat_id or "replay" in tid:
            strategies.extend([
                "Enforce freshness windows using timestamps and system time assumptions.",
                "Use nonce/sequence validation where applicable.",
                "Maintain replay cache/window sized to message rates and safety timing needs.",
            ])

        if "005" in threat_id or "dos" in tid:
            strategies.extend([
                "Rate-limit verification and parsing pipelines; prioritize safety-critical messages.",
                "Apply queueing with backpressure and message prioritization.",
                "Detect message flooding and isolate suspicious RSU/OBU sources.",
            ])

        if "009" in threat_id or "key" in tid:
            strategies.extend([
                "Use HSM/TPM-backed key storage and signing operations.",
                "Implement key rotation and revocation processes with audit trails.",
                "Harden provisioning and distribution workflows; monitor for leakage indicators.",
            ])

        if not strategies:
            strategies.extend([
                "Follow applicable V2X security standards and profiles.",
                "Perform periodic security testing (fuzzing, protocol validation, penetration tests).",
                "Implement monitoring and incident response playbooks for V2X anomalies.",
            ])

        # De-dupe preserve order
        seen = set()
        out = []
        for s in strategies:
            if s not in seen:
                out.append(s)
                seen.add(s)
        return out

    def get_attack_tree(self, threat_id: str) -> Dict[str, Any]:
        scenario = next((s for s in self.V2X_THREAT_SCENARIOS if s["id"] == threat_id), None)
        if not scenario:
            return {}

        if threat_id == "V2X-001":
            return {
                "root": {
                    "id": "root",
                    "label": "V2X Message Spoofing Attack",
                    "type": "OR",
                    "children": [
                        {
                            "id": "cert_abuse",
                            "label": "Abuse Certificate Trust",
                            "type": "OR",
                            "children": [
                                {"id": "steal_keys", "label": "Steal private keys from OBU/RSU", "type": "LEAF"},
                                {"id": "fraud_issue", "label": "Fraudulent certificate issuance", "type": "LEAF"},
                                {"id": "pki_compromise", "label": "Compromise PKI/CA", "type": "LEAF"},
                            ],
                        },
                        {
                            "id": "auth_bypass",
                            "label": "Bypass/Disable Authentication",
                            "type": "OR",
                            "children": [
                                {"id": "impl_bug", "label": "Exploit signature verification bug", "type": "LEAF"},
                                {"id": "config_off", "label": "Disable verification by config", "type": "LEAF"},
                            ],
                        },
                        {"id": "inject", "label": "Transmit spoofed safety messages", "type": "LEAF"},
                    ],
                }
            }

        if threat_id == "V2X-002":
            return {
                "root": {
                    "id": "root",
                    "label": "V2X Privacy Violation",
                    "type": "OR",
                    "children": [
                        {
                            "id": "correlate",
                            "label": "Correlate Identifiers",
                            "type": "OR",
                            "children": [
                                {"id": "pseudonym_link", "label": "Link pseudonym certificates", "type": "LEAF"},
                                {"id": "pattern_track", "label": "Track via movement patterns", "type": "LEAF"},
                            ],
                        },
                        {"id": "collect", "label": "Collect and store broadcasts at scale", "type": "LEAF"},
                    ],
                }
            }

        # Default tree
        return {
            "root": {
                "id": "root",
                "label": scenario["title"],
                "type": "OR",
                "children": [
                    {"id": "access", "label": "Gain V2X access (receiver/transmitter/RSU)", "type": "LEAF"},
                    {"id": "execute", "label": "Execute attack path", "type": "LEAF"},
                ],
            }
        }

    # =========================================================
    # Markdown outputs (audit-ready)
    # =========================================================

    def _to_markdown(self, threats: List[V2XThreatFinding]) -> str:
        lines: List[str] = []
        lines.append("# V2X Threat Correlation Report (Audit-Ready)")
        lines.append("")
        lines.append(f"Generated (UTC): **{_utc_now_iso()}**")
        lines.append(f"Threats: **{len(threats)}**")
        lines.append("")

        # sort by risk desc
        threats_sorted = sorted(threats, key=lambda t: t.score.risk, reverse=True)

        for t in threats_sorted:
            lines.append(f"## {t.scenario_id} — {t.title}")
            lines.append("")
            lines.append(f"**Threat ID:** `{t.threat_id}`")
            lines.append(f"**Attack Vector:** {t.attack_vector}")
            lines.append(f"**Attacker Profile:** {t.attacker_profile}")
            lines.append("")
            lines.append(f"**Score:** risk={t.score.risk} | likelihood={t.score.likelihood} | impact={t.score.impact} | confidence={t.score.confidence}")
            lines.append("")
            if t.matched_patterns:
                lines.append(f"**Matched Patterns:** `{', '.join(t.matched_patterns)}`")
            if t.matched_cwes:
                lines.append(f"**Matched CWEs:** `{', '.join(t.matched_cwes)}`")
            lines.append("")
            lines.append(f"**ISO 21434 Tags:** `{', '.join(t.iso21434_tags)}`")
            if t.iso21434_clauses:
                lines.append(f"**ISO 21434 Clause Map (org/customer):** `{', '.join(t.iso21434_clauses)}`")
            lines.append(f"**UNECE R155 Controls (internal):** `{', '.join(t.unece_r155_controls)}`")
            lines.append("")
            lines.append("### Related Evidence")
            if not t.related_evidence:
                lines.append("- (Proactive modeling: no evidence provided)")
            else:
                for e in t.related_evidence[:20]:
                    lines.append(f"- [{e.kind}] {e.title} | sev={e.severity} | cwe={e.cwe_id} | file={e.file_path} | hash={e.evidence_hash}")
            lines.append("")
            lines.append("### Mitigation Strategies")
            for m in t.mitigations[:12]:
                lines.append(f"- {m}")
            lines.append("")
        return "\n".join(lines)

    def _mitigation_plan_md(self, threats: List[V2XThreatFinding]) -> str:
        lines: List[str] = []
        lines.append("# V2X Mitigation Plan (Derived from Threat Correlation)")
        lines.append("")
        lines.append(f"Generated (UTC): **{_utc_now_iso()}**")
        lines.append("")

        threats_sorted = sorted(threats, key=lambda t: t.score.risk, reverse=True)

        for t in threats_sorted:
            lines.append(f"## {t.scenario_id} — {t.title} (risk={t.score.risk})")
            lines.append("")
            lines.append("**Top mitigations:**")
            for m in t.mitigations[:6]:
                lines.append(f"- {m}")
            lines.append("")
        return "\n".join(lines)
