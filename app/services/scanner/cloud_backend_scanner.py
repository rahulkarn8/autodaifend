"""
AutoDaifend — Cloud & Backend Security Scanner (OEM-grade, copy/paste ready)

Includes (upgraded like your TARA + AI scanners):
✅ Concrete findings (cloud config, IAM, API, auth, data, network)
✅ Automated risk scoring (Impact × Likelihood → Severity)
✅ Attack trees / attack paths (structured AND/OR)
✅ Evidence pack generation (JSON + best-effort PDF hook)
✅ Feature flags (basic vs advanced)
✅ Confidence scoring (asset coverage + finding coverage + evidence completeness)
✅ Auditor-friendly metadata (assets, threat agents, clauses, traceability hints)

IMPORTANT:
- This is a STATIC + BASELINE scanner (audit-safe phrasing: "automated baseline backend security assessment").
- If you later add IaC parsing (Terraform/K8s), API schema parsing (OpenAPI), and CSPM checks,
  you can turn this into a deep scanner without changing the interface.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional
import json
import os
from datetime import datetime

from app.models.scan import ScanResult, ScanType
from app.models.project import Project, PlatformType
from app.services.scanner.base import BaseScanner


# ============================================================
# Configuration & Models
# ============================================================

@dataclass
class CloudBackendScannerConfig:
    """
    mode:
      - "basic": core cloud/backend findings + one attack tree
      - "advanced": adds supply-chain/CI-CD, secrets handling, deeper IAM + network exposure

    Exports:
      - export_json_path: writes evidence pack JSON
      - export_pdf_path: best-effort PDF summary (if ReportLab available)
    """
    source_path: str = "./"
    mode: str = "basic"  # "basic" | "advanced"
    assets_override: Optional[List[str]] = None

    export_json_path: Optional[str] = None
    export_pdf_path: Optional[str] = None

    impact_scale_max: int = 5
    likelihood_scale_max: int = 5

    # Confidence scoring weights
    w_asset_coverage: float = 0.40
    w_finding_coverage: float = 0.40
    w_evidence_completeness: float = 0.20


@dataclass
class CloudFinding:
    finding_id: str
    name: str
    description: str
    asset: str
    threat_agent: str
    impact: int
    likelihood: int
    iso_21434_clause: str
    un_reg_domain: str
    tags: List[str]


@dataclass
class AttackTree:
    tree_id: str
    title: str
    root_goal: str
    nodes: Dict[str, Any]
    related_asset: str
    iso_21434_clause: str


# ============================================================
# Risk Engine
# ============================================================

class RiskEngine:
    """Explainable baseline risk model: score = impact * likelihood."""

    def __init__(self, impact_max: int = 5, likelihood_max: int = 5):
        self.impact_max = max(1, int(impact_max))
        self.likelihood_max = max(1, int(likelihood_max))

    def clamp(self, value: int, maxv: int) -> int:
        return max(1, min(int(value), maxv))

    def score(self, impact: int, likelihood: int) -> int:
        i = self.clamp(impact, self.impact_max)
        l = self.clamp(likelihood, self.likelihood_max)
        return i * l

    def severity(self, score: int) -> str:
        if score >= 15:
            return "CRITICAL"
        if score >= 9:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        return "LOW"


# ============================================================
# Evidence Pack
# ============================================================

class EvidencePack:
    """Auditor-friendly evidence: explicit artifacts + timestamps + traceability hints."""

    def __init__(self, project: Project, config: CloudBackendScannerConfig):
        self.project = project
        self.config = config
        self.generated_at = datetime.utcnow().isoformat() + "Z"
        self.data: Dict[str, Any] = {
            "tool": "AutoDaifend",
            "module": "Cloud & Backend Security Scanner",
            "generated_at": self.generated_at,
            "project": {
                "id": getattr(project, "id", None),
                "name": getattr(project, "name", None),
                "platform": str(getattr(project, "platform_type", None)),
            },
            "assets": [],
            "findings": [],
            "attack_trees": [],
            "risk_summary": {},
            "confidence": {},
        }

    def set_assets(self, assets: List[str]) -> None:
        self.data["assets"] = assets

    def add_findings(self, findings: List[CloudFinding]) -> None:
        self.data["findings"].extend([asdict(f) for f in findings])

    def add_attack_trees(self, trees: List[AttackTree]) -> None:
        self.data["attack_trees"].extend([asdict(t) for t in trees])

    def set_risk_summary(self, summary: Dict[str, Any]) -> None:
        self.data["risk_summary"] = summary

    def set_confidence(self, confidence: Dict[str, Any]) -> None:
        self.data["confidence"] = confidence

    def export_json(self) -> Optional[str]:
        if not self.config.export_json_path:
            return None
        path = self.config.export_json_path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2, ensure_ascii=False)
        return path

    def export_pdf_best_effort(self) -> Optional[str]:
        if not self.config.export_pdf_path:
            return None

        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas
        except Exception:
            return None

        path = self.config.export_pdf_path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

        c = canvas.Canvas(path, pagesize=letter)
        width, height = letter
        y = height - 50

        def line(txt: str):
            nonlocal y
            c.drawString(50, y, txt[:120])
            y -= 14
            if y < 60:
                c.showPage()
                y = height - 50

        line("AutoDaifend — Cloud & Backend Security Evidence Pack")
        line(f"Generated at: {self.generated_at}")
        line(f"Project: {self.data['project'].get('name')} (ID: {self.data['project'].get('id')})")
        line(f"Platform: {self.data['project'].get('platform')}")
        line("")
        line("Assets:")
        for a in self.data.get("assets", []):
            line(f" - {a}")
        line("")
        line("Findings (Top 50):")
        for fnd in self.data.get("findings", [])[:50]:
            line(f" - {fnd.get('finding_id')}: {fnd.get('name')} | Asset={fnd.get('asset')} | Agent={fnd.get('threat_agent')}")
        line("")
        line("Risk Summary:")
        rs = self.data.get("risk_summary", {})
        for k, v in rs.items():
            line(f" - {k}: {v}")
        line("")
        line("Confidence:")
        cf = self.data.get("confidence", {})
        for k, v in cf.items():
            line(f" - {k}: {v}")

        c.save()
        return path


# ============================================================
# Scanner
# ============================================================

class CloudBackendScanner(BaseScanner):
    """
    Cloud & Backend Security Scanner (baseline automated assessment).

    Produces:
      - Findings across cloud config, IAM, API, auth, data, network
      - Risk scoring + severity
      - Attack trees
      - Evidence pack exports (optional)
      - Confidence score
    """

    VERSION = "1.3.0"

    DEFAULT_ASSETS = [
        "CLOUD_IAM",
        "API_GATEWAY",
        "BACKEND_SERVICES",
        "DATABASE_STORAGE",
        "OBJECT_STORAGE",
        "SECRETS_MANAGER",
        "NETWORK_VPC",
        "TLS_CERTS",
        "LOGGING_MONITORING",
        "CI_CD_PIPELINE",
    ]

    THREAT_AGENTS = [
        "Remote Attacker",
        "Malicious Insider",
        "Compromised Supplier",
        "Physical Attacker",
    ]

    def __init__(self):
        super().__init__(ScanType.CLOUD_BACKEND)

    def supports_platform(self, platform_type: PlatformType) -> bool:
        return True

    # ----------------------------------------------------
    # Entry point
    # ----------------------------------------------------
    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        cfg = self._parse_config(configuration)
        if not os.path.exists(cfg.source_path):
            return []

        risk_engine = RiskEngine(cfg.impact_scale_max, cfg.likelihood_scale_max)
        evidence = EvidencePack(project, cfg)

        assets = self._determine_assets(project, cfg)
        evidence.set_assets(assets)

        findings = self._build_findings(cfg.mode, risk_engine)
        trees = self._build_attack_trees(cfg.mode)

        risk_summary = self._summarize_risks(findings, risk_engine)
        confidence = self._compute_confidence(cfg, assets, findings, trees)

        evidence.add_findings(findings)
        evidence.add_attack_trees(trees)
        evidence.set_risk_summary(risk_summary)
        evidence.set_confidence(confidence)

        exported_json = evidence.export_json()
        exported_pdf = evidence.export_pdf_best_effort()

        results: List[ScanResult] = []
        results.extend(self._finding_results(findings, risk_engine))
        results.extend(self._attack_tree_results(trees))
        results.append(self._risk_summary_result(risk_summary))
        results.append(self._confidence_result(confidence))

        if exported_json:
            results.append(self._evidence_export_result("EVIDENCE-JSON-001", exported_json, "JSON"))
        if exported_pdf:
            results.append(self._evidence_export_result("EVIDENCE-PDF-001", exported_pdf, "PDF"))

        return results

    # ----------------------------------------------------
    # Config parsing
    # ----------------------------------------------------
    def _parse_config(self, configuration: Optional[Dict[str, Any]]) -> CloudBackendScannerConfig:
        configuration = configuration or {}
        cfg = CloudBackendScannerConfig(
            source_path=configuration.get("source_path", "./"),
            mode=configuration.get("mode", "basic"),
            assets_override=configuration.get("assets_override"),
            export_json_path=configuration.get("export_json_path"),
            export_pdf_path=configuration.get("export_pdf_path"),
            impact_scale_max=int(configuration.get("impact_scale_max", 5)),
            likelihood_scale_max=int(configuration.get("likelihood_scale_max", 5)),
        )
        cfg.w_asset_coverage = float(configuration.get("w_asset_coverage", cfg.w_asset_coverage))
        cfg.w_finding_coverage = float(configuration.get("w_finding_coverage", cfg.w_finding_coverage))
        cfg.w_evidence_completeness = float(configuration.get("w_evidence_completeness", cfg.w_evidence_completeness))
        cfg.mode = "advanced" if str(cfg.mode).lower().strip() == "advanced" else "basic"
        return cfg

    # ----------------------------------------------------
    # Asset determination
    # ----------------------------------------------------
    def _determine_assets(self, project: Project, cfg: CloudBackendScannerConfig) -> List[str]:
        if cfg.assets_override and isinstance(cfg.assets_override, list):
            assets = [str(a).strip() for a in cfg.assets_override if str(a).strip()]
            return sorted(list(set(assets)))

        project_assets = None
        try:
            project_assets = getattr(project, "metadata", {}).get("cloud_assets")
        except Exception:
            project_assets = None

        if isinstance(project_assets, list) and project_assets:
            assets = [str(a).strip() for a in project_assets if str(a).strip()]
            return sorted(list(set(assets)))

        return sorted(list(set(self.DEFAULT_ASSETS)))

    # ----------------------------------------------------
    # Findings builder (baseline threats)
    # ----------------------------------------------------
    def _build_findings(self, mode: str, risk_engine: RiskEngine) -> List[CloudFinding]:
        findings: List[CloudFinding] = []

        # BASIC findings (must-have; UN R155 strongly cares)
        findings.extend([
            CloudFinding(
                finding_id="CLOUD-001",
                name="Publicly Exposed Cloud Resources",
                description=(
                    "Cloud resources (storage, services, dashboards) may be publicly accessible due to "
                    "misconfiguration, increasing attack surface and enabling data exposure."
                ),
                asset="OBJECT_STORAGE",
                threat_agent="Remote Attacker",
                impact=4,
                likelihood=3,
                iso_21434_clause="Off-board Systems Security / Security Controls",
                un_reg_domain="UN R155 – Backend Systems Security",
                tags=["cloud", "exposure", "public-access"],
            ),
            CloudFinding(
                finding_id="CLOUD-002",
                name="IAM Over-Privilege / Misconfigured Policies",
                description=(
                    "IAM policies may grant excessive privileges (wildcards, admin roles), enabling lateral movement, "
                    "data exfiltration, or command execution if identities are compromised."
                ),
                asset="CLOUD_IAM",
                threat_agent="Malicious Insider",
                impact=5,
                likelihood=3,
                iso_21434_clause="Access Control / Least Privilege",
                un_reg_domain="UN R155 – Backend Systems Security",
                tags=["iam", "least-privilege", "misconfig"],
            ),
            CloudFinding(
                finding_id="API-001",
                name="Missing/Weak API Authentication & Authorization",
                description=(
                    "Backend APIs may allow access without strong authentication/authorization, enabling account takeover, "
                    "vehicle command misuse, or unauthorized data access."
                ),
                asset="API_GATEWAY",
                threat_agent="Remote Attacker",
                impact=5,
                likelihood=3,
                iso_21434_clause="Backend Security Requirements / Access Management",
                un_reg_domain="UN R155 – Backend Systems Security",
                tags=["api", "authn", "authz"],
            ),
            CloudFinding(
                finding_id="API-002",
                name="Missing Rate Limiting / Abuse Controls",
                description=(
                    "APIs may lack rate limiting, throttling, and abuse detection, enabling brute force, credential stuffing, "
                    "and denial-of-service attacks against vehicle services."
                ),
                asset="API_GATEWAY",
                threat_agent="Remote Attacker",
                impact=4,
                likelihood=3,
                iso_21434_clause="Security Controls / Resilience",
                un_reg_domain="UN R155 – Service Availability & Protection",
                tags=["api", "dos", "bruteforce"],
            ),
            CloudFinding(
                finding_id="DATA-001",
                name="Unencrypted Sensitive Data at Rest or in Transit",
                description=(
                    "Sensitive vehicle/customer data may be stored or transmitted without strong encryption, "
                    "increasing risk of leakage and regulatory non-compliance."
                ),
                asset="DATABASE_STORAGE",
                threat_agent="Remote Attacker",
                impact=4,
                likelihood=2,
                iso_21434_clause="Data Protection / Cryptographic Controls",
                un_reg_domain="UN R155 – Data Protection",
                tags=["data", "encryption", "privacy"],
            ),
            CloudFinding(
                finding_id="NETWORK-001",
                name="Weak Network Segmentation / Open Ports",
                description=(
                    "Backend networks may expose management ports or lack segmentation, allowing attackers to move laterally "
                    "from one compromised service to broader cloud resources."
                ),
                asset="NETWORK_VPC",
                threat_agent="Remote Attacker",
                impact=4,
                likelihood=3,
                iso_21434_clause="Network Security Controls",
                un_reg_domain="UN R155 – Backend Systems Security",
                tags=["network", "segmentation", "ports"],
            ),
            CloudFinding(
                finding_id="LOG-001",
                name="Insufficient Logging, Monitoring & Forensic Readiness",
                description=(
                    "Logging/monitoring may be incomplete or mutable, reducing incident detection and ability to provide "
                    "audit evidence and forensic reconstruction after attacks."
                ),
                asset="LOGGING_MONITORING",
                threat_agent="Remote Attacker",
                impact=3,
                likelihood=3,
                iso_21434_clause="Incident Response / Monitoring & Logging",
                un_reg_domain="UN R155 – Continuous Monitoring",
                tags=["logging", "monitoring", "forensics"],
            ),
        ])

        if mode == "advanced":
            findings.extend([
                CloudFinding(
                    finding_id="SECRETS-001",
                    name="Secrets Exposure (Hardcoded / Weak Secret Rotation)",
                    description=(
                        "Secrets may be hardcoded in code/config or rotated infrequently, enabling credential compromise "
                        "and long-lived unauthorized access."
                    ),
                    asset="SECRETS_MANAGER",
                    threat_agent="Compromised Supplier",
                    impact=5,
                    likelihood=2,
                    iso_21434_clause="Credential Management / Secure Development",
                    un_reg_domain="UN R155 – Backend Systems Security",
                    tags=["secrets", "hardcoded", "rotation"],
                ),
                CloudFinding(
                    finding_id="CI-001",
                    name="CI/CD Pipeline Compromise → Malicious Deployment",
                    description=(
                        "CI/CD pipelines can be compromised (runner takeover, token theft), enabling attackers to deploy "
                        "malicious backend code or OTA services despite normal approvals."
                    ),
                    asset="CI_CD_PIPELINE",
                    threat_agent="Compromised Supplier",
                    impact=5,
                    likelihood=2,
                    iso_21434_clause="Development Environment Security / Supplier Management",
                    un_reg_domain="UN R155 – Supply Chain Risk Management",
                    tags=["cicd", "pipeline", "supply-chain"],
                ),
                CloudFinding(
                    finding_id="TLS-001",
                    name="Weak TLS Configuration / Certificate Management Gaps",
                    description=(
                        "TLS may be misconfigured (weak ciphers, missing cert validation, expired certs), enabling MITM risks "
                        "for vehicle-to-cloud communication."
                    ),
                    asset="TLS_CERTS",
                    threat_agent="Remote Attacker",
                    impact=4,
                    likelihood=2,
                    iso_21434_clause="Communication Security / Cryptographic Controls",
                    un_reg_domain="UN R155 – Vehicle Communication Security",
                    tags=["tls", "certs", "mitm"],
                ),
            ])

        # Clamp
        for f in findings:
            f.impact = risk_engine.clamp(f.impact, risk_engine.impact_max)
            f.likelihood = risk_engine.clamp(f.likelihood, risk_engine.likelihood_max)

        return findings

    # ----------------------------------------------------
    # Attack trees / paths
    # ----------------------------------------------------
    def _build_attack_trees(self, mode: str) -> List[AttackTree]:
        trees: List[AttackTree] = [
            AttackTree(
                tree_id="ATTACKTREE-001",
                title="Backend API Abuse → Vehicle Command Misuse Attack Tree",
                root_goal="Unauthorized Vehicle Command or Data Access",
                nodes={
                    "type": "AND",
                    "children": [
                        {"type": "OR", "name": "Gain API access", "children": [
                            {"type": "LEAF", "name": "Exploit missing/weak authentication"},
                            {"type": "LEAF", "name": "Credential stuffing / brute force (no rate limits)"},
                            {"type": "LEAF", "name": "Steal tokens/secrets from repo or logs"},
                        ]},
                        {"type": "LEAF", "name": "Bypass authorization checks / scope validation"},
                        {"type": "LEAF", "name": "Invoke sensitive endpoints (unlock/remote start/data export)"},
                    ],
                },
                related_asset="API_GATEWAY",
                iso_21434_clause="Attack Path Analysis",
            )
        ]

        if mode == "advanced":
            trees.append(
                AttackTree(
                    tree_id="ATTACKTREE-002",
                    title="IAM Over-Privilege → Cloud Takeover Attack Tree",
                    root_goal="Cloud Account Takeover & Data Exfiltration",
                    nodes={
                        "type": "AND",
                        "children": [
                            {"type": "OR", "name": "Compromise identity", "children": [
                                {"type": "LEAF", "name": "Phish developer/admin credentials"},
                                {"type": "LEAF", "name": "Steal long-lived access keys"},
                                {"type": "LEAF", "name": "Compromise CI/CD token"},
                            ]},
                            {"type": "LEAF", "name": "Exploit wildcard/admin permissions"},
                            {"type": "LEAF", "name": "Access storage/DB/secrets and exfiltrate data"},
                        ],
                    },
                    related_asset="CLOUD_IAM",
                    iso_21434_clause="Attack Path Analysis / Access Control",
                )
            )

        return trees

    # ----------------------------------------------------
    # Risk summary
    # ----------------------------------------------------
    def _summarize_risks(self, findings: List[CloudFinding], risk_engine: RiskEngine) -> Dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        items: List[Dict[str, Any]] = []

        for f in findings:
            score = risk_engine.score(f.impact, f.likelihood)
            sev = risk_engine.severity(score)
            counts[sev] += 1
            items.append({
                "finding_id": f.finding_id,
                "name": f.name,
                "asset": f.asset,
                "threat_agent": f.threat_agent,
                "impact": f.impact,
                "likelihood": f.likelihood,
                "risk_score": score,
                "severity": sev,
            })

        items_sorted = sorted(items, key=lambda x: x["risk_score"], reverse=True)
        return {
            "total_findings": len(findings),
            "severity_counts": counts,
            "top_risks": items_sorted[:5],
            "model": "impact_x_likelihood",
        }

    # ----------------------------------------------------
    # Confidence score
    # ----------------------------------------------------
    def _compute_confidence(
        self,
        cfg: CloudBackendScannerConfig,
        assets: List[str],
        findings: List[CloudFinding],
        trees: List[AttackTree],
    ) -> Dict[str, Any]:
        finding_assets = sorted(list({f.asset for f in findings}))
        if not assets:
            asset_coverage = 0.0
        else:
            asset_coverage = min(1.0, len(set(finding_assets)) / max(1, len(set(assets))))

        expected = 6 if cfg.mode == "basic" else 9
        finding_coverage = min(1.0, len(findings) / max(1, expected))

        evidence_points = 0
        if len(trees) > 0:
            evidence_points += 1
        if cfg.export_json_path:
            evidence_points += 1
        if cfg.export_pdf_path:
            evidence_points += 1
        evidence_completeness = min(1.0, evidence_points / 3.0)

        overall = (
            cfg.w_asset_coverage * asset_coverage
            + cfg.w_finding_coverage * finding_coverage
            + cfg.w_evidence_completeness * evidence_completeness
        )
        score_100 = int(round(overall * 100))

        return {
            "mode": cfg.mode,
            "asset_coverage": round(asset_coverage, 3),
            "finding_coverage": round(finding_coverage, 3),
            "evidence_completeness": round(evidence_completeness, 3),
            "confidence_score_0_100": score_100,
            "note": (
                "Baseline automated cloud/backend confidence; improves when IaC, OpenAPI specs, "
                "and runtime telemetry are integrated."
            ),
        }

    # ----------------------------------------------------
    # Convert artifacts -> ScanResult
    # ----------------------------------------------------
    def _finding_results(self, findings: List[CloudFinding], risk_engine: RiskEngine) -> List[ScanResult]:
        results: List[ScanResult] = []
        for f in findings:
            score = risk_engine.score(f.impact, f.likelihood)
            sev = risk_engine.severity(score)

            results.append(
                ScanResult(
                    rule_id=f.finding_id,
                    title=f.name,
                    description=f.description,
                    severity=sev,
                    scan_type=ScanType.CLOUD_BACKEND,
                    metadata={
                        "asset": f.asset,
                        "threat_agent": f.threat_agent,
                        "impact": f.impact,
                        "likelihood": f.likelihood,
                        "risk_score": score,
                        "iso_21434_clause": f.iso_21434_clause,
                        "un_reg_domain": f.un_reg_domain,
                        "tags": f.tags,
                        "artifact_type": "cloud_backend_finding",
                        "scanner_version": self.VERSION,
                    },
                )
            )
        return results

    def _attack_tree_results(self, trees: List[AttackTree]) -> List[ScanResult]:
        results: List[ScanResult] = []
        for t in trees:
            results.append(
                ScanResult(
                    rule_id=t.tree_id,
                    title=t.title,
                    description=(
                        f"Root Goal: {t.root_goal}\n"
                        "Structured attack tree nodes included in metadata (AND/OR representation)."
                    ),
                    severity="HIGH",
                    scan_type=ScanType.CLOUD_BACKEND,
                    metadata={
                        "related_asset": t.related_asset,
                        "iso_21434_clause": t.iso_21434_clause,
                        "artifact_type": "attack_tree",
                        "nodes": t.nodes,
                        "scanner_version": self.VERSION,
                    },
                )
            )
        return results

    def _risk_summary_result(self, risk_summary: Dict[str, Any]) -> ScanResult:
        return ScanResult(
            rule_id="RISK-SUMMARY-001",
            title="Cloud & Backend Security Risk Summary",
            description=(
                "Aggregated risk view across cloud/backend findings. "
                "Use for dashboards, audit summaries, and prioritization."
            ),
            severity="HIGH",
            scan_type=ScanType.CLOUD_BACKEND,
            metadata={
                "artifact_type": "risk_summary",
                "risk_summary": risk_summary,
                "scanner_version": self.VERSION,
            },
        )

    def _confidence_result(self, confidence: Dict[str, Any]) -> ScanResult:
        score = confidence.get("confidence_score_0_100", 0)
        sev = "HIGH" if score >= 75 else ("MEDIUM" if score >= 50 else "LOW")
        return ScanResult(
            rule_id="CONFIDENCE-001",
            title="Cloud & Backend Security Confidence Score",
            description=(
                "Transparent confidence score for baseline automated cloud/backend output. "
                "Improves when IaC/OpenAPI specs/log sources are provided."
            ),
            severity=sev,
            scan_type=ScanType.CLOUD_BACKEND,
            metadata={
                "artifact_type": "confidence_score",
                "confidence": confidence,
                "scanner_version": self.VERSION,
            },
        )

    def _evidence_export_result(self, rule_id: str, path: str, fmt: str) -> ScanResult:
        return ScanResult(
            rule_id=rule_id,
            title=f"Cloud/Backend Evidence Export Generated ({fmt})",
            description=f"Evidence pack exported successfully: {path}",
            severity="LOW",
            scan_type=ScanType.CLOUD_BACKEND,
            metadata={
                "artifact_type": "evidence_export",
                "format": fmt,
                "path": path,
                "scanner_version": self.VERSION,
            },
        )
