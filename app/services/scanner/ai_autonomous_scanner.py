"""
AutoDaifend — AI / Autonomous Security Scanner (OEM-grade, copy/paste ready)

Includes (as requested — "all of the above"):
✅ Threat scenarios & findings (ML, adversarial, sensors, decisions, training data)
✅ Automated risk scoring (Impact × Likelihood → Severity)
✅ Attack trees / attack paths (structured AND/OR)
✅ Evidence pack generation (JSON + best-effort PDF hook)
✅ Feature flags (basic vs advanced)
✅ Confidence scoring (asset coverage + scenario coverage + evidence completeness)
✅ Auditor-friendly metadata (assets, threat agents, clauses, traceability hints)

IMPORTANT:
- This is a STATIC + BASELINE scanner (audit-safe phrasing: "automated baseline AI security assessment").
- It produces explicit artifacts suitable for ISO/SAE 21434 evidence and UN R155-aligned reporting.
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
class AIAutonomousScannerConfig:
    """
    mode:
      - "basic": core AI/AV security findings + one attack tree
      - "advanced": adds supply chain + sensor spoofing depth + decision hardening + pipeline integrity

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

    # Confidence scoring weights (sum not required; will work as-is)
    w_asset_coverage: float = 0.40
    w_scenario_coverage: float = 0.40
    w_evidence_completeness: float = 0.20


@dataclass
class AIThreatFinding:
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
    nodes: Dict[str, Any]  # structured AND/OR/LEAF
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
# Evidence Pack (JSON/PDF hooks)
# ============================================================

class EvidencePack:
    """Auditor-friendly evidence: explicit artifacts + timestamps + traceability hints."""

    def __init__(self, project: Project, config: AIAutonomousScannerConfig):
        self.project = project
        self.config = config
        self.generated_at = datetime.utcnow().isoformat() + "Z"
        self.data: Dict[str, Any] = {
            "tool": "AutoDaifend",
            "module": "AI / Autonomous Security Scanner",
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

    def add_findings(self, findings: List[AIThreatFinding]) -> None:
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

        line("AutoDaifend — AI / Autonomous Security Evidence Pack")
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

class AIAutonomousScanner(BaseScanner):
    """
    AI / Autonomous Security Scanner (baseline automated assessment).

    Produces:
      - Findings across model, data, sensors, decisions, robustness
      - Risk scoring + severity
      - Attack trees
      - Evidence pack exports (optional)
      - Confidence score
    """

    VERSION = "1.3.0"

    # Assets typical for ADAS/AV and AI pipelines
    DEFAULT_ASSETS = [
        "ML_MODEL",
        "MODEL_ARTIFACT_STORE",
        "PERCEPTION_PIPELINE",
        "SENSOR_INPUT",
        "SENSOR_FUSION",
        "DECISION_ENGINE",
        "PLANNING_CONTROL",
        "TRAINING_DATASET",
        "DATA_PIPELINE",
        "MLOPS_PIPELINE",
        "EDGE_INFERENCE_RUNTIME",
        "TELEMETRY_LOGS",
    ]

    THREAT_AGENTS = [
        "Remote Attacker",
        "Malicious Insider",
        "Compromised Supplier",
        "Physical Attacker",
    ]

    def __init__(self):
        super().__init__(ScanType.AI_AUTONOMOUS)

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
    def _parse_config(self, configuration: Optional[Dict[str, Any]]) -> AIAutonomousScannerConfig:
        configuration = configuration or {}
        cfg = AIAutonomousScannerConfig(
            source_path=configuration.get("source_path", "./"),
            mode=configuration.get("mode", "basic"),
            assets_override=configuration.get("assets_override"),
            export_json_path=configuration.get("export_json_path"),
            export_pdf_path=configuration.get("export_pdf_path"),
            impact_scale_max=int(configuration.get("impact_scale_max", 5)),
            likelihood_scale_max=int(configuration.get("likelihood_scale_max", 5)),
        )
        cfg.w_asset_coverage = float(configuration.get("w_asset_coverage", cfg.w_asset_coverage))
        cfg.w_scenario_coverage = float(configuration.get("w_scenario_coverage", cfg.w_scenario_coverage))
        cfg.w_evidence_completeness = float(configuration.get("w_evidence_completeness", cfg.w_evidence_completeness))
        cfg.mode = "advanced" if str(cfg.mode).lower().strip() == "advanced" else "basic"
        return cfg

    # ----------------------------------------------------
    # Asset determination
    # ----------------------------------------------------
    def _determine_assets(self, project: Project, cfg: AIAutonomousScannerConfig) -> List[str]:
        if cfg.assets_override and isinstance(cfg.assets_override, list):
            assets = [str(a).strip() for a in cfg.assets_override if str(a).strip()]
            return sorted(list(set(assets)))

        project_assets = None
        try:
            project_assets = getattr(project, "metadata", {}).get("ai_assets")
        except Exception:
            project_assets = None

        if isinstance(project_assets, list) and project_assets:
            assets = [str(a).strip() for a in project_assets if str(a).strip()]
            return sorted(list(set(assets)))

        return sorted(list(set(self.DEFAULT_ASSETS)))

    # ----------------------------------------------------
    # Findings builder (baseline threats)
    # ----------------------------------------------------
    def _build_findings(self, mode: str, risk_engine: RiskEngine) -> List[AIThreatFinding]:
        findings: List[AIThreatFinding] = []

        # BASIC findings (core, high-value)
        findings.extend([
            AIThreatFinding(
                finding_id="ML-001",
                name="Model Poisoning Risk (Training/Data Integrity)",
                description=(
                    "Training data sources may be untrusted or mutable without integrity controls "
                    "(lineage, hashing, signed datasets), enabling poisoning and unsafe perception/decision outcomes."
                ),
                asset="TRAINING_DATASET",
                threat_agent="Compromised Supplier",
                impact=4,
                likelihood=3,
                iso_21434_clause="Development Environment Security / Software Security",
                un_reg_domain="UN R155 – Supply Chain Risk Management",
                tags=["ml", "poisoning", "data-integrity"],
            ),
            AIThreatFinding(
                finding_id="ML-002",
                name="Unprotected Model Artifacts (Theft/Extraction)",
                description=(
                    "Model artifacts may be stored or deployed without encryption, access control, or watermarking, "
                    "enabling model theft, extraction, or tampering."
                ),
                asset="MODEL_ARTIFACT_STORE",
                threat_agent="Malicious Insider",
                impact=3,
                likelihood=3,
                iso_21434_clause="Security Controls / Access Management",
                un_reg_domain="UN R155 – Backend Systems Security",
                tags=["ml", "model-theft", "artifact-security"],
            ),
            AIThreatFinding(
                finding_id="ADV-001",
                name="Adversarial Robustness Gaps (Adversarial Examples)",
                description=(
                    "AI perception models may not be tested/trained against adversarial examples, "
                    "allowing crafted inputs (stickers, patterns, signals) to cause misclassification."
                ),
                asset="PERCEPTION_PIPELINE",
                threat_agent="Remote Attacker",
                impact=5,
                likelihood=2,
                iso_21434_clause="Threat Scenario Identification / Verification & Validation",
                un_reg_domain="UN R155 – Vehicle Software Security",
                tags=["adversarial", "robustness", "perception"],
            ),
            AIThreatFinding(
                finding_id="SENSOR-001",
                name="Sensor Spoofing / Replay Risk",
                description=(
                    "Sensors (camera/LiDAR/radar/GNSS) may accept inputs without authenticity, freshness, "
                    "or plausibility checks, enabling spoofing/replay that degrades situational awareness."
                ),
                asset="SENSOR_INPUT",
                threat_agent="Physical Attacker",
                impact=5,
                likelihood=2,
                iso_21434_clause="Communication Security / Attack Path Analysis",
                un_reg_domain="UN R155 – Vehicle Communication Security",
                tags=["sensor", "spoofing", "replay"],
            ),
            AIThreatFinding(
                finding_id="DECISION-001",
                name="Unvalidated Autonomous Decisions (No Safety Envelope)",
                description=(
                    "Autonomous decision outputs may be executed without runtime safety envelopes "
                    "(sanity checks, bounds, fallback modes, human override), enabling unsafe control actions."
                ),
                asset="DECISION_ENGINE",
                threat_agent="Remote Attacker",
                impact=5,
                likelihood=2,
                iso_21434_clause="Safety & Security Interaction / Security Requirements",
                un_reg_domain="UN R155 – Vehicle Software Security",
                tags=["decision", "control", "safety-envelope"],
            ),
            AIThreatFinding(
                finding_id="TRAINING-001",
                name="Training Data Leakage / Weak Governance",
                description=(
                    "Training datasets and labels may be stored or shared without governance controls, "
                    "leading to leakage of sensitive driving data and privacy/compliance exposure."
                ),
                asset="DATA_PIPELINE",
                threat_agent="Malicious Insider",
                impact=3,
                likelihood=3,
                iso_21434_clause="Information Security / Data Protection",
                un_reg_domain="UN R155 – Data Protection & Governance",
                tags=["data", "leakage", "governance"],
            ),
        ])

        # ADVANCED findings (differentiators)
        if mode == "advanced":
            findings.extend([
                AIThreatFinding(
                    finding_id="MLOPS-001",
                    name="ML Ops Pipeline Integrity Gaps (Build/Deploy Tampering)",
                    description=(
                        "MLOps pipelines may allow unsigned models, mutable registries, or weak promotion controls, "
                        "enabling tampered models to be deployed to edge inference runtimes."
                    ),
                    asset="MLOPS_PIPELINE",
                    threat_agent="Compromised Supplier",
                    impact=5,
                    likelihood=2,
                    iso_21434_clause="Development Environment Security / Supplier Management",
                    un_reg_domain="UN R155 – Supply Chain Risk Management",
                    tags=["mlops", "pipeline", "integrity"],
                ),
                AIThreatFinding(
                    finding_id="FUSION-001",
                    name="Sensor Fusion Attack Surface (Cross-Sensor Inconsistency)",
                    description=(
                        "Sensor fusion logic may not include cross-sensor consistency checks or confidence gating, "
                        "allowing one spoofed sensor to dominate fused perception output."
                    ),
                    asset="SENSOR_FUSION",
                    threat_agent="Physical Attacker",
                    impact=4,
                    likelihood=3,
                    iso_21434_clause="Threat Scenario Identification / Verification & Validation",
                    un_reg_domain="UN R155 – Vehicle Software Security",
                    tags=["fusion", "consistency", "robustness"],
                ),
                AIThreatFinding(
                    finding_id="RUNTIME-001",
                    name="Edge Inference Runtime Hardening Gaps",
                    description=(
                        "Edge inference runtimes may lack sandboxing, least privilege, or secure boot bindings, "
                        "enabling local escalation or tampering with inference outputs."
                    ),
                    asset="EDGE_INFERENCE_RUNTIME",
                    threat_agent="Physical Attacker",
                    impact=4,
                    likelihood=2,
                    iso_21434_clause="Platform Hardening / Secure Boot & Runtime Controls",
                    un_reg_domain="UN R155 – Vehicle Systems Security",
                    tags=["runtime", "hardening", "edge"],
                ),
                AIThreatFinding(
                    finding_id="TELEM-001",
                    name="Telemetry / Log Integrity & Forensic Readiness Gaps",
                    description=(
                        "Logs and telemetry may be incomplete, mutable, or unauthenticated, reducing incident detection "
                        "and forensic reconstruction after AI-related incidents."
                    ),
                    asset="TELEMETRY_LOGS",
                    threat_agent="Remote Attacker",
                    impact=3,
                    likelihood=3,
                    iso_21434_clause="Incident Response / Monitoring & Logging",
                    un_reg_domain="UN R155 – Continuous Monitoring",
                    tags=["logging", "forensics", "monitoring"],
                ),
            ])

        # Clamp impact/likelihood to configured scales
        for f in findings:
            f.impact = risk_engine.clamp(f.impact, risk_engine.impact_max)
            f.likelihood = risk_engine.clamp(f.likelihood, risk_engine.likelihood_max)

        return findings

    # ----------------------------------------------------
    # Attack trees
    # ----------------------------------------------------
    def _build_attack_trees(self, mode: str) -> List[AttackTree]:
        trees: List[AttackTree] = [
            AttackTree(
                tree_id="ATTACKTREE-001",
                title="Sensor Spoofing → Unsafe Decision Attack Tree",
                root_goal="Unsafe Autonomous Control Action",
                nodes={
                    "type": "AND",
                    "children": [
                        {
                            "type": "OR",
                            "name": "Manipulate sensor inputs",
                            "children": [
                                {"type": "LEAF", "name": "Camera adversarial pattern / sticker attack"},
                                {"type": "LEAF", "name": "GNSS spoofing / replay"},
                                {"type": "LEAF", "name": "LiDAR spoofing / jamming"},
                            ],
                        },
                        {"type": "LEAF", "name": "Bypass plausibility / freshness checks"},
                        {"type": "LEAF", "name": "Trigger unsafe planning/control decision"},
                    ],
                },
                related_asset="SENSOR_INPUT",
                iso_21434_clause="Attack Path Analysis",
            )
        ]

        if mode == "advanced":
            trees.append(
                AttackTree(
                    tree_id="ATTACKTREE-002",
                    title="MLOps Pipeline → Tampered Model Deployment Attack Tree",
                    root_goal="Deploy Tampered Model to Vehicle Edge Runtime",
                    nodes={
                        "type": "AND",
                        "children": [
                            {"type": "OR", "name": "Compromise model supply chain", "children": [
                                {"type": "LEAF", "name": "Compromise CI/CD runner or secrets"},
                                {"type": "LEAF", "name": "Poison training dataset / labels"},
                                {"type": "LEAF", "name": "Tamper model registry / artifact store"},
                            ]},
                            {"type": "LEAF", "name": "Bypass signing / promotion checks"},
                            {"type": "LEAF", "name": "Deploy to edge inference runtime"},
                        ],
                    },
                    related_asset="MLOPS_PIPELINE",
                    iso_21434_clause="Supply Chain Risk / Development Environment Security",
                )
            )

        return trees

    # ----------------------------------------------------
    # Risk summary
    # ----------------------------------------------------
    def _summarize_risks(self, findings: List[AIThreatFinding], risk_engine: RiskEngine) -> Dict[str, Any]:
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
    # Confidence score (exec-friendly)
    # ----------------------------------------------------
    def _compute_confidence(
        self,
        cfg: AIAutonomousScannerConfig,
        assets: List[str],
        findings: List[AIThreatFinding],
        trees: List[AttackTree],
    ) -> Dict[str, Any]:
        finding_assets = sorted(list({f.asset for f in findings}))
        if not assets:
            asset_coverage = 0.0
        else:
            asset_coverage = min(1.0, len(set(finding_assets)) / max(1, len(set(assets))))

        expected = 5 if cfg.mode == "basic" else 9
        scenario_coverage = min(1.0, len(findings) / max(1, expected))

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
            + cfg.w_scenario_coverage * scenario_coverage
            + cfg.w_evidence_completeness * evidence_completeness
        )
        score_100 = int(round(overall * 100))

        return {
            "mode": cfg.mode,
            "asset_coverage": round(asset_coverage, 3),
            "finding_coverage": round(scenario_coverage, 3),
            "evidence_completeness": round(evidence_completeness, 3),
            "confidence_score_0_100": score_100,
            "note": (
                "Baseline automated AI security confidence; improves with architecture inputs, "
                "runtime telemetry, and model governance integrations."
            ),
        }

    # ----------------------------------------------------
    # Convert artifacts -> ScanResult
    # ----------------------------------------------------
    def _finding_results(self, findings: List[AIThreatFinding], risk_engine: RiskEngine) -> List[ScanResult]:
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
                    scan_type=ScanType.AI_AUTONOMOUS,
                    metadata={
                        "asset": f.asset,
                        "threat_agent": f.threat_agent,
                        "impact": f.impact,
                        "likelihood": f.likelihood,
                        "risk_score": score,
                        "iso_21434_clause": f.iso_21434_clause,
                        "un_reg_domain": f.un_reg_domain,
                        "tags": f.tags,
                        "artifact_type": "ai_security_finding",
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
                    scan_type=ScanType.AI_AUTONOMOUS,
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
            title="AI / Autonomous Security Risk Summary",
            description=(
                "Aggregated risk view across AI/Autonomous threat findings. "
                "Use for dashboards, audit summaries, and prioritization."
            ),
            severity="HIGH",
            scan_type=ScanType.AI_AUTONOMOUS,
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
            title="AI / Autonomous Security Confidence Score",
            description=(
                "Transparent confidence score for baseline automated AI security output. "
                "Improves when more assets, evidence exports, and telemetry inputs are provided."
            ),
            severity=sev,
            scan_type=ScanType.AI_AUTONOMOUS,
            metadata={
                "artifact_type": "confidence_score",
                "confidence": confidence,
                "scanner_version": self.VERSION,
            },
        )

    def _evidence_export_result(self, rule_id: str, path: str, fmt: str) -> ScanResult:
        return ScanResult(
            rule_id=rule_id,
            title=f"AI Security Evidence Export Generated ({fmt})",
            description=f"Evidence pack exported successfully: {path}",
            severity="LOW",
            scan_type=ScanType.AI_AUTONOMOUS,
            metadata={
                "artifact_type": "evidence_export",
                "format": fmt,
                "path": path,
                "scanner_version": self.VERSION,
            },
        )
