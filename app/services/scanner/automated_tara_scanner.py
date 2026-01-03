"""
AutoDaifend — Automated TARA & Threat Modeling Scanner (ISO/SAE 21434 aligned)

What this file provides (all-in-one, copy/paste ready):
✅ Threat scenarios (baseline + extensible)
✅ Automated risk scoring (Impact × Likelihood → Severity)
✅ Attack trees / attack path representation
✅ Evidence pack generation (JSON + optional PDF hook)
✅ Feature flags (basic vs advanced)
✅ Confidence scoring (coverage + evidence completeness)
✅ Auditor-friendly metadata (assets, threat agents, clauses, traceability hints)

NOTE:
- This is an "automated baseline TARA" generator. OEMs can refine ratings manually.
- It intentionally outputs explicit artifacts to support compliance evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional, Tuple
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
class TARAScannerConfig:
    """
    Feature flags / knobs for the scanner.

    mode:
      - "basic": essential TARA artifacts (scenarios + risks + one attack tree)
      - "advanced": expands scenario set + adds supply chain + diagnostics + backend focus
    """
    source_path: str = "./"
    mode: str = "basic"  # "basic" | "advanced"

    # Optional: if you already have some assets list from architecture / SBOM / ECU list
    assets_override: Optional[List[str]] = None

    # Optional: export evidence pack
    export_json_path: Optional[str] = None
    export_pdf_path: Optional[str] = None  # best-effort PDF

    # Risk tuning
    impact_scale_max: int = 5
    likelihood_scale_max: int = 5

    # Confidence scoring weights
    w_asset_coverage: float = 0.40
    w_scenario_coverage: float = 0.40
    w_evidence_completeness: float = 0.20


@dataclass
class ThreatScenario:
    scenario_id: str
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
    nodes: Dict[str, Any]  # structured representation (AND/OR possible)
    related_asset: str
    iso_21434_clause: str


# ============================================================
# Risk Engine
# ============================================================

class RiskEngine:
    """ISO/SAE 21434-style baseline risk model: score = impact * likelihood."""

    def __init__(self, impact_max: int = 5, likelihood_max: int = 5):
        self.impact_max = max(1, impact_max)
        self.likelihood_max = max(1, likelihood_max)

    def clamp(self, value: int, maxv: int) -> int:
        return max(1, min(int(value), maxv))

    def score(self, impact: int, likelihood: int) -> int:
        i = self.clamp(impact, self.impact_max)
        l = self.clamp(likelihood, self.likelihood_max)
        return i * l

    def severity(self, score: int) -> str:
        """
        Simple, explainable severity mapping (tweakable):
          1–3   -> LOW
          4–8   -> MEDIUM
          9–14  -> HIGH
          15–25 -> CRITICAL
        """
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
    """Creates an evidence pack that auditors like: explicit artifacts with timestamps."""

    def __init__(self, project: Project, config: TARAScannerConfig):
        self.project = project
        self.config = config
        self.generated_at = datetime.utcnow().isoformat() + "Z"
        self.data: Dict[str, Any] = {
            "tool": "AutoDaifend",
            "module": "Automated TARA & Threat Modeling",
            "generated_at": self.generated_at,
            "project": {
                "id": getattr(project, "id", None),
                "name": getattr(project, "name", None),
                "platform": str(getattr(project, "platform_type", None)),
            },
            "assets": [],
            "threat_scenarios": [],
            "attack_trees": [],
            "risk_summary": {},
            "confidence": {},
        }

    def set_assets(self, assets: List[str]) -> None:
        self.data["assets"] = assets

    def add_scenarios(self, scenarios: List[ThreatScenario]) -> None:
        self.data["threat_scenarios"].extend([asdict(s) for s in scenarios])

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
        """
        Best-effort PDF hook.
        - If ReportLab is available in your runtime, it will generate a simple PDF summary.
        - If not available, it will skip gracefully.
        """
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

        line("AutoDaifend — Automated TARA & Threat Modeling Evidence Pack")
        line(f"Generated at: {self.generated_at}")
        line(f"Project: {self.data['project'].get('name')} (ID: {self.data['project'].get('id')})")
        line(f"Platform: {self.data['project'].get('platform')}")
        line("")
        line("Assets:")
        for a in self.data.get("assets", []):
            line(f" - {a}")
        line("")
        line("Threat Scenarios:")
        for s in self.data.get("threat_scenarios", [])[:50]:
            line(f" - {s.get('scenario_id')}: {s.get('name')} | Asset={s.get('asset')} | Agent={s.get('threat_agent')}")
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
# Automated TARA Scanner
# ============================================================

class AutomatedTARAScanner(BaseScanner):
    """
    Automated baseline TARA:
    - Generates threat scenarios and risk ratings
    - Creates attack trees / attack paths
    - Exports evidence pack (JSON + optional PDF)

    This is designed for:
    - Fast OEM/Tier-1 demos
    - ISO/SAE 21434 readiness
    - UN R155/R156 audit evidence acceleration
    """

    VERSION = "1.3.0"

    # Core asset catalog (extend as you add more modules)
    DEFAULT_ASSETS = [
        "ECU",
        "CAN_BUS",
        "GATEWAY",
        "TELEMATICS_UNIT",
        "OTA_PIPELINE",
        "FIRMWARE_IMAGE",
        "BACKEND_API",
        "CLOUD_IAM",
        "V2X_INTERFACE",
        "DIAGNOSTICS_UDS",
        "CI_CD_PIPELINE",
    ]

    # Baseline threat agents (ISO 21434 aligned common set)
    THREAT_AGENTS = [
        "Remote Attacker",
        "Malicious Insider",
        "Compromised Supplier",
        "Physical Attacker",
    ]

    def __init__(self):
        super().__init__(ScanType.AUTOMATED_TARA)

    def supports_platform(self, platform_type: PlatformType) -> bool:
        return True

    # -----------------------------
    # Entry point
    # -----------------------------
    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        cfg = self._parse_config(configuration)
        if not os.path.exists(cfg.source_path):
            return []

        risk_engine = RiskEngine(cfg.impact_scale_max, cfg.likelihood_scale_max)
        evidence = EvidencePack(project, cfg)

        assets = self._determine_assets(project, cfg)
        evidence.set_assets(assets)

        scenarios = self._build_threat_scenarios(cfg.mode, risk_engine)
        trees = self._build_attack_trees(cfg.mode)

        # Summaries & confidence (auditor-friendly)
        risk_summary = self._summarize_risks(scenarios, risk_engine)
        confidence = self._compute_confidence(cfg, assets, scenarios, trees)

        evidence.add_scenarios(scenarios)
        evidence.add_attack_trees(trees)
        evidence.set_risk_summary(risk_summary)
        evidence.set_confidence(confidence)

        # Evidence exports (optional)
        exported_json = evidence.export_json()
        exported_pdf = evidence.export_pdf_best_effort()

        # Convert to ScanResults (what AutoDaifend UI expects)
        results: List[ScanResult] = []
        results.extend(self._scenario_results(scenarios, risk_engine))
        results.extend(self._attack_tree_results(trees))
        results.append(self._risk_summary_result(risk_summary))
        results.append(self._confidence_result(confidence))

        if exported_json:
            results.append(self._evidence_export_result("EVIDENCE-JSON-001", exported_json, "JSON"))
        if exported_pdf:
            results.append(self._evidence_export_result("EVIDENCE-PDF-001", exported_pdf, "PDF"))

        return results

    # -----------------------------
    # Config parsing
    # -----------------------------
    def _parse_config(self, configuration: Optional[Dict[str, Any]]) -> TARAScannerConfig:
        configuration = configuration or {}
        cfg = TARAScannerConfig(
            source_path=configuration.get("source_path", "./"),
            mode=configuration.get("mode", "basic"),
            assets_override=configuration.get("assets_override"),
            export_json_path=configuration.get("export_json_path"),
            export_pdf_path=configuration.get("export_pdf_path"),
            impact_scale_max=int(configuration.get("impact_scale_max", 5)),
            likelihood_scale_max=int(configuration.get("likelihood_scale_max", 5)),
        )
        # allow weight overrides
        cfg.w_asset_coverage = float(configuration.get("w_asset_coverage", cfg.w_asset_coverage))
        cfg.w_scenario_coverage = float(configuration.get("w_scenario_coverage", cfg.w_scenario_coverage))
        cfg.w_evidence_completeness = float(configuration.get("w_evidence_completeness", cfg.w_evidence_completeness))
        # normalize mode
        cfg.mode = "advanced" if str(cfg.mode).lower().strip() == "advanced" else "basic"
        return cfg

    # -----------------------------
    # Assets
    # -----------------------------
    def _determine_assets(self, project: Project, cfg: TARAScannerConfig) -> List[str]:
        if cfg.assets_override and isinstance(cfg.assets_override, list):
            assets = [str(a).strip() for a in cfg.assets_override if str(a).strip()]
            return sorted(list(set(assets)))

        # If you store assets in project metadata, use it here (optional)
        project_assets = None
        try:
            project_assets = getattr(project, "metadata", {}).get("assets")
        except Exception:
            project_assets = None

        if isinstance(project_assets, list) and project_assets:
            assets = [str(a).strip() for a in project_assets if str(a).strip()]
            return sorted(list(set(assets)))

        # Default baseline assets
        return sorted(list(set(self.DEFAULT_ASSETS)))

    # -----------------------------
    # Threat scenarios
    # -----------------------------
    def _build_threat_scenarios(self, mode: str, risk_engine: RiskEngine) -> List[ThreatScenario]:
        scenarios: List[ThreatScenario] = []

        # BASIC scenarios (must-have)
        scenarios.extend([
            ThreatScenario(
                scenario_id="TARA-001",
                name="Unauthorized CAN Message Injection",
                description=(
                    "Attacker injects CAN frames without authentication, potentially "
                    "affecting safety-critical ECUs (steering/braking/powertrain)."
                ),
                asset="CAN_BUS",
                threat_agent="Remote Attacker",
                impact=5,
                likelihood=3,
                iso_21434_clause="Threat Scenario Identification / Attack Path Analysis",
                un_reg_domain="UN R155 – Vehicle Communication Security",
                tags=["can", "safety", "in-vehicle-network"],
            ),
            ThreatScenario(
                scenario_id="TARA-002",
                name="Malicious OTA Firmware Update (No Signature Verification)",
                description=(
                    "Firmware update is installed without cryptographic signature validation, "
                    "enabling persistent compromise and supply-chain attacks."
                ),
                asset="OTA_PIPELINE",
                threat_agent="Compromised Supplier",
                impact=4,
                likelihood=3,
                iso_21434_clause="Software Update Security",
                un_reg_domain="UN R156 – OTA Integrity",
                tags=["ota", "supply-chain", "firmware"],
            ),
            ThreatScenario(
                scenario_id="TARA-003",
                name="Backend API Abuse (No Auth / Rate Limit)",
                description=(
                    "Vehicle backend APIs allow unauthorized actions or brute forcing due to "
                    "missing authentication, authorization, or rate limiting."
                ),
                asset="BACKEND_API",
                threat_agent="Remote Attacker",
                impact=4,
                likelihood=3,
                iso_21434_clause="Backend Security / Security Requirements",
                un_reg_domain="UN R155 – Backend Systems Security",
                tags=["api", "cloud", "abuse"],
            ),
        ])

        if mode == "advanced":
            # ADVANCED scenarios (high-value differentiators)
            scenarios.extend([
                ThreatScenario(
                    scenario_id="TARA-004",
                    name="Diagnostics Enabled in Production (UDS Abuse)",
                    description=(
                        "UDS/diagnostic services remain enabled in production or are insufficiently protected, "
                        "allowing privilege escalation or reprogramming."
                    ),
                    asset="DIAGNOSTICS_UDS",
                    threat_agent="Physical Attacker",
                    impact=5,
                    likelihood=2,
                    iso_21434_clause="Production / Maintenance Hardening",
                    un_reg_domain="UN R155 – Operational Security Controls",
                    tags=["uds", "diagnostics", "production-hardening"],
                ),
                ThreatScenario(
                    scenario_id="TARA-005",
                    name="Cloud IAM Over-Privilege (Vehicle Data & Commands)",
                    description=(
                        "Backend cloud identities (service accounts/roles) are over-privileged, enabling "
                        "data exfiltration or command execution if compromised."
                    ),
                    asset="CLOUD_IAM",
                    threat_agent="Malicious Insider",
                    impact=4,
                    likelihood=3,
                    iso_21434_clause="Supplier/Backend Security Requirements",
                    un_reg_domain="UN R155 – Backend Systems Security",
                    tags=["cloud", "iam", "misconfig"],
                ),
                ThreatScenario(
                    scenario_id="TARA-006",
                    name="V2X Message Spoofing / Replay",
                    description=(
                        "V2X messages may be spoofed or replayed if validation, freshness, and "
                        "certificate handling are weak, leading to unsafe vehicle decisions."
                    ),
                    asset="V2X_INTERFACE",
                    threat_agent="Remote Attacker",
                    impact=5,
                    likelihood=2,
                    iso_21434_clause="Communication Security / Attack Path Analysis",
                    un_reg_domain="UN R155 – Vehicle Communication Security",
                    tags=["v2x", "spoofing", "replay"],
                ),
                ThreatScenario(
                    scenario_id="TARA-007",
                    name="CI/CD Pipeline Compromise → Malicious Build Artifact",
                    description=(
                        "Build pipelines can be compromised (secrets leakage, tampered dependencies), "
                        "producing signed-yet-malicious firmware/software artifacts."
                    ),
                    asset="CI_CD_PIPELINE",
                    threat_agent="Compromised Supplier",
                    impact=5,
                    likelihood=2,
                    iso_21434_clause="Supplier Management / Development Environment Security",
                    un_reg_domain="UN R155 – Supply Chain Risk Management",
                    tags=["cicd", "supply-chain", "build-integrity"],
                ),
            ])

        # Clamp impact/likelihood to config scales (just in case)
        for s in scenarios:
            s.impact = risk_engine.clamp(s.impact, risk_engine.impact_max)
            s.likelihood = risk_engine.clamp(s.likelihood, risk_engine.likelihood_max)

        return scenarios

    # -----------------------------
    # Attack trees / attack paths
    # -----------------------------
    def _build_attack_trees(self, mode: str) -> List[AttackTree]:
        trees: List[AttackTree] = [
            AttackTree(
                tree_id="ATTACKTREE-001",
                title="CAN Injection Attack Tree",
                root_goal="Vehicle Control Compromise",
                nodes={
                    "type": "OR",
                    "children": [
                        {
                            "type": "AND",
                            "name": "Inject malicious CAN frames",
                            "children": [
                                {"type": "OR", "name": "Gain access to in-vehicle network", "children": [
                                    {"type": "LEAF", "name": "Exploit telematics/gateway exposure"},
                                    {"type": "LEAF", "name": "Abuse diagnostic port / OBD access"},
                                ]},
                                {"type": "LEAF", "name": "Craft spoofed arbitration IDs and payloads"},
                                {"type": "LEAF", "name": "Bypass ECU validation / missing message auth"},
                            ],
                        },
                        {
                            "type": "AND",
                            "name": "Trigger unsafe ECU behavior",
                            "children": [
                                {"type": "LEAF", "name": "Send command at unsafe timing/frequency"},
                                {"type": "LEAF", "name": "Exploit lack of plausibility checks"},
                            ],
                        },
                    ],
                },
                related_asset="CAN_BUS",
                iso_21434_clause="Attack Path Analysis",
            )
        ]

        if mode == "advanced":
            trees.append(
                AttackTree(
                    tree_id="ATTACKTREE-002",
                    title="OTA Supply Chain Attack Tree",
                    root_goal="Persistent Firmware Compromise via OTA",
                    nodes={
                        "type": "AND",
                        "children": [
                            {"type": "OR", "name": "Compromise update path", "children": [
                                {"type": "LEAF", "name": "Compromise CI/CD build pipeline"},
                                {"type": "LEAF", "name": "Compromise update server / CDN"},
                                {"type": "LEAF", "name": "Inject dependency backdoor in build"},
                            ]},
                            {"type": "LEAF", "name": "Bypass or weaken signature verification"},
                            {"type": "LEAF", "name": "Install malicious firmware on vehicle"},
                        ],
                    },
                    related_asset="OTA_PIPELINE",
                    iso_21434_clause="Software Update Security / Supply Chain Risk",
                )
            )
        return trees

    # -----------------------------
    # Summaries
    # -----------------------------
    def _summarize_risks(self, scenarios: List[ThreatScenario], risk_engine: RiskEngine) -> Dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        top: List[Dict[str, Any]] = []

        for s in scenarios:
            sc = risk_engine.score(s.impact, s.likelihood)
            sev = risk_engine.severity(sc)
            counts[sev] += 1

            top.append({
                "scenario_id": s.scenario_id,
                "name": s.name,
                "asset": s.asset,
                "threat_agent": s.threat_agent,
                "impact": s.impact,
                "likelihood": s.likelihood,
                "risk_score": sc,
                "severity": sev,
            })

        top_sorted = sorted(top, key=lambda x: x["risk_score"], reverse=True)
        return {
            "total_scenarios": len(scenarios),
            "severity_counts": counts,
            "top_risks": top_sorted[:5],
            "model": "impact_x_likelihood",
        }

    # -----------------------------
    # Confidence score (for exec dashboards)
    # -----------------------------
    def _compute_confidence(
        self,
        cfg: TARAScannerConfig,
        assets: List[str],
        scenarios: List[ThreatScenario],
        trees: List[AttackTree],
    ) -> Dict[str, Any]:
        """
        A simple, explainable confidence score for "automated baseline TARA".
        Higher if:
          - more assets are covered by scenarios
          - scenario count is appropriate for mode
          - evidence completeness is high (trees + exports configured)
        """
        # Asset coverage: how many unique assets in scenarios vs declared assets
        scenario_assets = sorted(list({s.asset for s in scenarios}))
        if not assets:
            asset_coverage = 0.0
        else:
            asset_coverage = min(1.0, len(set(scenario_assets)) / max(1, len(set(assets))))

        # Scenario coverage: basic expects >=3, advanced expects >=7
        expected = 3 if cfg.mode == "basic" else 7
        scenario_coverage = min(1.0, len(scenarios) / max(1, expected))

        # Evidence completeness: trees present + export configured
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

        # Normalize to 0–100
        score_100 = int(round(overall * 100))

        return {
            "mode": cfg.mode,
            "asset_coverage": round(asset_coverage, 3),
            "scenario_coverage": round(scenario_coverage, 3),
            "evidence_completeness": round(evidence_completeness, 3),
            "confidence_score_0_100": score_100,
            "note": (
                "Automated baseline confidence; OEM teams can refine impact/likelihood and add architecture inputs "
                "for higher assurance."
            ),
        }

    # -----------------------------
    # Convert artifacts -> ScanResult
    # -----------------------------
    def _scenario_results(self, scenarios: List[ThreatScenario], risk_engine: RiskEngine) -> List[ScanResult]:
        results: List[ScanResult] = []
        for s in scenarios:
            score = risk_engine.score(s.impact, s.likelihood)
            sev = risk_engine.severity(score)

            results.append(
                ScanResult(
                    rule_id=s.scenario_id,
                    title=s.name,
                    description=s.description,
                    severity=sev,
                    scan_type=ScanType.AUTOMATED_TARA,
                    metadata={
                        "asset": s.asset,
                        "threat_agent": s.threat_agent,
                        "impact": s.impact,
                        "likelihood": s.likelihood,
                        "risk_score": score,
                        "iso_21434_clause": s.iso_21434_clause,
                        "un_reg_domain": s.un_reg_domain,
                        "tags": s.tags,
                        "artifact_type": "threat_scenario",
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
                    scan_type=ScanType.AUTOMATED_TARA,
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
            title="Automated TARA Risk Summary",
            description=(
                "Aggregated risk view across identified threat scenarios. "
                "Use this for executive dashboards and audit summaries."
            ),
            severity="HIGH",
            scan_type=ScanType.AUTOMATED_TARA,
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
            title="Automated TARA Confidence Score",
            description=(
                "A transparent confidence score for the automated baseline TARA output. "
                "Higher is better; improves when more assets and evidence inputs are provided."
            ),
            severity=sev,
            scan_type=ScanType.AUTOMATED_TARA,
            metadata={
                "artifact_type": "confidence_score",
                "confidence": confidence,
                "scanner_version": self.VERSION,
            },
        )

    def _evidence_export_result(self, rule_id: str, path: str, fmt: str) -> ScanResult:
        return ScanResult(
            rule_id=rule_id,
            title=f"TARA Evidence Export Generated ({fmt})",
            description=f"Evidence pack exported successfully: {path}",
            severity="LOW",
            scan_type=ScanType.AUTOMATED_TARA,
            metadata={
                "artifact_type": "evidence_export",
                "format": fmt,
                "path": path,
                "scanner_version": self.VERSION,
            },
        )
