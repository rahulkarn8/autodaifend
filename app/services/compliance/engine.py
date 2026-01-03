"""
Compliance checking engine with comprehensive clause mapping and evidence tracking.

Upgrades included (OEM / audit-ready):
- NOT_EVALUATED handling (safe fallback if enum not present)
- Clause criticality weighting (per clause/category)
- Remediation verification gating (only VERIFIED gives credit)
- Evidence provenance (source, ids, timestamps, artifact type)
- Compliance drift detection (stale scans / stale evidence gaps)
- Fix: remediation query uses UUIDs (not str) to avoid empty results
"""

from __future__ import annotations

from typing import List, Dict, Any, Optional, Union
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from app.models.compliance import (
    ComplianceStandard, ComplianceCheck, ComplianceStatus,
    ComplianceRequirement
)
from app.models.project import Project
from app.models.vulnerability import Vulnerability
from app.models.scan import Scan, ScanResult
from app.models.remediation import Remediation

from app.services.compliance.mapper import ComplianceMapper
from app.services.compliance.clause_mapper import ClauseMapper
from app.services.compliance.evidence_tracker import EvidenceTracker


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _status_member(name: str) -> Optional[ComplianceStatus]:
    """
    Safely get a ComplianceStatus member if it exists.
    Allows forward-compat with NOT_EVALUATED without breaking older enums.
    """
    try:
        return getattr(ComplianceStatus, name)
    except Exception:
        return None


class ComplianceEngine:
    """Engine for automated compliance checking."""

    def __init__(self, db: Session):
        self.db = db
        self.mapper = ComplianceMapper()
        self.clause_mapper = ClauseMapper()
        self.evidence_tracker = EvidenceTracker(db)

        # Evidence drift thresholds (days). Tune per OEM policy.
        self.default_stale_scan_days = 90
        self.default_stale_evidence_days = 180

        # Clause weight defaults (can be overridden per clause via clause["criticality"]).
        self.default_clause_weight = 1.0
        self.category_weights = {
            # Examples – tune these to your ISO/SAE 21434 / R155 interpretation:
            "tara": 1.5,
            "risk_assessment": 1.5,
            "requirements": 1.2,
            "implementation": 1.2,
            "verification": 1.2,
            "incident_response": 1.2,
            "operations": 1.0,
            "governance": 1.0,
            "documentation": 0.9,
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def check_compliance(
        self,
        project: Project,
        standard: ComplianceStandard,
        vulnerabilities: Optional[List[Vulnerability]] = None,
        scans: Optional[List[Scan]] = None
    ) -> List[ComplianceCheck]:
        """Perform comprehensive compliance check with clause mapping and evidence tracking."""
        if vulnerabilities is None:
            vulnerabilities = (
                self.db.query(Vulnerability)
                .filter(Vulnerability.project_id == project.id)
                .all()
            )

        if scans is None:
            scans = (
                self.db.query(Scan)
                .filter(Scan.project_id == project.id)
                .all()
            )

        clauses = self.clause_mapper.get_all_clauses(standard)
        compliance_checks: List[ComplianceCheck] = []

        clause_evidence_map: Dict[str, Dict[str, Any]] = {}

        # Map vulnerabilities -> clauses
        for vulnerability in vulnerabilities:
            mapped_clauses = self.clause_mapper.map_vulnerability_to_clauses(vulnerability, standard)
            for clause_mapping in mapped_clauses:
                clause_id = clause_mapping["clause_id"]
                clause_evidence_map.setdefault(
                    clause_id,
                    {"clause_info": clause_mapping, "vulnerabilities": [], "scan_results": [], "scans": []},
                )
                clause_evidence_map[clause_id]["vulnerabilities"].append(vulnerability)

        # Map scan results -> clauses
        for scan in scans:
            scan_results = (
                self.db.query(ScanResult)
                .filter(ScanResult.scan_id == scan.id)
                .all()
            )
            for scan_result in scan_results:
                mapped_clauses = self.clause_mapper.map_scan_result_to_clauses(scan_result, standard)
                for clause_mapping in mapped_clauses:
                    clause_id = clause_mapping["clause_id"]
                    clause_evidence_map.setdefault(
                        clause_id,
                        {"clause_info": clause_mapping, "vulnerabilities": [], "scan_results": [], "scans": []},
                    )
                    clause_evidence_map[clause_id]["scan_results"].append(scan_result)
                    clause_evidence_map[clause_id]["scans"].append(scan)

        for clause in clauses:
            clause_id = clause["clause_id"]
            clause_data = clause_evidence_map.get(
                clause_id,
                {"clause_info": None, "vulnerabilities": [], "scan_results": [], "scans": []},
            )

            check = self._create_compliance_check(
                project=project,
                clause=clause,
                clause_data=clause_data,
                standard=standard,
            )
            if check:
                compliance_checks.append(check)

        return compliance_checks

    def generate_compliance_scorecard(
        self,
        project: Project,
        standards: List[ComplianceStandard]
    ) -> Dict[str, Any]:
        """Generate a comprehensive compliance scorecard with evidence summary."""
        scorecard: Dict[str, Any] = {
            "project_id": str(project.id),
            "project_name": project.name,
            "generated_at": _utcnow().isoformat(),
            "standards": {},
        }

        for standard in standards:
            checks = self.check_compliance(project, standard)

            total_checks = len(checks)
            compliant = len([c for c in checks if c.status == _status_member("COMPLIANT") or getattr(c.status, "value", "") == "compliant"])
            non_compliant = len([c for c in checks if c.status == _status_member("NON_COMPLIANT") or getattr(c.status, "value", "") == "non_compliant"])
            partial = len([c for c in checks if c.status == _status_member("PARTIAL") or getattr(c.status, "value", "") == "partial"])
            not_evaluated = len([c for c in checks if getattr(c.status, "value", "") == "not_evaluated"])

            avg_score = (sum(c.compliance_score for c in checks) / total_checks) if total_checks > 0 else 1.0

            total_evidence = sum(len(c.evidence or []) for c in checks)
            total_findings = sum(len(c.findings or []) for c in checks)
            total_gaps = sum(len(c.gaps or []) for c in checks)

            critical_findings: List[Dict[str, Any]] = []
            for check in checks:
                for finding in (check.findings or []):
                    if isinstance(finding, dict) and (finding.get("severity") == "critical"):
                        critical_findings.append({
                            "clause_id": check.clause_mapping.get("clause_id") if check.clause_mapping else None,
                            "finding": finding
                        })

            compliance_pct = (compliant / total_checks * 100) if total_checks > 0 else 100.0

            scorecard["standards"][standard.value] = {
                "total_requirements": total_checks,
                "compliant": compliant,
                "non_compliant": non_compliant,
                "partial": partial,
                "not_evaluated": not_evaluated,
                "average_score": round(avg_score, 3),
                "compliance_percentage": round(compliance_pct, 2),
                "evidence_statistics": {
                    "total_evidence_items": total_evidence,
                    "total_findings": total_findings,
                    "total_gaps": total_gaps,
                    "critical_findings_count": len(critical_findings),
                },
                "checks": [
                    {
                        "clause_id": c.clause_mapping.get("clause_id") if c.clause_mapping else "N/A",
                        "clause_title": c.clause_mapping.get("clause_title") if c.clause_mapping else "N/A",
                        "category": c.clause_mapping.get("category") if c.clause_mapping else "N/A",
                        "status": getattr(c.status, "value", str(c.status)),
                        "score": round(c.compliance_score, 3),
                        "evidence_count": len(c.evidence or []),
                        "findings_count": len(c.findings or []),
                        "gaps_count": len(c.gaps or []),
                    }
                    for c in checks
                ],
                "critical_findings": critical_findings[:10],
            }

        return scorecard

    def get_clause_evidence(
        self,
        project: Project,
        clause_id: str,
        standard: ComplianceStandard
    ) -> Dict[str, Any]:
        """Get comprehensive evidence for a specific clause."""
        vulnerabilities = (
            self.db.query(Vulnerability)
            .filter(Vulnerability.project_id == project.id)
            .all()
        )

        scans = (
            self.db.query(Scan)
            .filter(Scan.project_id == project.id)
            .all()
        )

        vuln_ids = [v.id for v in vulnerabilities]  # UUIDs
        remediations: List[Remediation] = []
        if vuln_ids:
            remediations = (
                self.db.query(Remediation)
                .filter(Remediation.vulnerability_id.in_(vuln_ids))
                .all()
            )

        evidence = self.evidence_tracker.collect_evidence_for_clause(
            clause_id=clause_id,
            standard=standard.value,
            project_id=str(project.id),
            vulnerabilities=vulnerabilities,
            scans=scans,
            remediations=remediations
        )
        return evidence

    def create_evidence_bundle(
        self,
        compliance_check: ComplianceCheck,
        include_files: bool = False
    ) -> Dict[str, Any]:
        """Create a complete evidence bundle for audit purposes."""
        return self.evidence_tracker.create_evidence_bundle(compliance_check, include_files)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _create_compliance_check(
        self,
        project: Project,
        clause: Dict[str, Any],
        clause_data: Dict[str, Any],
        standard: ComplianceStandard
    ) -> Optional[ComplianceCheck]:
        """Create a compliance check with evidence provenance + drift + verification gating."""
        clause_id = clause["clause_id"]
        vulnerabilities: List[Vulnerability] = clause_data.get("vulnerabilities", []) or []
        scan_results: List[ScanResult] = clause_data.get("scan_results", []) or []
        scans: List[Scan] = clause_data.get("scans", []) or []

        now = _utcnow()

        # Evidence containers
        evidence_items: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        gaps: List[Dict[str, Any]] = []

        # ------------------------
        # Evidence provenance helpers
        # ------------------------

        def add_evidence(source: str, artifact: Dict[str, Any]) -> None:
            evidence_items.append({
                "source": source,                # vulnerability | scan_result | remediation | system
                "clause_id": clause_id,
                "standard": standard.value,
                "captured_at": now.isoformat(),
                "artifact": artifact,
            })

        # ------------------------
        # Vulnerability evidence
        # ------------------------

        for vuln in vulnerabilities:
            vuln_clauses = self.clause_mapper.map_vulnerability_to_clauses(vuln, standard)
            for vuln_clause in vuln_clauses:
                if vuln_clause.get("clause_id") != clause_id:
                    continue

                # Evidence provenance
                add_evidence("vulnerability", {
                    "vulnerability_id": str(vuln.id),
                    "title": vuln.title,
                    "severity": getattr(vuln.severity, "value", str(vuln.severity)),
                    "status": getattr(vuln.status, "value", str(vuln.status)),
                    "cwe_id": vuln.cwe_id,
                    "evidence": vuln_clause.get("evidence"),
                    "match_reasons": vuln_clause.get("match_reasons"),
                    "compliance_impact": vuln_clause.get("compliance_impact"),
                })

                findings.append({
                    "type": "vulnerability",
                    "id": str(vuln.id),
                    "title": vuln.title,
                    "severity": getattr(vuln.severity, "value", str(vuln.severity)),
                    "status": getattr(vuln.status, "value", str(vuln.status)),
                    "cwe_id": vuln.cwe_id,
                    "match_reasons": vuln_clause.get("match_reasons"),
                    "compliance_impact": vuln_clause.get("compliance_impact"),
                })

        # ------------------------
        # ScanResult evidence
        # ------------------------

        for sr in scan_results:
            result_clauses = self.clause_mapper.map_scan_result_to_clauses(sr, standard)
            for result_clause in result_clauses:
                if result_clause.get("clause_id") != clause_id:
                    continue

                add_evidence("scan_result", {
                    "scan_result_id": str(sr.id),
                    "scan_id": str(sr.scan_id),
                    "rule_id": sr.rule_id,
                    "rule_name": sr.rule_name,
                    "severity": sr.severity,
                    "file_path": sr.file_path,
                    "line_number": sr.line_number,
                    "evidence": result_clause.get("evidence"),
                    "match_reasons": result_clause.get("match_reasons"),
                    "compliance_impact": result_clause.get("compliance_impact"),
                })

                findings.append({
                    "type": "scan_result",
                    "id": str(sr.id),
                    "rule_id": sr.rule_id,
                    "rule_name": sr.rule_name,
                    "severity": sr.severity,
                    "file_path": sr.file_path,
                    "line_number": sr.line_number,
                    "match_reasons": result_clause.get("match_reasons"),
                    "compliance_impact": result_clause.get("compliance_impact"),
                })

        # ------------------------
        # Remediation evidence (verification gated)
        # ------------------------

        remediations: List[Remediation] = []
        if vulnerabilities:
            vuln_ids = [v.id for v in vulnerabilities]  # UUIDs (fix)
            remediations = (
                self.db.query(Remediation)
                .filter(Remediation.vulnerability_id.in_(vuln_ids))
                .all()
            )

        # Only VERIFIED remediations give “credit”
        verified_remediations: List[Remediation] = []
        unverified_remediations: List[Remediation] = []

        for r in (remediations or []):
            r_status = getattr(r.status, "value", str(r.status)).lower()
            if r_status == "verified":
                verified_remediations.append(r)
            else:
                unverified_remediations.append(r)

        if verified_remediations:
            add_evidence("remediation", {
                "verified_count": len(verified_remediations),
                "remediation_ids": [str(r.id) for r in verified_remediations],
                "note": "Only VERIFIED remediations are counted as compliance credit.",
            })

        if unverified_remediations:
            gaps.append({
                "type": "remediation_not_verified",
                "count": len(unverified_remediations),
                "details": [{"id": str(r.id), "status": getattr(r.status, "value", str(r.status))} for r in unverified_remediations],
            })

        # If your EvidenceTracker provides richer remediation artifacts, keep it, but do not over-credit
        try:
            remediation_evidence = self.evidence_tracker._collect_remediation_evidence(
                clause_id, standard.value, verified_remediations
            )
            for ev in remediation_evidence or []:
                add_evidence("remediation", {"evidence": ev})
        except Exception:
            # Keep engine resilient even if tracker internals change
            pass

        # ------------------------
        # Drift / staleness detection
        # ------------------------

        # Identify last completed scan time
        completed_scans = [s for s in scans if getattr(s, "completed_at", None)]
        last_scan_time = max((s.completed_at for s in completed_scans), default=None)

        stale_scan_days = getattr(project, "stale_scan_days", None) or self.default_stale_scan_days
        if last_scan_time:
            age_days = (now - last_scan_time).days
            if age_days > stale_scan_days:
                gaps.append({
                    "type": "stale_scan_evidence",
                    "details": f"Last completed scan is {age_days} days old (threshold: {stale_scan_days}).",
                    "last_scan_completed_at": last_scan_time.isoformat(),
                })
        else:
            gaps.append({
                "type": "no_completed_scan",
                "details": "No completed scan found for this clause mapping set.",
            })

        # ------------------------
        # Compliance status determination
        # ------------------------

        # If no evidence mapped to this clause -> NOT_EVALUATED (or safe fallback)
        if not vulnerabilities and not scan_results:
            not_eval = _status_member("NOT_EVALUATED")
            status = not_eval if not_eval is not None else _status_member("PARTIAL") or ComplianceStatus.PARTIAL
            gaps.append({
                "type": "no_evidence",
                "details": "No vulnerabilities or scan results mapped to this clause. Clause not evaluated.",
            })
            base_score = 0.0
        else:
            open_vulns = [v for v in vulnerabilities if getattr(v.status, "value", str(v.status)).lower() in {"open", "confirmed"}]
            mitigated_vulns = [v for v in vulnerabilities if getattr(v.status, "value", str(v.status)).lower() in {"mitigated", "remediated"}]

            if open_vulns:
                status = _status_member("NON_COMPLIANT") or ComplianceStatus.NON_COMPLIANT
                gaps.append({
                    "type": "open_vulnerabilities",
                    "count": len(open_vulns),
                    "details": [{"id": str(v.id), "title": v.title, "severity": getattr(v.severity, "value", str(v.severity))} for v in open_vulns]
                })
            elif scan_results and not mitigated_vulns and not verified_remediations:
                status = _status_member("PARTIAL") or ComplianceStatus.PARTIAL
                gaps.append({
                    "type": "unaddressed_findings",
                    "count": len(scan_results),
                    "details": "Scan findings exist and no verified remediation evidence is present.",
                })
            elif vulnerabilities and (mitigated_vulns or verified_remediations):
                status = _status_member("PARTIAL") or ComplianceStatus.PARTIAL
            else:
                status = _status_member("COMPLIANT") or ComplianceStatus.COMPLIANT

            base_score = self._calculate_score(vulnerabilities, scan_results, verified_remediations)

        # ------------------------
        # Clause weighting
        # ------------------------

        clause_weight = self._get_clause_weight(clause)
        weighted_score = max(0.0, min(1.0, base_score)) * clause_weight
        # Normalize back to 0..1 for storage (or keep >1 if you want weighted dashboards)
        # Here we normalize so UI stays consistent.
        weighted_score = max(0.0, min(1.0, weighted_score))

        # Optional: penalize stale evidence slightly (without flipping status)
        if any(g.get("type") in {"stale_scan_evidence", "no_completed_scan"} for g in gaps):
            weighted_score = max(0.0, weighted_score - 0.05)

        # ------------------------
        # Clause mapping (audit-friendly)
        # ------------------------

        clause_mapping = {
            "standard": standard.value,
            "clause_id": clause_id,
            "clause_title": clause.get("title"),
            "category": clause.get("category"),
            "description": clause.get("description"),
            "criticality": clause.get("criticality", clause_weight),
            "cwe_mappings": clause.get("cwe_mappings", []),
            "rule_ids": clause.get("rule_ids", []),
            "severity_levels": clause.get("severity_levels", []),
            "evidence_types": clause.get("evidence_types", []),
        }

        # ------------------------
        # Create ComplianceCheck
        # ------------------------

        check = ComplianceCheck(
            project_id=project.id,
            requirement_id=None,
            status=status,
            compliance_score=weighted_score,
            evidence=evidence_items,
            findings=findings,
            gaps=gaps,
            clause_mapping=clause_mapping,
            checked_at=now.isoformat(),
        )
        return check

    def _get_clause_weight(self, clause: Dict[str, Any]) -> float:
        """Clause weighting based on explicit criticality or category defaults."""
        # Explicit per-clause criticality wins
        criticality = clause.get("criticality")
        if isinstance(criticality, (int, float)) and criticality > 0:
            return float(criticality)

        category = (clause.get("category") or "").strip().lower().replace(" ", "_")
        return float(self.category_weights.get(category, self.default_clause_weight))

    def _calculate_score(
        self,
        vulnerabilities: List[Vulnerability],
        scan_results: List[ScanResult],
        verified_remediations: List[Remediation],
    ) -> float:
        """
        Risk-weighted score:
        - Vulnerabilities: credited only if mitigated/remediated/false_positive
        - ScanResults: count against until there is VERIFIED remediation evidence
        - VERIFIED remediation provides partial credit toward scan findings
        """
        total_findings = len(vulnerabilities) + len(scan_results)
        if total_findings == 0:
            return 1.0

        sev_weight = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.1}

        weighted_score = 0.0
        total_weight = 0.0

        # Vulnerabilities scoring
        for v in vulnerabilities:
            v_sev = (getattr(v.severity, "value", str(v.severity)) or "medium").lower()
            v_status = (getattr(v.status, "value", str(v.status)) or "open").lower()
            w = sev_weight.get(v_sev, 0.5)

            if v_status in {"mitigated", "remediated", "false_positive"}:
                weighted_score += w * 1.0
            else:
                weighted_score += w * 0.0

            total_weight += w

        # Scan results scoring (require verified remediation to gain credit)
        # If you can map which remediation fixes which scan_result, do it later.
        # For now: any verified remediation provides partial credit.
        remediation_credit = 0.5 if verified_remediations else 0.0

        for sr in scan_results:
            sr_sev = (sr.severity or "medium").lower()
            w = sev_weight.get(sr_sev, 0.5)
            weighted_score += w * remediation_credit
            total_weight += w

        return (weighted_score / total_weight) if total_weight > 0 else 1.0
