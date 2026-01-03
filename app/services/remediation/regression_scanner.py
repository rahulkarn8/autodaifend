"""
Regression scanner for verifying code fixes with iterative verification loops.

Fixes & Improvements:
- Robust platform detection (enum-safe)
- Stable original issue identity (raw_data.rule_id > cwe_id > cve_id)
- Schema-tolerant ScanResult adapter (title/description vs rule_name/message)
- File path + line matching tolerance (avoids false negatives)
- Iterative verification loops (max_iterations)
- Optional LLM assist for remediation verification insights (non-fatal)
- Optional DB updates (remediation/vulnerability status) with rollback safety
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple

from sqlalchemy.orm import Session

from app.models.scan import Scan, ScanResult  # assumes ScanResult has rule_id, severity, file_path, line_number, etc.
from app.models.remediation import Remediation, RemediationStatus
from app.models.vulnerability import Vulnerability, VulnerabilityStatus
from app.models.project import Project, PlatformType

from app.services.scanner.automotive_scanner import AutomotiveSecurityScanner
from app.services.scanner.static_code_scanner import StaticCodeScanner

# Optional LLM agent (safe import)
try:
    from app.services.llm.self_healing_agent import LLMSelfHealingAgent
except Exception:  # pragma: no cover
    LLMSelfHealingAgent = None  # type: ignore


# -----------------------------
# Helpers
# -----------------------------

def _norm_path(p: Optional[str]) -> Optional[str]:
    if not p:
        return None
    p = p.strip()
    if not p:
        return None
    # Normalize for matching, keep relative-friendly behavior
    p = p.replace("\\", "/")
    p = os.path.normpath(p).replace("\\", "/")
    return p


def _basename(p: Optional[str]) -> Optional[str]:
    p = _norm_path(p)
    if not p:
        return None
    return os.path.basename(p)


def _to_int_line(v: Optional[str]) -> Optional[int]:
    if v is None:
        return None
    s = str(v).strip()
    if not s or s.lower() in {"n/a", "na", "none", "null"}:
        return None
    # allow "128" or "128:7" etc.
    m = "".join(ch for ch in s if ch.isdigit())
    if not m:
        return None
    try:
        return int(m)
    except Exception:
        return None


def _severity_norm(sev: Optional[str]) -> str:
    if not sev:
        return "medium"
    s = str(sev).strip().lower()
    if s in {"critical", "high", "medium", "low", "info"}:
        return s
    # normalize variants
    if "crit" in s:
        return "critical"
    if "high" in s:
        return "high"
    if "low" in s:
        return "low"
    if "info" in s:
        return "info"
    return "medium"


def _scanresult_text(sr: ScanResult) -> Tuple[str, str]:
    """
    Schema-tolerant extraction:
    - preferred: title/description
    - fallback: rule_name/message
    """
    title = getattr(sr, "title", None) or getattr(sr, "rule_name", None) or ""
    desc = getattr(sr, "description", None) or getattr(sr, "message", None) or ""
    return str(title), str(desc)


def _scanresult_location(sr: ScanResult) -> Tuple[Optional[str], Optional[int]]:
    fp = _norm_path(getattr(sr, "file_path", None))
    ln = _to_int_line(getattr(sr, "line_number", None))
    return fp, ln


def _safe_commit(db: Session) -> None:
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise


@dataclass
class MatchSpec:
    rule_id: Optional[str]
    file_path: Optional[str]
    line_number: Optional[int]
    line_tolerance: int = 2  # +/- lines for matching


class RegressionScanner:
    """Scans code after fixes to verify remediation effectiveness (with iterative verification loops)."""

    def __init__(
        self,
        db: Session,
        max_iterations: int = 3,
        use_llm: bool = False,
        update_db_statuses: bool = True,
        line_tolerance: int = 2,
    ):
        self.db = db
        self.automotive_scanner = AutomotiveSecurityScanner()
        self.static_scanner = StaticCodeScanner()
        self.max_iterations = max(1, int(max_iterations))
        self.use_llm = bool(use_llm)
        self.update_db_statuses = bool(update_db_statuses)
        self.line_tolerance = max(0, int(line_tolerance))

        self.llm_agent = None
        if self.use_llm and LLMSelfHealingAgent is not None:
            try:
                self.llm_agent = LLMSelfHealingAgent(db)
            except Exception:
                self.llm_agent = None

    # ---------------------------------------------------------
    # Public
    # ---------------------------------------------------------

    def verify_remediation(
        self,
        remediation: Remediation,
        source_path: str,
        configuration: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Verify a remediation by running regression scans iteratively.

        Returns a dict:
        - verified: bool
        - iterations: int
        - original_issue_found: bool
        - new_issues_count: int
        - details...
        """
        configuration = configuration or {}

        # Validate source path
        src = (source_path or "").strip()
        if not src:
            return {"verified": False, "error": "Missing source_path"}
        src = os.path.abspath(os.path.expanduser(src))
        if not os.path.exists(src) or not os.path.isdir(src):
            return {"verified": False, "error": f"Invalid source_path: {src}"}

        vulnerability = self.db.query(Vulnerability).filter(
            Vulnerability.id == remediation.vulnerability_id
        ).first()
        if not vulnerability:
            return {"verified": False, "error": "Vulnerability not found"}

        project = self.db.query(Project).filter(
            Project.id == vulnerability.project_id
        ).first()
        if not project:
            return {"verified": False, "error": "Project not found"}

        match_spec = self._build_match_spec(vulnerability)

        # Iterative verification loop
        all_iterations: List[Dict[str, Any]] = []
        verified = False
        final_analysis: Dict[str, Any] = {}

        for i in range(1, self.max_iterations + 1):
            scan_results = self._run_regression_scan(
                project=project,
                source_path=src,
                configuration={
                    **configuration,
                    "remediation_id": str(remediation.id),
                    "iteration": i,
                    "target_file": match_spec.file_path,
                    "target_line": str(match_spec.line_number) if match_spec.line_number is not None else None,
                    "original_rule_id": match_spec.rule_id,
                }
            )

            analysis = self._analyze_regression_results(
                scan_results=scan_results,
                match_spec=match_spec
            )
            analysis["iteration"] = i
            all_iterations.append(analysis)

            verified = bool(analysis.get("verified"))
            final_analysis = analysis

            # If fixed, stop early
            if verified:
                break

            # Optional LLM assist (does NOT modify code; only returns suggestions)
            if self.llm_agent:
                try:
                    llm_note = self._llm_suggest_next_steps(vulnerability, remediation, analysis)
                    analysis["llm_suggestions"] = llm_note
                except Exception:
                    analysis["llm_suggestions"] = None

        # Optional DB updates (safe)
        if self.update_db_statuses:
            try:
                self._update_statuses(remediation, vulnerability, verified)
            except Exception as e:
                # Do not fail verification if DB status update fails
                final_analysis.setdefault("warnings", []).append(f"Status update failed: {e}")

        return {
            "verified": verified,
            "iterations_run": len(all_iterations),
            "match_spec": {
                "rule_id": match_spec.rule_id,
                "file_path": match_spec.file_path,
                "line_number": match_spec.line_number,
                "line_tolerance": match_spec.line_tolerance,
            },
            "final": final_analysis,
            "history": all_iterations,
            "verification_timestamp": datetime.utcnow().isoformat() + "Z",
        }

    def compare_scans(self, before_scan: Scan, after_scan: Scan) -> Dict[str, Any]:
        """Compare two scans to identify what was fixed/new/remaining (schema-tolerant)."""

        before_results = self.db.query(ScanResult).filter(ScanResult.scan_id == before_scan.id).all()
        after_results = self.db.query(ScanResult).filter(ScanResult.scan_id == after_scan.id).all()

        def key(r: ScanResult) -> Tuple[str, Optional[str], Optional[str]]:
            rid = str(getattr(r, "rule_id", "") or "")
            fp = _norm_path(getattr(r, "file_path", None))
            ln = str(getattr(r, "line_number", None) or "")
            return rid, fp, ln

        before_set = {key(r) for r in before_results}
        after_set = {key(r) for r in after_results}

        fixed = before_set - after_set
        new = after_set - before_set
        remaining = before_set & after_set

        total_before = len(before_results)
        improvement = (len(fixed) / total_before * 100) if total_before else 0.0

        return {
            "before_scan_id": str(before_scan.id),
            "after_scan_id": str(after_scan.id),
            "total_before": total_before,
            "total_after": len(after_results),
            "fixed_count": len(fixed),
            "new_count": len(new),
            "remaining_count": len(remaining),
            "fixed_issues": [{"rule_id": r[0], "file_path": r[1], "line_number": r[2]} for r in sorted(fixed)],
            "new_issues": [{"rule_id": r[0], "file_path": r[1], "line_number": r[2]} for r in sorted(new)],
            "remaining_issues": [{"rule_id": r[0], "file_path": r[1], "line_number": r[2]} for r in sorted(remaining)],
            "improvement_percentage": round(improvement, 2),
        }

    def batch_verify_remediations(self, remediations: List[Remediation], source_path: str) -> Dict[str, Any]:
        """Verify multiple remediations in batch (safe + summarized)."""
        results = {
            "total": len(remediations),
            "verified": 0,
            "failed": 0,
            "results": [],
        }

        for remediation in remediations:
            try:
                verification = self.verify_remediation(remediation, source_path)
                if verification.get("verified"):
                    results["verified"] += 1
                else:
                    results["failed"] += 1

                results["results"].append({
                    "remediation_id": str(remediation.id),
                    "verified": bool(verification.get("verified")),
                    "iterations_run": verification.get("iterations_run"),
                    "final": verification.get("final"),
                })
            except Exception as e:
                results["failed"] += 1
                results["results"].append({
                    "remediation_id": str(remediation.id),
                    "error": str(e),
                })

        return results

    # ---------------------------------------------------------
    # Internals
    # ---------------------------------------------------------

    def _build_match_spec(self, vulnerability: Vulnerability) -> MatchSpec:
        """
        Prefer exact scanner rule_id trace if present:
          vulnerability.raw_data["rule_id"] -> cwe_id -> cve_id -> None
        """
        rule_id = None
        try:
            if isinstance(vulnerability.raw_data, dict):
                rule_id = vulnerability.raw_data.get("rule_id") or vulnerability.raw_data.get("scanner_rule_id")
        except Exception:
            rule_id = None

        rule_id = rule_id or vulnerability.cwe_id or vulnerability.cve_id

        return MatchSpec(
            rule_id=str(rule_id) if rule_id else None,
            file_path=_norm_path(vulnerability.file_path),
            line_number=_to_int_line(vulnerability.line_number),
            line_tolerance=self.line_tolerance,
        )

    def _select_scanner(self, project: Project):
        """
        Use enum-safe platform selection.
        """
        platform = project.platform_type
        if platform in {PlatformType.AUTOSAR_ADAPTIVE, PlatformType.ROS2, PlatformType.MIXED}:
            return self.automotive_scanner
        return self.static_scanner

    def _run_regression_scan(self, project: Project, source_path: str, configuration: Dict[str, Any]) -> List[ScanResult]:
        scanner = self._select_scanner(project)
        # Keep the call signature consistent with your scanners
        return scanner.scan(project, {"source_path": source_path, **(configuration or {})})

    def _is_match(self, sr: ScanResult, spec: MatchSpec) -> bool:
        rid = str(getattr(sr, "rule_id", "") or "")
        fp, ln = _scanresult_location(sr)

        # Rule check (if spec has rule_id)
        if spec.rule_id and rid != spec.rule_id:
            return False

        # Path check (if spec has file_path)
        if spec.file_path:
            # exact normalized match OR basename match (helps when scanners store relative paths)
            if fp != spec.file_path and _basename(fp) != _basename(spec.file_path):
                return False

        # Line check (if spec has line_number)
        if spec.line_number is not None:
            if ln is None:
                return False
            if abs(ln - spec.line_number) > spec.line_tolerance:
                return False

        return True

    def _analyze_regression_results(self, scan_results: List[ScanResult], match_spec: MatchSpec) -> Dict[str, Any]:
        """
        Determine if original vulnerability is still present, and capture new issues.
        """
        original_issue_found = False
        matching_hits: List[Dict[str, Any]] = []
        new_issues: List[Dict[str, Any]] = []

        for sr in scan_results or []:
            title, desc = _scanresult_text(sr)
            fp, ln = _scanresult_location(sr)

            if self._is_match(sr, match_spec):
                original_issue_found = True
                matching_hits.append({
                    "rule_id": getattr(sr, "rule_id", None),
                    "file_path": fp,
                    "line_number": ln,
                    "severity": _severity_norm(getattr(sr, "severity", None)),
                    "title": title,
                    "description": desc,
                    "status": "still_present",
                })
            else:
                new_issues.append({
                    "rule_id": getattr(sr, "rule_id", None),
                    "file_path": fp,
                    "line_number": ln,
                    "severity": _severity_norm(getattr(sr, "severity", None)),
                    "title": title,
                    "description": desc,
                })

        verified = not original_issue_found

        return {
            "verified": verified,
            "original_issue_found": original_issue_found,
            "matches": matching_hits[:10],
            "new_issues_count": len(new_issues),
            "new_issues": new_issues[:10],  # cap output
            "total_scan_results": len(scan_results or []),
        }

    def _llm_suggest_next_steps(self, vulnerability: Vulnerability, remediation: Remediation, analysis: Dict[str, Any]) -> Any:
        """
        Optional: Ask your self-healing agent for next steps if the issue persists.
        This does NOT modify code; it only returns suggestions.
        """
        if not self.llm_agent:
            return None
        prompt = {
            "vulnerability": {
                "title": vulnerability.title,
                "description": vulnerability.description,
                "severity": str(vulnerability.severity),
                "file_path": vulnerability.file_path,
                "line_number": vulnerability.line_number,
                "cwe_id": vulnerability.cwe_id,
                "cve_id": vulnerability.cve_id,
                "raw_data": vulnerability.raw_data,
            },
            "remediation": {
                "id": str(remediation.id),
                "status": str(getattr(remediation, "status", "")),
                "notes": getattr(remediation, "notes", None),
            },
            "regression_analysis": analysis,
        }
        # If your LLMSelfHealingAgent has a different method name, adjust here.
        if hasattr(self.llm_agent, "suggest_next_steps"):
            return self.llm_agent.suggest_next_steps(prompt)  # type: ignore
        if hasattr(self.llm_agent, "analyze"):
            return self.llm_agent.analyze(prompt)  # type: ignore
        return None

    def _update_statuses(self, remediation: Remediation, vulnerability: Vulnerability, verified: bool) -> None:
        """
        Safe DB status updates:
        - If verified: remediation -> VERIFIED/COMPLETED (depends on your enum), vulnerability -> REMEDIATED
        - If not verified: leave as-is (or set remediation back to IN_PROGRESS if you want)
        """
        try:
            if verified:
                # Remediation status enum varies; handle gracefully
                if hasattr(RemediationStatus, "VERIFIED"):
                    remediation.status = RemediationStatus.VERIFIED  # type: ignore
                elif hasattr(RemediationStatus, "COMPLETED"):
                    remediation.status = RemediationStatus.COMPLETED  # type: ignore
                else:
                    remediation.status = RemediationStatus.APPLIED  # type: ignore

                # VulnerabilityStatus from your model has REMEDIATED
                vulnerability.status = VulnerabilityStatus.REMEDIATED

                # Optional: store verification timestamp if your models have it
                if hasattr(remediation, "verified_at"):
                    remediation.verified_at = datetime.utcnow()  # type: ignore

            self.db.add(remediation)
            self.db.add(vulnerability)
            _safe_commit(self.db)
        except Exception:
            self.db.rollback()
            raise
