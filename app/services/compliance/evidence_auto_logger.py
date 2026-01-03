"""Evidence Auto-Logging Service - Automatically logs compliance evidence."""
from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from datetime import datetime
from app.models.vulnerability import Vulnerability, VulnerabilityStatus
from app.models.remediation import Remediation, RemediationStatus
from app.models.scan import Scan, ScanResult
from app.models.compliance import ComplianceCheck, ComplianceStatus, ComplianceStandard
from app.models.project import Project
from app.models.audit import AuditLog, AuditEventType
from app.services.compliance.evidence_tracker import EvidenceTracker
from app.services.compliance.engine import ComplianceEngine


class EvidenceAutoLogger:
    """
    Automatically logs compliance evidence for:
    - Vulnerability discoveries
    - Remediation applications
    - Scan executions
    - Compliance checks
    - Security events
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.evidence_tracker = EvidenceTracker(db)
        self.compliance_engine = ComplianceEngine(db)
    
    def auto_log_vulnerability_evidence(
        self,
        vulnerability: Vulnerability,
        scan_result: Optional[ScanResult] = None
    ) -> Dict[str, Any]:
        """Automatically log evidence when a vulnerability is discovered."""
        
        project = self.db.query(Project).filter(
            Project.id == vulnerability.project_id
        ).first()
        
        if not project:
            return {"logged": False, "error": "Project not found"}
        
        # Create evidence entry
        evidence = {
            "type": "vulnerability_discovery",
            "vulnerability_id": str(vulnerability.id),
            "vulnerability_title": vulnerability.title,
            "severity": vulnerability.severity.value,
            "cwe_id": vulnerability.cwe_id,
            "cve_id": vulnerability.cve_id,
            "file_path": vulnerability.file_path,
            "line_number": vulnerability.line_number,
            "discovered_at": vulnerability.created_at.isoformat() if vulnerability.created_at else datetime.utcnow().isoformat(),
            "scan_id": str(scan_result.scan_id) if scan_result else None,
            "rule_id": scan_result.rule_id if scan_result else None
        }
        
        # Get compliance clauses affected
        compliance_clauses = self._get_affected_clauses(vulnerability, project)
        evidence["compliance_clauses"] = compliance_clauses
        
        # Log to audit trail
        audit_log = AuditLog(
            event_type=AuditEventType.VULNERABILITY_CREATED,
            resource_type="vulnerability",
            resource_id=str(vulnerability.id),
            action="vulnerability_discovered",
            details=evidence,
            audit_metadata={
                "auto_logged": True,
                "compliance_impact": len(compliance_clauses) > 0,
                "evidence_type": "vulnerability_discovery"
            }
        )
        self.db.add(audit_log)
        
        # Update compliance checks with evidence
        self._update_compliance_checks_with_evidence(project, vulnerability, evidence)
        
        self.db.commit()
        
        return {
            "logged": True,
            "evidence_id": str(audit_log.id),
            "compliance_clauses_affected": len(compliance_clauses),
            "evidence": evidence
        }
    
    def auto_log_remediation_evidence(
        self,
        remediation: Remediation,
        verification_result: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Automatically log evidence when remediation is applied."""
        
        vulnerability = self.db.query(Vulnerability).filter(
            Vulnerability.id == remediation.vulnerability_id
        ).first()
        
        if not vulnerability:
            return {"logged": False, "error": "Vulnerability not found"}
        
        project = self.db.query(Project).filter(
            Project.id == vulnerability.project_id
        ).first()
        
        if not project:
            return {"logged": False, "error": "Project not found"}
        
        # Create evidence entry
        evidence = {
            "type": "remediation_applied",
            "remediation_id": str(remediation.id),
            "vulnerability_id": str(vulnerability.id),
            "remediation_type": remediation.remediation_type.value,
            "status": remediation.status.value,
            "applied_at": datetime.utcnow().isoformat(),
            "auto_generated": remediation.auto_generated,
            "verification_status": verification_result.get("verified", False) if verification_result else None,
            "verification_iterations": verification_result.get("iterations", 0) if verification_result else None
        }
        
        # Add code fix evidence if available
        if remediation.generated_code:
            evidence["code_fix"] = {
                "original_code": remediation.original_code,
                "fixed_code": remediation.generated_code,
                "file_path": vulnerability.file_path,
                "line_number": vulnerability.line_number
            }
        
        # Get compliance impact
        compliance_impact = self._assess_remediation_compliance_impact(
            vulnerability, remediation, project
        )
        evidence["compliance_impact"] = compliance_impact
        
        # Log to audit trail
        audit_log = AuditLog(
            event_type=AuditEventType.REMEDIATION_APPLIED,
            resource_type="remediation",
            resource_id=str(remediation.id),
            action="remediation_applied",
            details=evidence,
            audit_metadata={
                "auto_logged": True,
                "compliance_improvement": compliance_impact.get("score_improvement", 0),
                "evidence_type": "remediation_applied"
            }
        )
        self.db.add(audit_log)
        
        # Update compliance checks
        self._update_compliance_checks_with_remediation(project, vulnerability, remediation, evidence)
        
        # Update vulnerability status if verified
        if verification_result and verification_result.get("verified"):
            vulnerability.status = VulnerabilityStatus.REMEDIATED
            remediation.status = RemediationStatus.VERIFIED
        
        self.db.commit()
        
        return {
            "logged": True,
            "evidence_id": str(audit_log.id),
            "compliance_improvement": compliance_impact,
            "evidence": evidence
        }
    
    def auto_log_scan_evidence(
        self,
        scan: Scan,
        scan_results: List[ScanResult]
    ) -> Dict[str, Any]:
        """Automatically log evidence when a scan completes."""
        
        project = self.db.query(Project).filter(
            Project.id == scan.project_id
        ).first()
        
        if not project:
            return {"logged": False, "error": "Project not found"}
        
        # Create evidence entry
        evidence = {
            "type": "scan_execution",
            "scan_id": str(scan.id),
            "scan_type": scan.scan_type.value,
            "status": scan.status.value,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else datetime.utcnow().isoformat(),
            "results_count": len(scan_results),
            "findings": {
                "critical": len([r for r in scan_results if r.severity == "critical"]),
                "high": len([r for r in scan_results if r.severity == "high"]),
                "medium": len([r for r in scan_results if r.severity == "medium"]),
                "low": len([r for r in scan_results if r.severity == "low"])
            }
        }
        
        # Get compliance impact
        compliance_impact = self._assess_scan_compliance_impact(scan, scan_results, project)
        evidence["compliance_impact"] = compliance_impact
        
        # Log to audit trail
        audit_log = AuditLog(
            event_type=AuditEventType.SCAN_EXECUTION,
            resource_type="scan",
            resource_id=str(scan.id),
            action="scan_completed",
            details=evidence,
            audit_metadata={
                "auto_logged": True,
                "findings_count": len(scan_results),
                "evidence_type": "scan_execution"
            }
        )
        self.db.add(audit_log)
        
        # Update compliance checks
        self._update_compliance_checks_with_scan(project, scan, scan_results, evidence)
        
        self.db.commit()
        
        return {
            "logged": True,
            "evidence_id": str(audit_log.id),
            "compliance_impact": compliance_impact,
            "evidence": evidence
        }
    
    def _get_affected_clauses(
        self,
        vulnerability: Vulnerability,
        project: Project
    ) -> List[Dict[str, Any]]:
        """Get compliance clauses affected by vulnerability."""
        from app.services.compliance.clause_mapper import ClauseMapper
        mapper = ClauseMapper()
        
        clauses = []
        for standard in [ComplianceStandard.ISO_SAE_21434, ComplianceStandard.UNECE_R155]:
            mapped_clauses = mapper.map_vulnerability_to_clauses(vulnerability, standard)
            clauses.extend(mapped_clauses)
        
        return clauses
    
    def _update_compliance_checks_with_evidence(
        self,
        project: Project,
        vulnerability: Vulnerability,
        evidence: Dict[str, Any]
    ):
        """Update compliance checks with new evidence."""
        compliance_checks = self.db.query(ComplianceCheck).filter(
            ComplianceCheck.project_id == project.id
        ).all()
        
        for check in compliance_checks:
            if check.clause_mapping:
                clause_id = check.clause_mapping.get("clause_id", "")
                cwe_mappings = check.clause_mapping.get("cwe_mappings", [])
                
                # Check if this vulnerability affects this compliance check
                if vulnerability.cwe_id in cwe_mappings:
                    # Add evidence to check
                    current_evidence = check.evidence or []
                    if isinstance(current_evidence, list):
                        current_evidence.append(evidence)
                    else:
                        current_evidence = [current_evidence, evidence]
                    
                    check.evidence = current_evidence
                    check.checked_at = datetime.utcnow().isoformat()
    
    def _update_compliance_checks_with_remediation(
        self,
        project: Project,
        vulnerability: Vulnerability,
        remediation: Remediation,
        evidence: Dict[str, Any]
    ):
        """Update compliance checks with remediation evidence."""
        compliance_checks = self.db.query(ComplianceCheck).filter(
            ComplianceCheck.project_id == project.id
        ).all()
        
        for check in compliance_checks:
            if check.clause_mapping:
                clause_id = check.clause_mapping.get("clause_id", "")
                cwe_mappings = check.clause_mapping.get("cwe_mappings", [])
                
                if vulnerability.cwe_id in cwe_mappings:
                    # Update check status if remediation verified
                    if evidence.get("verification_status"):
                        # Recalculate compliance score
                        if check.compliance_score:
                            check.compliance_score = min(1.0, check.compliance_score + 0.1)
                        
                        # Update status
                        if check.compliance_score >= 0.85:
                            check.status = ComplianceStatus.COMPLIANT
                        elif check.compliance_score >= 0.70:
                            check.status = ComplianceStatus.PARTIAL
                    
                    # Add remediation evidence
                    current_evidence = check.evidence or []
                    if isinstance(current_evidence, list):
                        current_evidence.append(evidence)
                    else:
                        current_evidence = [current_evidence, evidence]
                    
                    check.evidence = current_evidence
                    check.checked_at = datetime.utcnow().isoformat()
    
    def _update_compliance_checks_with_scan(
        self,
        project: Project,
        scan: Scan,
        scan_results: List[ScanResult],
        evidence: Dict[str, Any]
    ):
        """Update compliance checks with scan evidence."""
        # Trigger compliance re-check if needed
        if scan.status == ScanStatus.COMPLETED:
            # Auto-run compliance check for relevant standards
            self.compliance_engine.check_compliance(project, ComplianceStandard.ISO_SAE_21434)
    
    def _assess_remediation_compliance_impact(
        self,
        vulnerability: Vulnerability,
        remediation: Remediation,
        project: Project
    ) -> Dict[str, Any]:
        """Assess compliance impact of remediation."""
        compliance_checks = self.db.query(ComplianceCheck).filter(
            ComplianceCheck.project_id == project.id
        ).all()
        
        affected_checks = []
        score_improvement = 0.0
        
        for check in compliance_checks:
            if check.clause_mapping:
                cwe_mappings = check.clause_mapping.get("cwe_mappings", [])
                if vulnerability.cwe_id in cwe_mappings:
                    affected_checks.append(check)
                    if check.compliance_score:
                        score_improvement += 0.1  # Estimate improvement
        
        return {
            "affected_checks_count": len(affected_checks),
            "score_improvement": score_improvement,
            "compliance_improvement": len(affected_checks) > 0
        }
    
    def _assess_scan_compliance_impact(
        self,
        scan: Scan,
        scan_results: List[ScanResult],
        project: Project
    ) -> Dict[str, Any]:
        """Assess compliance impact of scan."""
        critical_findings = len([r for r in scan_results if r.severity == "critical"])
        high_findings = len([r for r in scan_results if r.severity == "high"])
        
        return {
            "findings_count": len(scan_results),
            "critical_findings": critical_findings,
            "high_findings": high_findings,
            "compliance_risk": "HIGH" if critical_findings > 0 else "MEDIUM" if high_findings > 2 else "LOW"
        }

