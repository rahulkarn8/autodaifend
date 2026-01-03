"""Evidence tracking for compliance requirements."""
from typing import List, Dict, Any, Optional
from datetime import datetime
from sqlalchemy.orm import Session
from app.models.vulnerability import Vulnerability
from app.models.scan import Scan, ScanResult
from app.models.remediation import Remediation
from app.models.compliance import ComplianceRequirement, ComplianceCheck


class EvidenceTracker:
    """Tracks evidence for compliance requirements."""
    
    def __init__(self, db: Session):
        self.db = db
    
    def collect_evidence_for_clause(
        self,
        clause_id: str,
        standard: str,
        project_id: str,
        vulnerabilities: Optional[List[Vulnerability]] = None,
        scans: Optional[List[Scan]] = None,
        remediations: Optional[List[Remediation]] = None
    ) -> Dict[str, Any]:
        """Collect all evidence for a specific compliance clause."""
        evidence = {
            "clause_id": clause_id,
            "standard": standard,
            "project_id": project_id,
            "collected_at": datetime.utcnow().isoformat(),
            "evidence_items": [],
            "summary": {
                "total_items": 0,
                "by_type": {},
                "by_severity": {},
                "by_status": {}
            }
        }
        
        # Collect vulnerability evidence
        if vulnerabilities:
            vuln_evidence = self._collect_vulnerability_evidence(
                clause_id, standard, vulnerabilities
            )
            evidence["evidence_items"].extend(vuln_evidence)
        
        # Collect scan result evidence
        if scans:
            scan_evidence = self._collect_scan_evidence(
                clause_id, standard, scans
            )
            evidence["evidence_items"].extend(scan_evidence)
        
        # Collect remediation evidence
        if remediations:
            remediation_evidence = self._collect_remediation_evidence(
                clause_id, standard, remediations
            )
            evidence["evidence_items"].extend(remediation_evidence)
        
        # Generate summary
        evidence["summary"] = self._generate_evidence_summary(evidence["evidence_items"])
        
        return evidence
    
    def _collect_vulnerability_evidence(
        self,
        clause_id: str,
        standard: str,
        vulnerabilities: List[Vulnerability]
    ) -> List[Dict[str, Any]]:
        """Collect evidence from vulnerabilities."""
        evidence_items = []
        
        for vuln in vulnerabilities:
            # Check if vulnerability maps to this clause
            # This would use the ClauseMapper in practice
            evidence_item = {
                "type": "vulnerability",
                "id": str(vuln.id),
                "title": vuln.title,
                "description": vuln.description,
                "severity": vuln.severity.value,
                "status": vuln.status.value,
                "cwe_id": vuln.cwe_id,
                "cve_id": vuln.cve_id,
                "cvss_score": vuln.cvss_score,
                "file_path": vuln.file_path,
                "line_number": vuln.line_number,
                "component": vuln.component,
                "attack_scenario": vuln.attack_scenario,
                "impact": vuln.impact,
                "created_at": vuln.created_at.isoformat() if hasattr(vuln.created_at, 'isoformat') else str(vuln.created_at),
                "updated_at": vuln.updated_at.isoformat() if hasattr(vuln.updated_at, 'isoformat') else str(vuln.updated_at),
                "metadata": {
                    "clause_id": clause_id,
                    "standard": standard,
                    "evidence_type": "vulnerability_finding"
                }
            }
            evidence_items.append(evidence_item)
        
        return evidence_items
    
    def _collect_scan_evidence(
        self,
        clause_id: str,
        standard: str,
        scans: List[Scan]
    ) -> List[Dict[str, Any]]:
        """Collect evidence from scan results."""
        evidence_items = []
        
        for scan in scans:
            for result in scan.results:
                # Check if scan result maps to this clause
                evidence_item = {
                    "type": "scan_result",
                    "id": str(result.id),
                    "scan_id": str(scan.id),
                    "scan_type": scan.scan_type.value,
                    "rule_id": result.rule_id,
                    "rule_name": result.rule_name,
                    "severity": result.severity,
                    "file_path": result.file_path,
                    "line_number": result.line_number,
                    "message": result.message,
                    "scan_metadata": result.scan_metadata,
                    "raw_data": result.raw_data,
                    "created_at": result.created_at.isoformat() if hasattr(result.created_at, 'isoformat') else str(result.created_at),
                    "metadata": {
                        "clause_id": clause_id,
                        "standard": standard,
                        "evidence_type": "scan_finding",
                        "cwe_id": result.raw_data.get("cwe_id") if result.raw_data else None,
                        "iso21434_clause": result.raw_data.get("iso21434_clause") if result.raw_data else None
                    }
                }
                evidence_items.append(evidence_item)
        
        return evidence_items
    
    def _collect_remediation_evidence(
        self,
        clause_id: str,
        standard: str,
        remediations: List[Remediation]
    ) -> List[Dict[str, Any]]:
        """Collect evidence from remediations."""
        evidence_items = []
        
        for remediation in remediations:
            evidence_item = {
                "type": "remediation",
                "id": str(remediation.id),
                "vulnerability_id": str(remediation.vulnerability_id),
                "remediation_type": remediation.remediation_type.value,
                "status": remediation.status.value,
                "auto_generated": remediation.auto_generated,
                "verification_passed": remediation.verification_passed,
                "generated_code": remediation.generated_code,
                "original_code": remediation.original_code,
                "code_diff": remediation.code_diff,
                "created_at": remediation.created_at.isoformat() if hasattr(remediation.created_at, 'isoformat') else str(remediation.created_at),
                "metadata": {
                    "clause_id": clause_id,
                    "standard": standard,
                    "evidence_type": "remediation_action"
                }
            }
            evidence_items.append(evidence_item)
        
        return evidence_items
    
    def _generate_evidence_summary(
        self,
        evidence_items: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate summary statistics for evidence."""
        summary = {
            "total_items": len(evidence_items),
            "by_type": {},
            "by_severity": {},
            "by_status": {},
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0
        }
        
        for item in evidence_items:
            # Count by type
            item_type = item.get("type", "unknown")
            summary["by_type"][item_type] = summary["by_type"].get(item_type, 0) + 1
            
            # Count by severity
            severity = item.get("severity")
            if severity:
                summary["by_severity"][severity] = summary["by_severity"].get(severity, 0) + 1
                if severity == "critical":
                    summary["critical_count"] += 1
                elif severity == "high":
                    summary["high_count"] += 1
                elif severity == "medium":
                    summary["medium_count"] += 1
                elif severity == "low":
                    summary["low_count"] += 1
            
            # Count by status (for vulnerabilities)
            status = item.get("status")
            if status:
                summary["by_status"][status] = summary["by_status"].get(status, 0) + 1
        
        return summary
    
    def create_evidence_bundle(
        self,
        compliance_check: ComplianceCheck,
        include_files: bool = False
    ) -> Dict[str, Any]:
        """Create a complete evidence bundle for a compliance check."""
        bundle = {
            "compliance_check_id": str(compliance_check.id),
            "project_id": str(compliance_check.project_id),
            "clause_id": compliance_check.clause_mapping.get("clause_id") if compliance_check.clause_mapping else None,
            "standard": compliance_check.clause_mapping.get("standard") if compliance_check.clause_mapping else None,
            "status": compliance_check.status.value,
            "compliance_score": compliance_check.compliance_score,
            "created_at": compliance_check.created_at.isoformat() if hasattr(compliance_check.created_at, 'isoformat') else str(compliance_check.created_at),
            "evidence": compliance_check.evidence or [],
            "findings": compliance_check.findings or [],
            "gaps": compliance_check.gaps or [],
            "clause_mapping": compliance_check.clause_mapping or {},
            "evidence_summary": self._generate_evidence_summary(compliance_check.evidence or []),
            "attachments": []
        }
        
        # Add file attachments if requested
        if include_files:
            # Extract file paths from evidence
            file_paths = set()
            for item in compliance_check.evidence or []:
                if "file_path" in item:
                    file_paths.add(item["file_path"])
            
            bundle["attachments"] = [
                {"type": "source_file", "path": path}
                for path in file_paths
            ]
        
        return bundle

