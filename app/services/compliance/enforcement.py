"""Compliance Enforcement Engine - Ensures cybersecurity compliance per ISO/SAE 21434:2021."""
from typing import List, Dict, Any, Optional, Tuple
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from enum import Enum
from app.models.compliance import (
    ComplianceStandard, ComplianceCheck, ComplianceStatus,
    ComplianceRequirement
)
from app.models.project import Project
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity, VulnerabilityStatus
from app.models.scan import Scan, ScanStatus
from app.models.audit import AuditLog, AuditEventType
from app.services.compliance.engine import ComplianceEngine


class ComplianceGateType(str, Enum):
    """Types of compliance gates per ISO/SAE 21434."""
    PROJECT_INITIATION = "project_initiation"  # Clause 6.1
    SECURITY_REQUIREMENTS = "security_requirements"  # Clause 6.4
    TARA_COMPLETION = "tara_completion"  # Clause 7.2
    SECURITY_TESTING = "security_testing"  # Clause 8.1
    VULNERABILITY_MANAGEMENT = "vulnerability_management"  # Clause 9.1
    PRODUCTION_RELEASE = "production_release"  # Clause 10.1
    DEPLOYMENT = "deployment"  # Clause 11.1


class ComplianceGateStatus(str, Enum):
    """Status of a compliance gate."""
    PASSED = "passed"
    FAILED = "failed"
    PENDING = "pending"
    WAIVED = "waived"  # With proper authorization


class ComplianceEnforcementEngine:
    """
    Compliance Enforcement Engine per ISO/SAE 21434:2021.
    
    Ensures cybersecurity compliance through:
    - Automated compliance gates
    - Continuous monitoring
    - Policy enforcement
    - Risk-based blocking
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.compliance_engine = ComplianceEngine(db)
        
        # Compliance thresholds per ISO/SAE 21434
        self.compliance_thresholds = {
            ComplianceStandard.ISO_SAE_21434: {
                "min_score": 0.85,  # 85% minimum compliance score
                "max_critical_vulns": 0,  # Zero tolerance for critical vulnerabilities
                "max_high_vulns": 2,  # Maximum 2 high severity vulnerabilities
                "require_tara": True,  # TARA must be completed
                "require_security_testing": True,  # Security testing required
            },
            ComplianceStandard.UNECE_R155: {
                "min_score": 0.90,  # 90% minimum for UNECE R155
                "max_critical_vulns": 0,
                "max_high_vulns": 1,
                "require_tara": True,
                "require_security_testing": True,
            }
        }
    
    def check_compliance_gate(
        self,
        project: Project,
        gate_type: ComplianceGateType,
        standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Check if a project passes a compliance gate.
        
        Returns:
            (passed: bool, details: dict)
        """
        details = {
            "gate_type": gate_type.value,
            "standard": standard.value,
            "project_id": str(project.id),
            "project_name": project.name,
            "checks": [],
            "violations": [],
            "warnings": [],
            "timestamp": datetime.utcnow().isoformat()
        }
        
        # Get compliance checks for the project
        compliance_checks = self.db.query(ComplianceCheck).filter(
            ComplianceCheck.project_id == project.id
        ).all()
        
        # Filter checks by standard
        relevant_checks = [
            c for c in compliance_checks
            if c.clause_mapping and c.clause_mapping.get("standard") == standard.value
        ]
        
        # Gate-specific checks
        if gate_type == ComplianceGateType.PROJECT_INITIATION:
            passed, violations = self._check_project_initiation(project, relevant_checks, standard)
        elif gate_type == ComplianceGateType.SECURITY_REQUIREMENTS:
            passed, violations = self._check_security_requirements(project, relevant_checks, standard)
        elif gate_type == ComplianceGateType.TARA_COMPLETION:
            passed, violations = self._check_tara_completion(project, relevant_checks, standard)
        elif gate_type == ComplianceGateType.SECURITY_TESTING:
            passed, violations = self._check_security_testing(project, relevant_checks, standard)
        elif gate_type == ComplianceGateType.VULNERABILITY_MANAGEMENT:
            passed, violations = self._check_vulnerability_management(project, relevant_checks, standard)
        elif gate_type == ComplianceGateType.PRODUCTION_RELEASE:
            passed, violations = self._check_production_release(project, relevant_checks, standard)
        elif gate_type == ComplianceGateType.DEPLOYMENT:
            passed, violations = self._check_deployment(project, relevant_checks, standard)
        else:
            passed, violations = False, ["Unknown gate type"]
        
        details["violations"] = violations
        details["passed"] = passed
        
        # Calculate compliance score
        if relevant_checks:
            scores = [c.compliance_score for c in relevant_checks if c.compliance_score is not None]
            avg_score = sum(scores) / len(scores) if scores else 0.0
            details["compliance_score"] = avg_score
        else:
            details["compliance_score"] = 0.0
        
        return passed, details
    
    def _check_project_initiation(
        self,
        project: Project,
        checks: List[ComplianceCheck],
        standard: ComplianceStandard
    ) -> Tuple[bool, List[str]]:
        """Check Clause 6.1 - Project initiation requirements."""
        violations = []
        
        # Check if project has required fields
        if not project.description:
            violations.append("Project description is required (ISO/SAE 21434 Clause 6.1)")
        
        if not project.project_type:
            violations.append("Project type must be specified (ISO/SAE 21434 Clause 6.1)")
        
        if not project.platform_type:
            violations.append("Platform type must be specified (ISO/SAE 21434 Clause 6.1)")
        
        return len(violations) == 0, violations
    
    def _check_security_requirements(
        self,
        project: Project,
        checks: List[ComplianceCheck],
        standard: ComplianceStandard
    ) -> Tuple[bool, List[str]]:
        """Check Clause 6.4 - Security requirements."""
        violations = []
        
        # Check for security requirements clauses (6.4.2.x, 6.4.3.x, etc.)
        required_clauses = ["6.4.2.1", "6.4.2.2", "6.4.3.1", "6.4.4.1"]
        found_clauses = set()
        
        for check in checks:
            clause_id = check.clause_mapping.get("clause_id") if check.clause_mapping else None
            if clause_id in required_clauses:
                found_clauses.add(clause_id)
                # Check if compliant
                if check.status == ComplianceStatus.NON_COMPLIANT:
                    violations.append(
                        f"Security requirement {clause_id} is non-compliant: "
                        f"{check.clause_mapping.get('clause_title', 'Unknown')}"
                    )
        
        # Check if all required clauses are present
        missing_clauses = set(required_clauses) - found_clauses
        if missing_clauses:
            violations.append(
                f"Missing security requirement checks for clauses: {', '.join(missing_clauses)} "
                "(ISO/SAE 21434 Clause 6.4)"
            )
        
        return len(violations) == 0, violations
    
    def _check_tara_completion(
        self,
        project: Project,
        checks: List[ComplianceCheck],
        standard: ComplianceStandard
    ) -> Tuple[bool, List[str]]:
        """Check Clause 7.2 - TARA (Threat Analysis and Risk Assessment) completion."""
        violations = []
        
        # Check for TARA clauses (7.2.1, 7.2.2)
        tara_clauses = ["7.2.1", "7.2.2"]
        found_tara = False
        
        for check in checks:
            clause_id = check.clause_mapping.get("clause_id") if check.clause_mapping else None
            if clause_id in tara_clauses:
                found_tara = True
                if check.status == ComplianceStatus.NON_COMPLIANT:
                    violations.append(
                        f"TARA clause {clause_id} is non-compliant: "
                        f"{check.clause_mapping.get('clause_title', 'Unknown')}"
                    )
        
        if not found_tara:
            violations.append(
                "TARA (Threat Analysis and Risk Assessment) must be completed "
                "(ISO/SAE 21434 Clause 7.2)"
            )
        
        # Check if threats have been analyzed
        from app.models.threat import Threat
        threats = self.db.query(Threat).filter(Threat.project_id == project.id).all()
        if not threats:
            violations.append(
                "No threat analysis found. TARA requires threat identification "
                "(ISO/SAE 21434 Clause 7.2.1)"
            )
        
        return len(violations) == 0, violations
    
    def _check_security_testing(
        self,
        project: Project,
        checks: List[ComplianceCheck],
        standard: ComplianceStandard
    ) -> Tuple[bool, List[str]]:
        """Check Clause 8.1 - Security testing requirements."""
        violations = []
        
        # Check for security testing clauses (8.1.1, 8.1.2)
        testing_clauses = ["8.1.1", "8.1.2"]
        found_testing = False
        
        for check in checks:
            clause_id = check.clause_mapping.get("clause_id") if check.clause_mapping else None
            if clause_id in testing_clauses:
                found_testing = True
                if check.status == ComplianceStatus.NON_COMPLIANT:
                    violations.append(
                        f"Security testing clause {clause_id} is non-compliant: "
                        f"{check.clause_mapping.get('clause_title', 'Unknown')}"
                    )
        
        if not found_testing:
            violations.append(
                "Security testing must be completed (ISO/SAE 21434 Clause 8.1)"
            )
        
        # Check if scans have been performed
        scans = self.db.query(Scan).filter(
            Scan.project_id == project.id,
            Scan.status == ScanStatus.COMPLETED
        ).all()
        
        if not scans:
            violations.append(
                "No completed security scans found. Security testing requires scan execution "
                "(ISO/SAE 21434 Clause 8.1.1)"
            )
        
        return len(violations) == 0, violations
    
    def _check_vulnerability_management(
        self,
        project: Project,
        checks: List[ComplianceCheck],
        standard: ComplianceStandard
    ) -> Tuple[bool, List[str]]:
        """Check Clause 9.1 - Vulnerability management."""
        violations = []
        
        # Get vulnerability management clause (9.1.1)
        vuln_mgmt_clause = None
        for check in checks:
            clause_id = check.clause_mapping.get("clause_id") if check.clause_mapping else None
            if clause_id == "9.1.1":
                vuln_mgmt_clause = check
                break
        
        if not vuln_mgmt_clause:
            violations.append(
                "Vulnerability management process must be established "
                "(ISO/SAE 21434 Clause 9.1.1)"
            )
        elif vuln_mgmt_clause.status == ComplianceStatus.NON_COMPLIANT:
            violations.append(
                "Vulnerability management is non-compliant (ISO/SAE 21434 Clause 9.1.1)"
            )
        
        # Check for critical vulnerabilities
        critical_vulns = self.db.query(Vulnerability).filter(
            Vulnerability.project_id == project.id,
            Vulnerability.severity == VulnerabilitySeverity.CRITICAL,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.CONFIRMED])
        ).all()
        
        threshold = self.compliance_thresholds.get(standard, {}).get("max_critical_vulns", 0)
        if len(critical_vulns) > threshold:
            violations.append(
                f"Found {len(critical_vulns)} critical vulnerabilities. "
                f"Maximum allowed: {threshold} (ISO/SAE 21434 Clause 9.1)"
            )
        
        # Check for high severity vulnerabilities
        high_vulns = self.db.query(Vulnerability).filter(
            Vulnerability.project_id == project.id,
            Vulnerability.severity == VulnerabilitySeverity.HIGH,
            Vulnerability.status.in_([VulnerabilityStatus.OPEN, VulnerabilityStatus.CONFIRMED])
        ).all()
        
        threshold = self.compliance_thresholds.get(standard, {}).get("max_high_vulns", 2)
        if len(high_vulns) > threshold:
            violations.append(
                f"Found {len(high_vulns)} high severity vulnerabilities. "
                f"Maximum allowed: {threshold} (ISO/SAE 21434 Clause 9.1)"
            )
        
        return len(violations) == 0, violations
    
    def _check_production_release(
        self,
        project: Project,
        checks: List[ComplianceCheck],
        standard: ComplianceStandard
    ) -> Tuple[bool, List[str]]:
        """Check Clause 10.1 - Production release requirements."""
        violations = []
        
        # All previous gates must pass
        gates_to_check = [
            ComplianceGateType.SECURITY_REQUIREMENTS,
            ComplianceGateType.TARA_COMPLETION,
            ComplianceGateType.SECURITY_TESTING,
            ComplianceGateType.VULNERABILITY_MANAGEMENT
        ]
        
        for gate_type in gates_to_check:
            passed, details = self.check_compliance_gate(project, gate_type, standard)
            if not passed:
                violations.append(
                    f"Gate {gate_type.value} must pass before production release: "
                    f"{', '.join(details.get('violations', [])[:2])}"
                )
        
        # Check overall compliance score
        if checks:
            scores = [c.compliance_score for c in checks if c.compliance_score is not None]
            avg_score = sum(scores) / len(scores) if scores else 0.0
            min_score = self.compliance_thresholds.get(standard, {}).get("min_score", 0.85)
            
            if avg_score < min_score:
                violations.append(
                    f"Compliance score {avg_score:.2%} is below minimum required {min_score:.2%} "
                    f"for production release (ISO/SAE 21434 Clause 10.1)"
                )
        
        return len(violations) == 0, violations
    
    def _check_deployment(
        self,
        project: Project,
        checks: List[ComplianceCheck],
        standard: ComplianceStandard
    ) -> Tuple[bool, List[str]]:
        """Check Clause 11.1 - Deployment requirements."""
        violations = []
        
        # Production release gate must pass
        passed, details = self.check_compliance_gate(
            project, ComplianceGateType.PRODUCTION_RELEASE, standard
        )
        if not passed:
            violations.extend(details.get("violations", []))
        
        # Additional deployment checks
        if project.status != "active":
            violations.append(
                "Project must be in active status before deployment "
                "(ISO/SAE 21434 Clause 11.1)"
            )
        
        return len(violations) == 0, violations
    
    def enforce_compliance_policy(
        self,
        project: Project,
        action: str,
        standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434
    ) -> Tuple[bool, Dict[str, Any]]:
        """
        Enforce compliance policy before allowing an action.
        
        Actions: 'release', 'deploy', 'scan', 'update'
        """
        result = {
            "allowed": False,
            "action": action,
            "project_id": str(project.id),
            "project_name": project.name,
            "standard": standard.value,
            "gates_checked": [],
            "violations": [],
            "timestamp": datetime.utcnow().isoformat()
        }
        
        # Determine which gates to check based on action
        gates_to_check = []
        if action == "release":
            gates_to_check = [ComplianceGateType.PRODUCTION_RELEASE]
        elif action == "deploy":
            gates_to_check = [ComplianceGateType.DEPLOYMENT]
        elif action == "scan":
            gates_to_check = [ComplianceGateType.SECURITY_REQUIREMENTS]
        elif action == "update":
            gates_to_check = [ComplianceGateType.VULNERABILITY_MANAGEMENT]
        
        # Check all required gates
        all_passed = True
        for gate_type in gates_to_check:
            passed, details = self.check_compliance_gate(project, gate_type, standard)
            result["gates_checked"].append({
                "gate": gate_type.value,
                "passed": passed,
                "violations": details.get("violations", [])
            })
            
            if not passed:
                all_passed = False
                result["violations"].extend(details.get("violations", []))
        
        result["allowed"] = all_passed
        
        # Log enforcement action
        self._log_enforcement_action(project, action, result)
        
        return all_passed, result
    
    def _log_enforcement_action(
        self,
        project: Project,
        action: str,
        result: Dict[str, Any]
    ):
        """Log compliance enforcement action for audit."""
        audit_log = AuditLog(
            event_type=AuditEventType.COMPLIANCE_CHECK,
            user_id=None,  # System action
            resource_type="project",
            resource_id=str(project.id),
            action=f"compliance_enforcement_{action}",
            details={
                "action": action,
                "allowed": result["allowed"],
                "violations": result["violations"],
                "gates_checked": result["gates_checked"]
            },
            audit_metadata={
                "compliance_standard": result.get("standard"),
                "timestamp": result.get("timestamp")
            }
        )
        self.db.add(audit_log)
        self.db.commit()
    
    def get_compliance_status(
        self,
        project: Project,
        standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434
    ) -> Dict[str, Any]:
        """Get comprehensive compliance status for a project."""
        # Get all compliance checks
        checks = self.db.query(ComplianceCheck).filter(
            ComplianceCheck.project_id == project.id
        ).all()
        
        relevant_checks = [
            c for c in checks
            if c.clause_mapping and c.clause_mapping.get("standard") == standard.value
        ]
        
        # Calculate overall status
        compliant_count = len([c for c in relevant_checks if c.status == ComplianceStatus.COMPLIANT])
        non_compliant_count = len([c for c in relevant_checks if c.status == ComplianceStatus.NON_COMPLIANT])
        partial_count = len([c for c in relevant_checks if c.status == ComplianceStatus.PARTIAL])
        
        # Calculate average score
        scores = [c.compliance_score for c in relevant_checks if c.compliance_score is not None]
        avg_score = sum(scores) / len(scores) if scores else 0.0
        
        # Check all gates
        gate_statuses = {}
        for gate_type in ComplianceGateType:
            passed, details = self.check_compliance_gate(project, gate_type, standard)
            gate_statuses[gate_type.value] = {
                "passed": passed,
                "violations": details.get("violations", []),
                "score": details.get("compliance_score", 0.0)
            }
        
        return {
            "project_id": str(project.id),
            "project_name": project.name,
            "standard": standard.value,
            "overall_score": avg_score,
            "checks_total": len(relevant_checks),
            "checks_compliant": compliant_count,
            "checks_partial": partial_count,
            "checks_non_compliant": non_compliant_count,
            "gate_statuses": gate_statuses,
            "compliance_level": self._calculate_compliance_level(avg_score, non_compliant_count),
            "last_updated": datetime.utcnow().isoformat()
        }
    
    def _calculate_compliance_level(self, score: float, non_compliant_count: int) -> str:
        """Calculate overall compliance level."""
        if non_compliant_count == 0 and score >= 0.95:
            return "EXCELLENT"
        elif non_compliant_count == 0 and score >= 0.85:
            return "COMPLIANT"
        elif score >= 0.70:
            return "PARTIAL"
        else:
            return "NON_COMPLIANT"

