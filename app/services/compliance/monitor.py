"""Compliance Monitoring Service - Continuous compliance monitoring per ISO/SAE 21434:2021."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.models.project import Project
from app.models.compliance import ComplianceStandard, ComplianceCheck, ComplianceStatus
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity
from app.models.audit import AuditLog, AuditEventType
from app.services.compliance.enforcement import ComplianceEnforcementEngine


class ComplianceMonitor:
    """
    Continuous compliance monitoring service.
    
    Monitors projects for compliance violations and generates alerts.
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.enforcement_engine = ComplianceEnforcementEngine(db)
    
    def monitor_project(
        self,
        project: Project,
        standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434
    ) -> Dict[str, Any]:
        """Monitor a project for compliance issues."""
        status = self.enforcement_engine.get_compliance_status(project, standard)
        
        # Check for violations
        violations = []
        warnings = []
        
        # Check compliance score
        if status["overall_score"] < 0.85:
            violations.append({
                "type": "low_compliance_score",
                "severity": "high",
                "message": f"Compliance score {status['overall_score']:.2%} is below threshold (85%)",
                "clause": "ISO/SAE 21434 General"
            })
        
        # Check for non-compliant checks
        if status["checks_non_compliant"] > 0:
            violations.append({
                "type": "non_compliant_checks",
                "severity": "critical",
                "message": f"{status['checks_non_compliant']} compliance checks are non-compliant",
                "clause": "ISO/SAE 21434 Multiple"
            })
        
        # Check gate statuses
        for gate_name, gate_status in status["gate_statuses"].items():
            if not gate_status["passed"]:
                violations.append({
                    "type": "gate_failure",
                    "severity": "high",
                    "message": f"Compliance gate '{gate_name}' failed",
                    "violations": gate_status["violations"],
                    "clause": f"ISO/SAE 21434 Gate: {gate_name}"
                })
        
        # Check for critical vulnerabilities
        critical_vulns = self.db.query(Vulnerability).filter(
            Vulnerability.project_id == project.id,
            Vulnerability.severity == VulnerabilitySeverity.CRITICAL,
            Vulnerability.status.in_(["OPEN", "CONFIRMED"])
        ).count()
        
        if critical_vulns > 0:
            violations.append({
                "type": "critical_vulnerabilities",
                "severity": "critical",
                "message": f"{critical_vulns} critical vulnerabilities found",
                "clause": "ISO/SAE 21434 Clause 9.1"
            })
        
        # Generate monitoring report
        report = {
            "project_id": str(project.id),
            "project_name": project.name,
            "standard": standard.value,
            "monitored_at": datetime.utcnow().isoformat(),
            "compliance_status": status,
            "violations": violations,
            "warnings": warnings,
            "requires_action": len(violations) > 0,
            "compliance_level": status["compliance_level"]
        }
        
        # Log monitoring event
        self._log_monitoring_event(project, report)
        
        return report
    
    def monitor_all_projects(
        self,
        standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434
    ) -> List[Dict[str, Any]]:
        """Monitor all projects for compliance."""
        projects = self.db.query(Project).all()
        reports = []
        
        for project in projects:
            report = self.monitor_project(project, standard)
            reports.append(report)
        
        return reports
    
    def get_compliance_alerts(
        self,
        project_id: Optional[str] = None,
        severity: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Get compliance alerts for projects."""
        alerts = []
        
        if project_id:
            project = self.db.query(Project).filter(Project.id == project_id).first()
            if project:
                report = self.monitor_project(project)
                alerts.extend(report.get("violations", []))
        else:
            reports = self.monitor_all_projects()
            for report in reports:
                alerts.extend(report.get("violations", []))
        
        # Filter by severity if specified
        if severity:
            alerts = [a for a in alerts if a.get("severity") == severity]
        
        return alerts
    
    def _log_monitoring_event(self, project: Project, report: Dict[str, Any]):
        """Log monitoring event for audit trail."""
        audit_log = AuditLog(
            event_type=AuditEventType.COMPLIANCE_CHECK,
            user_id=None,  # System action
            resource_type="project",
            resource_id=str(project.id),
            action="compliance_monitoring",
            details={
                "compliance_level": report.get("compliance_level"),
                "violations_count": len(report.get("violations", [])),
                "requires_action": report.get("requires_action", False)
            },
            audit_metadata={
                "standard": report.get("standard"),
                "monitored_at": report.get("monitored_at")
            }
        )
        self.db.add(audit_log)
        self.db.commit()

