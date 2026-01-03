"""Item Relevance Determination for Cybersecurity Plans."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.models.project import Project
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity
from app.models.scan import Scan, ScanStatus
from app.models.compliance import ComplianceCheck, ComplianceStatus
from app.models.plan import RelevanceLevel
from app.services.compliance.clause_mapper import ClauseMapper


class RelevanceDeterminer:
    """
    Determines relevance of activities and work products for cybersecurity plans.
    
    Uses multiple factors:
    - Project type and platform
    - Existing vulnerabilities and their severity
    - Compliance requirements
    - Scan results
    - Project lifecycle stage
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.clause_mapper = ClauseMapper()
    
    def _map_vulnerability_to_clauses(self, vulnerability, standard=None):
        """Helper to map vulnerability to clauses."""
        if standard:
            from app.models.compliance import ComplianceStandard
            try:
                std_enum = ComplianceStandard(standard) if isinstance(standard, str) else standard
                return self.clause_mapper.map_vulnerability_to_clauses(vulnerability, std_enum)
            except (ValueError, AttributeError):
                pass
        # Default to ISO 21434
        from app.models.compliance import ComplianceStandard
        return self.clause_mapper.map_vulnerability_to_clauses(vulnerability, ComplianceStandard.ISO_SAE_21434)
    
    def determine_activity_relevance(
        self,
        project: Project,
        activity_type: str,
        compliance_clauses: Optional[List[str]] = None,
        context: Optional[Dict[str, Any]] = None
    ) -> RelevanceLevel:
        """
        Determine relevance level for an activity.
        
        Args:
            project: The project
            activity_type: Type of activity (scan, remediation, compliance_check, etc.)
            compliance_clauses: List of compliance clauses this activity addresses
            context: Additional context (vulnerabilities, scans, etc.)
        
        Returns:
            RelevanceLevel enum
        """
        
        relevance_score = 0.0
        factors = []
        
        # Factor 1: Project type and platform
        project_type_score = self._get_project_type_score(project)
        relevance_score += project_type_score * 0.2
        factors.append(f"Project type: {project_type_score:.2f}")
        
        # Factor 2: Activity type importance
        activity_score = self._get_activity_type_score(activity_type, project)
        relevance_score += activity_score * 0.3
        factors.append(f"Activity type: {activity_score:.2f}")
        
        # Factor 3: Compliance requirements
        if compliance_clauses:
            compliance_score = self._get_compliance_score(project, compliance_clauses)
            relevance_score += compliance_score * 0.3
            factors.append(f"Compliance: {compliance_score:.2f}")
        
        # Factor 4: Existing vulnerabilities
        vulnerability_score = self._get_vulnerability_score(project)
        relevance_score += vulnerability_score * 0.2
        factors.append(f"Vulnerabilities: {vulnerability_score:.2f}")
        
        # Factor 5: Context-specific factors
        if context:
            context_score = self._get_context_score(context)
            relevance_score += context_score * 0.1
            factors.append(f"Context: {context_score:.2f}")
        
        # Determine relevance level
        if relevance_score >= 0.8:
            return RelevanceLevel.CRITICAL
        elif relevance_score >= 0.6:
            return RelevanceLevel.HIGH
        elif relevance_score >= 0.4:
            return RelevanceLevel.MEDIUM
        elif relevance_score >= 0.2:
            return RelevanceLevel.LOW
        else:
            return RelevanceLevel.NOT_APPLICABLE
    
    def determine_work_product_relevance(
        self,
        project: Project,
        work_product_type: str,
        activity_id: Optional[str] = None
    ) -> RelevanceLevel:
        """Determine relevance level for a work product."""
        
        # Work products are typically as relevant as their parent activity
        if activity_id:
            from app.models.plan import Activity
            activity = self.db.query(Activity).filter(Activity.id == activity_id).first()
            if activity:
                return activity.relevance_level
        
        # Default relevance based on work product type
        if work_product_type in ["security_scan", "vulnerability_report", "compliance_report"]:
            return RelevanceLevel.HIGH
        elif work_product_type in ["code_fix", "test_result", "documentation"]:
            return RelevanceLevel.MEDIUM
        else:
            return RelevanceLevel.LOW
    
    def _get_project_type_score(self, project: Project) -> float:
        """Get relevance score based on project type."""
        project_type = project.project_type.lower() if isinstance(project.project_type, str) else project.project_type.value.lower()
        
        # Critical project types
        if project_type in ["vehicle", "ecu", "v2x_system", "ota_update"]:
            return 1.0
        # High importance
        elif project_type in ["firmware", "software"]:
            return 0.8
        else:
            return 0.6
    
    def _get_activity_type_score(self, activity_type: str, project: Project) -> float:
        """Get relevance score based on activity type."""
        activity_type_lower = activity_type.lower()
        
        # Critical activities
        if activity_type_lower in ["security_scan", "vulnerability_assessment", "threat_analysis"]:
            return 1.0
        # High importance
        elif activity_type_lower in ["remediation", "compliance_check", "penetration_test"]:
            return 0.9
        # Medium importance
        elif activity_type_lower in ["code_review", "documentation", "training"]:
            return 0.6
        else:
            return 0.4
    
    def _get_compliance_score(
        self,
        project: Project,
        compliance_clauses: List[str]
    ) -> float:
        """Get relevance score based on compliance requirements."""
        
        # Check if project has compliance gaps
        from app.models.compliance import ComplianceCheck, ComplianceStatus
        
        compliance_checks = self.db.query(ComplianceCheck).filter(
            ComplianceCheck.project_id == project.id
        ).all()
        
        if not compliance_checks:
            # No compliance checks yet - high relevance
            return 1.0
        
        # Check for non-compliant items
        non_compliant = sum(
            1 for check in compliance_checks
            if check.status == ComplianceStatus.NON_COMPLIANT
        )
        
        total_checks = len(compliance_checks)
        if total_checks > 0:
            non_compliance_ratio = non_compliant / total_checks
            return min(1.0, 0.5 + non_compliance_ratio * 0.5)
        
        return 0.7
    
    def _get_vulnerability_score(self, project: Project) -> float:
        """Get relevance score based on existing vulnerabilities."""
        
        vulnerabilities = self.db.query(Vulnerability).filter(
            Vulnerability.project_id == project.id
        ).all()
        
        if not vulnerabilities:
            # No vulnerabilities - still relevant for prevention
            return 0.5
        
        # Weight by severity
        critical_count = sum(1 for v in vulnerabilities if v.severity == VulnerabilitySeverity.CRITICAL)
        high_count = sum(1 for v in vulnerabilities if v.severity == VulnerabilitySeverity.HIGH)
        medium_count = sum(1 for v in vulnerabilities if v.severity == VulnerabilitySeverity.MEDIUM)
        
        total = len(vulnerabilities)
        severity_score = (
            critical_count * 1.0 +
            high_count * 0.7 +
            medium_count * 0.4
        ) / max(total, 1)
        
        return min(1.0, severity_score)
    
    def _get_context_score(self, context: Dict[str, Any]) -> float:
        """Get relevance score from context."""
        score = 0.5  # Default
        
        # Check for critical items in context
        if context.get("has_critical_vulnerabilities"):
            score += 0.3
        if context.get("compliance_deadline_approaching"):
            score += 0.2
        if context.get("recent_security_incident"):
            score += 0.3
        
        return min(1.0, score)
    
    def get_relevant_activities_for_project(
        self,
        project: Project,
        plan_type: str = "security_plan"
    ) -> List[Dict[str, Any]]:
        """
        Get list of relevant activities for a project based on its characteristics.
        
        Returns:
            List of activity definitions with relevance levels
        """
        
        activities = []
        
        # Determine project characteristics
        project_type = project.project_type.lower() if isinstance(project.project_type, str) else project.project_type.value.lower()
        platform_type = project.platform_type.lower() if isinstance(project.platform_type, str) else project.platform_type.value.lower()
        
        # Security scanning activities
        activities.append({
            "title": "Static Code Security Scan",
            "description": "Perform static code analysis to identify security vulnerabilities",
            "activity_type": "security_scan",
            "relevance_level": self.determine_activity_relevance(project, "security_scan"),
            "is_mandatory": True,
            "priority": "high",
            "estimated_hours": 8.0,
            "compliance_clauses": ["ISO_21434_8.4.1", "ISO_21434_8.4.2"]
        })
        
        # Vulnerability assessment
        activities.append({
            "title": "Vulnerability Assessment",
            "description": "Assess identified vulnerabilities and prioritize remediation",
            "activity_type": "vulnerability_assessment",
            "relevance_level": self.determine_activity_relevance(project, "vulnerability_assessment"),
            "is_mandatory": True,
            "priority": "high",
            "estimated_hours": 4.0,
            "compliance_clauses": ["ISO_21434_8.5"]
        })
        
        # Threat analysis (TARA)
        if project_type in ["vehicle", "ecu", "v2x_system"]:
            activities.append({
                "title": "Threat Analysis and Risk Assessment (TARA)",
                "description": "Perform TARA to identify and assess security threats",
                "activity_type": "threat_analysis",
                "relevance_level": RelevanceLevel.CRITICAL,
                "is_mandatory": True,
                "priority": "critical",
                "estimated_hours": 16.0,
                "compliance_clauses": ["ISO_21434_8.2", "ISO_21434_8.3"]
            })
        
        # Compliance checking
        activities.append({
            "title": "Compliance Verification",
            "description": "Verify compliance with ISO/SAE 21434 and UNECE R155 requirements",
            "activity_type": "compliance_check",
            "relevance_level": self.determine_activity_relevance(project, "compliance_check"),
            "is_mandatory": True,
            "priority": "high",
            "estimated_hours": 12.0,
            "compliance_clauses": ["ISO_21434_8.6", "UNECE_R155_CSMS"]
        })
        
        # Remediation activities (if vulnerabilities exist)
        vulnerabilities = self.db.query(Vulnerability).filter(
            Vulnerability.project_id == project.id,
            Vulnerability.status.in_(["OPEN", "MITIGATED"])
        ).all()
        
        if vulnerabilities:
            activities.append({
                "title": "Vulnerability Remediation",
                "description": f"Remediate {len(vulnerabilities)} identified vulnerabilities",
                "activity_type": "remediation",
                "relevance_level": RelevanceLevel.HIGH,
                "is_mandatory": True,
                "priority": "high",
                "estimated_hours": len(vulnerabilities) * 2.0,
                "compliance_clauses": ["ISO_21434_8.5.3"]
            })
        
        # Platform-specific activities
        if platform_type in ["autosar_adaptive", "ros2"]:
            activities.append({
                "title": "Automotive Security Scanner",
                "description": "Run automotive-specific security scanner for AUTOSAR/ROS2",
                "activity_type": "security_scan",
                "relevance_level": RelevanceLevel.HIGH,
                "is_mandatory": True,
                "priority": "high",
                "estimated_hours": 6.0,
                "compliance_clauses": ["ISO_21434_8.4.1"]
            })
        
        if project_type == "v2x_system":
            activities.append({
                "title": "V2X Security Assessment",
                "description": "Assess V2X communication security",
                "activity_type": "security_scan",
                "relevance_level": RelevanceLevel.CRITICAL,
                "is_mandatory": True,
                "priority": "critical",
                "estimated_hours": 10.0,
                "compliance_clauses": ["ISO_21434_8.4.3", "UNECE_R155_V2X"]
            })
        
        if project_type == "ota_update":
            activities.append({
                "title": "OTA Security Assessment",
                "description": "Assess OTA update security mechanisms",
                "activity_type": "security_scan",
                "relevance_level": RelevanceLevel.CRITICAL,
                "is_mandatory": True,
                "priority": "critical",
                "estimated_hours": 12.0,
                "compliance_clauses": ["ISO_21434_8.4.4", "UNECE_R156"]
            })
        
        # Documentation
        activities.append({
            "title": "Security Documentation",
            "description": "Create security documentation and reports",
            "activity_type": "documentation",
            "relevance_level": RelevanceLevel.MEDIUM,
            "is_mandatory": True,
            "priority": "medium",
            "estimated_hours": 8.0,
            "compliance_clauses": ["ISO_21434_9.1"]
        })
        
        return activities

