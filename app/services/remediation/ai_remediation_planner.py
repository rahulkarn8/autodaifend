"""AI-Generated Remediation Plans - Comprehensive planning with LLM."""
from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from datetime import datetime
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity
from app.models.remediation import Remediation, RemediationType, RemediationStatus
from app.models.project import Project
from app.models.scan import ScanResult
from app.services.llm.self_healing_agent import LLMSelfHealingAgent
from app.services.compliance.engine import ComplianceEngine
from app.models.compliance import ComplianceStandard


class AIRemediationPlanner:
    """
    AI-powered remediation plan generator.
    
    Generates comprehensive remediation plans including:
    - Root cause analysis
    - Step-by-step remediation steps
    - Testing strategy
    - Rollback plan
    - Compliance impact assessment
    - Risk assessment
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.llm_agent = LLMSelfHealingAgent(db)
        self.compliance_engine = ComplianceEngine(db)
    
    def generate_comprehensive_plan(
        self,
        vulnerability: Vulnerability,
        include_compliance: bool = True,
        include_rollback: bool = True
    ) -> Dict[str, Any]:
        """Generate a comprehensive AI-powered remediation plan."""
        
        # Get project context
        project = self.db.query(Project).filter(Project.id == vulnerability.project_id).first()
        if not project:
            raise ValueError(f"Project not found for vulnerability {vulnerability.id}")
        
        # Get scan result if available
        scan_result = None
        if vulnerability.scan_id:
            scan_results = self.db.query(ScanResult).filter(
                ScanResult.scan_id == vulnerability.scan_id
            ).all()
            scan_result = next((sr for sr in scan_results if sr.file_path == vulnerability.file_path), None)
        
        # Step 1: Analyze vulnerability
        analysis = self.llm_agent.analyze_vulnerability(vulnerability, scan_result)
        
        # Step 2: Generate code fix
        code_fix = self.llm_agent.generate_code_fix(vulnerability, scan_result)
        
        # Step 3: Generate remediation steps
        remediation_steps = self._generate_remediation_steps(vulnerability, analysis, code_fix, project)
        
        # Step 4: Generate testing strategy
        testing_strategy = self._generate_testing_strategy(vulnerability, code_fix)
        
        # Step 5: Generate rollback plan
        rollback_plan = None
        if include_rollback:
            rollback_plan = self._generate_rollback_plan(vulnerability, project)
        
        # Step 6: Compliance impact assessment
        compliance_impact = None
        if include_compliance:
            compliance_impact = self._assess_compliance_impact(vulnerability, project)
        
        # Step 7: Risk assessment
        risk_assessment = self._assess_remediation_risk(vulnerability, code_fix, project)
        
        # Step 8: Generate timeline and priority
        timeline = self._generate_timeline(vulnerability, remediation_steps)
        
        # Compile comprehensive plan
        plan = {
            "vulnerability_id": str(vulnerability.id),
            "vulnerability_title": vulnerability.title,
            "severity": vulnerability.severity.value,
            "generated_at": datetime.utcnow().isoformat(),
            "project_id": str(project.id),
            "project_name": project.name,
            
            # Analysis
            "analysis": {
                "root_cause": analysis.get("root_cause", ""),
                "attack_scenario": analysis.get("attack_scenario", ""),
                "impact": analysis.get("impact", ""),
                "compliance_implications": analysis.get("compliance_implications", [])
            },
            
            # Remediation
            "remediation": {
                "steps": remediation_steps,
                "code_fix": code_fix,
                "estimated_effort": self._estimate_effort(remediation_steps),
                "complexity": self._assess_complexity(code_fix, remediation_steps)
            },
            
            # Testing
            "testing": testing_strategy,
            
            # Rollback
            "rollback": rollback_plan,
            
            # Compliance
            "compliance": compliance_impact,
            
            # Risk
            "risk": risk_assessment,
            
            # Timeline
            "timeline": timeline,
            
            # Priority
            "priority": self._calculate_priority(vulnerability, compliance_impact, risk_assessment),
            
            # Metadata
            "metadata": {
                "confidence_score": code_fix.get("confidence_score", 0.8),
                "auto_generated": True,
                "requires_review": vulnerability.severity in [VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.HIGH]
            }
        }
        
        return plan
    
    def _generate_remediation_steps(
        self,
        vulnerability: Vulnerability,
        analysis: Dict[str, Any],
        code_fix: Dict[str, Any],
        project: Project
    ) -> List[Dict[str, Any]]:
        """Generate step-by-step remediation steps."""
        
        steps = []
        
        # Step 1: Preparation
        steps.append({
            "step_number": 1,
            "title": "Preparation and Backup",
            "description": "Create backup of current code and establish rollback point",
            "actions": [
                "Create git branch for remediation",
                "Backup current codebase",
                "Document current state",
                "Identify all affected files"
            ],
            "estimated_time": "15 minutes",
            "dependencies": []
        })
        
        # Step 2: Code Fix
        if code_fix.get("fixed_code"):
            steps.append({
                "step_number": 2,
                "title": "Apply Code Fix",
                "description": "Apply the generated secure code fix",
                "actions": [
                    f"Update file: {vulnerability.file_path}",
                    f"Replace vulnerable code at line {vulnerability.line_number}",
                    "Apply security improvements",
                    "Maintain code functionality"
                ],
                "estimated_time": "30 minutes",
                "dependencies": [1],
                "code_changes": {
                    "file": vulnerability.file_path,
                    "line": vulnerability.line_number,
                    "original": code_fix.get("original_code", ""),
                    "fixed": code_fix.get("fixed_code", "")
                }
            })
        
        # Step 3: Additional Security Hardening
        security_improvements = code_fix.get("security_improvements", [])
        if security_improvements:
            steps.append({
                "step_number": 3,
                "title": "Security Hardening",
                "description": "Apply additional security improvements",
                "actions": security_improvements,
                "estimated_time": f"{len(security_improvements) * 10} minutes",
                "dependencies": [2]
            })
        
        # Step 4: Testing
        steps.append({
            "step_number": 4,
            "title": "Security Testing",
            "description": "Run security tests to verify fix",
            "actions": [
                "Run regression scan",
                "Execute security test suite",
                "Verify vulnerability is resolved",
                "Check for new vulnerabilities"
            ],
            "estimated_time": "45 minutes",
            "dependencies": [2, 3]
        })
        
        # Step 5: Compliance Verification
        steps.append({
            "step_number": 5,
            "title": "Compliance Verification",
            "description": "Verify compliance with ISO/SAE 21434 requirements",
            "actions": [
                "Run compliance check",
                "Verify clause mappings",
                "Update compliance evidence",
                "Document compliance status"
            ],
            "estimated_time": "20 minutes",
            "dependencies": [4]
        })
        
        # Step 6: Code Review
        steps.append({
            "step_number": 6,
            "title": "Code Review",
            "description": "Peer review of remediation changes",
            "actions": [
                "Submit for code review",
                "Address review comments",
                "Get approval from security team"
            ],
            "estimated_time": "1-2 hours",
            "dependencies": [5]
        })
        
        # Step 7: Deployment
        steps.append({
            "step_number": 7,
            "title": "Deployment",
            "description": "Deploy remediated code",
            "actions": [
                "Merge to main branch",
                "Deploy to test environment",
                "Monitor for issues",
                "Deploy to production (if test successful)"
            ],
            "estimated_time": "1 hour",
            "dependencies": [6]
        })
        
        return steps
    
    def _generate_testing_strategy(
        self,
        vulnerability: Vulnerability,
        code_fix: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Generate comprehensive testing strategy."""
        
        strategy = {
            "unit_tests": [
                "Test fixed function with valid inputs",
                "Test with malicious inputs (fuzzing)",
                "Test edge cases",
                "Test error handling"
            ],
            "integration_tests": [
                "Test component integration",
                "Test API endpoints (if applicable)",
                "Test database interactions (if applicable)"
            ],
            "security_tests": [
                "Re-run security scan",
                "Verify vulnerability is resolved",
                "Check for regression vulnerabilities",
                "Test attack scenarios"
            ],
            "compliance_tests": [
                "Verify ISO 21434 clause compliance",
                "Check UNECE R155 requirements",
                "Validate evidence collection"
            ],
            "performance_tests": [
                "Verify no performance degradation",
                "Test under load",
                "Check memory usage"
            ],
            "automated_verification": {
                "regression_scan": True,
                "compliance_check": True,
                "unit_test_suite": True
            }
        }
        
        return strategy
    
    def _generate_rollback_plan(
        self,
        vulnerability: Vulnerability,
        project: Project
    ) -> Dict[str, Any]:
        """Generate rollback plan for remediation."""
        
        return {
            "rollback_strategy": "git_revert",
            "steps": [
                "Identify commit hash before remediation",
                "Create rollback branch",
                "Revert remediation changes",
                "Verify rollback success",
                "Re-run security scan to confirm vulnerability reappears",
                "Document rollback reason"
            ],
            "rollback_triggers": [
                "New vulnerabilities introduced",
                "Functionality regression",
                "Performance degradation",
                "Compliance violations"
            ],
            "rollback_timeout": "24 hours",
            "requires_approval": vulnerability.severity in [VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.HIGH]
        }
    
    def _assess_compliance_impact(
        self,
        vulnerability: Vulnerability,
        project: Project
    ) -> Dict[str, Any]:
        """Assess compliance impact of vulnerability and remediation."""
        
        # Get compliance checks for this vulnerability
        compliance_checks = self.db.query(ComplianceCheck).filter(
            ComplianceCheck.project_id == project.id
        ).all()
        
        # Find relevant compliance clauses
        relevant_clauses = []
        for check in compliance_checks:
            if check.clause_mapping:
                clause_id = check.clause_mapping.get("clause_id", "")
                if vulnerability.cwe_id and check.clause_mapping.get("cwe_mappings"):
                    if vulnerability.cwe_id in check.clause_mapping.get("cwe_mappings", []):
                        relevant_clauses.append({
                            "clause_id": clause_id,
                            "clause_title": check.clause_mapping.get("clause_title", ""),
                            "standard": check.clause_mapping.get("standard", ""),
                            "current_status": check.status.value,
                            "compliance_score": check.compliance_score
                        })
        
        return {
            "affected_clauses": relevant_clauses,
            "standards_affected": list(set([c["standard"] for c in relevant_clauses])),
            "compliance_risk": "HIGH" if len(relevant_clauses) > 0 else "LOW",
            "remediation_impact": "Fixing this vulnerability will improve compliance scores for affected clauses"
        }
    
    def _assess_remediation_risk(
        self,
        vulnerability: Vulnerability,
        code_fix: Dict[str, Any],
        project: Project
    ) -> Dict[str, Any]:
        """Assess risk of applying remediation."""
        
        risk_factors = []
        risk_level = "LOW"
        
        # Check confidence score
        confidence = code_fix.get("confidence_score", 0.8)
        if confidence < 0.7:
            risk_factors.append("Low confidence in code fix")
            risk_level = "MEDIUM"
        
        # Check if fix might introduce new issues
        if "potential_issues" in code_fix:
            risk_factors.extend(code_fix.get("potential_issues", []))
            risk_level = "MEDIUM"
        
        # Check severity
        if vulnerability.severity == VulnerabilitySeverity.CRITICAL:
            risk_factors.append("Critical vulnerability - requires careful remediation")
            risk_level = "HIGH"
        
        return {
            "risk_level": risk_level,
            "risk_factors": risk_factors,
            "mitigation": [
                "Run comprehensive tests before deployment",
                "Use staged rollout",
                "Monitor for issues after deployment",
                "Have rollback plan ready"
            ],
            "requires_approval": risk_level in ["HIGH", "MEDIUM"]
        }
    
    def _generate_timeline(
        self,
        vulnerability: Vulnerability,
        remediation_steps: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate timeline for remediation."""
        
        total_time = sum([
            self._parse_time(step.get("estimated_time", "0 minutes"))
            for step in remediation_steps
        ])
        
        # Adjust based on severity
        if vulnerability.severity == VulnerabilitySeverity.CRITICAL:
            priority_multiplier = 0.5  # Faster for critical
        elif vulnerability.severity == VulnerabilitySeverity.HIGH:
            priority_multiplier = 0.75
        else:
            priority_multiplier = 1.0
        
        estimated_hours = total_time * priority_multiplier
        
        return {
            "estimated_total_hours": estimated_hours,
            "estimated_days": estimated_hours / 8,
            "critical_path": [step["step_number"] for step in remediation_steps],
            "milestones": [
                {"milestone": "Code Fix Complete", "step": 2},
                {"milestone": "Testing Complete", "step": 4},
                {"milestone": "Deployment Complete", "step": 7}
            ],
            "urgency": "HIGH" if vulnerability.severity in [VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.HIGH] else "NORMAL"
        }
    
    def _parse_time(self, time_str: str) -> float:
        """Parse time string to hours."""
        if "hour" in time_str.lower():
            return float(time_str.split()[0])
        elif "minute" in time_str.lower():
            return float(time_str.split()[0]) / 60
        return 0.0
    
    def _estimate_effort(self, steps: List[Dict[str, Any]]) -> str:
        """Estimate total effort."""
        total_hours = sum([self._parse_time(step.get("estimated_time", "0")) for step in steps])
        if total_hours < 1:
            return f"{int(total_hours * 60)} minutes"
        elif total_hours < 8:
            return f"{total_hours:.1f} hours"
        else:
            return f"{total_hours / 8:.1f} days"
    
    def _assess_complexity(
        self,
        code_fix: Dict[str, Any],
        steps: List[Dict[str, Any]]
    ) -> str:
        """Assess remediation complexity."""
        if len(steps) > 6:
            return "HIGH"
        elif code_fix.get("confidence_score", 0.8) < 0.7:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _calculate_priority(
        self,
        vulnerability: Vulnerability,
        compliance_impact: Optional[Dict[str, Any]],
        risk_assessment: Dict[str, Any]
    ) -> str:
        """Calculate remediation priority."""
        if vulnerability.severity == VulnerabilitySeverity.CRITICAL:
            return "P0 - CRITICAL"
        elif vulnerability.severity == VulnerabilitySeverity.HIGH:
            return "P1 - HIGH"
        elif compliance_impact and compliance_impact.get("compliance_risk") == "HIGH":
            return "P1 - HIGH (Compliance)"
        elif vulnerability.severity == VulnerabilitySeverity.MEDIUM:
            return "P2 - MEDIUM"
        else:
            return "P3 - LOW"

