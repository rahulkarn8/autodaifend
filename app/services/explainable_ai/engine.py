"""Explainable AI engine for generating plain English risk explanations."""
from typing import Dict, Any, List, Optional
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity
from app.models.threat import Threat, ThreatLevel
from app.models.compliance import ComplianceCheck, ComplianceStandard
from app.models.scan import ScanResult


class ExplainableAIEngine:
    """Engine for generating explainable AI outputs in plain English."""
    
    def __init__(self):
        pass
    
    def explain_vulnerability(
        self,
        vulnerability: Vulnerability,
        include_attack_scenario: bool = True,
        include_compliance: bool = True
    ) -> Dict[str, Any]:
        """Generate plain English explanation for a vulnerability."""
        explanation = {
            "vulnerability_id": str(vulnerability.id),
            "title": vulnerability.title,
            "severity": vulnerability.severity.value,
            "plain_english_explanation": self._generate_vulnerability_explanation(vulnerability),
            "attack_scenario": None,
            "compliance_impact": None,
            "risk_score": self._calculate_vulnerability_risk_score(vulnerability)
        }
        
        if include_attack_scenario:
            explanation["attack_scenario"] = self._generate_attack_scenario(vulnerability)
        
        if include_compliance:
            explanation["compliance_impact"] = self._generate_compliance_impact(vulnerability)
        
        return explanation
    
    def explain_threat(
        self,
        threat: Threat,
        include_mitigation: bool = True
    ) -> Dict[str, Any]:
        """Generate plain English explanation for a threat."""
        explanation = {
            "threat_id": str(threat.id),
            "title": threat.title,
            "threat_level": threat.threat_level.value,
            "plain_english_explanation": threat.ai_explanation or self._generate_threat_explanation(threat),
            "automotive_context": self._generate_automotive_context(threat),
            "attack_path": threat.attack_path,
            "damage_scenario": threat.damage_scenario,
            "risk_score": threat.risk_score,
            "mitigation_strategies": threat.mitigation_strategies if include_mitigation else None
        }
        
        return explanation
    
    def explain_compliance_check(
        self,
        compliance_check: ComplianceCheck,
        include_clause_mapping: bool = True
    ) -> Dict[str, Any]:
        """Generate plain English explanation for a compliance check."""
        clause_mapping = compliance_check.clause_mapping or {}
        
        explanation = {
            "compliance_check_id": str(compliance_check.id),
            "standard": clause_mapping.get("standard", "unknown"),
            "clause_id": clause_mapping.get("clause_id", "N/A"),
            "clause_title": clause_mapping.get("clause_title", "N/A"),
            "status": compliance_check.status.value,
            "compliance_score": compliance_check.compliance_score,
            "plain_english_explanation": self._generate_compliance_explanation(compliance_check),
            "findings": compliance_check.findings,
            "gaps": compliance_check.gaps,
            "evidence_summary": self._summarize_evidence(compliance_check.evidence or [])
        }
        
        if include_clause_mapping:
            explanation["clause_mapping"] = clause_mapping
        
        return explanation
    
    def explain_risk_heatmap(
        self,
        vulnerabilities: List[Vulnerability],
        threats: List[Threat],
        compliance_checks: List[ComplianceCheck]
    ) -> Dict[str, Any]:
        """Generate explainable risk heatmap data."""
        # Calculate risk by component
        component_risks = {}
        
        for vuln in vulnerabilities:
            component = vuln.component or "Unknown"
            if component not in component_risks:
                component_risks[component] = {
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "total": 0
                }
            
            component_risks[component][vuln.severity.value] += 1
            component_risks[component]["total"] += 1
        
        # Calculate overall risk score
        total_vulns = len(vulnerabilities)
        critical_vulns = len([v for v in vulnerabilities if v.severity == VulnerabilitySeverity.CRITICAL])
        high_vulns = len([v for v in vulnerabilities if v.severity == VulnerabilitySeverity.HIGH])
        
        overall_risk_score = (
            (critical_vulns * 1.0 + high_vulns * 0.7) / max(total_vulns, 1)
        ) if total_vulns > 0 else 0.0
        
        # Compliance summary
        compliance_summary = {}
        for check in compliance_checks:
            standard = check.clause_mapping.get("standard", "unknown") if check.clause_mapping else "unknown"
            if standard not in compliance_summary:
                compliance_summary[standard] = {
                    "compliant": 0,
                    "non_compliant": 0,
                    "partial": 0,
                    "total": 0
                }
            
            compliance_summary[standard]["total"] += 1
            if check.status.value == "compliant":
                compliance_summary[standard]["compliant"] += 1
            elif check.status.value == "non_compliant":
                compliance_summary[standard]["non_compliant"] += 1
            else:
                compliance_summary[standard]["partial"] += 1
        
        explanation = {
            "overall_risk_score": overall_risk_score,
            "risk_level": self._risk_score_to_level(overall_risk_score),
            "total_vulnerabilities": total_vulns,
            "critical_vulnerabilities": critical_vulns,
            "high_vulnerabilities": high_vulns,
            "component_risks": component_risks,
            "compliance_summary": compliance_summary,
            "plain_english_summary": self._generate_heatmap_summary(
                overall_risk_score,
                total_vulns,
                critical_vulns,
                high_vulns,
                compliance_summary
            )
        }
        
        return explanation
    
    def _generate_vulnerability_explanation(self, vulnerability: Vulnerability) -> str:
        """Generate plain English explanation for a vulnerability."""
        explanation = f"This vulnerability is classified as {vulnerability.severity.value} severity. "
        
        explanation += f"{vulnerability.description}. "
        
        if vulnerability.file_path:
            explanation += f"It was found in {vulnerability.file_path}"
            if vulnerability.line_number:
                explanation += f" at line {vulnerability.line_number}. "
            else:
                explanation += ". "
        
        if vulnerability.cvss_score:
            explanation += f"The CVSS score is {vulnerability.cvss_score:.1f}, indicating "
            if vulnerability.cvss_score >= 9.0:
                explanation += "a critical security risk. "
            elif vulnerability.cvss_score >= 7.0:
                explanation += "a high security risk. "
            elif vulnerability.cvss_score >= 4.0:
                explanation += "a medium security risk. "
            else:
                explanation += "a low security risk. "
        
        if vulnerability.impact:
            explanation += f"Impact: {vulnerability.impact}. "
        
        return explanation.strip()
    
    def _generate_attack_scenario(self, vulnerability: Vulnerability) -> str:
        """Generate automotive attack scenario."""
        if vulnerability.attack_scenario:
            return vulnerability.attack_scenario
        
        scenario = f"In an automotive context, an attacker could exploit this vulnerability "
        
        title_lower = vulnerability.title.lower()
        if "can" in title_lower:
            scenario += "by injecting malicious messages into the CAN bus, potentially gaining control over vehicle functions such as braking, steering, or acceleration. "
        elif "ota" in title_lower or "firmware" in title_lower:
            scenario += "by delivering a malicious firmware update through the OTA system, compromising the entire vehicle's security. "
        elif "v2x" in title_lower:
            scenario += "by spoofing V2X messages, misleading other vehicles and potentially causing traffic accidents. "
        elif "credential" in title_lower or "authentication" in title_lower:
            scenario += "by bypassing authentication mechanisms, gaining unauthorized access to vehicle systems. "
        else:
            scenario += "to compromise vehicle security and safety systems. "
        
        scenario += f"This could lead to {vulnerability.impact or 'serious security and safety consequences'}."
        
        return scenario
    
    def _generate_compliance_impact(self, vulnerability: Vulnerability) -> Dict[str, Any]:
        """Generate compliance impact explanation."""
        impact = {
            "affected_standards": [],
            "compliance_risk": "medium"
        }
        
        severity = vulnerability.severity.value
        if severity in ["critical", "high"]:
            impact["affected_standards"] = [
                "ISO/SAE 21434 (Threat Analysis and Risk Assessment)",
                "UNECE R155 (CSMS Requirements)",
                "AUTOSAR Security Guidelines"
            ]
            impact["compliance_risk"] = "high"
        elif severity == "medium":
            impact["affected_standards"] = [
                "ISO/SAE 21434 (Security Testing)",
                "AUTOSAR Security Guidelines"
            ]
            impact["compliance_risk"] = "medium"
        else:
            impact["affected_standards"] = [
                "ISO/SAE 21434 (Security Testing)"
            ]
            impact["compliance_risk"] = "low"
        
        impact["explanation"] = (
            f"This {severity} severity vulnerability affects compliance with {len(impact['affected_standards'])} "
            f"automotive cybersecurity standards. Immediate remediation is recommended to maintain compliance."
        )
        
        return impact
    
    def _generate_threat_explanation(self, threat: Threat) -> str:
        """Generate plain English threat explanation."""
        return threat.ai_explanation or f"This threat represents a {threat.threat_level.value} risk to the vehicle system. {threat.description}"
    
    def _generate_automotive_context(self, threat: Threat) -> str:
        """Generate automotive-specific context."""
        context = f"This threat affects the {threat.attack_vector or 'vehicle system'}. "
        
        if threat.affected_components:
            context += f"Affected components include: {', '.join(threat.affected_components)}. "
        
        context += f"The attacker profile is: {threat.attacker_profile or 'unknown'}. "
        context += f"If successful, this could result in: {threat.damage_scenario or 'unknown impact'}."
        
        return context
    
    def _generate_compliance_explanation(self, compliance_check: ComplianceCheck) -> str:
        """Generate plain English compliance explanation."""
        clause_mapping = compliance_check.clause_mapping or {}
        clause_id = clause_mapping.get("clause_id", "N/A")
        clause_title = clause_mapping.get("clause_title", "N/A")
        standard = clause_mapping.get("standard", "unknown")
        
        explanation = f"For {standard}, clause {clause_id} ({clause_title}), "
        explanation += f"the compliance status is {compliance_check.status.value}. "
        explanation += f"The compliance score is {compliance_check.compliance_score:.2%}. "
        
        if compliance_check.gaps:
            explanation += f"Identified gaps: {', '.join(compliance_check.gaps)}. "
        
        if compliance_check.findings:
            explanation += f"Key findings: {len(compliance_check.findings)} items identified. "
        
        return explanation.strip()
    
    def _summarize_evidence(self, evidence: List[Dict[str, Any]]) -> str:
        """Summarize evidence in plain English."""
        if not evidence:
            return "No evidence collected."
        
        vuln_count = len([e for e in evidence if e.get("type") == "vulnerability"])
        scan_count = len([e for e in evidence if e.get("type") == "scan_result"])
        
        summary = f"Evidence includes {vuln_count} vulnerability(ies) and {scan_count} scan finding(s). "
        
        if vuln_count > 0:
            critical_evidence = [e for e in evidence if e.get("type") == "vulnerability" and e.get("severity") == "critical"]
            if critical_evidence:
                summary += f"{len(critical_evidence)} critical vulnerability(ies) require immediate attention. "
        
        return summary.strip()
    
    def _generate_heatmap_summary(
        self,
        risk_score: float,
        total_vulns: int,
        critical_vulns: int,
        high_vulns: int,
        compliance_summary: Dict[str, Any]
    ) -> str:
        """Generate plain English summary for risk heatmap."""
        summary = f"The overall risk score is {risk_score:.2%}, indicating a {self._risk_score_to_level(risk_score)} risk level. "
        
        summary += f"There are {total_vulns} total vulnerability(ies), including {critical_vulns} critical and {high_vulns} high severity. "
        
        if critical_vulns > 0:
            summary += "Immediate remediation is required for critical vulnerabilities. "
        
        # Compliance summary
        non_compliant_count = sum(
            s.get("non_compliant", 0)
            for s in compliance_summary.values()
        )
        
        if non_compliant_count > 0:
            summary += f"{non_compliant_count} compliance requirement(s) are non-compliant and need attention. "
        
        return summary.strip()
    
    def _calculate_vulnerability_risk_score(self, vulnerability: Vulnerability) -> float:
        """Calculate risk score for a vulnerability."""
        base_scores = {
            VulnerabilitySeverity.CRITICAL: 1.0,
            VulnerabilitySeverity.HIGH: 0.7,
            VulnerabilitySeverity.MEDIUM: 0.4,
            VulnerabilitySeverity.LOW: 0.2,
            VulnerabilitySeverity.INFO: 0.1
        }
        
        score = base_scores.get(vulnerability.severity, 0.5)
        
        # Adjust based on CVSS if available
        if vulnerability.cvss_score:
            score = max(score, vulnerability.cvss_score / 10.0)
        
        return min(score, 1.0)
    
    def _risk_score_to_level(self, score: float) -> str:
        """Convert risk score to level."""
        if score >= 0.8:
            return "critical"
        elif score >= 0.6:
            return "high"
        elif score >= 0.4:
            return "medium"
        else:
            return "low"

