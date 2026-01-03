"""Compliance requirement mapper."""
from typing import Dict, List, Any
from app.models.compliance import ComplianceStandard, ComplianceRequirement
from app.models.vulnerability import Vulnerability
from app.models.scan import ScanResult


class ComplianceMapper:
    """Maps vulnerabilities and scan results to compliance requirements."""
    
    # ISO/SAE 21434 mapping
    ISO_21434_MAPPING = {
        "6.4.2": {
            "title": "Threat analysis and risk assessment",
            "category": "Threat Analysis",
            "vulnerability_severities": ["critical", "high"],
            "scan_rule_ids": ["AUTOSAR_001", "AUTOSAR_003", "AUTOSAR_005"]
        },
        "6.4.3": {
            "title": "Security concept",
            "category": "Security Design",
            "vulnerability_severities": ["critical", "high", "medium"],
            "scan_rule_ids": ["AUTOSAR_002", "AUTOSAR_004"]
        },
        "7.2": {
            "title": "Security testing",
            "category": "Security Testing",
            "vulnerability_severities": ["critical", "high", "medium", "low"],
            "scan_rule_ids": []  # All scan results
        },
        "8.5": {
            "title": "Security event management",
            "category": "Security Operations",
            "vulnerability_severities": ["critical", "high"],
            "scan_rule_ids": []
        }
    }
    
    # UNECE R155 mapping
    UNECE_R155_MAPPING = {
        "CSMS_001": {
            "title": "Cyber Security Management System",
            "category": "CSMS",
            "vulnerability_severities": ["critical", "high"],
            "scan_rule_ids": []
        },
        "CSMS_002": {
            "title": "Vehicle type approval",
            "category": "Type Approval",
            "vulnerability_severities": ["critical"],
            "scan_rule_ids": ["AUTOSAR_005", "FW_001"]
        },
        "CSMS_003": {
            "title": "Security by design",
            "category": "Security Design",
            "vulnerability_severities": ["critical", "high", "medium"],
            "scan_rule_ids": ["AUTOSAR_001", "AUTOSAR_002", "AUTOSAR_004"]
        }
    }
    
    # UNECE R156 mapping
    UNECE_R156_MAPPING = {
        "SUMS_001": {
            "title": "Software Update Management System",
            "category": "SUMS",
            "vulnerability_severities": ["critical"],
            "scan_rule_ids": ["AUTOSAR_005", "FW_001", "FW_006"]
        },
        "SUMS_002": {
            "title": "OTA update security",
            "category": "OTA Security",
            "vulnerability_severities": ["critical", "high"],
            "scan_rule_ids": ["AUTOSAR_005"]
        }
    }
    
    # AUTOSAR Security mapping
    AUTOSAR_SECURITY_MAPPING = {
        "SEC_001": {
            "title": "Secure communication",
            "category": "Communication Security",
            "vulnerability_severities": ["critical", "high"],
            "scan_rule_ids": ["AUTOSAR_004", "ROS2_003"]
        },
        "SEC_002": {
            "title": "Secure boot",
            "category": "Boot Security",
            "vulnerability_severities": ["critical"],
            "scan_rule_ids": ["FW_001"]
        },
        "SEC_003": {
            "title": "Secure storage",
            "category": "Storage Security",
            "vulnerability_severities": ["critical", "high"],
            "scan_rule_ids": ["AUTOSAR_003", "FW_002", "FW_003", "FW_004", "FW_005"]
        }
    }
    
    # NIST CSF mapping
    NIST_CSF_MAPPING = {
        "PR.AC": {
            "title": "Identity Management and Access Control",
            "category": "Access Control",
            "vulnerability_severities": ["critical", "high"],
            "scan_rule_ids": ["ROS2_002"]
        },
        "PR.DS": {
            "title": "Data Security",
            "category": "Data Protection",
            "vulnerability_severities": ["critical", "high", "medium"],
            "scan_rule_ids": ["AUTOSAR_003", "AUTOSAR_004"]
        },
        "DE.CM": {
            "title": "Security Continuous Monitoring",
            "category": "Monitoring",
            "vulnerability_severities": ["critical", "high", "medium", "low"],
            "scan_rule_ids": []
        }
    }
    
    def __init__(self):
        self.mappings = {
            ComplianceStandard.ISO_SAE_21434: self.ISO_21434_MAPPING,
            ComplianceStandard.UNECE_R155: self.UNECE_R155_MAPPING,
            ComplianceStandard.UNECE_R156: self.UNECE_R156_MAPPING,
            ComplianceStandard.AUTOSAR_SECURITY: self.AUTOSAR_SECURITY_MAPPING,
            ComplianceStandard.NIST_CSF: self.NIST_CSF_MAPPING,
        }
    
    def map_vulnerability_to_requirements(
        self,
        vulnerability: Vulnerability,
        standard: ComplianceStandard
    ) -> List[Dict[str, Any]]:
        """Map a vulnerability to compliance requirements."""
        if standard not in self.mappings:
            return []
        
        requirements = []
        mapping = self.mappings[standard]
        
        for clause_id, clause_info in mapping.items():
            # Check if vulnerability severity matches
            if vulnerability.severity.value in clause_info["vulnerability_severities"]:
                requirements.append({
                    "standard": standard.value,
                    "clause_id": clause_id,
                    "clause_title": clause_info["title"],
                    "category": clause_info["category"],
                    "match_reason": f"Vulnerability severity: {vulnerability.severity.value}",
                    "evidence": {
                        "vulnerability_id": str(vulnerability.id),
                        "title": vulnerability.title,
                        "severity": vulnerability.severity.value
                    }
                })
        
        return requirements
    
    def map_scan_result_to_requirements(
        self,
        scan_result: ScanResult,
        standard: ComplianceStandard
    ) -> List[Dict[str, Any]]:
        """Map a scan result to compliance requirements."""
        if standard not in self.mappings:
            return []
        
        requirements = []
        mapping = self.mappings[standard]
        
        for clause_id, clause_info in mapping.items():
            # Check if scan rule matches
            if clause_info["scan_rule_ids"] and scan_result.rule_id in clause_info["scan_rule_ids"]:
                requirements.append({
                    "standard": standard.value,
                    "clause_id": clause_id,
                    "clause_title": clause_info["title"],
                    "category": clause_info["category"],
                    "match_reason": f"Scan rule match: {scan_result.rule_id}",
                    "evidence": {
                        "scan_result_id": str(scan_result.id),
                        "rule_id": scan_result.rule_id,
                        "severity": scan_result.severity
                    }
                })
            # If no specific rules, match by severity
            elif not clause_info["scan_rule_ids"] and scan_result.severity in clause_info["vulnerability_severities"]:
                requirements.append({
                    "standard": standard.value,
                    "clause_id": clause_id,
                    "clause_title": clause_info["title"],
                    "category": clause_info["category"],
                    "match_reason": f"Severity match: {scan_result.severity}",
                    "evidence": {
                        "scan_result_id": str(scan_result.id),
                        "rule_id": scan_result.rule_id,
                        "severity": scan_result.severity
                    }
                })
        
        return requirements

