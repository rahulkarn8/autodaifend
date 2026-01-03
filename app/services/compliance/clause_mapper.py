"""Comprehensive clause mapping for ISO/SAE 21434 and UNECE R155."""
from typing import Dict, List, Any, Optional
from app.models.compliance import ComplianceStandard
from app.models.vulnerability import Vulnerability
from app.models.scan import ScanResult


class ClauseMapper:
    """Maps vulnerabilities and scan results to specific compliance clauses with evidence."""
    
    # ISO/SAE 21434 Comprehensive Clause Mapping
    ISO_21434_CLAUSES = {
        # Section 6: Cybersecurity Management
        "6.4.2.1": {
            "title": "Memory safety requirements",
            "category": "Security Requirements",
            "description": "Software shall implement memory safety mechanisms to prevent buffer overflows and memory corruption",
            "cwe_mappings": ["CWE-120", "CWE-121", "CWE-122", "CWE-124", "CWE-125", "CWE-126", "CWE-127"],
            "rule_ids": ["AUTOSAR-ADAPT-001", "AUTOSAR_001"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["vulnerability", "scan_result", "code_review", "test_result"]
        },
        "6.4.2.2": {
            "title": "Input validation requirements",
            "category": "Security Requirements",
            "description": "All inputs from external sources shall be validated before processing",
            "cwe_mappings": ["CWE-20", "CWE-79", "CWE-89", "CWE-94", "CWE-502"],
            "rule_ids": ["AUTOSAR-ADAPT-002", "AUTOSAR_002", "ROS2-001", "ROS2-004"],
            "severity_levels": ["critical", "high", "medium"],
            "evidence_types": ["vulnerability", "scan_result", "code_review", "test_result"]
        },
        "6.4.3.1": {
            "title": "Cryptographic key management",
            "category": "Cryptography",
            "description": "Cryptographic keys shall be managed securely and never hardcoded",
            "cwe_mappings": ["CWE-798", "CWE-321", "CWE-326"],
            "rule_ids": ["AUTOSAR-ADAPT-003", "AUTOSAR_003"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["vulnerability", "scan_result", "code_review", "security_audit"]
        },
        "6.4.3.2": {
            "title": "Cryptographic algorithm selection",
            "category": "Cryptography",
            "description": "Only approved cryptographic algorithms shall be used",
            "cwe_mappings": ["CWE-327", "CWE-328", "CWE-916"],
            "rule_ids": ["AUTOSAR-ADAPT-008"],
            "severity_levels": ["high", "medium"],
            "evidence_types": ["vulnerability", "scan_result", "code_review", "crypto_analysis"]
        },
        "6.4.4.1": {
            "title": "Authentication and authorization",
            "category": "Access Control",
            "description": "All critical functions shall require authentication and authorization",
            "cwe_mappings": ["CWE-306", "CWE-284", "CWE-287", "CWE-639"],
            "rule_ids": ["AUTOSAR-ADAPT-004", "ROS2-002"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["vulnerability", "scan_result", "code_review", "penetration_test"]
        },
        "6.4.4.2": {
            "title": "Resource isolation",
            "category": "Access Control",
            "description": "System resources shall be isolated to prevent unauthorized access",
            "cwe_mappings": ["CWE-284", "CWE-400"],
            "rule_ids": ["ROS2-005"],
            "severity_levels": ["high", "medium"],
            "evidence_types": ["vulnerability", "scan_result", "architecture_review"]
        },
        "6.4.5.1": {
            "title": "Data protection in transit",
            "category": "Data Protection",
            "description": "Sensitive data shall be encrypted during transmission",
            "cwe_mappings": ["CWE-319", "CWE-311", "CWE-312"],
            "rule_ids": ["AUTOSAR-ADAPT-005", "AUTOSAR_004", "ROS2-003"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["vulnerability", "scan_result", "network_analysis", "traffic_analysis"]
        },
        "6.4.6.1": {
            "title": "Secure boot and integrity verification",
            "category": "System Integrity",
            "description": "System shall verify integrity during boot and runtime",
            "cwe_mappings": ["CWE-494", "CWE-502", "CWE-345"],
            "rule_ids": ["AUTOSAR-ADAPT-006"],
            "severity_levels": ["critical"],
            "evidence_types": ["vulnerability", "scan_result", "firmware_analysis", "boot_analysis"]
        },
        "6.4.7.1": {
            "title": "Security event logging",
            "category": "Security Operations",
            "description": "Security events shall be logged for audit and incident response",
            "cwe_mappings": ["CWE-778", "CWE-532"],
            "rule_ids": ["AUTOSAR-ADAPT-007"],
            "severity_levels": ["medium", "low"],
            "evidence_types": ["vulnerability", "scan_result", "log_analysis", "audit_review"]
        },
        "6.4.8.1": {
            "title": "Secure software update process",
            "category": "Software Updates",
            "description": "Software updates shall be authenticated, verified, and support rollback",
            "cwe_mappings": ["CWE-494", "CWE-345", "CWE-502"],
            "rule_ids": ["AUTOSAR-ADAPT-009", "AUTOSAR_005"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["vulnerability", "scan_result", "ota_analysis", "update_process_review"]
        },
        "6.4.9.1": {
            "title": "Error handling and information disclosure",
            "category": "Error Handling",
            "description": "Error messages shall not expose sensitive information",
            "cwe_mappings": ["CWE-209", "CWE-200", "CWE-532"],
            "rule_ids": ["AUTOSAR-ADAPT-010"],
            "severity_levels": ["medium", "low"],
            "evidence_types": ["vulnerability", "scan_result", "code_review", "error_analysis"]
        },
        "7.2.1": {
            "title": "Security testing requirements",
            "category": "Security Testing",
            "description": "Security testing shall be performed to identify vulnerabilities",
            "cwe_mappings": [],  # All CWEs
            "rule_ids": [],  # All rules
            "severity_levels": ["critical", "high", "medium", "low"],
            "evidence_types": ["scan_result", "test_result", "penetration_test", "vulnerability"]
        },
        "7.2.2": {
            "title": "Vulnerability management",
            "category": "Security Testing",
            "description": "Identified vulnerabilities shall be tracked and remediated",
            "cwe_mappings": [],  # All CWEs
            "rule_ids": [],  # All rules
            "severity_levels": ["critical", "high", "medium", "low"],
            "evidence_types": ["vulnerability", "remediation", "verification_scan"]
        },
        "8.5.1": {
            "title": "Security incident response",
            "category": "Security Operations",
            "description": "Security incidents shall be detected, analyzed, and responded to",
            "cwe_mappings": ["CWE-778"],
            "rule_ids": [],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["audit_log", "incident_report", "response_plan"]
        }
    }
    
    # UNECE R155 Comprehensive Clause Mapping
    UNECE_R155_CLAUSES = {
        "CSMS.1.1": {
            "title": "Cyber Security Management System (CSMS) establishment",
            "category": "CSMS",
            "description": "Manufacturer shall establish and maintain a CSMS",
            "cwe_mappings": [],  # Organizational requirement
            "rule_ids": [],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["policy_document", "process_documentation", "audit_report"]
        },
        "CSMS.2.1": {
            "title": "Risk assessment and management",
            "category": "CSMS",
            "description": "Manufacturer shall perform risk assessment for vehicle types",
            "cwe_mappings": ["CWE-120", "CWE-20", "CWE-306", "CWE-319"],
            "rule_ids": ["AUTOSAR-ADAPT-001", "AUTOSAR-ADAPT-002", "AUTOSAR-ADAPT-004", "AUTOSAR-ADAPT-005"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["vulnerability", "scan_result", "risk_assessment", "tara_report"]
        },
        "CSMS.2.2": {
            "title": "Security by design",
            "category": "CSMS",
            "description": "Vehicles shall be designed with security in mind",
            "cwe_mappings": ["CWE-120", "CWE-20", "CWE-798", "CWE-327"],
            "rule_ids": ["AUTOSAR-ADAPT-001", "AUTOSAR-ADAPT-002", "AUTOSAR-ADAPT-003", "AUTOSAR-ADAPT-008"],
            "severity_levels": ["critical", "high", "medium"],
            "evidence_types": ["vulnerability", "scan_result", "design_review", "architecture_document"]
        },
        "CSMS.3.1": {
            "title": "Security testing and validation",
            "category": "CSMS",
            "description": "Security testing shall be performed throughout development",
            "cwe_mappings": [],  # All CWEs
            "rule_ids": [],  # All rules
            "severity_levels": ["critical", "high", "medium", "low"],
            "evidence_types": ["scan_result", "test_result", "penetration_test", "vulnerability"]
        },
        "CSMS.4.1": {
            "title": "Security monitoring and detection",
            "category": "CSMS",
            "description": "Manufacturer shall monitor vehicles for security threats",
            "cwe_mappings": ["CWE-778"],
            "rule_ids": ["AUTOSAR-ADAPT-007"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["audit_log", "monitoring_report", "incident_log"]
        },
        "CSMS.5.1": {
            "title": "Incident response and recovery",
            "category": "CSMS",
            "description": "Manufacturer shall have incident response procedures",
            "cwe_mappings": [],
            "rule_ids": [],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["incident_report", "response_plan", "recovery_procedure"]
        },
        "CSMS.6.1": {
            "title": "Software update management",
            "category": "CSMS",
            "description": "Software updates shall be managed securely",
            "cwe_mappings": ["CWE-494", "CWE-345"],
            "rule_ids": ["AUTOSAR-ADAPT-009"],
            "severity_levels": ["critical", "high"],
            "evidence_types": ["vulnerability", "scan_result", "ota_analysis", "update_procedure"]
        },
        "CSMS.7.1": {
            "title": "Type approval documentation",
            "category": "Type Approval",
            "description": "Manufacturer shall provide documentation for type approval",
            "cwe_mappings": [],
            "rule_ids": [],
            "severity_levels": ["critical"],
            "evidence_types": ["compliance_report", "test_report", "documentation"]
        }
    }
    
    def __init__(self):
        self.mappings = {
            ComplianceStandard.ISO_SAE_21434: self.ISO_21434_CLAUSES,
            ComplianceStandard.UNECE_R155: self.UNECE_R155_CLAUSES,
        }
    
    def map_vulnerability_to_clauses(
        self,
        vulnerability: Vulnerability,
        standard: ComplianceStandard
    ) -> List[Dict[str, Any]]:
        """Map a vulnerability to compliance clauses with evidence."""
        if standard not in self.mappings:
            return []
        
        clauses = []
        clause_mapping = self.mappings[standard]
        
        # Get CWE ID from vulnerability
        cwe_id = vulnerability.cwe_id
        severity = vulnerability.severity.value
        
        # Get ISO 21434 clause from scan metadata if available
        iso_clause = None
        if vulnerability.raw_data:
            iso_clause = vulnerability.raw_data.get("iso21434_clause")
        
        for clause_id, clause_info in clause_mapping.items():
            match_reasons = []
            evidence_items = []
            
            # Match by CWE
            if cwe_id and cwe_id in clause_info["cwe_mappings"]:
                match_reasons.append(f"CWE match: {cwe_id}")
                evidence_items.append({
                    "type": "cwe_mapping",
                    "cwe_id": cwe_id,
                    "clause_id": clause_id
                })
            
            # Match by ISO 21434 clause reference (from scan)
            if iso_clause and iso_clause == clause_id:
                match_reasons.append(f"Direct clause reference: {iso_clause}")
                evidence_items.append({
                    "type": "clause_reference",
                    "clause_id": clause_id,
                    "source": "scan_metadata"
                })
            
            # Match by severity
            if severity in clause_info["severity_levels"]:
                match_reasons.append(f"Severity match: {severity}")
                evidence_items.append({
                    "type": "severity_match",
                    "severity": severity,
                    "clause_id": clause_id
                })
            
            # Match by rule ID from scan metadata
            if vulnerability.raw_data:
                rule_id = vulnerability.raw_data.get("rule_id")
                if rule_id and rule_id in clause_info["rule_ids"]:
                    match_reasons.append(f"Rule ID match: {rule_id}")
                    evidence_items.append({
                        "type": "rule_match",
                        "rule_id": rule_id,
                        "clause_id": clause_id
                    })
            
            # If we have matches, add to results
            if match_reasons:
                clauses.append({
                    "standard": standard.value,
                    "clause_id": clause_id,
                    "clause_title": clause_info["title"],
                    "category": clause_info["category"],
                    "description": clause_info["description"],
                    "match_reasons": match_reasons,
                    "evidence": {
                        "vulnerability_id": str(vulnerability.id),
                        "vulnerability_title": vulnerability.title,
                        "severity": severity,
                        "cwe_id": cwe_id,
                        "cve_id": vulnerability.cve_id,
                        "file_path": vulnerability.file_path,
                        "line_number": vulnerability.line_number,
                        "status": vulnerability.status.value,
                        "cvss_score": vulnerability.cvss_score,
                        "evidence_items": evidence_items,
                        "timestamp": vulnerability.created_at.isoformat() if hasattr(vulnerability.created_at, 'isoformat') else str(vulnerability.created_at)
                    },
                    "compliance_impact": self._calculate_compliance_impact(vulnerability, clause_info)
                })
        
        return clauses
    
    def map_scan_result_to_clauses(
        self,
        scan_result: ScanResult,
        standard: ComplianceStandard
    ) -> List[Dict[str, Any]]:
        """Map a scan result to compliance clauses with evidence."""
        if standard not in self.mappings:
            return []
        
        clauses = []
        clause_mapping = self.mappings[standard]
        
        # Get metadata from scan result
        rule_id = scan_result.rule_id
        severity = scan_result.severity
        cwe_id = scan_result.raw_data.get("cwe_id") if scan_result.raw_data else None
        iso_clause = scan_result.raw_data.get("iso21434_clause") if scan_result.raw_data else None
        
        for clause_id, clause_info in clause_mapping.items():
            match_reasons = []
            evidence_items = []
            
            # Match by rule ID
            if rule_id and rule_id in clause_info["rule_ids"]:
                match_reasons.append(f"Rule ID match: {rule_id}")
                evidence_items.append({
                    "type": "rule_match",
                    "rule_id": rule_id,
                    "clause_id": clause_id
                })
            
            # Match by CWE
            if cwe_id and cwe_id in clause_info["cwe_mappings"]:
                match_reasons.append(f"CWE match: {cwe_id}")
                evidence_items.append({
                    "type": "cwe_mapping",
                    "cwe_id": cwe_id,
                    "clause_id": clause_id
                })
            
            # Match by ISO 21434 clause reference
            if iso_clause and iso_clause == clause_id:
                match_reasons.append(f"Direct clause reference: {iso_clause}")
                evidence_items.append({
                    "type": "clause_reference",
                    "clause_id": clause_id,
                    "source": "scan_metadata"
                })
            
            # Match by severity
            if severity in clause_info["severity_levels"]:
                match_reasons.append(f"Severity match: {severity}")
                evidence_items.append({
                    "type": "severity_match",
                    "severity": severity,
                    "clause_id": clause_id
                })
            
            # If we have matches, add to results
            if match_reasons:
                clauses.append({
                    "standard": standard.value,
                    "clause_id": clause_id,
                    "clause_title": clause_info["title"],
                    "category": clause_info["category"],
                    "description": clause_info["description"],
                    "match_reasons": match_reasons,
                    "evidence": {
                        "scan_result_id": str(scan_result.id),
                        "scan_id": str(scan_result.scan_id),
                        "rule_id": rule_id,
                        "rule_name": scan_result.rule_name,
                        "severity": severity,
                        "cwe_id": cwe_id,
                        "file_path": scan_result.file_path,
                        "line_number": scan_result.line_number,
                        "message": scan_result.message,
                        "evidence_items": evidence_items,
                        "scan_metadata": scan_result.scan_metadata
                    },
                    "compliance_impact": self._calculate_scan_compliance_impact(scan_result, clause_info)
                })
        
        return clauses
    
    def _calculate_compliance_impact(
        self,
        vulnerability: Vulnerability,
        clause_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Calculate compliance impact of a vulnerability."""
        severity_weight = {
            "critical": 1.0,
            "high": 0.75,
            "medium": 0.5,
            "low": 0.25,
            "info": 0.1
        }
        
        base_impact = severity_weight.get(vulnerability.severity.value, 0.5)
        
        # Adjust based on status
        status_penalty = {
            "open": 1.0,
            "confirmed": 1.0,
            "mitigated": 0.3,
            "remediated": 0.0,
            "false_positive": 0.0
        }
        
        status_multiplier = status_penalty.get(vulnerability.status.value, 1.0)
        final_impact = base_impact * status_multiplier
        
        return {
            "severity": vulnerability.severity.value,
            "status": vulnerability.status.value,
            "base_impact": base_impact,
            "status_multiplier": status_multiplier,
            "final_impact": final_impact,
            "is_mandatory": clause_info.get("is_mandatory", True),
            "compliance_risk": "high" if final_impact > 0.7 else "medium" if final_impact > 0.3 else "low"
        }
    
    def _calculate_scan_compliance_impact(
        self,
        scan_result: ScanResult,
        clause_info: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Calculate compliance impact of a scan result."""
        severity_weight = {
            "critical": 1.0,
            "high": 0.75,
            "medium": 0.5,
            "low": 0.25,
            "info": 0.1
        }
        
        base_impact = severity_weight.get(scan_result.severity, 0.5)
        
        return {
            "severity": scan_result.severity,
            "base_impact": base_impact,
            "final_impact": base_impact,
            "is_mandatory": clause_info.get("is_mandatory", True),
            "compliance_risk": "high" if base_impact > 0.7 else "medium" if base_impact > 0.3 else "low"
        }
    
    def get_all_clauses(self, standard: ComplianceStandard) -> List[Dict[str, Any]]:
        """Get all clauses for a standard."""
        if standard not in self.mappings:
            return []
        
        clause_mapping = self.mappings[standard]
        return [
            {
                "clause_id": clause_id,
                **clause_info
            }
            for clause_id, clause_info in clause_mapping.items()
        ]

