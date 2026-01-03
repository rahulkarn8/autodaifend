"""OTA (Over-The-Air) threat module."""
from typing import List, Dict, Any, Optional
from app.models.threat import Threat, ThreatLevel
from app.models.vulnerability import Vulnerability
from app.models.scan import ScanResult


class OTAThreatModule:
    """Comprehensive OTA threat analysis module."""
    
    # OTA Threat Scenarios
    OTA_THREAT_SCENARIOS = [
        {
            "id": "OTA-001",
            "title": "Malicious OTA Update Injection",
            "description": "Attacker injects malicious firmware update via compromised OTA channel to gain vehicle control",
            "attack_vector": "OTA Update Channel",
            "attacker_profile": "Remote attacker with OTA server/network access",
            "damage_scenario": "Complete vehicle compromise, backdoor installation, persistent access, safety system manipulation",
            "risk_factors": ["critical"],
            "cwe_mappings": ["CWE-494", "CWE-345", "CWE-502", "CWE-306"],
            "iso21434_clauses": ["6.4.8.1", "6.4.6.1", "6.4.3.1"],
            "unece_r155_clauses": ["CSMS.6.1", "CSMS.2.1", "CSMS.2.2"]
        },
        {
            "id": "OTA-002",
            "title": "OTA Update Rollback Attack",
            "description": "Attacker forces rollback to vulnerable firmware version to reintroduce known security flaws",
            "attack_vector": "OTA Update System",
            "attacker_profile": "Remote attacker with OTA access",
            "damage_scenario": "Reintroduction of critical vulnerabilities, security regression, system compromise",
            "risk_factors": ["critical", "high"],
            "cwe_mappings": ["CWE-494", "CWE-345"],
            "iso21434_clauses": ["6.4.8.1"],
            "unece_r155_clauses": ["CSMS.6.1"]
        },
        {
            "id": "OTA-003",
            "title": "OTA Update Authentication Bypass",
            "description": "Attacker bypasses OTA update authentication to install unauthorized firmware",
            "attack_vector": "OTA Authentication",
            "attacker_profile": "Remote attacker with OTA channel access",
            "damage_scenario": "Unauthorized firmware installation, vehicle compromise, backdoor deployment",
            "risk_factors": ["critical"],
            "cwe_mappings": ["CWE-306", "CWE-287", "CWE-345"],
            "iso21434_clauses": ["6.4.4.1", "6.4.8.1"],
            "unece_r155_clauses": ["CSMS.6.1", "CSMS.2.1"]
        },
        {
            "id": "OTA-004",
            "title": "OTA Update Integrity Violation",
            "description": "Attacker modifies OTA update package without detection, injecting malicious code",
            "attack_vector": "OTA Update Integrity",
            "attacker_profile": "Remote attacker with OTA channel access",
            "damage_scenario": "Modified firmware installation, malware injection, system compromise",
            "risk_factors": ["critical"],
            "cwe_mappings": ["CWE-345", "CWE-494", "CWE-502"],
            "iso21434_clauses": ["6.4.8.1", "6.4.6.1"],
            "unece_r155_clauses": ["CSMS.6.1", "CSMS.2.1"]
        },
        {
            "id": "OTA-005",
            "title": "OTA Server Compromise",
            "description": "Attacker compromises OTA update server to distribute malicious firmware to entire fleet",
            "attack_vector": "OTA Infrastructure",
            "attacker_profile": "Sophisticated attacker with OTA server access",
            "damage_scenario": "Massive fleet compromise, widespread backdoor deployment, supply chain attack",
            "risk_factors": ["critical"],
            "cwe_mappings": ["CWE-306", "CWE-798", "CWE-345"],
            "iso21434_clauses": ["6.4.8.1", "6.4.3.1", "6.4.4.1"],
            "unece_r155_clauses": ["CSMS.6.1", "CSMS.2.1", "CSMS.2.2"]
        },
        {
            "id": "OTA-006",
            "title": "OTA Update Channel Eavesdropping",
            "description": "Attacker intercepts OTA update traffic to extract firmware, keys, or sensitive information",
            "attack_vector": "OTA Communication Channel",
            "attacker_profile": "Remote attacker with network access",
            "damage_scenario": "Firmware reverse engineering, key extraction, intellectual property theft",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-319", "CWE-311", "CWE-200"],
            "iso21434_clauses": ["6.4.5.1"],
            "unece_r155_clauses": ["CSMS.6.1"]
        },
        {
            "id": "OTA-007",
            "title": "OTA Update Denial of Service",
            "description": "Attacker disrupts OTA update process to prevent security patches from being deployed",
            "attack_vector": "OTA Update Process",
            "attacker_profile": "Remote attacker with network access",
            "damage_scenario": "Prevention of security updates, persistent vulnerabilities, fleet exposure",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-400", "CWE-770"],
            "iso21434_clauses": ["6.4.8.1", "8.5.1"],
            "unece_r155_clauses": ["CSMS.6.1", "CSMS.5.1"]
        },
        {
            "id": "OTA-008",
            "title": "OTA Update Man-in-the-Middle Attack",
            "description": "Attacker intercepts and modifies OTA update traffic between server and vehicle",
            "attack_vector": "OTA Communication Channel",
            "attacker_profile": "Remote attacker with network access (MITM position)",
            "damage_scenario": "Malicious firmware injection, update modification, system compromise",
            "risk_factors": ["critical", "high"],
            "cwe_mappings": ["CWE-345", "CWE-319", "CWE-306"],
            "iso21434_clauses": ["6.4.5.1", "6.4.8.1"],
            "unece_r155_clauses": ["CSMS.6.1", "CSMS.2.1"]
        },
        {
            "id": "OTA-009",
            "title": "OTA Update Key Compromise",
            "description": "OTA update signing keys are compromised, allowing attacker to sign malicious updates",
            "attack_vector": "OTA Key Management",
            "attacker_profile": "Attacker with key access or key management system access",
            "damage_scenario": "Undetectable malicious updates, complete OTA system compromise, fleet-wide attack",
            "risk_factors": ["critical"],
            "cwe_mappings": ["CWE-798", "CWE-321", "CWE-326"],
            "iso21434_clauses": ["6.4.3.1", "6.4.8.1"],
            "unece_r155_clauses": ["CSMS.6.1", "CSMS.2.1", "CSMS.2.2"]
        },
        {
            "id": "OTA-010",
            "title": "OTA Update Version Downgrade",
            "description": "Attacker forces installation of older, vulnerable firmware version",
            "attack_vector": "OTA Version Management",
            "attacker_profile": "Remote attacker with OTA access",
            "damage_scenario": "Reintroduction of known vulnerabilities, security regression",
            "risk_factors": ["high"],
            "cwe_mappings": ["CWE-494", "CWE-345"],
            "iso21434_clauses": ["6.4.8.1"],
            "unece_r155_clauses": ["CSMS.6.1"]
        },
        {
            "id": "OTA-011",
            "title": "OTA Update Partial Installation",
            "description": "OTA update fails partially, leaving system in inconsistent state with security gaps",
            "attack_vector": "OTA Update Process",
            "attacker_profile": "Attacker exploiting update failure",
            "damage_scenario": "Inconsistent system state, security control gaps, system instability",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-400", "CWE-691"],
            "iso21434_clauses": ["6.4.8.1"],
            "unece_r155_clauses": ["CSMS.6.1"]
        },
        {
            "id": "OTA-012",
            "title": "OTA Update Race Condition",
            "description": "Attacker exploits race condition during OTA update to install malicious code",
            "attack_vector": "OTA Update Process",
            "attacker_profile": "Sophisticated attacker with timing control",
            "damage_scenario": "Malicious code injection, system compromise, persistent backdoor",
            "risk_factors": ["high", "medium"],
            "cwe_mappings": ["CWE-367", "CWE-691"],
            "iso21434_clauses": ["6.4.8.1"],
            "unece_r155_clauses": ["CSMS.6.1"]
        }
    ]
    
    # OTA Vulnerability Patterns
    OTA_VULNERABILITY_PATTERNS = {
        "OTA-AUTH-001": {
            "pattern": r"(ota|update|firmware).*authenticate|verify.*signature",
            "description": "Missing or weak OTA update authentication",
            "severity": "critical",
            "cwe_id": "CWE-306",
            "remediation": "Implement cryptographic signature verification (ECDSA/RSA) for all OTA updates"
        },
        "OTA-INTEGRITY-001": {
            "pattern": r"(ota|update|firmware).*integrity|checksum|hash",
            "description": "Missing or weak OTA update integrity verification",
            "severity": "critical",
            "cwe_id": "CWE-345",
            "remediation": "Implement SHA-256/512 hash verification and digital signatures for OTA updates"
        },
        "OTA-ENCRYPT-001": {
            "pattern": r"(ota|update|firmware).*encrypt|decrypt|tls|ssl",
            "description": "Missing or weak OTA update encryption",
            "severity": "high",
            "cwe_id": "CWE-319",
            "remediation": "Use TLS 1.3 for OTA update transmission, encrypt firmware packages"
        },
        "OTA-ROLLBACK-001": {
            "pattern": r"(rollback|downgrade|version).*ota|update",
            "description": "Missing OTA update rollback protection",
            "severity": "high",
            "cwe_id": "CWE-494",
            "remediation": "Implement version checking to prevent rollback to vulnerable firmware versions"
        },
        "OTA-KEY-001": {
            "pattern": r"(key|certificate|signing).*ota|update",
            "description": "Improper OTA update key management",
            "severity": "critical",
            "cwe_id": "CWE-798",
            "remediation": "Use HSM for key storage, implement key rotation, secure key distribution"
        }
    }
    
    def __init__(self):
        pass
    
    def identify_threats(
        self,
        vulnerabilities: Optional[List[Vulnerability]] = None,
        scan_results: Optional[List[ScanResult]] = None,
        configuration: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Identify OTA-related threats from vulnerabilities and scan results."""
        identified_threats = []
        
        # Check vulnerabilities for OTA patterns
        ota_vulns = []
        if vulnerabilities:
            for vuln in vulnerabilities:
                if self._is_ota_related(vuln):
                    ota_vulns.append(vuln)
        
        # Check scan results for OTA patterns
        ota_scan_results = []
        if scan_results:
            for result in scan_results:
                if self._is_ota_related_scan(result):
                    ota_scan_results.append(result)
        
        # Map to threat scenarios
        for scenario in self.OTA_THREAT_SCENARIOS:
            # Check if scenario is relevant based on vulnerabilities/scan results
            if self._scenario_is_relevant(scenario, ota_vulns, ota_scan_results):
                threat_data = {
                    "scenario": scenario,
                    "related_vulnerabilities": [
                        v for v in ota_vulns
                        if self._vulnerability_matches_scenario(v, scenario)
                    ],
                    "related_scan_results": [
                        r for r in ota_scan_results
                        if self._scan_result_matches_scenario(r, scenario)
                    ]
                }
                identified_threats.append(threat_data)
        
        return identified_threats
    
    def _is_ota_related(self, vulnerability: Vulnerability) -> bool:
        """Check if vulnerability is OTA-related."""
        title_lower = vulnerability.title.lower()
        desc_lower = vulnerability.description.lower()
        file_lower = (vulnerability.file_path or "").lower()
        
        ota_keywords = ["ota", "over-the-air", "firmware update", "software update", "ota update", "ota server", "ota client"]
        
        return any(keyword in title_lower or keyword in desc_lower or keyword in file_lower
                  for keyword in ota_keywords)
    
    def _is_ota_related_scan(self, scan_result: ScanResult) -> bool:
        """Check if scan result is OTA-related."""
        rule_id_lower = (scan_result.rule_id or "").lower()
        message_lower = (scan_result.message or "").lower()
        file_lower = (scan_result.file_path or "").lower()
        
        ota_keywords = ["ota", "update", "firmware", "software update"]
        
        return any(keyword in rule_id_lower or keyword in message_lower or keyword in file_lower
                  for keyword in ota_keywords)
    
    def _scenario_is_relevant(
        self,
        scenario: Dict[str, Any],
        vulnerabilities: List[Vulnerability],
        scan_results: List[ScanResult]
    ) -> bool:
        """Check if threat scenario is relevant based on findings."""
        # If no findings, return all scenarios (for proactive threat modeling)
        if not vulnerabilities and not scan_results:
            return True
        
        # Check CWE mappings
        scenario_cwes = scenario.get("cwe_mappings", [])
        if vulnerabilities:
            for vuln in vulnerabilities:
                if vuln.cwe_id in scenario_cwes:
                    return True
        
        # Check scan results
        if scan_results:
            for result in scan_results:
                if result.raw_data and result.raw_data.get("cwe_id") in scenario_cwes:
                    return True
        
        return False
    
    def _vulnerability_matches_scenario(
        self,
        vulnerability: Vulnerability,
        scenario: Dict[str, Any]
    ) -> bool:
        """Check if vulnerability matches threat scenario."""
        scenario_cwes = scenario.get("cwe_mappings", [])
        return vulnerability.cwe_id in scenario_cwes if vulnerability.cwe_id else False
    
    def _scan_result_matches_scenario(
        self,
        scan_result: ScanResult,
        scenario: Dict[str, Any]
    ) -> bool:
        """Check if scan result matches threat scenario."""
        scenario_cwes = scenario.get("cwe_mappings", [])
        if scan_result.raw_data:
            return scan_result.raw_data.get("cwe_id") in scenario_cwes
        return False
    
    def get_mitigation_strategies(self, threat_id: str) -> List[str]:
        """Get mitigation strategies for a specific OTA threat."""
        scenario = next((s for s in self.OTA_THREAT_SCENARIOS if s["id"] == threat_id), None)
        if not scenario:
            return []
        
        strategies = []
        threat_id_lower = threat_id.lower()
        
        if "injection" in threat_id_lower or "001" in threat_id or "008" in threat_id:
            strategies.extend([
                "Implement end-to-end cryptographic signatures (ECDSA-256/RSA-2048)",
                "Use secure boot chain for firmware verification",
                "Implement secure OTA communication (TLS 1.3)",
                "Use Hardware Security Module (HSM) for key storage",
                "Implement staged rollout with monitoring"
            ])
        
        if "rollback" in threat_id_lower or "downgrade" in threat_id_lower or "002" in threat_id or "010" in threat_id:
            strategies.extend([
                "Implement version checking to prevent downgrades",
                "Use secure version management system",
                "Maintain minimum secure version policy",
                "Implement rollback protection mechanisms",
                "Use versioned signing keys"
            ])
        
        if "authentication" in threat_id_lower or "003" in threat_id:
            strategies.extend([
                "Implement multi-factor authentication for OTA updates",
                "Use certificate-based authentication",
                "Implement secure key exchange protocols",
                "Validate update source authenticity",
                "Implement update authorization policies"
            ])
        
        if "integrity" in threat_id_lower or "004" in threat_id:
            strategies.extend([
                "Implement SHA-256/512 hash verification",
                "Use digital signatures for all update packages",
                "Implement secure hash chain verification",
                "Validate firmware integrity at multiple stages",
                "Use secure boot for integrity verification"
            ])
        
        if "server" in threat_id_lower or "005" in threat_id:
            strategies.extend([
                "Implement secure OTA server architecture",
                "Use network segmentation and firewalling",
                "Implement server-side authentication and authorization",
                "Regular security audits of OTA infrastructure",
                "Implement intrusion detection for OTA servers"
            ])
        
        if "key" in threat_id_lower or "009" in threat_id:
            strategies.extend([
                "Use HSM for OTA signing key storage",
                "Implement key rotation policies",
                "Use secure key distribution mechanisms",
                "Implement key escrow and recovery procedures",
                "Regular key security audits"
            ])
        
        if "dos" in threat_id_lower or "007" in threat_id:
            strategies.extend([
                "Implement rate limiting for OTA requests",
                "Use message queuing and prioritization",
                "Implement DoS protection at network level",
                "Use CDN for OTA update distribution",
                "Implement update scheduling and throttling"
            ])
        
        # Default strategies for all OTA threats
        if not strategies:
            strategies.extend([
                "Follow ISO 21434 and UNECE R156 (SUMS) requirements",
                "Implement secure OTA update lifecycle management",
                "Regular security testing and penetration testing",
                "Monitor OTA update process for anomalies",
                "Implement incident response procedures"
            ])
        
        return strategies
    
    def get_attack_tree(self, threat_id: str) -> Dict[str, Any]:
        """Generate attack tree for an OTA threat."""
        scenario = next((s for s in self.OTA_THREAT_SCENARIOS if s["id"] == threat_id), None)
        if not scenario:
            return {}
        
        if threat_id == "OTA-001":  # Malicious Update Injection
            return {
                "root": {
                    "id": "root",
                    "label": "Malicious OTA Update Injection",
                    "type": "OR",
                    "children": [
                        {
                            "id": "compromise_server",
                            "label": "Compromise OTA Server",
                            "type": "OR",
                            "children": [
                                {"id": "exploit_server_vuln", "label": "Exploit server vulnerability", "type": "LEAF"},
                                {"id": "steal_server_creds", "label": "Steal server credentials", "type": "LEAF"},
                                {"id": "insider_access", "label": "Gain insider access", "type": "LEAF"}
                            ]
                        },
                        {
                            "id": "compromise_channel",
                            "label": "Compromise OTA Channel",
                            "type": "OR",
                            "children": [
                                {"id": "mitm_attack", "label": "Man-in-the-middle attack", "type": "LEAF"},
                                {"id": "compromise_network", "label": "Compromise network infrastructure", "type": "LEAF"}
                            ]
                        },
                        {
                            "id": "bypass_vehicle_security",
                            "label": "Bypass Vehicle Security",
                            "type": "OR",
                            "children": [
                                {"id": "bypass_auth", "label": "Bypass update authentication", "type": "LEAF"},
                                {"id": "bypass_integrity", "label": "Bypass integrity check", "type": "LEAF"},
                                {"id": "exploit_client_vuln", "label": "Exploit OTA client vulnerability", "type": "LEAF"}
                            ]
                        },
                        {
                            "id": "inject_malicious_update",
                            "label": "Inject Malicious Update",
                            "type": "LEAF"
                        }
                    ]
                }
            }
        
        elif threat_id == "OTA-002":  # Rollback Attack
            return {
                "root": {
                    "id": "root",
                    "label": "OTA Update Rollback Attack",
                    "type": "OR",
                    "children": [
                        {
                            "id": "bypass_version_check",
                            "label": "Bypass Version Check",
                            "type": "OR",
                            "children": [
                                {"id": "exploit_version_bug", "label": "Exploit version check bug", "type": "LEAF"},
                                {"id": "modify_version_info", "label": "Modify version information", "type": "LEAF"}
                            ]
                        },
                        {
                            "id": "force_rollback",
                            "label": "Force Rollback",
                            "type": "LEAF"
                        }
                    ]
                }
            }
        
        # Default attack tree
        return {
            "root": {
                "id": "root",
                "label": scenario["title"],
                "type": "OR",
                "children": [
                    {"id": "step1", "label": "Gain OTA access", "type": "LEAF"},
                    {"id": "step2", "label": "Execute attack", "type": "LEAF"}
                ]
            }
        }

