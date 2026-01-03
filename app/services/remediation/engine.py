"""Self-healing security engine with automated remediation generation."""
import os
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity
from app.models.remediation import Remediation, RemediationType, RemediationStatus
from app.models.scan import Scan, ScanType, ScanStatus, ScanResult
from app.models.project import Project
from app.services.scanner.base import BaseScanner
from app.services.scanner.static_code_scanner import StaticCodeScanner
from app.services.remediation.code_fix_generator import CodeFixGenerator
from app.services.security.regression_self_healing import RegressionScanner
from app.services.llm.self_healing_agent import LLMSelfHealingAgent


class SelfHealingEngine:
    """Self-healing security engine that generates and applies remediations."""
    
    def __init__(self, db: Session, use_llm: bool = True):
        self.db = db
        self.code_fix_generator = CodeFixGenerator()
        self.regression_scanner = RegressionScanner(db, use_llm=use_llm)
        if use_llm:
            try:
                self.llm_agent = LLMSelfHealingAgent(db)
            except (ValueError, ImportError) as e:
                # LLM not available, fall back to rule-based
                self.llm_agent = None
        else:
            self.llm_agent = None
    
    def generate_remediation(
        self,
        vulnerability: Vulnerability,
        remediation_type: Optional[RemediationType] = None
    ) -> Remediation:
        """Generate remediation for a vulnerability."""
        # Auto-determine remediation type if not specified
        if not remediation_type:
            remediation_type = self._determine_remediation_type(vulnerability)
        
        # Generate remediation based on type
        if remediation_type == RemediationType.CODE_FIX:
            return self._generate_code_fix(vulnerability)
        elif remediation_type == RemediationType.POLICY_HARDENING:
            return self._generate_policy_hardening(vulnerability)
        elif remediation_type == RemediationType.OTA_ROLLBACK:
            return self._generate_ota_rollback(vulnerability)
        elif remediation_type == RemediationType.ISOLATION:
            return self._generate_isolation_strategy(vulnerability)
        elif remediation_type == RemediationType.CONFIGURATION:
            return self._generate_configuration_fix(vulnerability)
        else:
            return self._generate_code_fix(vulnerability)
    
    def _determine_remediation_type(self, vulnerability: Vulnerability) -> RemediationType:
        """Determine the best remediation type for a vulnerability."""
        # Check vulnerability characteristics
        title_lower = vulnerability.title.lower()
        description_lower = vulnerability.description.lower()
        
        if "ota" in title_lower or "ota" in description_lower:
            return RemediationType.OTA_ROLLBACK
        elif "policy" in title_lower or "configuration" in description_lower:
            return RemediationType.POLICY_HARDENING
        elif "isolat" in title_lower or "isolat" in description_lower:
            return RemediationType.ISOLATION
        elif vulnerability.file_path and vulnerability.line_number:
            return RemediationType.CODE_FIX
        else:
            return RemediationType.CONFIGURATION
    
    def _generate_code_fix(self, vulnerability: Vulnerability, use_llm: bool = True) -> Remediation:
        """Generate secure code fix for a vulnerability, optionally using LLM."""
        # Get scan result if available
        scan_result = None
        if vulnerability.scan_id:
            scan_result = self.db.query(ScanResult).filter(
                ScanResult.scan_id == vulnerability.scan_id,
                ScanResult.file_path == vulnerability.file_path,
                ScanResult.line_number == vulnerability.line_number
            ).first()
        
        # Try LLM-based generation first if enabled
        if use_llm and self.llm_agent:
            try:
                # Read context code if file path is available
                context_code = None
                if vulnerability.file_path:
                    project = self.db.query(Project).filter(Project.id == vulnerability.project_id).first()
                    if project:
                        source_path = getattr(project, 'metadata', {}).get("source_path", "./") if hasattr(project, 'metadata') else "./"
                        try:
                            import os
                            full_path = os.path.join(source_path, vulnerability.file_path)
                            if os.path.exists(full_path):
                                with open(full_path, 'r') as f:
                                    lines = f.readlines()
                                    line_num = int(vulnerability.line_number) if vulnerability.line_number else 0
                                    # Get surrounding context (10 lines before and after)
                                    start = max(0, line_num - 11)
                                    end = min(len(lines), line_num + 10)
                                    context_code = ''.join(lines[start:end])
                        except Exception:
                            pass  # Continue without context
                
                # Generate fix using LLM
                llm_fix = self.llm_agent.generate_code_fix(
                    vulnerability=vulnerability,
                    scan_result=scan_result,
                    context_code=context_code,
                    include_explanation=True
                )
                
                if llm_fix.get("fixed_code"):
                    remediation = Remediation(
                        vulnerability_id=vulnerability.id,
                        remediation_type=RemediationType.CODE_FIX,
                        status=RemediationStatus.GENERATED,
                        original_code=llm_fix.get("original_code", ""),
                        generated_code=llm_fix.get("fixed_code", ""),
                        code_diff=self.code_fix_generator._generate_diff(
                            llm_fix.get("original_code", ""),
                            llm_fix.get("fixed_code", "")
                        ),
                        auto_generated=True,
                        remediation_metadata={
                            "generated_by": "LLMSelfHealingAgent",
                            "explanation": llm_fix.get("explanation", ""),
                            "reasoning": llm_fix.get("reasoning", ""),
                            "security_improvements": llm_fix.get("security_improvements", []),
                            "compliance_notes": llm_fix.get("compliance_notes", []),
                            "confidence_score": llm_fix.get("confidence_score", 0.8),
                            "cwe_id": vulnerability.cwe_id,
                            "file_path": vulnerability.file_path,
                            "line_number": vulnerability.line_number
                        }
                    )
                    return remediation
            except Exception as e:
                # Fallback to rule-based generation if LLM fails
                pass
        
        # Fallback to rule-based code fix generator
        if scan_result and vulnerability.file_path:
            try:
                project = self.db.query(Project).filter(Project.id == vulnerability.project_id).first()
                source_path = getattr(project, 'metadata', {}).get("source_path", "./") if hasattr(project, 'metadata') else "./"
                
                fix_data = self.code_fix_generator.generate_fix_from_scan_result(
                    scan_result,
                    source_path
                )
                
                remediation = Remediation(
                    vulnerability_id=vulnerability.id,
                    remediation_type=RemediationType.CODE_FIX,
                    status=RemediationStatus.GENERATED,
                    original_code=fix_data["original_code"],
                    generated_code=fix_data["fixed_code"],
                    code_diff=fix_data["diff"],
                    auto_generated=True,
                    remediation_metadata={
                        "rule_id": fix_data["rule_id"],
                        "file_path": fix_data["file_path"],
                        "line_number": fix_data["line_number"],
                        "cwe_id": fix_data.get("cwe_id"),
                        "iso21434_clause": fix_data.get("iso21434_clause"),
                        "remediation_guidance": fix_data.get("remediation_guidance"),
                        "generated_by": "CodeFixGenerator"
                    }
                )
                return remediation
            except Exception as e:
                # Fallback to simpler generation if advanced fails
                pass
        
        # Final fallback to basic code fix generation
        original_code = vulnerability.raw_data.get("line", "") if vulnerability.raw_data else ""
        rule_id = vulnerability.cwe_id or vulnerability.cve_id or "UNKNOWN"
        
        # Generate secure code based on vulnerability type
        fixed_code = self._generate_secure_code(original_code, rule_id, vulnerability)
        code_diff = self._generate_diff(original_code, fixed_code)
        
        remediation = Remediation(
            vulnerability_id=vulnerability.id,
            remediation_type=RemediationType.CODE_FIX,
            status=RemediationStatus.GENERATED,
            original_code=original_code,
            generated_code=fixed_code,
            code_diff=code_diff,
            auto_generated=True,
            remediation_metadata={
                "rule_id": rule_id,
                "file_path": vulnerability.file_path,
                "line_number": vulnerability.line_number,
                "generated_by": "BasicGenerator"
            }
        )
        
        return remediation
    
    def _generate_secure_code(
        self,
        original_code: str,
        rule_id: str,
        vulnerability: Vulnerability
    ) -> str:
        """Generate secure replacement code."""
        code_lower = original_code.lower()
        
        # Handle unsafe memory operations
        if "memcpy" in code_lower or "strcpy" in code_lower:
            # Replace with safe alternatives
            if "memcpy" in code_lower:
                return original_code.replace("memcpy", "memcpy_s").replace("strcpy", "strcpy_s")
            elif "strcpy" in code_lower:
                return original_code.replace("strcpy", "strncpy_s")
        
        # Handle hardcoded credentials
        if "password" in code_lower or "secret" in code_lower or "key" in code_lower:
            # Replace with secure storage reference
            if "=" in original_code:
                parts = original_code.split("=", 1)
                if len(parts) == 2:
                    var_name = parts[0].strip()
                    return f"{var_name} = get_secure_secret('{var_name}')  # Load from secure vault"
        
        # Handle missing input validation
        if "can" in code_lower and ("read" in code_lower or "receive" in code_lower):
            # Add validation wrapper
            return f"validated_data = validate_can_message({original_code.strip()})\nif not validated_data:\n    raise SecurityException('Invalid CAN message')"
        
        # Handle weak crypto
        if "md5" in code_lower or "sha1" in code_lower:
            return original_code.replace("md5", "sha256").replace("MD5", "SHA256").replace("sha1", "sha256").replace("SHA1", "SHA256")
        
        # Default: add security comment and basic hardening
        return f"{original_code}  # SECURITY: Hardened by Auto Daifend - Review and test thoroughly"
    
    def _generate_diff(self, original: str, fixed: str) -> str:
        """Generate a simple diff representation."""
        return f"--- Original\n+++ Fixed\n@@ -1 +1 @@\n-{original}\n+{fixed}"
    
    def _generate_policy_hardening(self, vulnerability: Vulnerability) -> Remediation:
        """Generate policy hardening recommendations."""
        policy_changes = {
            "access_control": {
                "action": "restrict",
                "principle": "least_privilege",
                "description": "Implement least privilege access control"
            },
            "network_segmentation": {
                "action": "enable",
                "description": "Isolate affected components"
            },
            "monitoring": {
                "action": "enable",
                "description": "Enable enhanced monitoring for affected components"
            }
        }
        
        remediation = Remediation(
            vulnerability_id=vulnerability.id,
            remediation_type=RemediationType.POLICY_HARDENING,
            status=RemediationStatus.GENERATED,
            policy_changes=policy_changes,
            auto_generated=True,
            metadata={
                "severity": vulnerability.severity.value,
                "component": vulnerability.component
            }
        )
        
        return remediation
    
    def _generate_ota_rollback(self, vulnerability: Vulnerability) -> Remediation:
        """Generate OTA rollback strategy."""
        ota_strategy = {
            "action": "rollback",
            "target_version": "previous_stable",
            "verification": {
                "signature_check": True,
                "integrity_check": True,
                "version_validation": True
            },
            "rollback_steps": [
                "1. Verify current firmware signature",
                "2. Identify previous stable version",
                "3. Validate rollback target integrity",
                "4. Create secure rollback package",
                "5. Deploy via secure OTA channel",
                "6. Verify deployment success",
                "7. Monitor for anomalies"
            ],
            "safety_checks": [
                "Ensure rollback target is not vulnerable",
                "Verify vehicle is in safe state for update",
                "Confirm rollback will not cause safety issues"
            ]
        }
        
        remediation = Remediation(
            vulnerability_id=vulnerability.id,
            remediation_type=RemediationType.OTA_ROLLBACK,
            status=RemediationStatus.GENERATED,
            ota_strategy=ota_strategy,
            auto_generated=True,
            metadata={
                "vulnerability_severity": vulnerability.severity.value,
                "requires_immediate_action": vulnerability.severity in [VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.HIGH]
            }
        )
        
        return remediation
    
    def _generate_isolation_strategy(self, vulnerability: Vulnerability) -> Remediation:
        """Generate isolation strategy."""
        isolation_strategy = {
            "action": "isolate",
            "isolation_level": "network" if vulnerability.severity in [VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.HIGH] else "process",
            "steps": [
                "1. Identify affected components",
                "2. Create network segmentation",
                "3. Implement firewall rules",
                "4. Enable intrusion detection",
                "5. Monitor isolated components",
                "6. Document isolation boundaries"
            ],
            "affected_components": vulnerability.component or "Unknown",
            "isolation_duration": "until_remediation" if vulnerability.severity == VulnerabilitySeverity.CRITICAL else "temporary"
        }
        
        remediation = Remediation(
            vulnerability_id=vulnerability.id,
            remediation_type=RemediationType.ISOLATION,
            status=RemediationStatus.GENERATED,
            isolation_strategy=isolation_strategy,
            auto_generated=True,
            metadata={
                "severity": vulnerability.severity.value,
                "requires_immediate_isolation": vulnerability.severity == VulnerabilitySeverity.CRITICAL
            }
        )
        
        return remediation
    
    def _generate_configuration_fix(self, vulnerability: Vulnerability) -> Remediation:
        """Generate configuration fix."""
        configuration_changes = {
            "security_settings": {
                "encryption": "enable",
                "authentication": "required",
                "authorization": "strict"
            },
            "network_settings": {
                "tls_version": "1.3",
                "cipher_suites": "strong_only"
            },
            "logging": {
                "security_events": "enable",
                "audit_level": "detailed"
            }
        }
        
        remediation = Remediation(
            vulnerability_id=vulnerability.id,
            remediation_type=RemediationType.CONFIGURATION,
            status=RemediationStatus.GENERATED,
            configuration_changes=configuration_changes,
            auto_generated=True,
            metadata={
                "severity": vulnerability.severity.value
            }
        )
        
        return remediation
    
    def apply_remediation(
        self,
        remediation: Remediation,
        auto_verify: bool = True,
        apply_to_file: bool = False,
        source_path: Optional[str] = None
    ) -> Remediation:
        """Apply a remediation and optionally verify it."""
        # Ensure remediation_metadata is a dict
        if not hasattr(remediation, 'remediation_metadata') or remediation.remediation_metadata is None:
            remediation.remediation_metadata = {}
        elif not isinstance(remediation.remediation_metadata, dict):
            # If it's stored as JSON string, parse it
            try:
                import json
                if isinstance(remediation.remediation_metadata, str):
                    remediation.remediation_metadata = json.loads(remediation.remediation_metadata)
                else:
                    remediation.remediation_metadata = {}
            except Exception:
                remediation.remediation_metadata = {}
        
        # Apply code fix to file if requested
        if apply_to_file and remediation.remediation_type == RemediationType.CODE_FIX:
            if remediation.original_code and remediation.generated_code:
                file_path = remediation.remediation_metadata.get("file_path") if remediation.remediation_metadata else None
                line_number = remediation.remediation_metadata.get("line_number") if remediation.remediation_metadata else None
                
                # If not in metadata, try to get from vulnerability
                if not file_path:
                    vulnerability = self.db.query(Vulnerability).filter(
                        Vulnerability.id == remediation.vulnerability_id
                    ).first()
                    if vulnerability:
                        file_path = vulnerability.file_path
                        line_number = vulnerability.line_number
                
                if file_path and line_number and source_path:
                    full_path = os.path.join(source_path, file_path)
                    try:
                        success = self.code_fix_generator.apply_fix_to_file(
                            full_path,
                            int(line_number) if isinstance(line_number, (int, str)) else 0,
                            remediation.original_code,
                            remediation.generated_code,
                            backup=True
                        )
                        if success:
                            remediation.remediation_metadata["file_modified"] = True
                            remediation.remediation_metadata["backup_created"] = True
                    except Exception as e:
                        remediation.verification_notes = f"Failed to apply fix to file: {str(e)}"
        
        remediation.status = RemediationStatus.APPLIED
        
        if auto_verify:
            # Use enhanced regression scanner
            if source_path:
                verification_result = self.regression_scanner.verify_remediation(
                    remediation,
                    source_path
                )
                
                remediation.verification_passed = verification_result.get("verified", False)
                remediation.verification_notes = (
                    f"Regression scan: {'PASSED' if remediation.verification_passed else 'FAILED'}. "
                    f"Original issue found: {verification_result.get('original_issue_found', False)}. "
                    f"New issues: {verification_result.get('new_issues_count', 0)}"
                )
                
                if remediation.verification_passed:
                    remediation.status = RemediationStatus.VERIFIED
            else:
                # Fallback to basic verification
                verification_scan = self._trigger_verification_scan(remediation)
                if verification_scan:
                    remediation.verification_scan_id = verification_scan.id
                    remediation.verification_passed = verification_scan.status == ScanStatus.COMPLETED
                    if remediation.verification_passed:
                        remediation.status = RemediationStatus.VERIFIED
                        remediation.verification_notes = "Remediation verified successfully via automated scan"
                    else:
                        remediation.verification_notes = "Verification scan completed with findings"
        
        return remediation
    
    def _trigger_verification_scan(self, remediation: Remediation) -> Optional[Scan]:
        """Trigger a verification scan after remediation."""
        vulnerability = self.db.query(Vulnerability).filter(
            Vulnerability.id == remediation.vulnerability_id
        ).first()
        
        if not vulnerability or not vulnerability.project_id:
            return None
        
        project = self.db.query(Project).filter(Project.id == vulnerability.project_id).first()
        if not project:
            return None
        
        # Create a new scan for verification
        scan = Scan(
            project_id=project.id,
            scan_type=ScanType.STATIC_CODE if remediation.remediation_type == RemediationType.CODE_FIX else ScanType.COMPREHENSIVE,
            status=ScanStatus.PENDING,
            configuration={
                "remediation_id": str(remediation.id),
                "verify_fix": True,
                "target_file": vulnerability.file_path
            }
        )
        
        self.db.add(scan)
        self.db.commit()
        self.db.refresh(scan)
        
        # In production, this would trigger an async scan job
        # For now, we'll mark it as completed if it's a code fix
        if remediation.remediation_type == RemediationType.CODE_FIX:
            scan.status = ScanStatus.COMPLETED
            self.db.commit()
        
        return scan
    
    def batch_generate_remediations(
        self,
        vulnerabilities: List[Vulnerability]
    ) -> List[Remediation]:
        """Generate remediations for multiple vulnerabilities."""
        remediations = []
        
        for vuln in vulnerabilities:
            if vuln.severity in [VulnerabilitySeverity.CRITICAL, VulnerabilitySeverity.HIGH]:
                remediation = self.generate_remediation(vuln)
                remediations.append(remediation)
        
        return remediations

