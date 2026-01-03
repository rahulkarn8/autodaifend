"""Post-Quantum Cryptography Policy Engine."""
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from app.models.quantum_crypto import (
    PQCPolicy, CryptoContext, CryptoFinding, PQCPolicyMapping,
    QuantumThreatScenario, CryptoAgilityLevel
)
from app.models.compliance import ComplianceCheck, ComplianceStandard


class PQCPolicyEngine:
    """Engine for managing PQC policies and mapping findings to compliance evidence."""
    
    # Default policy mappings by context
    DEFAULT_POLICIES = {
        CryptoContext.OTA_SIGNING: PQCPolicy.HYBRID,  # Hybrid for OTA (ECDSA + ML-DSA)
        CryptoContext.VEHICLE_IDENTITY: PQCPolicy.HYBRID,  # Hybrid for identity keys
        CryptoContext.V2X_CERTIFICATES: PQCPolicy.HYBRID,  # Hybrid for V2X certs
        CryptoContext.TLS_SESSIONS: PQCPolicy.HYBRID,  # Hybrid for TLS (ECDHE + ML-KEM)
        CryptoContext.VEHICLE_CLOUD_TLS: PQCPolicy.HYBRID,  # Hybrid for vehicle-cloud
        CryptoContext.V2X_MESSAGING: PQCPolicy.HYBRID,  # Hybrid for V2X messaging
        CryptoContext.PROVISIONING: PQCPolicy.HYBRID,  # Hybrid for provisioning
        CryptoContext.FIRMWARE_ENCRYPTION: PQCPolicy.CLASSIC,  # AES-256 is quantum-resistant
    }
    
    # ISO/SAE 21434 clause mappings for quantum crypto
    ISO_21434_MAPPINGS = {
        "crypto_requirements": "ISO/SAE 21434:2021 Clause 8.4.2",  # Cryptographic requirements
        "key_management": "ISO/SAE 21434:2021 Clause 8.4.3",  # Key management
        "threat_analysis": "ISO/SAE 21434:2021 Clause 6.4",  # Threat analysis
        "risk_assessment": "ISO/SAE 21434:2021 Clause 6.5",  # Risk assessment
        "security_controls": "ISO/SAE 21434:2021 Clause 8.4",  # Security controls
    }
    
    def __init__(self, db: Session):
        self.db = db
    
    def get_policy_for_context(self, context: CryptoContext, project_id: Optional[str] = None) -> PQCPolicy:
        """Get PQC policy for a given context, checking project-specific mappings first."""
        if project_id:
            # Check for project-specific policy mapping
            mapping = self.db.query(PQCPolicyMapping).filter(
                PQCPolicyMapping.project_id == project_id,
                PQCPolicyMapping.context == context,
                PQCPolicyMapping.is_active == True
            ).first()
            
            if mapping:
                return mapping.policy
        
        # Return default policy
        return self.DEFAULT_POLICIES.get(context, PQCPolicy.CLASSIC)
    
    def assess_finding(self, finding: CryptoFinding) -> Dict[str, Any]:
        """Assess a crypto finding and determine required PQC policy."""
        assessment = {
            "finding_id": str(finding.id),
            "current_policy": finding.current_policy.value if finding.current_policy else PQCPolicy.CLASSIC.value,
            "required_policy": None,
            "is_compliant": False,
            "risk_level": "low",
            "quantum_threat_scenario": None,
            "recommendations": [],
            "iso_21434_reference": None,
        }
        
        # Determine context if not set
        context = finding.context or self._infer_context(finding)
        
        # Get required policy for context
        required_policy = self.get_policy_for_context(context, str(finding.project_id))
        assessment["required_policy"] = required_policy.value
        
        # Check compliance
        current_policy = finding.current_policy or PQCPolicy.CLASSIC
        assessment["is_compliant"] = self._is_policy_compliant(current_policy, required_policy)
        
        # Assess quantum threat
        if finding.is_quantum_weak:
            if finding.usage == "key_exchange" and context in [CryptoContext.TLS_SESSIONS, CryptoContext.VEHICLE_CLOUD_TLS]:
                assessment["quantum_threat_scenario"] = QuantumThreatScenario.STORE_NOW_DECRYPT_LATER.value
                assessment["risk_level"] = "critical"
            elif finding.usage == "signing" and context in [CryptoContext.OTA_SIGNING, CryptoContext.V2X_CERTIFICATES]:
                assessment["quantum_threat_scenario"] = QuantumThreatScenario.FUTURE_DECRYPTION.value
                assessment["risk_level"] = "high"
            else:
                assessment["quantum_threat_scenario"] = QuantumThreatScenario.CRYPTO_AGILITY_REQUIRED.value
                assessment["risk_level"] = "medium"
        
        # Generate recommendations
        if not assessment["is_compliant"]:
            assessment["recommendations"] = self._generate_recommendations(
                finding, current_policy, required_policy, context
            )
        
        # Map to ISO 21434
        assessment["iso_21434_reference"] = self._map_to_iso_21434(finding, context)
        
        return assessment
    
    def _infer_context(self, finding: CryptoFinding) -> CryptoContext:
        """Infer crypto context from finding details."""
        file_path = finding.file_path.lower()
        usage = finding.usage.lower()
        
        if "ota" in file_path or "update" in file_path:
            return CryptoContext.OTA_SIGNING
        elif "v2x" in file_path or "v2v" in file_path:
            if usage == "signing":
                return CryptoContext.V2X_CERTIFICATES
            else:
                return CryptoContext.V2X_MESSAGING
        elif "tls" in file_path or "ssl" in file_path:
            if "cloud" in file_path:
                return CryptoContext.VEHICLE_CLOUD_TLS
            else:
                return CryptoContext.TLS_SESSIONS
        elif "identity" in file_path or "cert" in file_path:
            return CryptoContext.VEHICLE_IDENTITY
        elif "provision" in file_path:
            return CryptoContext.PROVISIONING
        elif usage == "encryption":
            return CryptoContext.FIRMWARE_ENCRYPTION
        else:
            return CryptoContext.TLS_SESSIONS  # Default
    
    def _is_policy_compliant(self, current: PQCPolicy, required: PQCPolicy) -> bool:
        """Check if current policy meets required policy."""
        # Policy hierarchy: CLASSIC < HYBRID < PQC
        policy_levels = {
            PQCPolicy.CLASSIC: 1,
            PQCPolicy.HYBRID: 2,
            PQCPolicy.PQC: 3,
        }
        
        return policy_levels.get(current, 0) >= policy_levels.get(required, 0)
    
    def _generate_recommendations(
        self,
        finding: CryptoFinding,
        current: PQCPolicy,
        required: PQCPolicy,
        context: CryptoContext
    ) -> List[str]:
        """Generate remediation recommendations."""
        recommendations = []
        
        if required == PQCPolicy.HYBRID:
            if finding.usage == "key_exchange":
                recommendations.append(
                    f"Migrate {finding.algorithm} key exchange to hybrid approach: "
                    f"Use {finding.algorithm} + ML-KEM for forward secrecy"
                )
            elif finding.usage == "signing":
                recommendations.append(
                    f"Migrate {finding.algorithm} signing to hybrid approach: "
                    f"Use {finding.algorithm} + ML-DSA for long-term signature verification"
                )
        elif required == PQCPolicy.PQC:
            if finding.usage == "key_exchange":
                recommendations.append(
                    f"Migrate {finding.algorithm} key exchange to PQC: Use ML-KEM for key exchange"
                )
            elif finding.usage == "signing":
                recommendations.append(
                    f"Migrate {finding.algorithm} signing to PQC: Use ML-DSA for signatures"
                )
        
        recommendations.append(
            f"Update configuration to enforce {required.value.upper()} policy for {context.value}"
        )
        recommendations.append(
            "Add unit tests to validate hybrid/PQC implementation"
        )
        recommendations.append(
            "Document migration plan and rollback strategy"
        )
        
        return recommendations
    
    def _map_to_iso_21434(self, finding: CryptoFinding, context: CryptoContext) -> str:
        """Map finding to ISO/SAE 21434 clause reference."""
        if finding.is_quantum_weak:
            if finding.usage == "key_exchange":
                return self.ISO_21434_MAPPINGS["crypto_requirements"]
            elif finding.usage == "signing":
                return self.ISO_21434_MAPPINGS["key_management"]
            else:
                return self.ISO_21434_MAPPINGS["security_controls"]
        else:
            return self.ISO_21434_MAPPINGS["security_controls"]
    
    def create_compliance_evidence(
        self,
        project_id: str,
        findings: List[CryptoFinding]
    ) -> Dict[str, Any]:
        """Create compliance evidence artifacts for audit."""
        evidence = {
            "project_id": project_id,
            "generated_at": datetime.now().isoformat(),
            "crypto_inventory": {
                "total_findings": len(findings),
                "quantum_weak": sum(1 for f in findings if f.is_quantum_weak),
                "by_context": {},
                "by_policy": {},
            },
            "migration_plan": {
                "status": "pending",
                "findings_requiring_migration": [],
            },
            "residual_risk": {
                "level": "low",
                "description": "",
            },
            "iso_21434_references": [],
        }
        
        # Group by context
        by_context = {}
        for finding in findings:
            context = finding.context or self._infer_context(finding)
            context_key = context.value if hasattr(context, 'value') else str(context)
            
            if context_key not in by_context:
                by_context[context_key] = {
                    "total": 0,
                    "quantum_weak": 0,
                    "policy": self.get_policy_for_context(context, project_id).value,
                }
            
            by_context[context_key]["total"] += 1
            if finding.is_quantum_weak:
                by_context[context_key]["quantum_weak"] += 1
        
        evidence["crypto_inventory"]["by_context"] = by_context
        
        # Group by policy
        by_policy = {}
        for finding in findings:
            policy = finding.current_policy or PQCPolicy.CLASSIC
            policy_key = policy.value if hasattr(policy, 'value') else str(policy)
            
            if policy_key not in by_policy:
                by_policy[policy_key] = 0
            by_policy[policy_key] += 1
        
        evidence["crypto_inventory"]["by_policy"] = by_policy
        
        # Findings requiring migration
        for finding in findings:
            if finding.is_quantum_weak:
                context = finding.context or self._infer_context(finding)
                required_policy = self.get_policy_for_context(context, project_id)
                current_policy = finding.current_policy or PQCPolicy.CLASSIC
                
                if not self._is_policy_compliant(current_policy, required_policy):
                    evidence["migration_plan"]["findings_requiring_migration"].append({
                        "finding_id": str(finding.id),
                        "file": finding.file_path,
                        "algorithm": finding.algorithm,
                        "current_policy": current_policy.value,
                        "required_policy": required_policy.value,
                        "context": context.value if hasattr(context, 'value') else str(context),
                    })
        
        # Calculate residual risk
        quantum_weak_count = sum(1 for f in findings if f.is_quantum_weak)
        if quantum_weak_count > 10:
            evidence["residual_risk"]["level"] = "high"
            evidence["residual_risk"]["description"] = f"{quantum_weak_count} quantum-weak findings require immediate migration"
        elif quantum_weak_count > 5:
            evidence["residual_risk"]["level"] = "medium"
            evidence["residual_risk"]["description"] = f"{quantum_weak_count} quantum-weak findings should be migrated"
        else:
            evidence["residual_risk"]["level"] = "low"
            evidence["residual_risk"]["description"] = f"{quantum_weak_count} quantum-weak findings identified"
        
        # ISO 21434 references
        evidence["iso_21434_references"] = list(set([
            self._map_to_iso_21434(f, f.context or self._infer_context(f))
            for f in findings if f.is_quantum_weak
        ]))
        
        return evidence

