"""Self-healing rules for quantum crypto remediation."""
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from app.models.quantum_crypto import (
    CryptoFinding, CryptoRemediation, PQCPolicy, CryptoContext
)


class CryptoRemediationEngine:
    """Engine for generating safe remediation suggestions and PR-ready patches."""
    
    def __init__(self, db: Session):
        self.db = db
    
    def generate_remediation(
        self,
        finding: CryptoFinding,
        remediation_type: Optional[str] = None
    ) -> CryptoRemediation:
        """Generate remediation for a crypto finding."""
        context = finding.context or CryptoContext.TLS_SESSIONS
        required_policy = finding.required_pqc_policy or PQCPolicy.HYBRID
        
        # Determine remediation type
        if not remediation_type:
            if finding.usage == "key_exchange":
                remediation_type = "migrate_tls"
            elif finding.usage == "signing":
                remediation_type = "migrate_signing"
            else:
                remediation_type = "update_config"
        
        remediation = CryptoRemediation(
            finding_id=finding.id,
            remediation_type=remediation_type,
            description=self._generate_description(finding, required_policy, context),
            suggested_algorithm=self._get_suggested_algorithm(finding, required_policy),
            suggested_hybrid_approach=self._get_hybrid_approach(finding, required_policy),
            original_code=self._extract_original_code(finding),
            suggested_code=self._generate_suggested_code(finding, required_policy, context),
            code_diff=self._generate_diff(finding, required_policy, context),
            config_changes=self._generate_config_changes(finding, required_policy, context),
            unit_tests=self._generate_unit_tests(finding, required_policy),
            rollback_strategy=self._generate_rollback_strategy(finding),
            status="suggested",
        )
        
        return remediation
    
    def _generate_description(
        self,
        finding: CryptoFinding,
        policy: PQCPolicy,
        context: CryptoContext
    ) -> str:
        """Generate remediation description."""
        if policy == PQCPolicy.HYBRID:
            if finding.usage == "key_exchange":
                return (
                    f"Migrate {finding.algorithm} key exchange to hybrid approach "
                    f"(ECDHE + ML-KEM) for {context.value}. This provides forward secrecy "
                    f"while maintaining compatibility with existing systems."
                )
            elif finding.usage == "signing":
                return (
                    f"Migrate {finding.algorithm} signing to hybrid approach "
                    f"(ECDSA + ML-DSA) for {context.value}. This ensures long-term "
                    f"signature verification while maintaining current compatibility."
                )
        elif policy == PQCPolicy.PQC:
            if finding.usage == "key_exchange":
                return (
                    f"Migrate {finding.algorithm} key exchange to PQC (ML-KEM) "
                    f"for {context.value}. This provides quantum-resistant key exchange."
                )
            elif finding.usage == "signing":
                return (
                    f"Migrate {finding.algorithm} signing to PQC (ML-DSA) "
                    f"for {context.value}. This provides quantum-resistant signatures."
                )
        
        return f"Update cryptographic configuration for {context.value} to meet {policy.value} policy."
    
    def _get_suggested_algorithm(
        self,
        finding: CryptoFinding,
        policy: PQCPolicy
    ) -> str:
        """Get suggested PQC algorithm."""
        if policy == PQCPolicy.HYBRID:
            if finding.usage == "key_exchange":
                return "ML-KEM (hybrid with ECDHE)"
            elif finding.usage == "signing":
                return "ML-DSA (hybrid with ECDSA)"
        elif policy == PQCPolicy.PQC:
            if finding.usage == "key_exchange":
                return "ML-KEM"
            elif finding.usage == "signing":
                return "ML-DSA"
        
        return finding.algorithm
    
    def _get_hybrid_approach(
        self,
        finding: CryptoFinding,
        policy: PQCPolicy
    ) -> str:
        """Get hybrid approach description."""
        if policy == PQCPolicy.HYBRID:
            if finding.usage == "key_exchange":
                return "ECDHE + ML-KEM: Use both classical ECDHE and post-quantum ML-KEM for key exchange"
            elif finding.usage == "signing":
                return "ECDSA + ML-DSA: Use both classical ECDSA and post-quantum ML-DSA for signatures"
        
        return "N/A (PQC-only mode)"
    
    def _extract_original_code(self, finding: CryptoFinding) -> str:
        """Extract original code from finding evidence."""
        return finding.evidence or ""
    
    def _generate_suggested_code(
        self,
        finding: CryptoFinding,
        policy: PQCPolicy,
        context: CryptoContext
    ) -> str:
        """Generate suggested code replacement."""
        if finding.library == "OpenSSL" and finding.usage == "key_exchange":
            if policy == PQCPolicy.HYBRID:
                return """// Hybrid TLS key exchange: ECDHE + ML-KEM
SSL_CTX_set_ciphersuites(ctx, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384");
// Add ML-KEM key exchange
SSL_CTX_set1_groups_list(ctx, "X25519:kyber768");"""
        
        elif finding.library == "cryptography" and finding.usage == "signing":
            if policy == PQCPolicy.HYBRID:
                return """# Hybrid signing: ECDSA + ML-DSA
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ecdsa import ECDSA
from cryptography.hazmat.primitives import hashes
# Add ML-DSA signature alongside ECDSA
# Use both signatures for verification"""
        
        return f"// TODO: Implement {policy.value} approach for {finding.algorithm}"
    
    def _generate_diff(
        self,
        finding: CryptoFinding,
        policy: PQCPolicy,
        context: CryptoContext
    ) -> str:
        """Generate code diff."""
        original = self._extract_original_code(finding)
        suggested = self._generate_suggested_code(finding, policy, context)
        
        return f"""--- {finding.file_path}:{finding.line_number}
+++ {finding.file_path}:{finding.line_number}
@@ -1,1 +1,1 @@
-{original[:100]}
+{suggested[:100]}"""
    
    def _generate_config_changes(
        self,
        finding: CryptoFinding,
        policy: PQCPolicy,
        context: CryptoContext
    ) -> Dict[str, Any]:
        """Generate configuration changes."""
        changes = {
            "file": finding.file_path if finding.file_path.endswith(('.conf', '.ini', '.yaml')) else None,
            "changes": [],
        }
        
        if context in [CryptoContext.TLS_SESSIONS, CryptoContext.VEHICLE_CLOUD_TLS]:
            if policy == PQCPolicy.HYBRID:
                changes["changes"].append({
                    "key": "tls.cipher_suites",
                    "old_value": "ECDHE-RSA-AES256-GCM-SHA384",
                    "new_value": "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:ML-KEM-768",
                })
        
        return changes
    
    def _generate_unit_tests(
        self,
        finding: CryptoFinding,
        policy: PQCPolicy
    ) -> str:
        """Generate unit tests for remediation."""
        return f"""def test_hybrid_{finding.algorithm.lower()}_key_exchange():
    \"\"\"Test hybrid {finding.algorithm} + PQC key exchange.\"\"\"
    # Test classical algorithm
    classical_result = perform_classical_key_exchange()
    assert classical_result is not None
    
    # Test PQC algorithm
    pqc_result = perform_pqc_key_exchange()
    assert pqc_result is not None
    
    # Test hybrid approach (both must succeed)
    hybrid_result = perform_hybrid_key_exchange()
    assert hybrid_result['classical'] == classical_result
    assert hybrid_result['pqc'] == pqc_result

def test_rollback_capability():
    \"\"\"Test that system can rollback to classical-only if PQC fails.\"\"\"
    # Simulate PQC failure
    with mock_pqc_failure():
        result = perform_key_exchange()
        # Should fallback to classical
        assert result['algorithm'] == '{finding.algorithm}'
"""
    
    def _generate_rollback_strategy(self, finding: CryptoFinding) -> str:
        """Generate rollback strategy."""
        return f"""Rollback Strategy for {finding.algorithm} migration:

1. Keep classical {finding.algorithm} implementation active
2. Add feature flag to enable/disable PQC
3. Monitor PQC implementation for failures
4. If PQC fails, automatically fallback to classical-only mode
5. Log all fallback events for analysis
6. Maintain backward compatibility with existing systems
7. Gradual rollout: Enable PQC for 10% of traffic, monitor, then scale up
"""

