# Quantum-Ready Crypto Suite - Example Outputs

This document provides example outputs for the Quantum-Ready Crypto Suite feature.

## Example 1: ECU Control Module

### Crypto-BOM JSON

```json
{
  "bomFormat": "CryptoBOM",
  "specVersion": "1.0",
  "version": 1,
  "metadata": {
    "timestamp": "2025-12-30T20:00:00Z",
    "project": {
      "name": "ECU Control Module"
    },
    "tools": {
      "name": "Crypto Inventory Scanner",
      "version": "1.0.0"
    }
  },
  "components": [
    {
      "type": "crypto",
      "bomRef": "CRYPTO-003-ota_update.c-45",
      "name": "ECDH",
      "version": "256",
      "properties": [
        {"name": "library", "value": "OpenSSL"},
        {"name": "file", "value": "ota_update.c"},
        {"name": "line", "value": "45"},
        {"name": "usage", "value": "key_exchange"},
        {"name": "quantumWeak", "value": "true"},
        {"name": "keySize", "value": "256"},
        {"name": "curve", "value": "P-256"}
      ],
      "evidence": "ECDH_compute_key(shared_secret, &secret_len, peer_pubkey, ecdh_key, NULL);"
    }
  ],
  "cryptoInventory": {
    "totalFindings": 12,
    "quantumWeakCount": 8,
    "libraries": {
      "OpenSSL": {"count": 8, "quantumWeak": 6},
      "mbedTLS": {"count": 4, "quantumWeak": 2}
    },
    "algorithms": {
      "ECDH": {"count": 5, "quantumWeak": 5},
      "ECDSA": {"count": 3, "quantumWeak": 3},
      "AES": {"count": 4, "quantumWeak": 0}
    },
    "usageContexts": {
      "key_exchange": {"count": 5, "quantumWeak": 5},
      "signing": {"count": 3, "quantumWeak": 3},
      "encryption": {"count": 4, "quantumWeak": 0}
    }
  }
}
```

### Compliance Evidence

```json
{
  "project_id": "abc-123-def",
  "generated_at": "2025-12-30T20:00:00Z",
  "crypto_inventory": {
    "total_findings": 12,
    "quantum_weak": 8,
    "by_context": {
      "ota_signing": {
        "total": 3,
        "quantum_weak": 3,
        "policy": "hybrid"
      },
      "tls_sessions": {
        "total": 5,
        "quantum_weak": 5,
        "policy": "hybrid"
      }
    },
    "by_policy": {
      "classic": 8,
      "hybrid": 0,
      "pqc": 0
    }
  },
  "migration_plan": {
    "status": "pending",
    "findings_requiring_migration": [
      {
        "finding_id": "finding-1",
        "file": "ota_update.c",
        "algorithm": "ECDSA",
        "current_policy": "classic",
        "required_policy": "hybrid",
        "context": "ota_signing"
      }
    ]
  },
  "residual_risk": {
    "level": "high",
    "description": "8 quantum-weak findings require immediate migration"
  },
  "iso_21434_references": [
    "ISO/SAE 21434:2021 Clause 8.4.2",
    "ISO/SAE 21434:2021 Clause 8.4.3"
  ]
}
```

## Example 2: OTA Client

### Remediation Output

```json
{
  "remediation_id": "remediation-1",
  "description": "Migrate ECDSA signing to hybrid approach (ECDSA + ML-DSA) for ota_signing. This ensures long-term signature verification while maintaining current compatibility.",
  "suggested_algorithm": "ML-DSA (hybrid with ECDSA)",
  "suggested_hybrid_approach": "ECDSA + ML-DSA: Use both classical ECDSA and post-quantum ML-DSA for signatures",
  "code_diff": "--- ota_signer.py:123\n+++ ota_signer.py:123\n@@ -1,1 +1,1 @@\n-from cryptography.hazmat.primitives.asymmetric import ec\n+from cryptography.hazmat.primitives.asymmetric import ec, ml_dsa\n",
  "unit_tests": "def test_hybrid_ecdsa_signing():\n    # Test classical algorithm\n    classical_result = perform_classical_signing()\n    assert classical_result is not None\n    \n    # Test PQC algorithm\n    pqc_result = perform_pqc_signing()\n    assert pqc_result is not None\n    \n    # Test hybrid approach\n    hybrid_result = perform_hybrid_signing()\n    assert hybrid_result['classical'] == classical_result\n    assert hybrid_result['pqc'] == pqc_result",
  "rollback_strategy": "Rollback Strategy for ECDSA migration:\n\n1. Keep classical ECDSA implementation active\n2. Add feature flag to enable/disable PQC\n3. Monitor PQC implementation for failures\n4. If PQC fails, automatically fallback to classical-only mode\n5. Log all fallback events for analysis\n6. Maintain backward compatibility with existing systems\n7. Gradual rollout: Enable PQC for 10% of traffic, monitor, then scale up"
}
```

## Example 3: V2X Receiver

### Finding Assessment

```json
{
  "finding_id": "finding-v2x-1",
  "current_policy": "classic",
  "required_policy": "hybrid",
  "is_compliant": false,
  "risk_level": "high",
  "quantum_threat_scenario": "future_decryption",
  "recommendations": [
    "Migrate ECDSA signing to hybrid approach: Use ECDSA + ML-DSA for long-term signature verification",
    "Update configuration to enforce HYBRID policy for v2x_certificates",
    "Add unit tests to validate hybrid/PQC implementation",
    "Document migration plan and rollback strategy"
  ],
  "iso_21434_reference": "ISO/SAE 21434:2021 Clause 8.4.3"
}
```

## Detection Rules Summary

The scanner includes 15 detection rules covering:

1. RSA key generation (OpenSSL)
2. ECDSA signing (OpenSSL, mbedTLS)
3. ECDH key exchange (OpenSSL, mbedTLS, wolfSSL)
4. AES encryption (all libraries)
5. SHA hashing (all libraries)
6. Python RSA (cryptography library)
7. Python ECDSA (cryptography library)
8. Python RSA (PyOpenSSL)
9. TLS RSA cipher suites (configs)
10. TLS ECDSA cipher suites (configs)
11. mbedTLS RSA
12. wolfSSL RSA/ECC
13. Elliptic curve usage
14. TLS version configuration
15. Certificate generation/config

