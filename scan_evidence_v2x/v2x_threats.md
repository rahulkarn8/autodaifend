# V2X Threat Correlation Report (Audit-Ready)

Generated (UTC): **2026-01-01T19:51:16.539305+00:00**
Threats: **10**

## V2X-001 — V2X Message Spoofing Attack

**Threat ID:** `V2X-001:5ec5c9f039a5`
**Attack Vector:** V2X Communication
**Attacker Profile:** Remote attacker with V2X radio (DSRC/C-V2X)

**Score:** risk=0.774 | likelihood=0.86 | impact=0.9 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:TARA, ISO21434:SecurityConcept, ISO21434:VerificationValidation`
**UNECE R155 Controls (internal):** `CSMS-2.1, CSMS-4.1`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Use standards-compliant message signing & verification (IEEE 1609.2 / ETSI ITS profiles).
- Enforce certificate chain validation and revocation checking (CRL/OCSP) as applicable.
- Harden RSU/OBU trust boundaries; isolate compromised participants quickly.
- Use secure key storage (HSM/TPM) for private keys and signing operations.
- Monitor for abnormal topic/message rates and signature failures.

## V2X-003 — V2X Certificate Authority Compromise

**Threat ID:** `V2X-003:2712aa0d7222`
**Attack Vector:** V2X PKI Infrastructure
**Attacker Profile:** Sophisticated attacker with CA access

**Score:** risk=0.774 | likelihood=0.86 | impact=0.9 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:CybersecurityGovernance, ISO21434:ProductDevelopment`
**UNECE R155 Controls (internal):** `CSMS-2.1, CSMS-2.2`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Protect CA private keys with HSM and strong operational controls.
- Segment PKI infrastructure and enforce least privilege.
- Continuously audit certificate issuance and anomaly patterns.
- Implement robust certificate lifecycle management and incident response.

## V2X-007 — V2X Message Injection via Compromised RSU

**Threat ID:** `V2X-007:989c7194efba`
**Attack Vector:** V2X Infrastructure (RSU)
**Attacker Profile:** Attacker with RSU access (physical or remote)

**Score:** risk=0.774 | likelihood=0.86 | impact=0.9 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:TARA, ISO21434:ProductDevelopment, ISO21434:SecurityMonitoring`
**UNECE R155 Controls (internal):** `CSMS-2.1, CSMS-2.2, CSMS-4.1`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Follow applicable V2X security standards and profiles.
- Perform periodic security testing (fuzzing, protocol validation, penetration tests).
- Implement monitoring and incident response playbooks for V2X anomalies.

## V2X-008 — V2X Message Integrity Violation

**Threat ID:** `V2X-008:9fb0ccbe62e3`
**Attack Vector:** V2X Message Integrity
**Attacker Profile:** Remote attacker with V2X manipulation capabilities

**Score:** risk=0.774 | likelihood=0.86 | impact=0.9 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:TARA, ISO21434:SecurityConcept, ISO21434:VerificationValidation`
**UNECE R155 Controls (internal):** `CSMS-2.1, CSMS-2.2`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Follow applicable V2X security standards and profiles.
- Perform periodic security testing (fuzzing, protocol validation, penetration tests).
- Implement monitoring and incident response playbooks for V2X anomalies.

## V2X-009 — V2X Key Management Failure

**Threat ID:** `V2X-009:72c4c9941f86`
**Attack Vector:** V2X Key Management
**Attacker Profile:** Attacker with key or key-system access

**Score:** risk=0.774 | likelihood=0.86 | impact=0.9 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:CybersecurityGovernance, ISO21434:ProductDevelopment`
**UNECE R155 Controls (internal):** `CSMS-2.1, CSMS-2.2`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Use HSM/TPM-backed key storage and signing operations.
- Implement key rotation and revocation processes with audit trails.
- Harden provisioning and distribution workflows; monitor for leakage indicators.

## V2X-002 — V2X Privacy Violation

**Threat ID:** `V2X-002:be4a49e55eaf`
**Attack Vector:** V2X Communication
**Attacker Profile:** Remote attacker with V2X receiver

**Score:** risk=0.645 | likelihood=0.86 | impact=0.75 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:TARA, ISO21434:CybersecurityGovernance`
**UNECE R155 Controls (internal):** `CSMS-2.1`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Implement pseudonym certificate rotation per system design requirements.
- Reduce linkability (minimize stable identifiers in broadcasts).
- Apply privacy engineering controls (mix-zones / correlation resistance).
- Limit data elements to least-necessary to support safety functions.

## V2X-004 — V2X Message Replay Attack

**Threat ID:** `V2X-004:ce433d401090`
**Attack Vector:** V2X Communication
**Attacker Profile:** Remote attacker with V2X receiver/transmitter

**Score:** risk=0.645 | likelihood=0.86 | impact=0.75 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:TARA, ISO21434:VerificationValidation`
**UNECE R155 Controls (internal):** `CSMS-2.1`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Enforce freshness windows using timestamps and system time assumptions.
- Use nonce/sequence validation where applicable.
- Maintain replay cache/window sized to message rates and safety timing needs.

## V2X-005 — V2X Denial of Service (DoS)

**Threat ID:** `V2X-005:2cb881e7f758`
**Attack Vector:** V2X Communication
**Attacker Profile:** Remote attacker with V2X transmitter

**Score:** risk=0.645 | likelihood=0.86 | impact=0.75 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:SecurityMonitoring, ISO21434:VerificationValidation`
**UNECE R155 Controls (internal):** `CSMS-4.1, CSMS-5.1`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Rate-limit verification and parsing pipelines; prioritize safety-critical messages.
- Apply queueing with backpressure and message prioritization.
- Detect message flooding and isolate suspicious RSU/OBU sources.

## V2X-006 — V2X Pseudonym Certificate Tracking

**Threat ID:** `V2X-006:3fd515e178fa`
**Attack Vector:** V2X Privacy System
**Attacker Profile:** Sophisticated attacker with V2X analysis capabilities

**Score:** risk=0.645 | likelihood=0.86 | impact=0.75 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:TARA, ISO21434:CybersecurityGovernance`
**UNECE R155 Controls (internal):** `CSMS-2.1`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Implement pseudonym certificate rotation per system design requirements.
- Reduce linkability (minimize stable identifiers in broadcasts).
- Apply privacy engineering controls (mix-zones / correlation resistance).
- Limit data elements to least-necessary to support safety functions.

## V2X-010 — V2X Message Timing Attack

**Threat ID:** `V2X-010:d0a90b489c39`
**Attack Vector:** V2X Timing
**Attacker Profile:** Remote attacker with V2X timing manipulation

**Score:** risk=0.645 | likelihood=0.86 | impact=0.75 | confidence=0.7


**ISO 21434 Tags:** `ISO21434:TARA, ISO21434:VerificationValidation`
**UNECE R155 Controls (internal):** `CSMS-2.1`

### Related Evidence
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_root.py | hash=7faa7ba5fd03e098bb6fa87969844d6440a466f56eb2df0a5c611ef99e5c9d02
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_elementwise.py | hash=e8a2547dcea8e56ffef7f20aa84e63b95899cceaaccbfb16f59a283274fbc182
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_tstutils.py | hash=f27616b4ac358ae0d4ec5b22280c5930fc889f6742fcb3c59f70af74c38c6308
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/scipy/optimize/_chandrupatla.py | hash=00e43359fc736c22ee0a8e9afacaeaf0b70259c5945f2625137fb5e4ab28b52e
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/sqlalchemy/orm/mapper.py | hash=cbb17e1ad6d23cb61b3f9a14621eae9c22328c1e13c1d417dac7e6c68345ff14
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] HYBRID-001: Hybrid TLS / PQC Indication | sev=info | cwe=None | file=venv/lib/python3.14/site-packages/torch/distributed/fsdp/_runtime_utils.py | hash=15aa64d42e266fbe07f6c4e8f8359fd662933b4339c29b98334c768b01906c01
- [scan_result] CRYPTO-005A: SHA1 Usage (Deprecated) | sev=high | cwe=None | file=venv/lib/python3.14/site-packages/google/protobuf/proto_builder.py | hash=2a52d1ea826303b4cc7877a5395d79c102cc7f058b981cf866b81c53121bb46e

### Mitigation Strategies
- Follow applicable V2X security standards and profiles.
- Perform periodic security testing (fuzzing, protocol validation, penetration tests).
- Implement monitoring and incident response playbooks for V2X anomalies.
