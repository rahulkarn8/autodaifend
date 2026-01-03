# Compliance Engine Documentation

## Overview

The Compliance Engine provides comprehensive mapping of vulnerabilities to ISO/SAE 21434 and UNECE R155 clauses with detailed evidence tracking for audit readiness.

## Features

- ✅ **Comprehensive Clause Mapping**: Maps vulnerabilities to specific ISO 21434 and UNECE R155 clauses
- ✅ **Multi-Factor Matching**: Uses CWE IDs, rule IDs, severity, and direct clause references
- ✅ **Evidence Tracking**: Collects and tracks all evidence for each compliance requirement
- ✅ **Audit-Ready Bundles**: Generates complete evidence bundles for compliance audits
- ✅ **Compliance Scoring**: Calculates weighted compliance scores based on severity and status
- ✅ **Gap Analysis**: Identifies compliance gaps with detailed findings

## ISO/SAE 21434 Clause Mapping

### Section 6: Cybersecurity Management

| Clause ID | Title | Category | Key CWEs |
|-----------|-------|----------|----------|
| 6.4.2.1 | Memory safety requirements | Security Requirements | CWE-120, CWE-121, CWE-122 |
| 6.4.2.2 | Input validation requirements | Security Requirements | CWE-20, CWE-79, CWE-89 |
| 6.4.3.1 | Cryptographic key management | Cryptography | CWE-798, CWE-321 |
| 6.4.3.2 | Cryptographic algorithm selection | Cryptography | CWE-327, CWE-328 |
| 6.4.4.1 | Authentication and authorization | Access Control | CWE-306, CWE-284 |
| 6.4.4.2 | Resource isolation | Access Control | CWE-284, CWE-400 |
| 6.4.5.1 | Data protection in transit | Data Protection | CWE-319, CWE-311 |
| 6.4.6.1 | Secure boot and integrity verification | System Integrity | CWE-494, CWE-502 |
| 6.4.7.1 | Security event logging | Security Operations | CWE-778, CWE-532 |
| 6.4.8.1 | Secure software update process | Software Updates | CWE-494, CWE-345 |
| 6.4.9.1 | Error handling and information disclosure | Error Handling | CWE-209, CWE-200 |

### Section 7: Security Testing

| Clause ID | Title | Category |
|-----------|-------|----------|
| 7.2.1 | Security testing requirements | Security Testing |
| 7.2.2 | Vulnerability management | Security Testing |

### Section 8: Security Operations

| Clause ID | Title | Category |
|-----------|-------|----------|
| 8.5.1 | Security incident response | Security Operations |

## UNECE R155 Clause Mapping

| Clause ID | Title | Category |
|-----------|-------|----------|
| CSMS.1.1 | CSMS establishment | CSMS |
| CSMS.2.1 | Risk assessment and management | CSMS |
| CSMS.2.2 | Security by design | CSMS |
| CSMS.3.1 | Security testing and validation | CSMS |
| CSMS.4.1 | Security monitoring and detection | CSMS |
| CSMS.5.1 | Incident response and recovery | CSMS |
| CSMS.6.1 | Software update management | CSMS |
| CSMS.7.1 | Type approval documentation | Type Approval |

## Evidence Types

The engine tracks multiple types of evidence:

1. **Vulnerability Evidence**
   - Vulnerability ID, title, description
   - Severity, status, CWE/CVE IDs
   - File path, line number, component
   - Attack scenario and impact
   - CVSS score

2. **Scan Result Evidence**
   - Scan ID, rule ID, rule name
   - Severity, file path, line number
   - CWE mapping, ISO 21434 clause reference
   - Scan metadata

3. **Remediation Evidence**
   - Remediation ID, type, status
   - Generated code, original code, diff
   - Verification status
   - Auto-generation flag

## Usage

### Check Compliance

```bash
# Check ISO 21434 compliance
curl -X POST "http://localhost:8000/api/v1/compliance/check?project_id={id}&standard=iso_sae_21434" \
  -H "Authorization: Bearer $TOKEN"

# Check UNECE R155 compliance
curl -X POST "http://localhost:8000/api/v1/compliance/check?project_id={id}&standard=unece_r155" \
  -H "Authorization: Bearer $TOKEN"
```

### Get Compliance Scorecard

```bash
# Get scorecard for all standards
curl -X GET "http://localhost:8000/api/v1/compliance/scorecard/{project_id}" \
  -H "Authorization: Bearer $TOKEN"

# Get scorecard for specific standards
curl -X GET "http://localhost:8000/api/v1/compliance/scorecard/{project_id}?standards=iso_sae_21434,unece_r155" \
  -H "Authorization: Bearer $TOKEN"
```

### Get Clause Evidence

```bash
# Get evidence for a specific clause
curl -X GET "http://localhost:8000/api/v1/compliance/clauses/6.4.2.1/evidence?project_id={id}&standard=iso_sae_21434" \
  -H "Authorization: Bearer $TOKEN"
```

### Get Evidence Bundle (Audit-Ready)

```bash
# Get complete evidence bundle
curl -X GET "http://localhost:8000/api/v1/compliance/checks/{check_id}/evidence-bundle?include_files=true" \
  -H "Authorization: Bearer $TOKEN"
```

### List All Clauses

```bash
# List all ISO 21434 clauses
curl -X GET "http://localhost:8000/api/v1/compliance/clauses?standard=iso_sae_21434" \
  -H "Authorization: Bearer $TOKEN"
```

## Mapping Logic

### Multi-Factor Matching

The engine uses multiple factors to map vulnerabilities to clauses:

1. **CWE Mapping**: Direct CWE ID match
2. **Rule ID Match**: Scanner rule ID match
3. **Direct Clause Reference**: ISO 21434 clause from scan metadata
4. **Severity Match**: Severity level matching

### Example Mapping

**Vulnerability:**
- CWE-120 (Buffer Overflow)
- Severity: Critical
- Rule ID: AUTOSAR-ADAPT-001

**Maps to:**
- ISO 21434 Clause 6.4.2.1 (Memory safety requirements)
  - Match reason: CWE match + Rule ID match + Severity match

## Compliance Scoring

### Score Calculation

```python
# Weighted scoring based on severity
severity_weights = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.5,
    "low": 0.25
}

# Status multipliers
status_multipliers = {
    "remediated": 1.0,      # Fully compliant
    "mitigated": 0.3,       # Partially compliant
    "open": 0.0,            # Non-compliant
    "confirmed": 0.0        # Non-compliant
}

score = (weighted_compliant / total_weight) * 100
```

### Compliance Status

- **COMPLIANT**: No findings or all findings remediated
- **PARTIAL**: Some findings mitigated, others open
- **NON_COMPLIANT**: Open critical/high findings
- **NOT_APPLICABLE**: Clause not applicable to project
- **PENDING**: Check in progress

## Evidence Bundle Structure

```json
{
  "compliance_check_id": "uuid",
  "project_id": "uuid",
  "clause_id": "6.4.2.1",
  "standard": "iso_sae_21434",
  "status": "non_compliant",
  "compliance_score": 0.65,
  "evidence": [
    {
      "type": "vulnerability",
      "id": "uuid",
      "title": "Buffer overflow in communication module",
      "severity": "critical",
      "cwe_id": "CWE-120",
      "evidence_items": [
        {
          "type": "cwe_mapping",
          "cwe_id": "CWE-120",
          "clause_id": "6.4.2.1"
        }
      ]
    }
  ],
  "findings": [...],
  "gaps": [...],
  "evidence_summary": {
    "total_items": 5,
    "by_type": {
      "vulnerability": 3,
      "scan_result": 2
    },
    "by_severity": {
      "critical": 2,
      "high": 1,
      "medium": 2
    }
  }
}
```

## Integration with Automotive Scanner

The compliance engine automatically uses metadata from the Automotive Security Scanner:

- **CWE IDs**: From `raw_data.cwe_id`
- **ISO 21434 Clauses**: From `raw_data.iso21434_clause`
- **Rule IDs**: From `rule_id` field
- **Remediation Guidance**: From `raw_data.remediation`

## Best Practices

1. **Regular Compliance Checks**: Run compliance checks after each scan
2. **Evidence Review**: Review evidence bundles before audits
3. **Gap Remediation**: Prioritize gaps based on compliance risk
4. **Documentation**: Keep evidence bundles for audit trail
5. **Continuous Monitoring**: Track compliance trends over time

## API Endpoints

### Compliance Checking
- `POST /api/v1/compliance/check` - Perform compliance check
- `GET /api/v1/compliance/scorecard/{project_id}` - Get scorecard
- `GET /api/v1/compliance/checks` - List compliance checks
- `GET /api/v1/compliance/checks/{check_id}` - Get specific check

### Evidence Management
- `GET /api/v1/compliance/clauses/{clause_id}/evidence` - Get clause evidence
- `GET /api/v1/compliance/checks/{check_id}/evidence-bundle` - Get evidence bundle
- `GET /api/v1/compliance/clauses` - List all clauses

### Analysis
- `GET /api/v1/compliance/checks/{check_id}/explain` - AI explanation

## Compliance Reports

The engine generates audit-ready reports with:
- Complete evidence trail
- Clause-by-clause compliance status
- Gap analysis with remediation recommendations
- Evidence summaries and statistics
- Compliance scorecards

All evidence is timestamped and linked to source findings for full traceability.

