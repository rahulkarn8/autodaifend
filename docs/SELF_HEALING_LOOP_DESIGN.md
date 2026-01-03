# Self-Healing Loop - End-to-End Design

## Overview

The self-healing loop automates the vulnerability remediation process from detection to verification, with human oversight for safety-critical systems.

## Architecture

```
┌─────────────────┐
│  Vulnerability  │
│   Detection     │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Remediation    │
│   Generation    │
│  (LLM/Rule)     │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Apply Fix      │
│  (Hook/CI-CD)   │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Regression     │
│  Scan           │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Verification  │
│  (Fingerprint) │
└────────┬────────┘
         │
    ┌────┴────┐
    │         │
    ▼         ▼
┌───────┐ ┌───────┐
│ PASS  │ │ FAIL  │
└───┬───┘ └───┬───┘
    │         │
    │         └──► Retry/Manual
    │
    ▼
┌─────────────────┐
│ Auto-Close      │
│ Vulnerability   │
└─────────────────┘
```

## Components

### 1. Vulnerability Selection
- **Input**: Project ID, severity filter, status filter
- **Output**: List of target vulnerabilities
- **Criteria**:
  - Status: OPEN or CONFIRMED
  - Severity: Prioritize CRITICAL → HIGH → MEDIUM
  - Safety-critical: Require approval for brake/steer/powertrain/OTA

### 2. Remediation Generation
- **Methods**:
  - **LLM-based**: Uses LLM to generate code fixes (if enabled)
  - **Rule-based**: Uses predefined fix patterns
  - **Hybrid**: LLM for explanation, rules for fixes
- **Output**: Remediation object with:
  - `generated_code`: Fixed code
  - `original_code`: Original vulnerable code
  - `code_diff`: Unified diff
  - `remediation_type`: CODE_FIX, POLICY_HARDENING, OTA_ROLLBACK, etc.

### 3. Apply Fix
- **Hook Points**:
  - **CI/CD Integration**: Apply via git commit/pull request
  - **File System**: Direct file modification (with backup)
  - **Policy/Config**: Update configuration files
  - **OTA**: Generate rollback strategy
- **Safety**:
  - Backup original files
  - Dry-run mode available
  - Approval required for safety-critical domains

### 4. Regression Scan
- **Scanner Selection**:
  - Platform-aware (AUTOSAR/ROS2 → AutomotiveScanner)
  - Fallback to StaticCodeScanner
- **Fingerprint Matching**:
  - Uses `fingerprint = hash(rule_id + file_path)`
  - More stable than line-number matching
  - Handles code movement/refactoring

### 5. Verification
- **Checks**:
  - Original issue not found (fingerprint match)
  - No new critical issues introduced
  - Regression scan passes
- **Auto-closure**:
  - If verified: `RemediationStatus.VERIFIED` → `VulnerabilityStatus.REMEDIATED`
  - If failed: `RemediationStatus.FAILED`, keep vulnerability OPEN

## State Machine

```
GENERATED → APPLIED → VERIFIED
    │          │
    │          └──► FAILED
    │
    └──► REVERTED
```

## Safety Gates

### Approval Required For:
- Safety-critical domains (brake, steer, powertrain, airbag, ADAS)
- OTA rollback operations
- Bootloader/firmware changes
- High-severity remediations in production

### Automatic Blocking:
- Original issue still present after fix
- New critical issues introduced
- Regression scan fails
- File path outside allowed workspace

## Integration Points

### API Endpoints
- `POST /api/v1/remediations/self-heal/project/{project_id}`
- `POST /api/v1/remediations/self-heal/vulnerability/{vulnerability_id}`

### CI/CD Integration
- Webhook support for remediation application
- Git commit integration
- Pull request generation

### Monitoring
- Audit logs for all actions
- LLM usage tracking (prompt/response hashes)
- Performance metrics

## Error Handling

- **LLM Unavailable**: Fallback to rule-based remediation
- **Apply Failure**: Mark remediation as FAILED, keep vulnerability OPEN
- **Verification Failure**: Retry with iteration limit, then manual review
- **Database Errors**: Rollback, preserve audit trail

## Future Enhancements

- Multi-iteration fixes (try different approaches)
- Learning from successful fixes
- Integration with threat intelligence
- Automated compliance evidence generation

