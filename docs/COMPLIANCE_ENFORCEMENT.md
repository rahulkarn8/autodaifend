# Compliance Enforcement System

## Overview

The Compliance Enforcement System ensures cybersecurity compliance per **ISO/SAE 21434:2021** standards. It provides automated compliance gates, continuous monitoring, and policy enforcement to prevent non-compliant projects from proceeding through the development lifecycle.

## Key Features

### 1. Compliance Gates

Compliance gates are checkpoints that projects must pass before proceeding to the next phase. Based on ISO/SAE 21434:2021 clauses:

- **Project Initiation** (Clause 6.1): Ensures project has required fields and documentation
- **Security Requirements** (Clause 6.4): Validates security requirements are defined and compliant
- **TARA Completion** (Clause 7.2): Ensures Threat Analysis and Risk Assessment is completed
- **Security Testing** (Clause 8.1): Validates security testing has been performed
- **Vulnerability Management** (Clause 9.1): Ensures vulnerabilities are managed per standards
- **Production Release** (Clause 10.1): Final gate before production release
- **Deployment** (Clause 11.1): Final validation before deployment

### 2. Compliance Enforcement

The system automatically blocks actions that violate compliance policies:

- **Release Blocking**: Projects cannot be released if compliance gates fail
- **Deployment Blocking**: Deployment is blocked if production release gate fails
- **Scan Blocking**: Scans may be blocked if security requirements are not met
- **Update Blocking**: Updates blocked if vulnerability management is non-compliant

### 3. Continuous Monitoring

- Real-time compliance monitoring
- Automated violation detection
- Compliance alerts and notifications
- Compliance status dashboards

### 4. Compliance Thresholds

Per ISO/SAE 21434:2021 requirements:

| Standard | Min Score | Max Critical Vulns | Max High Vulns | TARA Required | Testing Required |
|----------|-----------|-------------------|----------------|---------------|------------------|
| ISO/SAE 21434 | 85% | 0 | 2 | Yes | Yes |
| UNECE R155 | 90% | 0 | 1 | Yes | Yes |

## API Endpoints

### Enforce Compliance Policy

```bash
POST /api/v1/compliance/enforce/{project_id}?action=release&standard=iso_sae_21434
```

**Actions:**
- `release` - Check production release gate
- `deploy` - Check deployment gate
- `scan` - Check security requirements gate
- `update` - Check vulnerability management gate

**Response:**
```json
{
  "allowed": true,
  "action": "release",
  "project_id": "...",
  "gates_checked": [
    {
      "gate": "production_release",
      "passed": true,
      "violations": []
    }
  ],
  "violations": []
}
```

### Check Compliance Gate

```bash
GET /api/v1/compliance/gate/{project_id}?gate_type=production_release&standard=iso_sae_21434
```

**Gate Types:**
- `project_initiation`
- `security_requirements`
- `tara_completion`
- `security_testing`
- `vulnerability_management`
- `production_release`
- `deployment`

### Get Compliance Status

```bash
GET /api/v1/compliance/status/{project_id}?standard=iso_sae_21434
```

**Response:**
```json
{
  "project_id": "...",
  "project_name": "ECU Main Controller",
  "standard": "iso_sae_21434",
  "overall_score": 0.87,
  "checks_total": 27,
  "checks_compliant": 20,
  "checks_partial": 5,
  "checks_non_compliant": 2,
  "gate_statuses": {
    "production_release": {
      "passed": true,
      "violations": [],
      "score": 0.87
    }
  },
  "compliance_level": "COMPLIANT"
}
```

### Monitor Compliance

```bash
GET /api/v1/compliance/monitor/{project_id}?standard=iso_sae_21434
```

Returns real-time compliance monitoring report with violations and warnings.

### Get Compliance Alerts

```bash
GET /api/v1/compliance/alerts?project_id={id}&severity=critical
```

Returns all compliance alerts, optionally filtered by project and severity.

## Usage Examples

### Example 1: Enforce Release Gate

```python
import requests

# Attempt to release a project
response = requests.post(
    "http://localhost:8000/api/v1/compliance/enforce/{project_id}",
    params={"action": "release", "standard": "iso_sae_21434"},
    headers={"Authorization": "Bearer {token}"}
)

if response.status_code == 403:
    # Release blocked due to compliance violations
    violations = response.json()["detail"]["violations"]
    print(f"Release blocked: {violations}")
else:
    # Release allowed
    print("Release approved")
```

### Example 2: Check All Gates

```python
gates = [
    "project_initiation",
    "security_requirements",
    "tara_completion",
    "security_testing",
    "vulnerability_management",
    "production_release"
]

for gate in gates:
    response = requests.get(
        f"http://localhost:8000/api/v1/compliance/gate/{project_id}",
        params={"gate_type": gate, "standard": "iso_sae_21434"},
        headers={"Authorization": "Bearer {token}"}
    )
    result = response.json()
    print(f"{gate}: {'PASSED' if result['passed'] else 'FAILED'}")
```

### Example 3: Continuous Monitoring

```python
# Monitor all projects
response = requests.get(
    "http://localhost:8000/api/v1/compliance/alerts",
    headers={"Authorization": "Bearer {token}"}
)

alerts = response.json()
print(f"Total alerts: {alerts['total']}")
print(f"Critical: {alerts['critical']}")
print(f"High: {alerts['high']}")
```

## Integration with Project Lifecycle

The compliance enforcement system integrates with the project lifecycle:

1. **Project Creation**: Project initiation gate checked
2. **Scan Execution**: Security requirements gate checked
3. **Threat Analysis**: TARA completion gate checked
4. **Security Testing**: Security testing gate checked
5. **Vulnerability Remediation**: Vulnerability management gate checked
6. **Production Release**: Production release gate checked (all previous gates)
7. **Deployment**: Deployment gate checked (includes production release)

## Compliance Levels

- **EXCELLENT**: Score ≥ 95%, no non-compliant checks
- **COMPLIANT**: Score ≥ 85%, no non-compliant checks
- **PARTIAL**: Score ≥ 70%, some non-compliant checks
- **NON_COMPLIANT**: Score < 70% or critical violations

## ISO/SAE 21434:2021 Clause Mapping

| Gate | ISO/SAE 21434 Clause | Requirements |
|------|---------------------|--------------|
| Project Initiation | 6.1 | Project documentation, type, platform |
| Security Requirements | 6.4.2.x, 6.4.3.x, 6.4.4.x | Memory safety, crypto, authentication |
| TARA Completion | 7.2.1, 7.2.2 | Threat analysis, risk assessment |
| Security Testing | 8.1.1, 8.1.2 | Security testing, penetration testing |
| Vulnerability Management | 9.1.1 | Vulnerability process, critical vuln limits |
| Production Release | 10.1 | All gates passed, minimum score |
| Deployment | 11.1 | Production release passed, active status |

## Best Practices

1. **Run Compliance Checks Early**: Check gates at each lifecycle stage
2. **Monitor Continuously**: Use monitoring endpoint for real-time status
3. **Address Violations Immediately**: Fix non-compliant items before proceeding
4. **Maintain Evidence**: Keep compliance evidence for audits
5. **Regular Reviews**: Review compliance status regularly
6. **Automate Enforcement**: Integrate gates into CI/CD pipelines

## Audit Trail

All compliance enforcement actions are logged in the audit trail:

- Gate checks
- Policy enforcement decisions
- Compliance monitoring events
- Violation detections

## References

- **ISO/SAE 21434:2021**: Road vehicles — Cybersecurity engineering
- **UNECE R155**: UN Regulation No. 155 - Cyber security and cyber security management system
- **UNECE R156**: UN Regulation No. 156 - Software update and software update management system

