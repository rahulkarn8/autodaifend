# Automotive Security Scanner Documentation

## Overview

The Automotive Security Scanner is a comprehensive security analysis tool specifically designed for **AUTOSAR Adaptive** and **ROS2** platforms. It provides deep security analysis with rule IDs, CWE mapping, ISO 21434 compliance references, and detailed remediation suggestions.

## Features

- ✅ **18 Security Rules** (10 for AUTOSAR Adaptive, 8 for ROS2)
- ✅ **CWE Mapping** - Each rule maps to Common Weakness Enumeration (CWE) IDs
- ✅ **ISO 21434 Compliance** - References to specific ISO/SAE 21434 clauses
- ✅ **Remediation Suggestions** - Detailed code-level remediation guidance
- ✅ **Attack Scenarios** - Automotive-specific attack descriptions
- ✅ **Impact Assessment** - Severity and impact analysis

## Rule Categories

### AUTOSAR Adaptive Rules (10 rules)

1. **AUTOSAR-ADAPT-001**: Unsafe memory operations
2. **AUTOSAR-ADAPT-002**: Missing input validation for SOME/IP messages
3. **AUTOSAR-ADAPT-003**: Hardcoded cryptographic keys or credentials
4. **AUTOSAR-ADAPT-004**: Missing authentication in service communication
5. **AUTOSAR-ADAPT-005**: Unencrypted sensitive data transmission
6. **AUTOSAR-ADAPT-006**: Missing secure boot or integrity verification
7. **AUTOSAR-ADAPT-007**: Insufficient logging and monitoring
8. **AUTOSAR-ADAPT-008**: Weak cryptographic algorithms
9. **AUTOSAR-ADAPT-009**: Missing secure update mechanism
10. **AUTOSAR-ADAPT-010**: Insecure error handling exposing sensitive information

### ROS2 Rules (8 rules)

1. **ROS2-001**: Unvalidated topic subscriptions
2. **ROS2-002**: Missing access control for services
3. **ROS2-003**: Unencrypted DDS communication
4. **ROS2-004**: Insecure parameter handling
5. **ROS2-005**: Missing node namespace isolation
6. **ROS2-006**: Insecure launch file configuration
7. **ROS2-007**: Missing QoS policy security
8. **ROS2-008**: Insecure file system access

## Rule Structure

Each security rule includes:

```python
{
    "rule_id": "AUTOSAR-ADAPT-001",
    "name": "Unsafe memory operations",
    "pattern": r"(memcpy|strcpy|sprintf|gets)\s*\(",
    "severity": "critical",
    "description": "Detailed description",
    "cwe_id": "CWE-120",
    "cwe_name": "Buffer Copy without Checking Size of Input",
    "iso21434_clause": "6.4.2.1",
    "iso21434_title": "Memory safety requirements",
    "remediation": "Detailed remediation guidance",
    "remediation_code": "Code examples",
    "attack_scenario": "Automotive attack scenario",
    "impact": "Impact assessment"
}
```

## CWE Mapping

The scanner maps findings to Common Weakness Enumeration (CWE) IDs:

- **CWE-20**: Improper Input Validation
- **CWE-22**: Path Traversal
- **CWE-120**: Buffer Copy without Checking Size
- **CWE-209**: Information Exposure Through Error Message
- **CWE-284**: Improper Access Control
- **CWE-306**: Missing Authentication
- **CWE-319**: Cleartext Transmission
- **CWE-327**: Broken/Risky Cryptographic Algorithm
- **CWE-345**: Insufficient Verification of Data Authenticity
- **CWE-400**: Uncontrolled Resource Consumption
- **CWE-494**: Download of Code Without Integrity Check
- **CWE-798**: Use of Hard-coded Credentials
- **CWE-778**: Insufficient Logging

## ISO 21434 Compliance

Each rule references specific ISO/SAE 21434 clauses:

- **6.4.2.1**: Memory safety requirements
- **6.4.3.2**: Input validation requirements
- **6.4.4.1**: Cryptographic key management
- **6.4.4.2**: Cryptographic algorithm selection
- **6.4.5.1**: Authentication and authorization
- **6.4.5.2**: Resource isolation
- **6.4.6.1**: Data protection in transit
- **6.4.7.1**: Secure boot and integrity verification
- **6.4.8.1**: Security event logging
- **6.4.9.1**: Secure software update process
- **6.4.10.1**: Error handling and information disclosure
- **6.4.11.1**: Resource management
- **6.4.12.1**: File system security

## Usage

### Via API

```bash
# Create a scan for AUTOSAR Adaptive project
curl -X POST "http://localhost:8000/api/v1/scans" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "project_id": "project-uuid",
    "scan_type": "static_code",
    "configuration": {
      "source_path": "/path/to/source"
    }
  }'
```

### Supported File Types

- C/C++: `.cpp`, `.c`, `.h`, `.hpp`
- Python: `.py`, `.pyx`
- Configuration: `.xml`, `.json`, `.yaml`, `.yml`
- Build/Launch: `.cmake`, `.launch.py`, `.launch.xml`

## Scan Results

Each scan result includes:

- **Rule ID**: Unique identifier (e.g., `AUTOSAR-ADAPT-001`)
- **Rule Name**: Human-readable name
- **Severity**: `critical`, `high`, `medium`, `low`
- **File Path**: Location of the finding
- **Line Number**: Exact line where issue was found
- **CWE ID**: Common Weakness Enumeration reference
- **ISO 21434 Clause**: Compliance reference
- **Remediation**: Detailed fix guidance
- **Attack Scenario**: Automotive-specific attack description
- **Impact**: Security impact assessment

## Example Output

```json
{
  "rule_id": "AUTOSAR-ADAPT-001",
  "rule_name": "Unsafe memory operations in Adaptive applications",
  "severity": "critical",
  "file_path": "src/communication.cpp",
  "line_number": "42",
  "message": "Use of unsafe memory functions can lead to buffer overflows",
  "raw_data": {
    "line": "memcpy(dest, src, size);",
    "pattern": "(memcpy|strcpy|sprintf|gets)\\s*\\(",
    "cwe_id": "CWE-120",
    "cwe_name": "Buffer Copy without Checking Size of Input",
    "iso21434_clause": "6.4.2.1",
    "iso21434_title": "Memory safety requirements",
    "remediation": "Replace unsafe functions with safe alternatives...",
    "remediation_code": "// Replace: memcpy(dest, src, size)\n// With: memcpy_s(dest, dest_size, src, size)",
    "attack_scenario": "An attacker could craft malicious input...",
    "impact": "Critical: Can lead to remote code execution..."
  }
}
```

## Integration

The scanner automatically activates when:
- Project platform is `AUTOSAR_ADAPTIVE`
- Project platform is `ROS2`
- Project platform is `MIXED` (uses both rule sets)
- Scan type is `static_code`

## Best Practices

1. **Run scans regularly** during development
2. **Review all critical findings** before deployment
3. **Implement remediation** based on provided suggestions
4. **Track compliance** using ISO 21434 clause references
5. **Document exceptions** for any accepted risks

## Future Enhancements

- Additional rules for AUTOSAR Classic
- Machine learning-based pattern detection
- Integration with CI/CD pipelines
- Real-time scanning during development
- Custom rule definition support

