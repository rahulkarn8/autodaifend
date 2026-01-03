# Auto-Remediation and Regression Scanning

## Overview

The Auto Daifend platform now includes advanced auto-remediation capabilities that:
- **Auto-generate secure code fixes** based on scan results and security rules
- **Apply fixes directly to source files** (with backup)
- **Verify fixes with regression scans** to ensure vulnerabilities are resolved
- **Compare before/after scans** to track improvements

## Features

### 1. Enhanced Code Fix Generation

The `CodeFixGenerator` creates context-aware secure code fixes using:
- **Security rule metadata** from the Automotive Security Scanner
- **CWE-specific remediation patterns**
- **ISO 21434 compliance guidance**
- **Context-aware code transformations**

### 2. Automatic File Patching

- Applies fixes directly to source files
- Creates automatic backups (`.backup` files)
- Preserves code formatting and indentation
- Handles multi-line fixes

### 3. Regression Scanning

The `RegressionScanner` verifies fixes by:
- Running targeted scans on fixed code
- Comparing before/after scan results
- Identifying if original issues are resolved
- Detecting new issues introduced by fixes
- Calculating improvement metrics

## Usage

### Generate Remediation

```bash
# Generate a code fix for a vulnerability
curl -X POST "http://localhost:8000/api/v1/remediations/generate/{vulnerability_id}" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json"
```

### Apply Remediation with Auto-Verification

```bash
# Apply fix and verify with regression scan
curl -X POST "http://localhost:8000/api/v1/remediations/{remediation_id}/apply" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "auto_verify": true,
    "apply_to_file": true,
    "source_path": "/path/to/source"
  }'
```

### Verify Remediation

```bash
# Manually trigger regression scan verification
curl -X POST "http://localhost:8000/api/v1/remediations/{remediation_id}/verify?source_path=/path/to/source" \
  -H "Authorization: Bearer $TOKEN"
```

### Compare Scans

```bash
# Compare before and after scans
curl -X POST "http://localhost:8000/api/v1/remediations/compare-scans" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "before_scan_id": "scan-uuid-1",
    "after_scan_id": "scan-uuid-2"
  }'
```

## Code Fix Examples

### Example 1: Unsafe Memory Operation

**Original Code:**
```c
memcpy(dest, src, size);
```

**Generated Fix:**
```c
memcpy_s(dest, dest_size, src, size);  // SECURITY: Safe memory copy with bounds checking
```

### Example 2: Hardcoded Credentials

**Original Code:**
```c
const char* api_key = "secret123";
```

**Generated Fix:**
```c
const char* api_key = get_secure_secret("api_key");  // SECURITY: Load from secure storage
```

### Example 3: Missing Input Validation

**Original Code:**
```cpp
someip_receive(message);
```

**Generated Fix:**
```cpp
// SECURITY: Input validation
if (!validate_input(message)) {
    return ERROR_INVALID_INPUT;
}
someip_receive(message);
```

### Example 4: Weak Cryptographic Algorithm

**Original Code:**
```python
hash_value = hashlib.md5(data).hexdigest()
```

**Generated Fix:**
```python
hash_value = hashlib.sha256(data).hexdigest()  # SECURITY: Replaced weak algorithm with strong alternative
```

## Regression Scan Results

### Verification Result Structure

```json
{
  "verified": true,
  "original_issue_found": false,
  "original_rule_id": "AUTOSAR-ADAPT-001",
  "original_file_path": "src/communication.cpp",
  "original_line_number": "42",
  "new_issues_count": 0,
  "new_issues": [],
  "fixed_issues": [],
  "total_scan_results": 0,
  "verification_timestamp": "2024-12-26T18:50:00Z"
}
```

### Scan Comparison Result

```json
{
  "before_scan_id": "uuid-1",
  "after_scan_id": "uuid-2",
  "total_before": 15,
  "total_after": 8,
  "fixed_count": 7,
  "new_count": 0,
  "remaining_count": 8,
  "improvement_percentage": 46.67,
  "fixed_issues": [
    {
      "rule_id": "AUTOSAR-ADAPT-001",
      "file_path": "src/communication.cpp",
      "line_number": "42"
    }
  ]
}
```

## Workflow

### Complete Auto-Remediation Workflow

1. **Run Initial Scan**
   ```bash
   POST /api/v1/scans
   ```

2. **Review Vulnerabilities**
   ```bash
   GET /api/v1/vulnerabilities
   ```

3. **Generate Remediations**
   ```bash
   POST /api/v1/remediations/generate/{vulnerability_id}
   ```

4. **Apply and Verify**
   ```bash
   POST /api/v1/remediations/{remediation_id}/apply
   {
     "auto_verify": true,
     "apply_to_file": true,
     "source_path": "/path/to/source"
   }
   ```

5. **Review Verification Results**
   ```bash
   GET /api/v1/remediations/{remediation_id}
   ```

## Supported Fix Types

### Code Fixes
- Unsafe memory operations → Safe alternatives
- Hardcoded credentials → Secure storage
- Missing input validation → Validation wrappers
- Weak cryptography → Strong algorithms
- Missing authentication → Auth checks
- Unencrypted transmission → Encryption

### ROS2-Specific
- Topic subscriptions → Validated subscriptions
- Service calls → Access-controlled services
- DDS communication → Encrypted DDS
- Parameter handling → Validated parameters

### AUTOSAR Adaptive-Specific
- SOME/IP messages → Validated messages
- Service invocations → Authenticated calls
- Memory operations → Safe memory functions

## Best Practices

1. **Always Review Generated Fixes**
   - Generated code should be reviewed before applying
   - Test fixes in a development environment first

2. **Use Backups**
   - File backups are created automatically
   - Keep backups until verification passes

3. **Verify Before Production**
   - Always run regression scans before deploying
   - Check for new issues introduced by fixes

4. **Track Improvements**
   - Use scan comparison to track security improvements
   - Monitor improvement percentage metrics

5. **Batch Processing**
   - Use batch generation for multiple vulnerabilities
   - Apply fixes incrementally to avoid breaking changes

## API Endpoints

### Remediation Endpoints

- `POST /api/v1/remediations/generate/{vulnerability_id}` - Generate remediation
- `POST /api/v1/remediations/batch-generate` - Batch generate
- `POST /api/v1/remediations/{remediation_id}/apply` - Apply remediation
- `POST /api/v1/remediations/{remediation_id}/verify` - Verify remediation
- `POST /api/v1/remediations/compare-scans` - Compare scans
- `GET /api/v1/remediations` - List remediations
- `GET /api/v1/remediations/{remediation_id}` - Get remediation

## Integration with Automotive Scanner

The code fix generator integrates with the Automotive Security Scanner rules:

- Uses `remediation_code` from security rules
- Applies CWE-specific patterns
- References ISO 21434 clauses
- Provides automotive-specific fixes

## Error Handling

- File not found: Returns error if source file doesn't exist
- Invalid line number: Validates line numbers before applying
- Backup creation: Creates backup before modification
- Verification failures: Reports detailed failure reasons

## Security Considerations

- **File Permissions**: Only modifies files in specified source paths
- **Backup Safety**: Creates backups before any modification
- **Verification**: Always verifies fixes don't introduce new issues
- **Audit Trail**: All remediation actions are logged

