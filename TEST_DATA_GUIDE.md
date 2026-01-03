# Test Data Guide

## Overview
Comprehensive test data has been created for the Auto Daifend platform. This guide explains what data is available and how to use it.

## Created Test Data

### Projects (6)
1. **ECU Main Controller** - AUTOSAR Classic platform
2. **Gateway Module** - AUTOSAR Adaptive platform
3. **Infotainment System** - Custom platform
4. **ADAS Module** - ROS2 platform
5. **V2X Communication System** - AUTOSAR Adaptive, V2X project type
6. **OTA Update System** - Custom platform, OTA project type

### Scans (12)
- Multiple scans per project with various statuses (completed, failed)
- Scan results with rule IDs, severities, and file paths

### Vulnerabilities (29)
- Distributed across all projects
- Various severities: Critical, High, Medium, Low
- Different statuses: Open, Mitigated, Remediated
- Includes CWE IDs, CVSS scores, and ISO 21434 clause mappings

### Threats (10)
- Threat scenarios for each project
- Various threat levels and attack vectors
- Mitigation strategies included

### Compliance Checks (152)
- **ISO/SAE 21434**: 37 checks
- **UNECE R155**: 36 checks
- **UNECE R156**: 25 checks
- **AUTOSAR Security**: 24 checks
- **NIST CSF**: 26 checks
- **NIST 800-53**: 26 checks

Each compliance check includes:
- Compliance scores (0.0 to 1.0)
- Status (Compliant, Partial, Non-Compliant)
- Evidence items (linked vulnerabilities)
- Findings and gaps
- Clause mappings with detailed metadata

## How to Use

### 1. View Projects
- Go to **Projects** page
- You'll see 6 test projects with different types and platforms
- Each project has source_path configured

### 2. View Compliance Data
- Go to **Compliance** page
- See compliance checks for all standards
- View compliance scores and status

### 3. Download Compliance Reports
- Go to **Reports** page
- Select any project
- Download compliance reports:
  - **All Standards Report** (PDF/Excel) - Comprehensive overview
  - **Individual Standard Reports** - Detailed reports for each standard
  - Reports include compliance scores, status, and detailed findings

### 4. View Vulnerabilities
- Go to **Vulnerabilities** page
- See all vulnerabilities with their severity and status
- Filter by project or severity

### 5. View Threats
- Go to **Threats** page
- See threat scenarios and attack vectors
- View mitigation strategies

### 6. View Scans
- Go to **Scans** page
- See scan history and results
- View scan details and findings

## Regenerating Test Data

To regenerate test data (this will clear existing data):

```bash
cd /Users/personalrk/Documents/AutoDaifend
source venv/bin/activate
python scripts/create_comprehensive_test_data.py
```

## Test Scenarios

### Scenario 1: Download ISO/SAE 21434 Compliance Report
1. Go to Reports page
2. Select "ECU Main Controller" project
3. Click "PDF" or "Excel" under "ISO/SAE 21434"
4. Report will include compliance scores and detailed findings

### Scenario 2: View Compliance Scorecard
1. Go to Compliance page
2. Select a project
3. View compliance scores for all standards
4. See compliance percentages and average scores

### Scenario 3: Test All Standards Report
1. Go to Reports page
2. Select any project
3. Click "Download All Standards (PDF)" or "Download All Standards (Excel)"
4. Get comprehensive report covering all compliance standards

## Data Characteristics

- **Compliance Scores**: Range from 0.0 to 1.0, calculated based on vulnerability severity and remediation status
- **Status Distribution**: Mix of Compliant, Partial, and Non-Compliant statuses
- **Evidence**: Each compliance check links to relevant vulnerabilities
- **Clause Mappings**: Detailed mappings to ISO 21434, UNECE R155, and other standard clauses

## Notes

- Test data is designed to be realistic and comprehensive
- Compliance scores are calculated based on actual vulnerability data
- All compliance checks include proper clause mappings and evidence
- Reports can be generated in both PDF and Excel formats

