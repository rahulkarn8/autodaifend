# Auto Daifend - Testing Guide

This guide will help you test all features of the Auto Daifend platform.

## 🚀 Quick Start

### 1. Start the Platform

**Terminal 1 - Backend:**
```bash
cd /Users/personalrk/Documents/AutoDaifend
source venv/bin/activate
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**Terminal 2 - Frontend:**
```bash
cd /Users/personalrk/Documents/AutoDaifend/frontend
npm run dev
```

### 2. Access Points

- **Frontend UI**: http://localhost:3000
- **Backend API**: http://localhost:8000
- **API Documentation**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/health

### 3. Create Admin User (if not exists)

```bash
cd /Users/personalrk/Documents/AutoDaifend
source venv/bin/activate
python3 -c "
from app.core.database import SessionLocal
from app.models.user import User
from app.core.security import get_password_hash

db = SessionLocal()
try:
    user = User(
        username='admin',
        email='admin@autodaifend.com',
        hashed_password=get_password_hash('password'),
        full_name='Admin User',
        roles=['admin'],
        is_active=True
    )
    db.add(user)
    db.commit()
    print('✅ Admin user created!')
    print('   Username: admin')
    print('   Password: password')
except Exception as e:
    print(f'User may already exist: {e}')
db.close()
"
```

## 📋 Test Scenarios

### Test 1: Login & Authentication

1. **Navigate to**: http://localhost:3000
2. **Login with**:
   - Username: `admin`
   - Password: `password`
3. **Expected**: Redirect to Dashboard with dark theme and Daifend logo

**Test Cases:**
- ✅ Valid credentials → Success
- ✅ Invalid password → Error message
- ✅ Invalid username → Error message
- ✅ Logout → Redirect to login

---

### Test 2: Create Test Data

Run this script to create sample projects, scans, and vulnerabilities:

```bash
cd /Users/personalrk/Documents/AutoDaifend
source venv/bin/activate
python3 scripts/create_test_data.py
```

Or manually via the UI:

#### 2.1 Create a Project

1. Navigate to **Projects** page
2. Click **"Add Project"** button
3. Fill in:
   - **Name**: `ECU Firmware v2.1`
   - **Description**: `Main ECU firmware for vehicle control`
   - **Platform Type**: `AUTOSAR Classic`
   - **Target**: `ECU_MAIN`
4. Click **"Create"**
5. **Expected**: Project appears in the list

#### 2.2 Run a Scan

1. Go to **Scans** page
2. Click **"New Scan"**
3. Select the project you created
4. Choose **Scan Type**: `static_code`
5. Click **"Start Scan"**
6. **Expected**: Scan status changes to "running" then "completed"

---

### Test 3: Dashboard Features

1. **Navigate to**: Dashboard (home page)
2. **Check**:
   - ✅ Statistics cards (Total Projects, Vulnerabilities, etc.)
   - ✅ Risk Heatmap chart
   - ✅ Recent Projects list
   - ✅ Click on stat cards → Navigate to respective pages

**Expected Results:**
- All cards display correct counts
- Charts render properly with dark theme
- Navigation works correctly

---

### Test 4: Projects Management

#### 4.1 View Projects
1. Navigate to **Projects**
2. **Expected**: List of all projects with details

#### 4.2 Create Project
1. Click **"Add Project"**
2. Fill form and submit
3. **Expected**: New project appears in list

#### 4.3 View Project Details
1. Click on any project
2. **Expected**: Project detail page shows:
   - Project information
   - Associated scans
   - Vulnerabilities
   - Compliance status

#### 4.4 Edit Project
1. Click edit icon on a project
2. Modify details
3. Save
4. **Expected**: Changes reflected in list

#### 4.5 Delete Project
1. Click delete icon
2. Confirm deletion
3. **Expected**: Project removed from list

---

### Test 5: Scans

#### 5.1 View Scans
1. Navigate to **Scans**
2. **Expected**: List of all scans with status

#### 5.2 Create New Scan
1. Click **"New Scan"**
2. Select:
   - Project
   - Scan Type (static_code, firmware, can_bus, etc.)
3. Click **"Start Scan"**
4. **Expected**: Scan appears with "running" status

#### 5.3 View Scan Results
1. Click on a completed scan
2. **Expected**: Scan details show:
   - Scan metadata
   - Findings
   - Vulnerabilities discovered

---

### Test 6: Vulnerabilities

#### 6.1 View Vulnerabilities
1. Navigate to **Vulnerabilities**
2. **Expected**: List with severity, status, CVSS scores

#### 6.2 Filter Vulnerabilities
1. Use filters:
   - Severity (Critical, High, Medium, Low)
   - Status (Open, Fixed, In Progress)
2. **Expected**: List updates based on filters

#### 6.3 View Vulnerability Details
1. Click on any vulnerability
2. **Expected**: Detail page shows:
   - Description
   - Attack scenario
   - Impact
   - AI explanation
   - Location (file path, line number)
   - Remediations

#### 6.4 Generate Remediation
1. On vulnerability detail page
2. Click **"Generate Remediation"**
3. **Expected**: Remediation created and displayed

---

### Test 7: Compliance

#### 7.1 View Compliance Status
1. Navigate to **Compliance**
2. **Expected**: Compliance standards listed:
   - ISO/SAE 21434
   - UNECE R155
   - UNECE R156
   - AUTOSAR Security
   - NIST

#### 7.2 Check Compliance Details
1. Click on a compliance standard
2. **Expected**: Shows:
   - Overall compliance score
   - Requirement status
   - Evidence
   - Gaps

---

### Test 8: Threats

#### 8.1 View Threats
1. Navigate to **Threats**
2. **Expected**: List of threats with:
   - Threat level
   - Attack vectors
   - Affected components

#### 8.2 View Threat Details
1. Click on a threat
2. **Expected**: Shows:
   - Threat description
   - Attack tree
   - Mitigation strategies
   - Related vulnerabilities

---

### Test 9: Remediations

#### 9.1 View Remediations
1. Navigate to **Remediations**
2. **Expected**: List of all remediations

#### 9.2 View Remediation Details
1. Click on a remediation
2. **Expected**: Shows:
   - Generated code fix
   - Status
   - Verification results
   - Application history

---

### Test 10: Reports

#### 10.1 Generate Report
1. Navigate to **Reports**
2. Select:
   - Report type (Executive, Technical, Compliance)
   - Project
   - Date range
3. Click **"Generate Report"**
4. **Expected**: Report generated and downloadable

#### 10.2 View Report
1. Click on a generated report
2. **Expected**: PDF or HTML report opens

---

### Test 11: Audit Logs

1. Navigate to **Audit Logs**
2. **Expected**: List of all security events:
   - User actions
   - System events
   - Access logs
   - Compliance checks

---

## 🧪 API Testing

### Using the Interactive API Docs

1. Navigate to: http://localhost:8000/docs
2. Click **"Authorize"** button
3. Login with:
   - Username: `admin`
   - Password: `password`
4. Test endpoints directly in the browser

### Using cURL

```bash
# Get access token
TOKEN=$(curl -X POST "http://localhost:8000/api/v1/auth/login" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=admin&password=password" | jq -r '.access_token')

# Get projects
curl -X GET "http://localhost:8000/api/v1/projects" \
  -H "Authorization: Bearer $TOKEN"

# Create a project
curl -X POST "http://localhost:8000/api/v1/projects" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Test ECU",
    "description": "Test project",
    "platform_type": "AUTOSAR_Classic",
    "target": "ECU_TEST"
  }'
```

### Using Python Requests

```python
import requests

BASE_URL = "http://localhost:8000/api/v1"

# Login
response = requests.post(
    f"{BASE_URL}/auth/login",
    data={"username": "admin", "password": "password"}
)
token = response.json()["access_token"]
headers = {"Authorization": f"Bearer {token}"}

# Get projects
projects = requests.get(f"{BASE_URL}/projects", headers=headers)
print(projects.json())

# Create project
project_data = {
    "name": "Test Project",
    "description": "Test description",
    "platform_type": "AUTOSAR_Classic",
    "target": "ECU_TEST"
}
response = requests.post(
    f"{BASE_URL}/projects",
    json=project_data,
    headers=headers
)
print(response.json())
```

---

## 📊 Test Data Creation Script

Create a file `scripts/create_test_data.py`:

```python
#!/usr/bin/env python3
"""Script to create test data for Auto Daifend."""

from app.core.database import SessionLocal
from app.models.project import Project
from app.models.scan import Scan, ScanResult
from app.models.vulnerability import Vulnerability
from app.models.threat import Threat
from app.models.compliance import ComplianceCheck, ComplianceStatus
from datetime import datetime, timedelta
import random

db = SessionLocal()

try:
    # Create test projects
    projects = []
    project_names = [
        "ECU Main Controller",
        "Gateway Module",
        "Infotainment System",
        "ADAS Module",
        "Battery Management"
    ]
    
    for name in project_names:
        project = Project(
            name=name,
            description=f"Test project: {name}",
            platform_type=random.choice(["AUTOSAR_Classic", "AUTOSAR_Adaptive", "ROS2"]),
            target=name.replace(" ", "_").upper(),
            created_at=datetime.utcnow() - timedelta(days=random.randint(1, 30))
        )
        db.add(project)
        projects.append(project)
    
    db.commit()
    print(f"✅ Created {len(projects)} projects")
    
    # Create scans
    scans = []
    for project in projects:
        scan = Scan(
            project_id=project.id,
            scan_type=random.choice(["static_code", "firmware", "can_bus"]),
            status=random.choice(["completed", "running", "failed"]),
            started_at=datetime.utcnow() - timedelta(hours=random.randint(1, 24))
        )
        db.add(scan)
        scans.append(scan)
    
    db.commit()
    print(f"✅ Created {len(scans)} scans")
    
    # Create vulnerabilities
    severities = ["critical", "high", "medium", "low"]
    statuses = ["open", "fixed", "in_progress"]
    
    for project in projects:
        for i in range(random.randint(2, 5)):
            vuln = Vulnerability(
                project_id=project.id,
                title=f"Security Issue {i+1} in {project.name}",
                description=f"Test vulnerability description for {project.name}",
                severity=random.choice(severities),
                status=random.choice(statuses),
                cvss_score=round(random.uniform(3.0, 9.5), 1),
                cwe_id=random.randint(100, 900),
                file_path=f"/src/{project.name.lower().replace(' ', '_')}/module_{i}.c",
                line_number=random.randint(10, 500),
                created_at=datetime.utcnow() - timedelta(days=random.randint(1, 20))
            )
            db.add(vuln)
    
    db.commit()
    print("✅ Created vulnerabilities")
    
    # Create threats
    threat_levels = ["critical", "high", "medium"]
    for project in projects:
        threat = Threat(
            project_id=project.id,
            title=f"Attack Vector: {project.name}",
            description=f"Potential attack scenario for {project.name}",
            threat_level=random.choice(threat_levels),
            attack_vector="Network, Physical",
            created_at=datetime.utcnow() - timedelta(days=random.randint(1, 15))
        )
        db.add(threat)
    
    db.commit()
    print("✅ Created threats")
    
    # Create compliance checks
    standards = ["ISO_SAE_21434", "UNECE_R155", "UNECE_R156", "AUTOSAR_Security", "NIST"]
    for project in projects:
        for standard in standards:
            status = ComplianceStatus(
                project_id=project.id,
                standard=standard,
                overall_status=random.choice(["compliant", "non_compliant", "partial"]),
                compliance_score=random.randint(60, 100),
                last_checked=datetime.utcnow() - timedelta(days=random.randint(1, 10))
            )
            db.add(status)
    
    db.commit()
    print("✅ Created compliance checks")
    
    print("\n✅ Test data creation complete!")
    print(f"   Projects: {len(projects)}")
    print(f"   Scans: {len(scans)}")
    print(f"   Vulnerabilities: {len(db.query(Vulnerability).all())}")
    print(f"   Threats: {len(db.query(Threat).all())}")
    print(f"   Compliance Checks: {len(db.query(ComplianceStatus).all())}")
    
except Exception as e:
    print(f"❌ Error: {e}")
    db.rollback()
finally:
    db.close()
```

Run it:
```bash
cd /Users/personalrk/Documents/AutoDaifend
source venv/bin/activate
python3 scripts/create_test_data.py
```

---

## ✅ Checklist

### Core Features
- [ ] Login/Logout works
- [ ] Dashboard displays correctly
- [ ] Projects CRUD operations
- [ ] Scans can be created and viewed
- [ ] Vulnerabilities are displayed
- [ ] Compliance status is shown
- [ ] Threats are listed
- [ ] Remediations can be generated
- [ ] Reports can be generated
- [ ] Audit logs are visible

### UI/UX
- [ ] Dark theme applied correctly
- [ ] Daifend logo appears
- [ ] Navigation works
- [ ] Forms validate input
- [ ] Error messages display
- [ ] Loading states show
- [ ] Responsive design works

### API
- [ ] All endpoints accessible
- [ ] Authentication required
- [ ] Authorization works (RBAC)
- [ ] Error handling works
- [ ] Data validation works

---

## 🐛 Common Issues

### Issue: "Cannot connect to backend"
**Solution**: Ensure backend is running on port 8000

### Issue: "Login fails"
**Solution**: Create admin user using the script above

### Issue: "No data showing"
**Solution**: Run the test data creation script

### Issue: "CORS errors"
**Solution**: Check backend CORS settings in `app/main.py`

---

## 📝 Notes

- All test data is stored in SQLite database (`autodaifend.db`)
- To reset: Delete `autodaifend.db` and restart backend
- API documentation available at `/docs`
- All timestamps are in UTC

Happy Testing! 🚗🔒

