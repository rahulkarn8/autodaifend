# Auto Daifend - Automotive Cybersecurity Platform

A production-grade platform for comprehensive automotive cybersecurity analysis, compliance checking, and automated remediation.

## Features

- 🔍 **Deep Security Analysis**: Static and dynamic analysis for vehicles and automotive software
- 🚗 **Multi-Platform Support**: AUTOSAR Classic, AUTOSAR Adaptive, ROS2, ECU firmware, OTA updates, V2X
- ✅ **Automated Compliance**: ISO/SAE 21434, UNECE R155, UNECE R156, AUTOSAR Security, NIST
- 🤖 **AI-Powered Threat Modeling**: Automated TARA, attack tree generation
- 🔧 **Self-Healing Security**: Automated remediation code generation and policy hardening
- 📊 **Executive Reporting**: Risk heatmaps, compliance scorecards, PDF reports
- 🔐 **Enterprise Security**: Zero trust, RBAC, full audit logging
- 🧠 **Explainable AI**: Plain English risk explanations and automotive attack scenarios

## Testing

For comprehensive testing instructions, see [TESTING_GUIDE.md](./TESTING_GUIDE.md)

Quick test:
```bash
# Create test data
source venv/bin/activate
python3 scripts/create_test_data.py

# Then access the UI at http://localhost:3000
# Login: admin / password
```

## Quick Start

### Prerequisites
- Python 3.11+
- PostgreSQL 14+
- Redis 6+
- Node.js 18+ (for frontend)
- Docker (optional)

### Installation

```bash
# Clone the repository
cd AutoDaifend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Set up environment variables
cp .env.example .env
# Edit .env with your configuration:
# - DATABASE_URL: PostgreSQL connection string
# - SECRET_KEY: Strong secret key for JWT tokens
# - REDIS_URL: Redis connection string

# Initialize database
alembic upgrade head

# Start the services
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

The frontend will be available at http://localhost:3000

### Docker Deployment

```bash
# Start all services (PostgreSQL, Redis, App)
docker-compose up -d

# View logs
docker-compose logs -f app

# Stop services
docker-compose down
```

**Note**: The frontend is not included in docker-compose. Run it separately for development.

## Access Points

### Backend API
- **API Docs (Swagger)**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc
- **Health Check**: http://localhost:8000/health

### Frontend Application
- **Web UI**: http://localhost:3000
- Login with your credentials to access the dashboard

## Core Services

### 1. Scanner Service
- **Static Code Analysis**: Pattern-based and ML-based detection for AUTOSAR, ROS2, and general code
- **Firmware Analysis**: Integrity checks, secret detection, versioning validation
- **Pluggable Architecture**: Easy to add custom scanners

### 2. Compliance Engine
- **Multi-Standard Support**: ISO/SAE 21434, UNECE R155/R156, AUTOSAR Security, NIST CSF
- **Clause-Level Mapping**: Direct mapping to specific compliance clauses
- **Automated Checking**: Continuous compliance validation
- **Evidence Collection**: Audit-ready evidence gathering

### 3. Threat Modeling (TARA)
- **AI-Powered Analysis**: Automated threat identification and risk assessment
- **Attack Scenarios**: Automotive-specific attack scenarios (CAN bus, OTA, V2X, ECU)
- **Risk Scoring**: Quantitative risk assessment
- **Mitigation Strategies**: Automated mitigation recommendations

### 4. Self-Healing Engine
- **Code Fix Generation**: AI-generated secure code replacements
- **Policy Hardening**: Automated security policy recommendations
- **OTA Rollback Strategies**: Safe rollback procedures for vulnerable updates
- **Isolation Strategies**: Network and process isolation recommendations
- **Auto-Verification**: Automatic re-scanning to verify fixes

### 5. Explainable AI
- **Plain English Explanations**: Human-readable risk descriptions
- **Automotive Context**: Vehicle-specific attack scenarios
- **Compliance Mapping**: Clause-level compliance explanations
- **Risk Heatmaps**: Visual risk distribution by component

### 6. Reporting Service
- **PDF Reports**: Comprehensive, audit-ready reports
- **Risk Heatmaps**: Visual risk distribution
- **Compliance Scorecards**: Standard-by-standard compliance status
- **Executive Summaries**: High-level risk overviews

## API Endpoints

### Authentication
- `POST /api/v1/auth/register` - Register new user (admin only)
- `POST /api/v1/auth/login` - Login and get access token
- `GET /api/v1/auth/me` - Get current user info

### Projects
- `POST /api/v1/projects` - Create project
- `GET /api/v1/projects` - List projects
- `GET /api/v1/projects/{id}` - Get project details
- `PUT /api/v1/projects/{id}` - Update project
- `DELETE /api/v1/projects/{id}` - Delete project

### Scans
- `POST /api/v1/scans` - Create and start scan
- `GET /api/v1/scans` - List scans
- `GET /api/v1/scans/{id}` - Get scan details
- `GET /api/v1/scans/{id}/results` - Get scan results

### Vulnerabilities
- `GET /api/v1/vulnerabilities` - List vulnerabilities
- `GET /api/v1/vulnerabilities/{id}` - Get vulnerability details
- `GET /api/v1/vulnerabilities/{id}/explain` - Get AI explanation
- `PUT /api/v1/vulnerabilities/{id}` - Update vulnerability

### Compliance
- `POST /api/v1/compliance/check` - Run compliance check
- `GET /api/v1/compliance/scorecard/{project_id}` - Get scorecard
- `GET /api/v1/compliance/checks` - List compliance checks
- `GET /api/v1/compliance/checks/{id}/explain` - Get AI explanation

### Threats
- `POST /api/v1/threats/analyze` - Perform TARA analysis
- `GET /api/v1/threats` - List threats
- `GET /api/v1/threats/{id}` - Get threat details
- `GET /api/v1/threats/{id}/explain` - Get AI explanation

### Remediations
- `POST /api/v1/remediations/generate/{vulnerability_id}` - Generate remediation
- `POST /api/v1/remediations/batch-generate` - Batch generate remediations
- `POST /api/v1/remediations/{id}/apply` - Apply remediation
- `GET /api/v1/remediations` - List remediations

### Reports
- `GET /api/v1/reports/comprehensive/{project_id}` - Generate PDF report
- `GET /api/v1/reports/heatmap/{project_id}` - Generate risk heatmap
- `GET /api/v1/reports/scorecard/{project_id}` - Get compliance scorecard

### Audit
- `GET /api/v1/audit` - List audit logs
- `GET /api/v1/audit/{id}` - Get audit log details

## Usage Example

```python
import requests

# 1. Login
response = requests.post("http://localhost:8000/api/v1/auth/login", data={
    "username": "admin",
    "password": "password"
})
token = response.json()["access_token"]
headers = {"Authorization": f"Bearer {token}"}

# 2. Create Project
project_data = {
    "name": "ECU Firmware v1.0",
    "project_type": "firmware",
    "platform_type": "autosar_classic",
    "version": "1.0.0"
}
project = requests.post("http://localhost:8000/api/v1/projects", json=project_data, headers=headers).json()

# 3. Run Scan
scan_data = {
    "project_id": project["id"],
    "scan_type": "static_code",
    "configuration": {"source_path": "/path/to/source"}
}
scan = requests.post("http://localhost:8000/api/v1/scans", json=scan_data, headers=headers).json()

# 4. Check Compliance
compliance = requests.post(
    "http://localhost:8000/api/v1/compliance/check",
    params={"project_id": project["id"], "standard": "iso_sae_21434"},
    headers=headers
).json()

# 5. Generate Remediation
vuln_id = "..."  # From scan results
remediation = requests.post(
    f"http://localhost:8000/api/v1/remediations/generate/{vuln_id}",
    headers=headers
).json()

# 6. Generate Report
report = requests.get(
    f"http://localhost:8000/api/v1/reports/comprehensive/{project['id']}",
    headers=headers
)
with open("report.pdf", "wb") as f:
    f.write(report.content)
```

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for detailed system design.

## Security

- **Zero Trust**: All services require authentication
- **RBAC**: Role-based access control (Admin, Security Analyst, Auditor, Viewer)
- **Audit Logging**: Complete audit trail for compliance and forensics
- **Secrets Management**: Vault integration for secure credential storage
- **JWT Authentication**: Secure token-based authentication
- **HTTPS Ready**: Production-ready security headers

## Development

```bash
# Run tests
pytest

# Format code
black app/

# Lint code
flake8 app/

# Type checking
mypy app/
```

## License

Proprietary - Automotive Cybersecurity Platform

