# Auto Daifend - Comprehensive Platform Documentation

**Version:** 1.0  
**Date:** December 2025  
**Platform:** Automotive Cybersecurity Platform

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Platform Overview](#platform-overview)
3. [System Architecture](#system-architecture)
4. [Core Features](#core-features)
5. [User Flows](#user-flows)
6. [API Reference](#api-reference)
7. [Data Models](#data-models)
8. [Security Architecture](#security-architecture)
9. [Compliance Features](#compliance-features)
10. [Advanced Features](#advanced-features)
11. [Deployment Guide](#deployment-guide)
12. [Appendix](#appendix)

---

## Executive Summary

**Auto Daifend** is a production-grade automotive cybersecurity platform designed to provide comprehensive security analysis, compliance checking, and automated remediation for automotive systems. The platform supports multiple automotive platforms including AUTOSAR Classic/Adaptive, ROS2, ECU firmware, OTA updates, and V2X communications.

### Key Capabilities

- **Deep Security Analysis**: Static and dynamic analysis for vehicles and automotive software
- **Multi-Platform Support**: AUTOSAR Classic, AUTOSAR Adaptive, ROS2, ECU firmware, OTA, V2X
- **Automated Compliance**: ISO/SAE 21434, UNECE R155/R156, AUTOSAR Security, NIST CSF
- **AI-Powered Threat Modeling**: Automated TARA, attack tree generation
- **Self-Healing Security**: Automated remediation code generation and policy hardening
- **Executive Reporting**: Risk heatmaps, compliance scorecards, PDF reports
- **Enterprise Security**: Zero trust, RBAC, full audit logging
- **Quantum-Ready Crypto**: Post-quantum cryptography inventory and migration planning
- **Case Builder**: Structured argumentation engine for compliance cases
- **Plan Generator**: Automated cybersecurity plan generation

---

## Platform Overview

### Technology Stack

**Backend:**
- Python 3.11+
- FastAPI (async API framework)
- SQLAlchemy (ORM)
- PostgreSQL (primary database)
- Redis (caching layer)
- Pydantic (data validation)

**Frontend:**
- React 18 with TypeScript
- Material-UI (MUI) components
- React Router (navigation)
- React Query (data fetching)
- Recharts (visualizations)
- Zustand (state management)
- Vite (build tool)

**Security:**
- JWT authentication
- OAuth2 support
- bcrypt (password hashing)
- cryptography (encryption)

**AI/ML:**
- scikit-learn (ML models)
- transformers (LLM support)
- OpenAI/Anthropic integration

**Reporting:**
- ReportLab (PDF generation)
- matplotlib (visualizations)
- pandas (data processing)

### System Requirements

- **Backend**: Python 3.11+, PostgreSQL 14+, Redis 6+
- **Frontend**: Node.js 18+, modern web browser
- **Deployment**: Docker, Kubernetes-ready

---

## System Architecture

### Microservices Architecture

The platform follows a microservices architecture with the following principles:

- **Zero Trust Security**: All services authenticate and authorize every request
- **Modular & Pluggable**: Scanner modules can be added/removed without core changes
- **Scalable**: Horizontal scaling for high-throughput analysis
- **Audit-Ready**: Complete audit trail for compliance and forensics

### Core Services

#### 1. API Gateway Service
- FastAPI-based entry point
- Authentication & authorization (JWT + RBAC)
- Rate limiting & request validation
- Request routing to microservices

#### 2. Scanner Service
- Pluggable scanner architecture
- Static analysis (code, firmware, binaries)
- Dynamic analysis (CAN bus, APIs, OTA)
- Support for: AUTOSAR Classic/Adaptive, ROS2, ECU firmware, V2X
- Rule-based + ML-based detection

#### 3. Compliance Engine Service
- Compliance rule mapping (ISO/SAE 21434, UNECE R155/R156, AUTOSAR, NIST)
- Automated compliance checking
- Clause-level mapping
- Evidence collection

#### 4. Threat Modeling Service
- AI-powered TARA (Threat Analysis and Risk Assessment)
- Attack tree generation
- Threat scenario mapping
- Risk scoring

#### 5. Self-Healing Engine Service
- Remediation code generation
- OTA rollback strategies
- Policy hardening automation
- Fix verification via re-scanning

#### 6. Reporting Service
- PDF report generation
- Risk heatmaps
- Compliance scorecards
- Executive dashboards

#### 7. Audit Service
- Complete audit logging
- Security event tracking
- Compliance evidence storage
- Forensic analysis support

### Deployment Architecture

```
┌─────────────┐
│  API Gateway│
└──────┬──────┘
       │
   ┌───┴───┐
   │  LB   │
   └───┬───┘
       │
   ┌───┴──────────────────────────────┐
   │  Microservices (K8s Pods)      │
   │  - Scanner Service              │
   │  - Compliance Engine           │
   │  - Threat Modeling              │
   │  - Self-Healing Engine          │
   │  - Reporting Service            │
   └───┬──────────────────────────────┘
       │
   ┌───┴──────────────┐
   │  PostgreSQL      │
   │  Redis Cache     │
   └──────────────────┘
```

---

## Core Features

### 1. Project Management

**Purpose**: Manage automotive projects (vehicles, ECUs, software components)

**Features:**
- Create, read, update, delete projects
- Project types: firmware, software, vehicle, ota, v2x
- Platform types: autosar_classic, autosar_adaptive, ros2, generic
- Version tracking
- Manufacturer and model information
- Source code path management
- Project status tracking

**User Flow:**
1. Navigate to Projects page
2. Click "Create New Project"
3. Fill in project details (name, type, platform, version, etc.)
4. Set source code path
5. Save project
6. View project details with tabs: Overview, Scans, Vulnerabilities, Threats, Compliance, Plans, Cases

### 2. Security Scanning

**Purpose**: Comprehensive security analysis of automotive code and firmware

**Scan Types:**

#### Static Code Scanner
- **AUTOSAR Classic/Adaptive Patterns**: 10+ security rules
- **ROS2 Security Patterns**: 8+ security rules
- **General Security Patterns**: CWE mapping, CVSS scoring
- **Rule IDs**: AUTOSAR-ADAPT-001 to AUTOSAR-ADAPT-010, ROS2-001 to ROS2-008
- **CWE Mapping**: Each rule maps to Common Weakness Enumeration IDs
- **ISO 21434 Compliance**: References to specific ISO/SAE 21434 clauses
- **Remediation Suggestions**: Detailed code-level remediation guidance

#### Firmware Scanner
- Integrity verification checks
- Secret detection (hardcoded keys, credentials)
- Versioning validation
- Binary analysis

#### V2X Security Scanner
- V2X message security analysis
- Certificate validation
- Communication protocol security
- DSRC/C-V2X security patterns

#### OTA Security Scanner
- Update package integrity
- Signature verification
- Rollback mechanism validation
- Secure update channel analysis

#### Crypto Inventory Scanner
- Cryptographic algorithm detection (RSA, ECC, AES, SHA, TLS)
- Library identification (OpenSSL, mbedTLS, wolfSSL)
- Quantum-readiness assessment
- Crypto-BOM generation

**User Flow:**
1. Navigate to project detail page
2. Click "Start New Scan"
3. Select scan type (static_code, firmware, v2x, ota, crypto_inventory)
4. Configure scan parameters
5. Start scan
6. Monitor scan progress
7. View scan results
8. Review findings and vulnerabilities

### 3. Vulnerability Management

**Purpose**: Track and manage identified security vulnerabilities

**Features:**
- Automatic vulnerability creation from scan results
- Vulnerability severity levels: Critical, High, Medium, Low
- CVSS scoring
- CWE/CVE mapping
- File path and line number tracking
- Component identification
- Attack scenario descriptions
- Impact and exploitability assessment
- Vulnerability status tracking (open, in_progress, remediated, closed)
- AI-powered explanations
- Remediation generation

**User Flow:**
1. View vulnerabilities list (filtered by project, severity, status)
2. Click on vulnerability to view details
3. Review AI explanation
4. Generate remediation
5. Apply remediation
6. Verify fix with regression scan

### 4. Threat Modeling (TARA)

**Purpose**: Automated Threat Analysis and Risk Assessment

**Features:**
- AI-powered threat identification
- Threat scenarios:
  - CAN Bus attacks
  - OTA update attacks
  - V2X attacks
  - ECU firmware attacks
  - Network attacks
- Risk scoring (quantitative)
- Threat levels: Critical, High, Medium, Low
- Attack path generation
- Mitigation strategies
- Affected components tracking
- Attacker profile assessment
- AI explanations

**Threat Types:**
- **V2X Threats**: Message spoofing, certificate manipulation, location tracking
- **OTA Threats**: Malicious update injection, rollback attacks, signature bypass
- **Quantum Threats**: Store-now decrypt-later attacks, quantum window assessment

**User Flow:**
1. Navigate to Threats page
2. Click "Analyze Threats" for a project
3. Review generated threats
4. View threat details (attack path, risk score, mitigation)
5. Review AI explanation
6. Link threats to vulnerabilities

### 5. Compliance Engine

**Purpose**: Automated compliance checking against automotive security standards

**Supported Standards:**
- **ISO/SAE 21434**: Road vehicles — Cybersecurity engineering
- **UNECE R155**: Cybersecurity Management System (CSMS)
- **UNECE R156**: Software Update Management System (SUMS)
- **AUTOSAR Security**: AUTOSAR security guidelines
- **NIST CSF**: NIST Cybersecurity Framework

**Features:**
- Clause-level mapping
- Automated compliance checking
- Compliance scorecards
- Evidence collection
- Gap analysis
- Compliance enforcement
- Continuous monitoring
- Compliance thresholds

**User Flow:**
1. Navigate to Compliance page
2. Select project and standard
3. Run compliance check
4. View compliance scorecard
5. Review clause-level mapping
6. Download compliance evidence
7. Generate compliance reports

### 6. Self-Healing Engine

**Purpose**: Automated remediation generation and application

**Remediation Types:**
- **Code Fix**: AI-generated secure code replacements
- **Policy Hardening**: Security policy recommendations
- **OTA Rollback**: Safe rollback procedures
- **Isolation**: Network and process isolation
- **Configuration**: Configuration changes
- **Patch**: Security patches

**Features:**
- AI-powered code fix generation
- LLM-based remediation (OpenAI, Anthropic, local models)
- Rule-based fallback
- Auto-verification via regression scanning
- Safety approval gates
- Dry-run mode
- Patch generation
- OTA rollback orchestration
- Fix verification loops
- Evidence auto-logging

**User Flow:**
1. Navigate to vulnerability detail page
2. Click "Generate Remediation"
3. Review generated remediation
4. Approve remediation (if required)
5. Apply remediation (with or without approval)
6. Verify fix with regression scan
7. Review verification results

### 7. Reporting

**Purpose**: Generate comprehensive, audit-ready reports

**Report Types:**
- **Comprehensive PDF Report**: Full project security analysis
- **Risk Heatmap**: Visual risk distribution (PNG)
- **Compliance Scorecard**: Standard-by-standard compliance status (JSON)
- **Compliance Reports**: PDF and Excel formats with scores
- **Executive Summary**: High-level risk overview

**Features:**
- PDF generation with ReportLab
- Risk visualization
- Compliance scoring
- Evidence inclusion
- Customizable templates
- Batch report generation

**User Flow:**
1. Navigate to Reports page
2. Select project
3. Choose report type
4. Configure report options
5. Generate report
6. Download report (PDF, PNG, JSON, Excel)

### 8. Audit Logging

**Purpose**: Complete audit trail for compliance and forensics

**Features:**
- All security events logged
- User activity tracking
- Resource access logging
- Compliance evidence logging
- Forensic analysis support
- Event filtering and search
- Export capabilities

**User Flow:**
1. Navigate to Audit Logs page
2. Filter by event type, user, resource
3. View audit log details
4. Export audit logs

---

## Advanced Features

### 9. Quantum-Ready Crypto Suite

**Purpose**: Post-quantum cryptography inventory and migration planning

**Features:**

#### Threat Model
- Quantum threat scenarios (store-now decrypt-later)
- TARA fields: data_longevity, quantum_window, crypto_agility_level
- Asset identification: OTA signing keys, vehicle identity keys, V2X certs, TLS sessions

#### Crypto Inventory Scanner
- Detects cryptographic algorithms in:
  - C/C++ (OpenSSL, mbedTLS, wolfSSL)
  - Python (cryptography, PyOpenSSL)
  - Configuration files
- Generates Crypto-BOM JSON:
  - file, line, library, algorithm, key_size, curve
  - usage (signing/key exchange/encryption)
  - evidence
- Flags quantum-weak findings

#### PQC Policy Engine
- Policies: CLASSIC, HYBRID, PQC
- Context mapping: OTA, V2X, TLS, provisioning
- Compliance evidence artifacts (ISO/SAE 21434)
- Migration planning

#### Self-Healing Rules
- Generates remediation suggestions
- PR-ready patches:
  - Migrate TLS key exchange to hybrid (ECDHE + ML-KEM)
  - Migrate signing to hybrid (ECDSA + ML-DSA) for OTA bundles
  - Update config defaults and add tests
- Validation: unit tests, static re-scan, rollback strategy

**User Flow:**
1. Navigate to Quantum Crypto page
2. Run crypto inventory scan
3. View crypto findings
4. Review Crypto-BOM
5. Check PQC policy mapping
6. Generate remediation for quantum-weak findings
7. View compliance evidence

### 10. Cybersecurity Case Builder

**Purpose**: Build structured cybersecurity cases for compliance audits

**Features:**
- **Structured Argumentation Engine**: Claims, evidence, reasoning
- **Evidence Linking**: Links to work products (scans, vulnerabilities, remediations, compliance checks)
- **Multi-Supplier Case Stitching**: Combines evidence from multiple suppliers

**Case Structure:**
- **Case**: Represents a cybersecurity case (compliance audit, certification, legal)
- **CaseArgument**: Structured argumentation with:
  - Claim
  - Evidence
  - Reasoning
  - Assumptions
  - Counter-arguments
  - Strength assessment (strong, moderate, weak)
  - Confidence level (high, medium, low)
- **WorkProductLink**: Links work products to arguments
- **CaseStitch**: Links arguments from different suppliers

**Work Product Types:**
- scan, scan_result, vulnerability, remediation, compliance_check, threat_analysis, security_requirement, test_result, audit_log, document

**User Flow:**
1. Navigate to Cases page
2. Create new case
3. Add root argument
4. Link work products to arguments
5. Add child arguments
6. Stitch multi-supplier cases
7. Export case

### 11. Cybersecurity Plan Generator

**Purpose**: Automated cybersecurity plan generation

**Features:**
- **Item Relevance Determination**: Determines relevance of security items
- **Activity Planning & Scheduling**: Creates activities with timelines
- **Responsibility Assignment**: Assigns responsibilities to roles
- **Work-Product Tracking**: Tracks work products and their status

**Plan Types:**
- **Compliance Plan**: Generated from compliance requirements
- **Remediation Plan**: Generated from vulnerabilities
- **Custom Plan**: User-created plan

**Plan Structure:**
- **Plan**: Overall cybersecurity plan
- **Activity**: Individual activities with:
  - Status (not_started, in_progress, completed, blocked)
  - Start and end dates
  - Dependencies
- **WorkProduct**: Deliverables with:
  - Type (scan, vulnerability, remediation, compliance_check, document)
  - Status (pending, in_progress, completed, reviewed)
- **Responsibility**: Role assignments

**User Flow:**
1. Navigate to Plans page
2. Create plan (compliance, remediation, or custom)
3. Review generated activities
4. Link work products to activities
5. Assign responsibilities
6. Track plan progress
7. View plan details

---

## User Flows

### Flow 1: Complete Security Analysis Workflow

1. **Create Project**
   - Navigate to Projects
   - Create new project (ECU Firmware v1.0)
   - Set project type: firmware
   - Set platform: autosar_classic
   - Set source path

2. **Run Security Scan**
   - Navigate to project detail
   - Start new scan (static_code)
   - Monitor scan progress
   - View scan results

3. **Review Vulnerabilities**
   - Navigate to Vulnerabilities page
   - Filter by project
   - Review vulnerability details
   - Get AI explanation

4. **Generate Remediation**
   - Click "Generate Remediation"
   - Review generated code fix
   - Approve remediation (if required)
   - Apply remediation

5. **Verify Fix**
   - Run regression scan
   - Verify vulnerability is fixed
   - Review verification results

6. **Check Compliance**
   - Navigate to Compliance page
   - Run compliance check (ISO/SAE 21434)
   - Review compliance scorecard
   - Download compliance evidence

7. **Generate Report**
   - Navigate to Reports page
   - Generate comprehensive PDF report
   - Download report

### Flow 2: Threat Analysis Workflow

1. **Analyze Threats**
   - Navigate to Threats page
   - Click "Analyze Threats" for project
   - Review generated threats

2. **Review Threat Details**
   - Click on threat
   - Review attack path
   - Review risk score
   - Review mitigation strategies
   - Get AI explanation

3. **Link to Vulnerabilities**
   - Link threat to related vulnerabilities
   - Review threat-vulnerability relationships

### Flow 3: Compliance Audit Workflow

1. **Create Compliance Plan**
   - Navigate to Plans page
   - Generate compliance plan (ISO/SAE 21434)
   - Review generated activities

2. **Execute Activities**
   - Complete activities
   - Link work products
   - Update activity status

3. **Build Case**
   - Navigate to Cases page
   - Create new case
   - Add root argument
   - Link work products
   - Add child arguments

4. **Export Case**
   - Review case structure
   - Export case for audit

### Flow 4: Quantum Crypto Migration Workflow

1. **Run Crypto Inventory Scan**
   - Navigate to Quantum Crypto page
   - Run crypto inventory scan
   - Review crypto findings

2. **Review Crypto-BOM**
   - View Crypto-BOM JSON
   - Identify quantum-weak algorithms
   - Review PQC policy mapping

3. **Generate Remediation**
   - Select quantum-weak finding
   - Generate remediation
   - Review hybrid crypto migration plan

4. **Apply Remediation**
   - Apply code fixes
   - Verify with regression scan
   - Review compliance evidence

---

## API Reference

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
- `DELETE /api/v1/scans/{id}` - Delete scan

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
- `GET /api/v1/compliance/reports/{project_id}` - Generate compliance reports

### Threats

- `POST /api/v1/threats/analyze` - Perform TARA analysis
- `GET /api/v1/threats` - List threats
- `GET /api/v1/threats/{id}` - Get threat details
- `GET /api/v1/threats/{id}/explain` - Get AI explanation

### Remediations

- `POST /api/v1/remediations/generate/{vulnerability_id}` - Generate remediation
- `POST /api/v1/remediations/batch-generate` - Batch generate remediations
- `POST /api/v1/remediations/{id}/apply` - Apply remediation
- `POST /api/v1/remediations/{id}/approve` - Approve remediation
- `POST /api/v1/remediations/{id}/verify` - Verify remediation
- `GET /api/v1/remediations` - List remediations

### Reports

- `GET /api/v1/reports/comprehensive/{project_id}` - Generate PDF report
- `GET /api/v1/reports/heatmap/{project_id}` - Generate risk heatmap
- `GET /api/v1/reports/scorecard/{project_id}` - Get compliance scorecard
- `GET /api/v1/reports/compliance/{project_id}` - Generate compliance reports

### Cases

- `POST /api/v1/cases` - Create case
- `GET /api/v1/cases` - List cases
- `GET /api/v1/cases/{id}` - Get case details
- `POST /api/v1/cases/{id}/arguments` - Add argument
- `POST /api/v1/cases/{id}/link-work-product` - Link work product
- `POST /api/v1/cases/{id}/stitch` - Stitch multi-supplier case

### Plans

- `POST /api/v1/plans` - Create plan
- `POST /api/v1/plans/from-compliance` - Generate compliance plan
- `POST /api/v1/plans/from-remediation` - Generate remediation plan
- `GET /api/v1/plans` - List plans
- `GET /api/v1/plans/{id}` - Get plan details
- `POST /api/v1/plans/{id}/link-work-product` - Link work product

### Quantum Crypto

- `POST /api/v1/quantum-crypto/scan/{project_id}` - Run crypto inventory scan
- `GET /api/v1/quantum-crypto/findings/{project_id}` - List crypto findings
- `GET /api/v1/quantum-crypto/bom/{project_id}` - Get Crypto-BOM
- `GET /api/v1/quantum-crypto/compliance-evidence/{project_id}` - Get compliance evidence
- `POST /api/v1/quantum-crypto/remediation/{finding_id}` - Generate remediation
- `GET /api/v1/quantum-crypto/policy-mapping/{project_id}` - List PQC policy mappings

### Audit

- `GET /api/v1/audit` - List audit logs
- `GET /api/v1/audit/{id}` - Get audit log details

---

## Data Models

### Core Entities

#### Project
- id, name, description
- project_type (firmware, software, vehicle, ota, v2x)
- platform_type (autosar_classic, autosar_adaptive, ros2, generic)
- version, manufacturer, model
- source_path, status
- created_at, updated_at

#### Scan
- id, project_id
- scan_type (static_code, firmware, v2x, ota, crypto_inventory)
- status (pending, running, completed, failed)
- configuration (JSON)
- started_at, completed_at
- created_at, updated_at

#### ScanResult
- id, scan_id
- rule_id, severity
- file_path, line_number
- description, evidence
- cwe_id, cve_id
- created_at

#### Vulnerability
- id, project_id, scan_id
- title, description
- severity (critical, high, medium, low)
- status (open, in_progress, remediated, closed)
- cvss_score
- cwe_id, cve_id
- file_path, line_number
- component, attack_scenario
- impact, exploitability
- created_at, updated_at

#### Threat
- id, project_id
- title, description
- threat_level (critical, high, medium, low)
- status (identified, analyzed, mitigated, closed)
- damage_scenario, attack_path
- risk_score
- affected_components
- attack_vector, attacker_profile
- mitigation_strategies
- data_longevity_years, quantum_window_years, crypto_agility_level
- created_at, updated_at

#### ComplianceCheck
- id, project_id, requirement_id
- status (compliant, non_compliant, partial, not_applicable)
- compliance_score
- evidence (JSON)
- findings, gaps
- clause_mapping (JSON)
- checked_by, checked_at
- created_at, updated_at

#### Remediation
- id, vulnerability_id
- remediation_type (code_fix, policy_hardening, ota_rollback, isolation, patch, configuration)
- status (generated, applied, verified, failed, reverted)
- generated_code, original_code, code_diff
- policy_changes, configuration_changes
- ota_strategy, isolation_strategy
- verification_passed, verification_notes
- auto_generated
- applied_by, applied_at
- remediation_metadata (JSON)
- created_at, updated_at

#### Case
- id, project_id
- title, description
- status (draft, in_progress, review, approved, rejected, published)
- case_type
- created_at, updated_at

#### CaseArgument
- id, case_id, parent_argument_id
- claim, evidence, reasoning
- assumptions, counter_arguments
- strength (strong, moderate, weak)
- confidence (high, medium, low)
- created_at, updated_at

#### Plan
- id, project_id
- title, description
- status (draft, active, completed, cancelled)
- plan_type
- created_at, updated_at

#### Activity
- id, plan_id
- title, description
- status (not_started, in_progress, completed, blocked)
- start_date, end_date
- dependencies
- created_at, updated_at

#### WorkProduct
- id, activity_id
- work_product_type (scan, vulnerability, remediation, compliance_check, document)
- status (pending, in_progress, completed, reviewed)
- reference_id, reference_type
- created_at, updated_at

---

## Security Architecture

### Zero Trust Principles

- All services require authentication
- Network segmentation
- Least privilege access
- Continuous verification

### RBAC Model

**Roles:**
- **Admin**: Full system access
- **Security Analyst**: Security operations, remediation
- **Auditor**: Read-only access, audit logs
- **Viewer**: Limited read access

**Permissions:**
- Resource-based permissions
- Time-bound access tokens
- Role-based UI rendering

### Secrets Management

- Vault integration (HashiCorp Vault or AWS Secrets Manager)
- Encrypted at rest
- Rotating credentials
- No secrets in code/logs

### Authentication Flow

1. User submits credentials
2. Backend validates credentials
3. JWT token issued
4. Token included in subsequent requests
5. Token validated on each request
6. Role-based authorization checked

---

## Compliance Features

### ISO/SAE 21434 Compliance

**Clause Mapping:**
- 5.4.2: Cybersecurity management
- 6.4: Cybersecurity concept
- 6.5: Cybersecurity goals
- 7.5: Cybersecurity validation
- 8.5: Cybersecurity verification
- 9.5: Cybersecurity incident response

**Evidence Collection:**
- Threat analysis results
- Vulnerability assessments
- Remediation evidence
- Test results
- Audit logs

### UNECE R155 Compliance

**CSMS Requirements:**
- Cybersecurity management system
- Risk assessment
- Security testing
- Incident response
- Continuous monitoring

### UNECE R156 Compliance

**SUMS Requirements:**
- Software update management
- Update verification
- Rollback mechanisms
- Update security

### Compliance Enforcement

- Automated compliance gates
- Continuous monitoring
- Enforcement policies
- Compliance thresholds
- Non-compliance alerts

---

## Deployment Guide

### Local Development

**Backend:**
```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Set up environment variables
cp .env.example .env
# Edit .env with your configuration

# Initialize database
python scripts/recreate_db.py
python scripts/create_admin.py

# Start backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**Frontend:**
```bash
cd frontend
npm install
npm run dev
```

### Docker Deployment

```bash
# Start all services
docker-compose up -d

# View logs
docker-compose logs -f app

# Stop services
docker-compose down
```

### Production Deployment

1. **Database Setup**
   - PostgreSQL 14+ with proper configuration
   - Redis 6+ for caching
   - Backup strategy

2. **Application Deployment**
   - Use production WSGI server (Gunicorn)
   - Set up reverse proxy (Nginx)
   - Configure SSL/TLS
   - Set up monitoring

3. **Security Hardening**
   - Strong secret keys
   - Rate limiting
   - CORS configuration
   - Security headers

4. **Monitoring**
   - Application logs
   - Error tracking
   - Performance monitoring
   - Security monitoring

---

## Appendix

### A. Scanner Rules Reference

**AUTOSAR Adaptive Rules:**
- AUTOSAR-ADAPT-001: Unsafe memory operations
- AUTOSAR-ADAPT-002: Missing input validation for SOME/IP messages
- AUTOSAR-ADAPT-003: Hardcoded cryptographic keys or credentials
- AUTOSAR-ADAPT-004: Missing authentication in service communication
- AUTOSAR-ADAPT-005: Unencrypted sensitive data transmission
- AUTOSAR-ADAPT-006: Missing secure boot or integrity verification
- AUTOSAR-ADAPT-007: Insufficient logging and monitoring
- AUTOSAR-ADAPT-008: Weak cryptographic algorithms
- AUTOSAR-ADAPT-009: Missing secure update mechanism
- AUTOSAR-ADAPT-010: Insecure error handling exposing sensitive information

**ROS2 Rules:**
- ROS2-001: Unvalidated topic subscriptions
- ROS2-002: Missing access control for services
- ROS2-003: Unencrypted DDS communication
- ROS2-004: Insecure parameter handling
- ROS2-005: Missing node namespace isolation
- ROS2-006: Insecure launch file configuration
- ROS2-007: Missing QoS policy security
- ROS2-008: Insecure file system access

### B. Compliance Standards Reference

**ISO/SAE 21434:**
- Road vehicles — Cybersecurity engineering
- Full lifecycle cybersecurity management
- Risk-based approach

**UNECE R155:**
- Cybersecurity Management System (CSMS)
- Type approval requirements
- Continuous monitoring

**UNECE R156:**
- Software Update Management System (SUMS)
- Secure update mechanisms
- Rollback capabilities

**AUTOSAR Security:**
- AUTOSAR security guidelines
- Secure communication
- Secure boot

**NIST CSF:**
- Identify, Protect, Detect, Respond, Recover
- Framework for cybersecurity

### C. API Response Examples

**Project Response:**
```json
{
  "id": "uuid",
  "name": "ECU Firmware v1.0",
  "project_type": "firmware",
  "platform_type": "autosar_classic",
  "version": "1.0.0",
  "status": "active",
  "created_at": "2025-12-30T00:00:00Z"
}
```

**Vulnerability Response:**
```json
{
  "id": "uuid",
  "title": "Hardcoded cryptographic key",
  "severity": "high",
  "cvss_score": 7.5,
  "cwe_id": "CWE-798",
  "file_path": "src/crypto.c",
  "line_number": 45,
  "description": "Hardcoded cryptographic key found",
  "status": "open"
}
```

### D. Error Codes

- `400`: Bad Request
- `401`: Unauthorized
- `403`: Forbidden
- `404`: Not Found
- `409`: Conflict
- `500`: Internal Server Error

### E. Glossary

- **TARA**: Threat Analysis and Risk Assessment
- **CWE**: Common Weakness Enumeration
- **CVE**: Common Vulnerabilities and Exposures
- **CVSS**: Common Vulnerability Scoring System
- **CSMS**: Cybersecurity Management System
- **SUMS**: Software Update Management System
- **PQC**: Post-Quantum Cryptography
- **OTA**: Over-The-Air
- **V2X**: Vehicle-to-Everything
- **ECU**: Electronic Control Unit
- **RBAC**: Role-Based Access Control

---

**Document Version:** 1.0  
**Last Updated:** December 2025  
**Platform:** Auto Daifend - Automotive Cybersecurity Platform

