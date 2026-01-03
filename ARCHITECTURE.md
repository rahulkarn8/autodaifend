# Automotive Cybersecurity Platform - Architecture

## System Overview

The platform is built as a microservices architecture with the following core principles:
- **Zero Trust Security**: All services authenticate and authorize every request
- **Modular & Pluggable**: Scanner modules can be added/removed without core changes
- **Scalable**: Horizontal scaling for high-throughput analysis
- **Audit-Ready**: Complete audit trail for compliance and forensics

## Core Services

### 1. API Gateway Service
- FastAPI-based entry point
- Authentication & authorization (JWT + RBAC)
- Rate limiting & request validation
- Request routing to microservices

### 2. Scanner Service
- Pluggable scanner architecture
- Static analysis (code, firmware, binaries)
- Dynamic analysis (CAN bus, APIs, OTA)
- Support for: AUTOSAR Classic/Adaptive, ROS2, ECU firmware, V2X
- Rule-based + ML-based detection

### 3. Compliance Engine Service
- Compliance rule mapping (ISO/SAE 21434, UNECE R155/R156, AUTOSAR, NIST)
- Automated compliance checking
- Clause-level mapping
- Evidence collection

### 4. Threat Modeling Service
- AI-powered TARA (Threat Analysis and Risk Assessment)
- Attack tree generation
- Threat scenario mapping
- Risk scoring

### 5. Self-Healing Engine Service
- Remediation code generation
- OTA rollback strategies
- Policy hardening automation
- Fix verification via re-scanning

### 6. Reporting Service
- PDF report generation
- Risk heatmaps
- Compliance scorecards
- Executive dashboards

### 7. Audit Service
- Complete audit logging
- Security event tracking
- Compliance evidence storage
- Forensic analysis support

## Data Models

### Core Entities
- **Project**: Represents a vehicle/ECU/software component under analysis
- **Scan**: Represents a security scan execution
- **Vulnerability**: Identified security issue
- **Threat**: Potential attack scenario
- **ComplianceCheck**: Compliance requirement validation
- **Remediation**: Suggested or applied fix
- **AuditLog**: Security and compliance audit trail

## Technology Stack

- **Backend**: Python 3.11+, FastAPI, SQLAlchemy, Pydantic
- **Database**: PostgreSQL (primary), Redis (caching)
- **ML/AI**: scikit-learn, transformers (for threat modeling)
- **Security**: JWT, OAuth2, bcrypt, cryptography
- **Reporting**: ReportLab, matplotlib, pandas
- **Testing**: pytest, pytest-asyncio
- **Deployment**: Docker, Kubernetes-ready

## Security Architecture

### Zero Trust Principles
- All services require authentication
- Network segmentation
- Least privilege access
- Continuous verification

### RBAC Model
- Roles: Admin, Security Analyst, Auditor, Viewer
- Resource-based permissions
- Time-bound access tokens

### Secrets Management
- Vault integration (HashiCorp Vault or AWS Secrets Manager)
- Encrypted at rest
- Rotating credentials
- No secrets in code/logs

## API Design

RESTful APIs with OpenAPI 3.0 specification:
- `/api/v1/projects` - Project management
- `/api/v1/scans` - Scan execution and results
- `/api/v1/vulnerabilities` - Vulnerability management
- `/api/v1/compliance` - Compliance checking
- `/api/v1/threats` - Threat modeling
- `/api/v1/remediations` - Self-healing operations
- `/api/v1/reports` - Report generation
- `/api/v1/audit` - Audit logs

## Deployment Architecture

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
   │  Microservices (K8s Pods)        │
   │  - Scanner Service               │
   │  - Compliance Engine             │
   │  - Threat Modeling               │
   │  - Self-Healing Engine           │
   │  - Reporting Service             │
   └───┬──────────────────────────────┘
       │
   ┌───┴──────────────┐
   │  PostgreSQL      │
   │  Redis Cache     │
   └──────────────────┘
```

