#!/usr/bin/env python3
"""Script to create test data for Auto Daifend."""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import SessionLocal
from app.models.project import Project
from app.models.scan import Scan, ScanResult
from app.models.vulnerability import Vulnerability
from app.models.threat import Threat
from app.models.compliance import ComplianceStatus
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
    
    vuln_count = 0
    for project in projects:
        for i in range(random.randint(2, 5)):
            vuln = Vulnerability(
                project_id=project.id,
                title=f"Security Issue {i+1} in {project.name}",
                description=f"Test vulnerability description for {project.name}. This is a sample security issue that needs attention.",
                severity=random.choice(severities),
                status=random.choice(statuses),
                cvss_score=round(random.uniform(3.0, 9.5), 1),
                cwe_id=random.randint(100, 900),
                file_path=f"/src/{project.name.lower().replace(' ', '_')}/module_{i}.c",
                line_number=random.randint(10, 500),
                created_at=datetime.utcnow() - timedelta(days=random.randint(1, 20))
            )
            db.add(vuln)
            vuln_count += 1
    
    db.commit()
    print(f"✅ Created {vuln_count} vulnerabilities")
    
    # Create threats
    threat_levels = ["critical", "high", "medium"]
    threat_count = 0
    for project in projects:
        threat = Threat(
            project_id=project.id,
            title=f"Attack Vector: {project.name}",
            description=f"Potential attack scenario for {project.name}. This threat represents a security risk that could be exploited.",
            threat_level=random.choice(threat_levels),
            attack_vector="Network, Physical",
            created_at=datetime.utcnow() - timedelta(days=random.randint(1, 15))
        )
        db.add(threat)
        threat_count += 1
    
    db.commit()
    print(f"✅ Created {threat_count} threats")
    
    # Create compliance checks
    standards = ["ISO_SAE_21434", "UNECE_R155", "UNECE_R156", "AUTOSAR_Security", "NIST"]
    compliance_count = 0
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
            compliance_count += 1
    
    db.commit()
    print(f"✅ Created {compliance_count} compliance checks")
    
    print("\n" + "="*50)
    print("✅ Test data creation complete!")
    print("="*50)
    print(f"   Projects: {len(projects)}")
    print(f"   Scans: {len(scans)}")
    print(f"   Vulnerabilities: {vuln_count}")
    print(f"   Threats: {threat_count}")
    print(f"   Compliance Checks: {compliance_count}")
    print("\nYou can now test the platform at http://localhost:3000")
    
except Exception as e:
    print(f"❌ Error: {e}")
    import traceback
    traceback.print_exc()
    db.rollback()
finally:
    db.close()

