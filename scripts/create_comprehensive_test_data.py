#!/usr/bin/env python3
"""Comprehensive test data creation script for Auto Daifend."""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import SessionLocal
from app.models.project import Project, ProjectType, PlatformType
from app.models.scan import Scan, ScanType, ScanStatus, ScanResult
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity, VulnerabilityStatus
from app.models.threat import Threat, ThreatLevel
from app.models.compliance import ComplianceCheck, ComplianceStandard, ComplianceStatus
from app.models.user import User
from datetime import datetime, timedelta
import random
import uuid

db = SessionLocal()

# Sample data templates
VULNERABILITY_TITLES = [
    "Buffer Overflow in Communication Module",
    "Hardcoded Credentials in Configuration",
    "Missing Input Validation",
    "Weak Cryptographic Implementation",
    "Insecure Random Number Generation",
    "SQL Injection Vulnerability",
    "Cross-Site Scripting (XSS)",
    "Insecure Deserialization",
    "Missing Authentication",
    "Insufficient Session Management",
    "Insecure Direct Object Reference",
    "Security Misconfiguration",
    "Sensitive Data Exposure",
    "Missing Function Level Access Control",
    "Using Components with Known Vulnerabilities"
]

CWE_IDS = [
    "CWE-120", "CWE-121", "CWE-122", "CWE-20", "CWE-79", "CWE-89",
    "CWE-798", "CWE-330", "CWE-502", "CWE-306", "CWE-434", "CWE-327"
]

ISO_21434_CLAUSES = [
    {"id": "6.4.2.1", "title": "Memory safety requirements", "category": "Security Requirements"},
    {"id": "6.4.2.2", "title": "Input validation requirements", "category": "Security Requirements"},
    {"id": "6.4.3.1", "title": "Cryptographic key management", "category": "Cryptography"},
    {"id": "6.4.3.2", "title": "Secure communication protocols", "category": "Communication Security"},
    {"id": "7.2.1", "title": "Threat analysis and risk assessment", "category": "TARA"},
    {"id": "7.2.2", "title": "Attack path analysis", "category": "TARA"},
    {"id": "8.1.1", "title": "Security testing requirements", "category": "Security Testing"},
    {"id": "8.1.2", "title": "Penetration testing", "category": "Security Testing"},
    {"id": "9.1.1", "title": "Vulnerability management", "category": "Vulnerability Management"},
    {"id": "9.2.1", "title": "Incident response planning", "category": "Incident Response"},
]

UNECE_R155_CLAUSES = [
    {"id": "CSMS-1", "title": "Cybersecurity Management System", "category": "CSMS"},
    {"id": "CSMS-2", "title": "Risk Assessment", "category": "Risk Management"},
    {"id": "CSMS-3", "title": "Security by Design", "category": "Design"},
    {"id": "CSMS-4", "title": "Security Testing", "category": "Testing"},
    {"id": "CSMS-5", "title": "Vulnerability Management", "category": "Vulnerability Management"},
    {"id": "CSMS-6", "title": "Incident Response", "category": "Incident Response"},
    {"id": "CSMS-7", "title": "Software Updates", "category": "Updates"},
    {"id": "CSMS-8", "title": "Audit and Monitoring", "category": "Monitoring"},
]

def create_test_data():
    """Create comprehensive test data."""
    try:
        print("=" * 60)
        print("Creating Comprehensive Test Data for Auto Daifend")
        print("=" * 60)
        
        # Get or create admin user
        admin_user = db.query(User).filter(User.username == "admin").first()
        if not admin_user:
            print("⚠️  Admin user not found. Please create admin user first.")
            print("   Run: python scripts/create_admin.py")
            return
        
        # Clear existing test data (optional - comment out if you want to keep existing data)
        print("\n🗑️  Clearing existing test data...")
        from app.models.scan import ScanResult
        from app.models.remediation import Remediation
        
        # Delete in correct order to respect foreign keys
        db.query(Remediation).delete()
        db.query(ScanResult).delete()
        db.query(ComplianceCheck).delete()
        db.query(Threat).delete()
        db.query(Vulnerability).delete()
        db.query(Scan).delete()
        db.query(Project).delete()
        db.commit()
        print("✅ Cleared existing test data")
        
        # 1. Create Projects
        print("\n📁 Creating Projects...")
        projects = []
        project_configs = [
            {
                "name": "ECU Main Controller",
                "description": "Main ECU controller for vehicle powertrain",
                "project_type": ProjectType.ECU,
                "platform_type": PlatformType.AUTOSAR_CLASSIC,
                "version": "1.2.3",
                "manufacturer": "AutoTech",
                "model": "ECU-MC-2024"
            },
            {
                "name": "Gateway Module",
                "description": "Central gateway for vehicle network communication",
                "project_type": ProjectType.ECU,
                "platform_type": PlatformType.AUTOSAR_ADAPTIVE,
                "version": "2.1.0",
                "manufacturer": "ConnectCar",
                "model": "GW-ADAPT-2024"
            },
            {
                "name": "Infotainment System",
                "description": "In-vehicle infotainment and connectivity system",
                "project_type": ProjectType.SOFTWARE,
                "platform_type": PlatformType.CUSTOM,
                "version": "3.0.1",
                "manufacturer": "MediaDrive",
                "model": "IVI-2024"
            },
            {
                "name": "ADAS Module",
                "description": "Advanced Driver Assistance System",
                "project_type": ProjectType.SOFTWARE,
                "platform_type": PlatformType.ROS2,
                "version": "1.5.2",
                "manufacturer": "SafeDrive",
                "model": "ADAS-ROS2-2024"
            },
            {
                "name": "V2X Communication System",
                "description": "Vehicle-to-Everything communication system",
                "project_type": ProjectType.V2X_SYSTEM,
                "platform_type": PlatformType.AUTOSAR_ADAPTIVE,
                "version": "1.0.0",
                "manufacturer": "V2XTech",
                "model": "V2X-2024"
            },
            {
                "name": "OTA Update System",
                "description": "Over-the-Air update management system",
                "project_type": ProjectType.OTA_UPDATE,
                "platform_type": PlatformType.CUSTOM,
                "version": "2.3.1",
                "manufacturer": "UpdateSoft",
                "model": "OTA-2024"
            }
        ]
        
        for config in project_configs:
            project = Project(
                name=config["name"],
                description=config["description"],
                project_type=config["project_type"].value,
                platform_type=config["platform_type"].value,
                version=config["version"],
                manufacturer=config["manufacturer"],
                model=config["model"],
                source_path=f"./test_code/{config['name'].lower().replace(' ', '_')}"
            )
            db.add(project)
            projects.append(project)
        
        db.commit()
        print(f"✅ Created {len(projects)} projects")
        
        # 2. Create Scans
        print("\n🔍 Creating Scans...")
        scans = []
        for project in projects:
            for i in range(random.randint(1, 3)):
                scan = Scan(
                    project_id=project.id,
                    scan_type=ScanType.STATIC_CODE,
                    status=random.choice([ScanStatus.COMPLETED, ScanStatus.COMPLETED, ScanStatus.FAILED]),
                    started_at=datetime.utcnow() - timedelta(days=random.randint(1, 30)),
                    completed_at=datetime.utcnow() - timedelta(days=random.randint(0, 29)) if random.random() > 0.2 else None,
                    scanner_version="1.0.0",
                    configuration={"source_path": project.source_path}
                )
                db.add(scan)
                scans.append(scan)
        
        db.commit()
        print(f"✅ Created {len(scans)} scans")
        
        # 3. Create Scan Results
        print("\n📊 Creating Scan Results...")
        scan_results = []
        rule_ids = ["AUTOSAR-ADAPT-001", "AUTOSAR-ADAPT-002", "ROS2-001", "ROS2-002", "V2X-001", "OTA-001"]
        severities = ["critical", "high", "medium", "low"]
        
        for scan in scans:
            if scan.status == ScanStatus.COMPLETED:
                for i in range(random.randint(2, 8)):
                    result = ScanResult(
                        scan_id=scan.id,
                        rule_id=random.choice(rule_ids),
                        rule_name=f"Security Rule {random.choice(rule_ids)}",
                        severity=random.choice(severities),
                        file_path=f"/src/module_{i}.c",
                        line_number=str(random.randint(10, 500)),
                        message=f"Security issue detected: {random.choice(VULNERABILITY_TITLES)}",
                        raw_data={
                            "cwe_id": random.choice(CWE_IDS),
                            "iso21434_clause": random.choice(ISO_21434_CLAUSES)["id"] if random.random() > 0.5 else None
                        },
                        scan_metadata={"scanner": "automotive_scanner", "version": "1.0.0"}
                    )
                    db.add(result)
                    scan_results.append(result)
        
        db.commit()
        print(f"✅ Created {len(scan_results)} scan results")
        
        # 4. Create Vulnerabilities
        print("\n⚠️  Creating Vulnerabilities...")
        vulnerabilities = []
        vuln_statuses = [VulnerabilityStatus.OPEN, VulnerabilityStatus.OPEN, VulnerabilityStatus.MITIGATED, VulnerabilityStatus.REMEDIATED]
        
        for project in projects:
            for i in range(random.randint(3, 8)):
                severity = random.choice(list(VulnerabilitySeverity))
                vuln = Vulnerability(
                    project_id=project.id,
                    scan_id=random.choice([s.id for s in scans if s.project_id == project.id]) if random.random() > 0.3 else None,
                    title=random.choice(VULNERABILITY_TITLES),
                    description=f"Detailed description of {random.choice(VULNERABILITY_TITLES).lower()} in {project.name}. This vulnerability requires immediate attention.",
                    severity=severity.value,
                    status=random.choice(vuln_statuses).value,
                    cvss_score=round(random.uniform(3.0, 9.5), 1),
                    cwe_id=random.choice(CWE_IDS),
                    file_path=f"/src/{project.name.lower().replace(' ', '_')}/module_{i}.c",
                    line_number=random.randint(10, 500),
                    component=f"Component_{i}",
                    attack_scenario=f"An attacker could exploit this vulnerability to {random.choice(['gain unauthorized access', 'execute arbitrary code', 'cause denial of service', 'exfiltrate sensitive data'])}",
                    impact=f"Impact: {random.choice(['System compromise', 'Data breach', 'Service disruption', 'Privacy violation'])}",
                    exploitability=random.choice(["high", "medium", "low"]),
                    raw_data={
                        "cwe_id": random.choice(CWE_IDS),
                        "rule_id": random.choice(rule_ids),
                        "iso21434_clause": random.choice(ISO_21434_CLAUSES)["id"] if random.random() > 0.4 else None
                    },
                    tags=[random.choice(["autosar", "ros2", "crypto", "network", "memory"])]
                )
                db.add(vuln)
                vulnerabilities.append(vuln)
        
        db.commit()
        print(f"✅ Created {len(vulnerabilities)} vulnerabilities")
        
        # 5. Create Threats
        print("\n🎯 Creating Threats...")
        threats = []
        threat_titles = [
            "Unauthorized Access to ECU",
            "Man-in-the-Middle Attack on CAN Bus",
            "Malicious OTA Update",
            "V2X Message Spoofing",
            "Denial of Service Attack",
            "Privilege Escalation",
            "Data Exfiltration",
            "Firmware Tampering"
        ]
        
        for project in projects:
            for i in range(random.randint(1, 3)):
                threat = Threat(
                    project_id=project.id,
                    title=random.choice(threat_titles),
                    description=f"Threat scenario for {project.name}: {random.choice(threat_titles).lower()} could compromise system security.",
                    threat_level=random.choice(list(ThreatLevel)).value,
                    status=random.choice(["identified", "analyzed", "mitigated"]),
                    damage_scenario=f"Potential damage: {random.choice(['System failure', 'Data loss', 'Safety risk', 'Privacy breach'])}",
                    attack_path=f"Attack path: {random.choice(['Network', 'Physical', 'Software', 'Supply chain'])}",
                    risk_score=round(random.uniform(5.0, 9.5), 1),
                    affected_components=[f"Component_{j}" for j in range(random.randint(1, 3))],
                    attack_vector=random.choice(["Network", "Physical", "Local", "Adjacent"]),
                    attacker_profile=random.choice(["External attacker", "Insider threat", "Advanced persistent threat"]),
                    mitigation_strategies=[f"Mitigation {j+1}: {random.choice(['Encryption', 'Authentication', 'Access control', 'Monitoring'])}" for j in range(random.randint(1, 3))]
                )
                db.add(threat)
                threats.append(threat)
        
        db.commit()
        print(f"✅ Created {len(threats)} threats")
        
        # 6. Create Compliance Checks with Scores
        print("\n📋 Creating Compliance Checks...")
        compliance_checks = []
        standards = list(ComplianceStandard)
        
        for project in projects:
            # Get project vulnerabilities and scans
            project_vulns = [v for v in vulnerabilities if v.project_id == project.id]
            project_scans = [s for s in scans if s.project_id == project.id]
            
            for standard in standards:
                # Select appropriate clauses based on standard
                if standard == ComplianceStandard.ISO_SAE_21434:
                    clauses = ISO_21434_CLAUSES
                elif standard == ComplianceStandard.UNECE_R155:
                    clauses = UNECE_R155_CLAUSES
                else:
                    # Use ISO clauses as default for other standards
                    clauses = ISO_21434_CLAUSES[:5]
                
                # Create checks for a subset of clauses
                selected_clauses = random.sample(clauses, min(random.randint(3, len(clauses)), len(clauses)))
                
                for clause in selected_clauses:
                    # Calculate compliance score based on vulnerabilities
                    open_critical = len([v for v in project_vulns if v.severity == VulnerabilitySeverity.CRITICAL.value and v.status == VulnerabilityStatus.OPEN.value])
                    open_high = len([v for v in project_vulns if v.severity == VulnerabilitySeverity.HIGH.value and v.status == VulnerabilityStatus.OPEN.value])
                    remediated = len([v for v in project_vulns if v.status == VulnerabilityStatus.REMEDIATED.value])
                    total = len(project_vulns)
                    
                    # Calculate score (0.0 to 1.0)
                    if total == 0:
                        score = 1.0
                        status = ComplianceStatus.COMPLIANT
                    else:
                        # Weighted scoring
                        weighted_score = 0.0
                        total_weight = 0.0
                        
                        for vuln in project_vulns:
                            weight = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}.get(vuln.severity, 0.5)
                            if vuln.status == VulnerabilityStatus.REMEDIATED.value:
                                weighted_score += weight * 1.0
                            elif vuln.status == VulnerabilityStatus.MITIGATED.value:
                                weighted_score += weight * 0.5
                            else:
                                weighted_score += weight * 0.0
                            total_weight += weight
                        
                        score = weighted_score / total_weight if total_weight > 0 else 1.0
                        
                        # Determine status
                        if open_critical > 0 or open_high > 2:
                            status = ComplianceStatus.NON_COMPLIANT
                        elif open_high > 0 or remediated < total * 0.7:
                            status = ComplianceStatus.PARTIAL
                        else:
                            status = ComplianceStatus.COMPLIANT
                    
                    # Create evidence
                    relevant_vulns = [v for v in project_vulns if random.random() > 0.6][:3]
                    evidence_items = []
                    for vuln in relevant_vulns:
                        evidence_items.append({
                            "type": "vulnerability",
                            "id": str(vuln.id),
                            "title": vuln.title,
                            "severity": vuln.severity,
                            "cwe_id": vuln.cwe_id,
                            "status": vuln.status
                        })
                    
                    # Create findings
                    findings = []
                    if open_critical > 0:
                        findings.append(f"{open_critical} critical vulnerability(ies) require immediate attention")
                    if open_high > 0:
                        findings.append(f"{open_high} high severity vulnerability(ies) need remediation")
                    if remediated > 0:
                        findings.append(f"{remediated} vulnerability(ies) have been remediated")
                    
                    # Create gaps
                    gaps = []
                    if status != ComplianceStatus.COMPLIANT:
                        gaps.append({
                            "type": "open_vulnerabilities",
                            "count": open_critical + open_high,
                            "severity": "high" if open_critical > 0 else "medium"
                        })
                    
                    # Create clause mapping
                    clause_mapping = {
                        "standard": standard.value,
                        "clause_id": clause["id"],
                        "clause_title": clause["title"],
                        "category": clause["category"],
                        "description": f"Compliance check for {clause['title']}",
                        "cwe_mappings": [v.cwe_id for v in relevant_vulns if v.cwe_id],
                        "rule_ids": [random.choice(rule_ids) for _ in range(random.randint(0, 2))]
                    }
                    
                    # Create a dummy requirement_id UUID for test data
                    # In production, this would link to an actual ComplianceRequirement
                    dummy_requirement_id = str(uuid.uuid4())
                    
                    check = ComplianceCheck(
                        project_id=project.id,
                        requirement_id=dummy_requirement_id,  # Dummy UUID for test data
                        status=status,
                        compliance_score=round(score, 3),
                        evidence=evidence_items,
                        findings=findings,
                        gaps=gaps,
                        clause_mapping=clause_mapping,
                        checked_by=admin_user.username,
                        checked_at=datetime.utcnow().isoformat(),
                        notes=f"Compliance check for {clause['title']} in {project.name}"
                    )
                    db.add(check)
                    compliance_checks.append(check)
        
        db.commit()
        print(f"✅ Created {len(compliance_checks)} compliance checks")
        
        # Summary
        print("\n" + "=" * 60)
        print("✅ Test Data Creation Complete!")
        print("=" * 60)
        print(f"   📁 Projects: {len(projects)}")
        print(f"   🔍 Scans: {len(scans)}")
        print(f"   📊 Scan Results: {len(scan_results)}")
        print(f"   ⚠️  Vulnerabilities: {len(vulnerabilities)}")
        print(f"   🎯 Threats: {len(threats)}")
        print(f"   📋 Compliance Checks: {len(compliance_checks)}")
        print("\n📈 Compliance Coverage:")
        for standard in standards:
            standard_checks = [c for c in compliance_checks if c.clause_mapping and c.clause_mapping.get("standard") == standard.value]
            if standard_checks:
                avg_score = sum(c.compliance_score for c in standard_checks) / len(standard_checks) if standard_checks else 0
                compliant = len([c for c in standard_checks if c.status == ComplianceStatus.COMPLIANT])
                print(f"   - {standard.value.replace('_', ' ').upper()}: {len(standard_checks)} checks, {compliant} compliant, avg score: {avg_score:.3f}")
        print("\n🎉 You can now test the platform at http://localhost:3000")
        print("   Try downloading compliance reports from the Reports page!")
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        db.rollback()
    finally:
        db.close()

if __name__ == "__main__":
    create_test_data()

