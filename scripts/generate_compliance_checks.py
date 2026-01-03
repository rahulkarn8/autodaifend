#!/usr/bin/env python3
"""
Script to generate compliance checks for all existing projects.
This is useful when compliance checks weren't auto-generated during scans.
"""

import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from sqlalchemy.orm import Session
from app.core.database import SessionLocal
from app.models.project import Project
from app.models.compliance import ComplianceStandard
from app.services.compliance.engine import ComplianceEngine

def generate_compliance_checks_for_all_projects():
    """Generate compliance checks for all projects and all standards."""
    db: Session = SessionLocal()
    
    try:
        projects = db.query(Project).all()
        print(f"Found {len(projects)} projects")
        
        engine = ComplianceEngine(db)
        total_checks = 0
        
        for project in projects:
            print(f"\n📋 Processing project: {project.name} ({project.id})")
            
            # Get project stats
            vuln_count = len(project.vulnerabilities)
            scan_count = len(project.scans)
            print(f"  - Vulnerabilities: {vuln_count}")
            print(f"  - Scans: {scan_count}")
            
            # Generate compliance checks for each standard
            for standard in ComplianceStandard:
                try:
                    print(f"  - Generating checks for {standard.value}...")
                    checks = engine.check_compliance(project, standard)
                    
                    # Save checks to database
                    for check in checks:
                        db.add(check)
                    db.commit()
                    
                    if checks:
                        print(f"    ✅ Generated {len(checks)} compliance checks")
                        total_checks += len(checks)
                    else:
                        print(f"    ⚠️  No compliance checks generated (no matching vulnerabilities/scans)")
                        
                except Exception as e:
                    db.rollback()
                    print(f"    ❌ Error generating checks for {standard.value}: {e}")
        
        print(f"\n✅ Total compliance checks generated: {total_checks}")
        
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()
    finally:
        db.close()

if __name__ == "__main__":
    print("🚀 Generating compliance checks for all projects...")
    generate_compliance_checks_for_all_projects()
    print("✅ Done!")

