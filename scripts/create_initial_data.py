#!/usr/bin/env python3
"""Script to create initial data (admin user and sample projects)."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import SessionLocal
from app.models.user import User
from app.models.project import Project
from app.core.security import get_password_hash

db = SessionLocal()

try:
    print("=" * 60)
    print("Creating Initial Data for Auto Daifend")
    print("=" * 60)
    
    # 1. Create admin user if not exists
    print("\n👤 Creating admin user...")
    admin = db.query(User).filter(User.username == 'admin').first()
    if not admin:
        admin = User(
            username='admin',
            email='admin@autodaifend.com',
            hashed_password=get_password_hash('password'),
            full_name='Administrator',
            is_active=True,
            is_superuser=True,
            roles=['admin']
        )
        db.add(admin)
        db.commit()
        print("✅ Admin user created!")
        print("   Username: admin")
        print("   Password: password")
    else:
        print("✅ Admin user already exists")
    
    # 2. Create sample projects
    print("\n📁 Creating sample projects...")
    
    projects_data = [
        {
            "name": "ECU Control Module",
            "description": "Main ECU control module for vehicle powertrain",
            "project_type": "ecu",
            "platform_type": "autosar_classic",
            "version": "1.0.0",
            "manufacturer": "AutoDaifend",
            "model": "ECU-CM-2024"
        },
        {
            "name": "V2X Communication System",
            "description": "Vehicle-to-everything communication system",
            "project_type": "v2x_system",
            "platform_type": "autosar_adaptive",
            "version": "2.1.0",
            "manufacturer": "AutoDaifend",
            "model": "V2X-COM-2024"
        },
        {
            "name": "OTA Update Manager",
            "description": "Over-the-air update management system",
            "project_type": "ota_update",
            "platform_type": "autosar_adaptive",
            "version": "1.5.0",
            "manufacturer": "AutoDaifend",
            "model": "OTA-MGR-2024"
        },
        {
            "name": "ROS2 Navigation Stack",
            "description": "Autonomous navigation stack using ROS2",
            "project_type": "software",
            "platform_type": "ros2",
            "version": "3.0.0",
            "manufacturer": "AutoDaifend",
            "model": "ROS2-NAV-2024"
        },
        {
            "name": "Firmware Bootloader",
            "description": "Secure bootloader for ECU firmware",
            "project_type": "firmware",
            "platform_type": "custom",
            "version": "1.2.0",
            "manufacturer": "AutoDaifend",
            "model": "FW-BOOT-2024"
        }
    ]
    
    created_count = 0
    for project_data in projects_data:
        existing = db.query(Project).filter(Project.name == project_data["name"]).first()
        if not existing:
            project = Project(**project_data, status="active")
            db.add(project)
            created_count += 1
            print(f"  ✅ Created: {project_data['name']}")
        else:
            print(f"  ⏭️  Skipped (exists): {project_data['name']}")
    
    db.commit()
    print(f"\n✅ Created {created_count} new projects")
    
    # Show summary
    total_projects = db.query(Project).count()
    print(f"\n📊 Summary:")
    print(f"   Total projects: {total_projects}")
    print(f"   Total users: {db.query(User).count()}")
    
    print("\n✅ Initial data creation complete!")
    
except Exception as e:
    print(f"\n❌ Error: {e}")
    import traceback
    traceback.print_exc()
    db.rollback()
finally:
    db.close()

