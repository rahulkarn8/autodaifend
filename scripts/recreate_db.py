#!/usr/bin/env python3
"""Script to recreate the database with the correct schema."""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import engine, Base
from app.models import *
import os

# Remove existing database if it exists
db_path = "autodaifend.db"
if os.path.exists(db_path):
    print(f"⚠️  Removing existing database: {db_path}")
    os.remove(db_path)

# Create all tables
print("🔄 Creating database schema...")
Base.metadata.create_all(bind=engine)
print("✅ Database recreated successfully!")
print(f"   Database file: {db_path}")

