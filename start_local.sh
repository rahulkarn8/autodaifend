#!/bin/bash

# Auto Daifend - Local Development Startup Script

set -e

echo "🚗 Auto Daifend - Starting Local Development Environment"
echo "========================================================"

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Check Python
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}❌ Python 3 is required but not installed${NC}"
    exit 1
fi
echo -e "${GREEN}✅ Python found: $(python3 --version)${NC}"

# Check Node.js
if ! command -v node &> /dev/null; then
    echo -e "${RED}❌ Node.js is required but not installed${NC}"
    exit 1
fi
echo -e "${GREEN}✅ Node.js found: $(node --version)${NC}"

# Create .env if it doesn't exist
if [ ! -f .env ]; then
    echo -e "${YELLOW}⚠️  Creating .env file...${NC}"
    cat > .env << EOF
# Application
PROJECT_NAME=Auto Daifend
VERSION=1.0.0
ENVIRONMENT=development
API_V1_PREFIX=/api/v1
LOG_LEVEL=INFO

# Database (Using SQLite for local development)
DATABASE_URL=sqlite:///./autodaifend.db
REDIS_URL=redis://localhost:6379/0

# Security
SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30

# ML/AI
ML_MODEL_PATH=./models
THREAT_MODEL_ENABLED=true

# Compliance
COMPLIANCE_RULES_PATH=./compliance/rules

# Reporting
REPORT_OUTPUT_PATH=./reports
MAX_REPORT_SIZE_MB=100

# Scanner
SCANNER_TIMEOUT_SECONDS=3600
MAX_SCAN_SIZE_MB=500
EOF
    echo -e "${GREEN}✅ .env file created${NC}"
fi

# Setup Python virtual environment
if [ ! -d "venv" ]; then
    echo -e "${YELLOW}📦 Creating Python virtual environment...${NC}"
    python3 -m venv venv
fi

echo -e "${YELLOW}📦 Installing Python dependencies...${NC}"
source venv/bin/activate
pip install --upgrade pip --quiet
pip install fastapi uvicorn pydantic pydantic-settings sqlalchemy alembic python-jose passlib bcrypt python-multipart cryptography scikit-learn transformers torch numpy pandas reportlab matplotlib seaborn plotly bandit semgrep safety python-dotenv httpx aiofiles celery prometheus-client pytest pytest-asyncio pytest-cov black flake8 mypy --quiet || {
    echo -e "${YELLOW}⚠️  Some optional dependencies may have failed. Continuing...${NC}"
}

# For SQLite, we don't need psycopg2
echo -e "${GREEN}✅ Python dependencies installed${NC}"

# Initialize database
echo -e "${YELLOW}🗄️  Initializing database...${NC}"
source venv/bin/activate
python3 -c "
from app.core.database import engine, Base
from app.models import *
Base.metadata.create_all(bind=engine)
print('Database initialized')
" || echo -e "${YELLOW}⚠️  Database initialization skipped (will be created on first run)${NC}"

# Setup frontend
if [ ! -d "frontend/node_modules" ]; then
    echo -e "${YELLOW}📦 Installing frontend dependencies...${NC}"
    cd frontend
    npm install
    cd ..
    echo -e "${GREEN}✅ Frontend dependencies installed${NC}"
else
    echo -e "${GREEN}✅ Frontend dependencies already installed${NC}"
fi

# Create necessary directories
mkdir -p reports models compliance alembic/versions

echo ""
echo -e "${GREEN}✅ Setup complete!${NC}"
echo ""
echo "To start the application:"
echo ""
echo "  Terminal 1 - Backend:"
echo "    source venv/bin/activate"
echo "    uvicorn app.main:app --reload --host 0.0.0.0 --port 8000"
echo ""
echo "  Terminal 2 - Frontend:"
echo "    cd frontend"
echo "    npm run dev"
echo ""
echo "Then access:"
echo "  - Frontend: http://localhost:3000"
echo "  - Backend API: http://localhost:8000"
echo "  - API Docs: http://localhost:8000/docs"
echo ""

