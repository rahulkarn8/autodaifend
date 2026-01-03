#!/bin/bash
# Backend startup script

cd "$(dirname "$0")"
source venv/bin/activate
export PYTHONPATH="${PYTHONPATH}:$(pwd)"

echo "🚀 Starting Auto Daifend Backend..."
echo "Backend will be available at http://localhost:8000"
echo "API Docs at http://localhost:8000/docs"
echo ""

uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

