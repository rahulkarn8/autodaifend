#!/bin/bash
# Frontend startup script

cd "$(dirname "$0")/frontend"

echo "🚀 Starting Auto Daifend Frontend..."
echo "Frontend will be available at http://localhost:3000"
echo ""

npm run dev

