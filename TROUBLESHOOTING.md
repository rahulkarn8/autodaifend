# Troubleshooting Guide - Auto Daifend

## Common Issues and Solutions

### 500 Internal Server Error

#### Issue: Missing email-validator
**Error**: `ImportError: email-validator is not installed`

**Solution**:
```bash
source venv/bin/activate
pip install email-validator
```

#### Issue: Database connection errors
**Error**: `sqlalchemy.exc.OperationalError`

**Solution**:
- For SQLite: Ensure the database file path is correct in `.env`
- For PostgreSQL: Ensure PostgreSQL is running and credentials are correct
- Check `.env` file has `DATABASE_URL` set

#### Issue: Metadata column conflicts
**Error**: `Attribute name 'metadata' is reserved`

**Solution**: Already fixed in the codebase. If you see this, ensure you're using the latest code where `metadata` columns have been renamed to:
- `scan_metadata` (ScanResult)
- `requirement_metadata` (ComplianceRequirement)
- `remediation_metadata` (Remediation)
- `audit_metadata` (AuditLog)

### Backend Not Starting

#### Check if port 8000 is in use
```bash
lsof -i :8000
# Kill process if needed
kill -9 <PID>
```

#### Check backend logs
```bash
tail -f /tmp/autodaifend_backend.log
# Or if running in foreground, check terminal output
```

#### Verify environment variables
```bash
source venv/bin/activate
python3 -c "from app.core.config import settings; print(settings.DATABASE_URL)"
```

### Frontend Not Connecting to Backend

#### Check CORS settings
- Backend CORS is configured to allow all origins in development
- Ensure frontend is making requests to `http://localhost:8000/api/v1`

#### Check proxy configuration
- Frontend Vite config proxies `/api` to `http://localhost:8000`
- Verify `vite.config.ts` has correct proxy settings

### Database Issues

#### SQLite database not created
```bash
# Manually create database
source venv/bin/activate
python3 -c "from app.core.database import engine, Base; from app.models import *; Base.metadata.create_all(bind=engine)"
```

#### Database locked (SQLite)
- Close any other connections to the database
- Restart the backend server

### Authentication Issues

#### Cannot login
- Ensure admin user is created (see QUICK_START.md)
- Check password hashing is working
- Verify JWT secret key is set in `.env`

#### Token expired
- Default token expiry is 30 minutes
- Re-login to get a new token

### Missing Dependencies

#### Install all Python dependencies
```bash
source venv/bin/activate
pip install -r requirements.txt
```

#### Install frontend dependencies
```bash
cd frontend
npm install
```

### Port Conflicts

#### Change backend port
Edit `run_backend.sh` or start manually:
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8001
```

#### Change frontend port
Edit `vite.config.ts`:
```typescript
server: {
  port: 3001,
  // ...
}
```

## Getting Help

1. Check logs:
   - Backend: `/tmp/autodaifend_backend.log` or terminal output
   - Frontend: Browser console (F12)

2. Verify setup:
   ```bash
   ./start_local.sh  # Re-run setup
   ```

3. Check health endpoints:
   - Backend: `http://localhost:8000/health`
   - API docs: `http://localhost:8000/docs`

## Reset Everything

If you need to start fresh:

```bash
# Stop all services
pkill -f uvicorn
pkill -f "npm run dev"

# Remove database (SQLite)
rm autodaifend.db

# Recreate database
source venv/bin/activate
python3 -c "from app.core.database import engine, Base; from app.models import *; Base.metadata.create_all(bind=engine)"

# Restart services
./run_backend.sh  # In one terminal
./run_frontend.sh  # In another terminal
```

