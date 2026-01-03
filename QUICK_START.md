# Quick Start Guide - Auto Daifend

## Running Locally

### Option 1: Automated Setup (Recommended)

```bash
# Run the setup script
./start_local.sh

# Then in two separate terminals:

# Terminal 1 - Backend
./run_backend.sh

# Terminal 2 - Frontend  
./run_frontend.sh
```

### Option 2: Manual Setup

#### 1. Backend Setup

```bash
# Create virtual environment (if not exists)
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Create .env file (if not exists)
# Copy from .env.example and update DATABASE_URL to use SQLite:
# DATABASE_URL=sqlite:///./autodaifend.db

# Initialize database
python3 -c "from app.core.database import engine, Base; from app.models import *; Base.metadata.create_all(bind=engine)"

# Start backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

#### 2. Frontend Setup

```bash
cd frontend
npm install
npm run dev
```

## Access Points

Once both servers are running:

- **Frontend UI**: http://localhost:3000
- **Backend API**: http://localhost:8000
- **API Documentation**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc

## Default Login

You'll need to create a user first via the API or database. For testing:

```bash
# Create admin user via Python
python3 -c "
from app.core.database import SessionLocal
from app.models.user import User
from app.core.security import get_password_hash

db = SessionLocal()
user = User(
    username='admin',
    email='admin@autodaifend.com',
    hashed_password=get_password_hash('password'),
    full_name='Admin User',
    roles=['admin'],
    is_active=True
)
db.add(user)
db.commit()
print('Admin user created: admin / password')
"
```

## Troubleshooting

### Database Issues
- If using SQLite (default for local dev), the database file `autodaifend.db` will be created automatically
- For PostgreSQL, ensure the service is running and update DATABASE_URL in .env

### Port Conflicts
- Backend default: 8000
- Frontend default: 3000
- Change ports in the startup commands if needed

### Dependencies
- Python 3.11+ required
- Node.js 18+ required
- All Python dependencies install automatically
- Frontend dependencies via npm install

## Next Steps

1. Login at http://localhost:3000
2. Create your first project
3. Run a scan
4. View vulnerabilities and compliance status
5. Generate reports

Enjoy using Auto Daifend! 🚗

