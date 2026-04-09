# AegisJWT — Step-by-Step Setup & Execution Guide

## Prerequisites

Before starting, ensure you have the following installed:

| Requirement | Version | Check Command |
|---|---|---|
| Python | 3.11+ | `python3 --version` |
| Redis | 7.0+ | `redis-server --version` |
| PostgreSQL | 15+ | `psql --version` |
| pip | Latest | `pip --version` |

---

## Step 1: Project Setup

```bash
# Navigate to project root
cd /path/to/Technotsav_project

# Create Python virtual environment
python3 -m venv venv

# Activate virtual environment
# On macOS/Linux:
source venv/bin/activate
# On Windows:
# venv\Scripts\activate

# Install dependencies
pip install -r backend/requirements.txt
```

---

## Step 2: Environment Configuration

```bash
# Copy environment template
cp .env.example backend/.env

# Open and edit the .env file
nano backend/.env  # or use any text editor
```

Fill in these values in `backend/.env`:
```
# Database
DATABASE_URL=postgresql://postgres:password@localhost:5432/aegisjwt

# Redis
REDIS_URL=redis://localhost:6379/0

# Security
SECRET_KEY=your-super-secret-key-minimum-32-chars
ALGORITHM=RS256
ACCESS_TOKEN_EXPIRE_MINUTES=30

# App
APP_HOST=0.0.0.0
APP_PORT=8000
DEBUG=true
CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000

# Rate Limiting
MAX_REQUESTS_PER_MINUTE=60
BAN_THRESHOLD=10
BAN_DURATION_MINUTES=15
```

---

## Step 3: Database Setup

```bash
# Start PostgreSQL (macOS with Homebrew)
brew services start postgresql@15

# Or start manually
pg_ctl -D /usr/local/var/postgresql@15 start

# Create database
psql -U postgres -c "CREATE DATABASE aegisjwt;"

# Verify connection
psql -U postgres -d aegisjwt -c "\dt"
```

The application will auto-create tables on first startup.

---

## Step 4: Redis Setup

```bash
# Start Redis (macOS with Homebrew)
brew services start redis

# Or start manually
redis-server

# Test Redis connection
redis-cli ping
# Expected output: PONG
```

---

## Step 5: Generate RSA Keys

```bash
cd backend

# Method 1: Use the built-in key generator
python3 -c "
from core.key_manager import KeyManager
km = KeyManager()
km.generate_keys()
print('Keys generated successfully!')
print('  -> keys/private_key.pem')
print('  -> keys/public_key.pem')
"

# Method 2: Use OpenSSL directly
mkdir -p keys
openssl genrsa -out keys/private_key.pem 2048
openssl rsa -in keys/private_key.pem -pubout -out keys/public_key.pem
echo "Keys generated!"
```

---

## Step 6: Initialize Database Tables

```bash
# From backend directory
python3 -c "
from db.database import engine, Base
from models.attack_log import AttackLog
from models.audit_trail import AuditTrail
Base.metadata.create_all(bind=engine)
print('Database tables created!')
"
```

---

## Step 7: Start the Backend Server

```bash
# Make sure you are in the backend directory with venv active
cd backend
source ../venv/bin/activate

# Start FastAPI with Uvicorn (development mode)
uvicorn main:app --reload --host 0.0.0.0 --port 8000

# You should see output like:
# INFO:     Started server process
# INFO:     Waiting for application startup.
# INFO:     AegisJWT Engine initialized
# INFO:     Application startup complete.
# INFO:     Uvicorn running on http://0.0.0.0:8000
```

Verify the backend is running:
```bash
curl http://localhost:8000/api/health
# Expected: {"status": "operational", "engine": "AegisJWT v1.0"}
```

---

## Step 8: Start the Frontend

Open a **new terminal** tab/window:

```bash
# Navigate to frontend directory
cd /path/to/Technotsav_project/frontend

# Start a simple HTTP server
python3 -m http.server 3000

# OR use Node.js serve (if installed)
npx serve -p 3000 .
```

---

## Step 9: Access the Application

Open your browser and navigate to:

```
http://localhost:3000
```

You should see the **AegisJWT Cyber-Aegis Dashboard** with:
- Real-time SOC monitoring panel
- JWT Validator input panel
- Attack telemetry feed
- Security layer visualization

---

## Step 10: Run Attack Simulations

### Method 1: Use the UI Attack Simulator
1. Open the dashboard at `http://localhost:3000`
2. Click the **"Attack Simulator"** tab
3. Select an attack type from the dropdown
4. Click **"Launch Attack"** to simulate
5. Watch the threat feed update in real-time

### Method 2: Use curl (Direct API)

**Test `alg: none` attack:**
```bash
# Create a fake "none" algorithm token
NONE_TOKEN="eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhdHRhY2tlciIsImV4cCI6OTk5OTk5OTk5OX0."

curl -X POST http://localhost:8000/api/validate \
  -H "Content-Type: application/json" \
  -d "{\"token\": \"$NONE_TOKEN\"}"
# Expected: {"valid": false, "attack_detected": "ALG_NONE_ATTACK", ...}
```

**Test with a valid RS256 token:**
```bash
# Generate a real token
python3 -c "
import sys; sys.path.insert(0, 'backend')
from core.security import create_access_token
token = create_access_token({'sub': 'user123', 'iss': 'aegisjwt'})
print(token)
" 

# Then validate it
curl -X POST http://localhost:8000/api/validate \
  -H "Content-Type: application/json" \
  -d '{"token": "<paste_token_here>"}'
```

**Test KID injection:**
```bash
# Manually craft token with malicious KID
python3 backend/scripts/create_attack_token.py --attack kid_injection
```

---

## Step 11: View API Documentation

FastAPI auto-generates interactive API docs:

- **Swagger UI**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc
- **JWKS Endpoint**: http://localhost:8000/api/.well-known/jwks.json
- **Health Check**: http://localhost:8000/api/health
- **Dashboard Stats**: http://localhost:8000/api/dashboard/stats

---

## Docker Deployment (Alternative)

If you prefer Docker, skip Steps 1-8 and use:

```bash
# Build and start all services
docker-compose up --build

# Run in detached mode
docker-compose up -d --build

# View logs
docker-compose logs -f backend

# Stop services
docker-compose down

# Destroy volumes (WARNING: deletes database data)
docker-compose down -v
```

Services started by docker-compose:
| Service | Port | URL |
|---|---|---|
| Frontend | 3000 | http://localhost:3000 |
| FastAPI Backend | 8000 | http://localhost:8000 |
| PostgreSQL | 5432 | postgresql://localhost:5432 |
| Redis | 6379 | redis://localhost:6379 |

---

## Troubleshooting

### Backend won't start
```bash
# Check if port 8000 is already in use
lsof -i :8000
# Kill the process if needed
kill -9 <PID>
```

### Redis connection refused
```bash
# Check if Redis is running
redis-cli ping
# Start Redis if not running
redis-server --daemonize yes
```

### PostgreSQL connection failed
```bash
# Check PostgreSQL status
pg_ctl status -D /usr/local/var/postgresql@15
# Check pg_hba.conf allows local connections
psql -U postgres -c "SELECT 1;"
```

### Keys not found
```bash
# Regenerate keys
cd backend
mkdir -p keys
openssl genrsa -out keys/private_key.pem 2048
openssl rsa -in keys/private_key.pem -pubout -out keys/public_key.pem
```

### Frontend shows "Backend Offline"
```bash
# Verify backend is running
curl http://localhost:8000/api/health
# Check CORS settings in backend/.env
# Ensure CORS_ORIGINS includes http://localhost:3000
```

---

## Development Tips

1. **Hot-reload**: Backend uses `--reload` flag so code changes restart automatically
2. **Logs**: Check `backend/aegisjwt.log` for detailed security event logs
3. **Redis Monitor**: Run `redis-cli monitor` to see all Redis operations live
4. **DB Queries**: Connect with `psql -U postgres -d aegisjwt` to inspect logs

---

## Security Notes

⚠️ **For Production Deployment:**
- Remove `DEBUG=true` from `.env`
- Use environment-specific secrets management (AWS Secrets Manager, Vault)
- Enable TLS/HTTPS with a proper certificate
- Use a production-grade PostgreSQL setup with connection pooling (PgBouncer)
- Configure Redis with authentication (`requirepass`)
- Run behind a reverse proxy (Nginx) with additional rate limiting
- Store RSA private keys in an HSM or cloud KMS, not on the filesystem
