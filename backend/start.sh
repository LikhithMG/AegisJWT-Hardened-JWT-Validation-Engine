#!/bin/bash
# 🛡️ AegisJWT One-Click Startup Script

echo "==================================================="
echo "  🚀 Starting AegisJWT Validation Engine..."
echo "==================================================="

# 1. Ensure we are in the correct directory (project root)
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
cd "$SCRIPT_DIR"

# 2. Kill any old existing servers on port 8000 and 3000
echo "[*] Cleaning up old processes..."
lsof -ti:8000 | xargs kill -9 2>/dev/null
lsof -ti:3000 | xargs kill -9 2>/dev/null

# 3. Setup Virtual Environment and Install Dependencies
echo "[*] Setting up Python environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
fi
source venv/bin/activate
pip install -r backend/requirements.txt --quiet
echo "[*] Dependencies installed successfully."

# 4. Generate RSA keys if missing
echo "[*] Generating Cryptographic Keys..."
cd backend
export PYTHONPATH="$(pwd)"
python3 -c "
from core.key_manager import KeyManager
try:
    KeyManager().generate_keys()
    print('    -> RSA Keys generated successfully!')
except Exception as e:
    print(f'    -> Key error (safe to ignore if already exists): {e}')
"
cd ..

# 5. Copy environment file if missing
if [ ! -f "backend/.env" ]; then
    cp .env.example backend/.env
    echo "[*] Created default backend/.env file."
fi

echo "==================================================="
echo "  ✅ Services starting up..."
echo "==================================================="

# 6. Start Backend (Background)
cd backend
echo "  -> Starting FastAPI Backend on http://localhost:8000"
nohup uvicorn main:app --host 0.0.0.0 --port 8000 > aegisjwt_backend.log 2>&1 &
BACKEND_PID=$!
cd ..

# 7. Start Frontend (Background)
cd frontend
echo "  -> Starting Frontend Dashboard on http://localhost:3000"
nohup python3 -m http.server 3000 > aegisjwt_frontend.log 2>&1 &
FRONTEND_PID=$!
cd ..

echo "==================================================="
echo "  🔥 AegisJWT is LIVE!"
echo "  🌐 Open a browser to: http://localhost:3000"
echo "  🛑 To stop the servers later, run: ./stop.sh"
echo "==================================================="
