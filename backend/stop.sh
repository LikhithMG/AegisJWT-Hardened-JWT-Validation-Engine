#!/bin/bash
# 🛡️ AegisJWT One-Click Stop Script

echo "[*] Stopping AegisJWT Backend (Port 8000)..."
lsof -ti:8000 | xargs kill -9 2>/dev/null
echo "    -> Backend stopped."

echo "[*] Stopping AegisJWT Frontend (Port 3000)..."
lsof -ti:3000 | xargs kill -9 2>/dev/null
echo "    -> Frontend stopped."

echo "✅ All AegisJWT services have been stopped successfully!"
