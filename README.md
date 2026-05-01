# 🛡️ AegisJWT — Hardened JWT Validation Engine

> **"Zero-Trust by Design. Attack-Proof by Architecture."**

AegisJWT is a high-performance, cybersecurity-focused web application that implements a hardened JWT validation engine. It neutralizes Algorithm Confusion and Key Manipulation attacks by moving from flexible client-led validation to a rigorous **Positive Security Model**.

---

## 🔐 Key Security Features

| Feature | Description |
|---|---|
| **Zero-Trust Header Policy** | Ignores ALL client-supplied header instructions; uses only server-side metadata |
| **None Algorithm Shield** | Hardcoded rejection of any token using `alg: none` |
| **Algorithm Confusion Protection** | Prevents RS256 public key being used as HS256 secret |
| **KID Injection Prevention** | Safe internal KID→Key mapping, no filesystem or SQL injection |
| **Replay Attack Prevention** | Redis-backed JTI (JWT ID) uniqueness enforcement |
| **Context-Aware Binding** | Tokens bound to client fingerprints (IP + User-Agent) |
| **Pre-Crypto Sanitization** | Structure validated before cryptographic operations |
| **Rate Limiting & IP Ban** | Automatic temporary bans after attack threshold breaches |

---

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────┐
│                   CLIENT / BROWSER                  │
│            (React + TypeScript Frontend)            │
└────────────────────┬────────────────────────────────┘
                     │ HTTPS + WebSocket
┌────────────────────▼────────────────────────────────┐
│              FASTAPI BACKEND (Python)               │
│  ┌──────────────────────────────────────────────┐   │
│  │         PRE-VALIDATION SHIELD                │   │
│  │  • Structure Check  • Header Strip           │   │
│  │  • Rate Limit Check • IP Reputation          │   │
│  └──────────────────┬───────────────────────────┘   │
│  ┌──────────────────▼───────────────────────────┐   │
│  │       CRYPTO TRUST ENGINE                    │   │
│  │  • Server-side alg enforcement               │   │
│  │  • KID→Key safe mapping                      │   │
│  │  • RSA/ES256 signature verification          │   │
│  └──────────────────┬───────────────────────────┘   │
│  ┌──────────────────▼───────────────────────────┐   │
│  │       POST-VALIDATION SECURITY               │   │
│  │  • JTI Replay Check (Redis)                  │   │
│  │  • Context Binding Verification              │   │
│  │  • Claims Validation                         │   │
│  └──────────────────────────────────────────────┘   │
└──────────┬──────────────────┬───────────────────────┘
           │                  │
┌──────────▼────┐   ┌─────────▼──────┐
│  PostgreSQL   │   │     Redis       │
│  Attack Logs  │   │  JTI + IP Bans │
│  Audit Trail  │   │  Rate Limits   │
│  Risk Scores  │   │  Session Cache │
└───────────────┘   └────────────────┘
```

---

## 🛠️ Tech Stack

- **Frontend**: HTML5, Vanilla CSS (Glassmorphism), JavaScript (ES6+), WebSockets
- **Backend**: Python 3.11+, FastAPI, Uvicorn (ASGI)
- **Caching/Security**: Redis 7+
- **Database**: PostgreSQL 15+
- **Crypto**: PyJWT, cryptography (RSA/EC keys)
- **Key Management**: JWKS + RSA Keys (RS256/ES256)

---

## 📁 Project Structure

```
aegisjwt/
├── backend/
│   ├── main.py                  # FastAPI application entry point
│   ├── requirements.txt         # Python dependencies
│   ├── core/
│   │   ├── config.py            # Environment / config
│   │   ├── security.py          # JWT validation engine
│   │   ├── key_manager.py       # JWKS + RSA key management
│   │   └── fingerprint.py       # Client fingerprint binding
│   ├── middleware/
│   │   ├── rate_limiter.py      # Redis-backed rate limiting
│   │   └── ip_reputation.py     # IP ban management
│   ├── models/
│   │   ├── attack_log.py        # SQLAlchemy attack log model
│   │   └── audit_trail.py       # Audit trail model
│   ├── routes/
│   │   ├── validate.py          # /api/validate endpoint
│   │   ├── dashboard.py         # /api/dashboard stats
│   │   └── ws.py                # WebSocket live feed
│   ├── db/
│   │   └── database.py          # PostgreSQL connection
│   └── keys/
│       ├── private_key.pem      # RSA private key (gitignored)
│       └── public_key.pem       # RSA public key
├── frontend/
│   ├── index.html               # Main dashboard UI
│   ├── css/
│   │   └── style.css            # Cyber-Aegis dark theme
│   └── js/
│       ├── app.js               # Main application logic
│       ├── dashboard.js         # SOC dashboard & charts
│       ├── websocket.js         # Live threat feed
│       └── validator.js         # JWT validator UI logic
├── docker-compose.yml           # Full stack orchestration
├── .env.example                 # Environment variable template
├── ARCHITECTURE.md              # Detailed architecture docs
├── SETUP.md                     # Step-by-step setup guide
└── README.md                    # This file
```

---

## ⚡ Quick Start

### Prerequisites
- Python 3.11+
- Redis 7+
- PostgreSQL 15+
- Node.js (optional, for dev server)

### 1. Clone & Setup
```bash
git clone https://github.com/yourorg/aegisjwt
cd aegisjwt
```

### 2. Backend Setup
```bash
cd backend
python -m venv venv
source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Configure Environment
```bash
cp ../.env.example .env
# Edit .env with your PostgreSQL and Redis credentials
```

### 4. Generate RSA Keys
```bash
python -c "from core.key_manager import KeyManager; KeyManager().generate_keys()"
```

### 5. Start Services
```bash
# Terminal 1 — Redis
redis-server

# Terminal 2 — PostgreSQL (if not running)
pg_ctl start

# Terminal 3 — Backend
uvicorn main:app --reload --port 8000

# Terminal 4 — Frontend (simple HTTP server)
cd ../frontend
python -m http.server 3000
```

### 6. Open Browser
Navigate to: **http://localhost:3000**

---

## 🐳 Docker (Recommended)
```bash
docker-compose up --build
```
Access at **http://localhost:3000**

---

## 🧪 Testing Attack Scenarios

The frontend includes a built-in **Attack Simulator** with pre-loaded payloads:

| Attack | Description |
|---|---|
| `alg: none` | Token with algorithm set to none |
| Algorithm Confusion | HS256 token using RSA public key as secret |
| KID Injection | `../../../../etc/passwd` path traversal |
| Expired Token | Token with past `exp` claim |
| Replay Attack | Same `jti` used twice |
| Invalid Signature | Tampered payload with valid header |

---

## 📊 Dashboard Features

- **Live SOC Dashboard** — Real-time WebSocket-powered threat visualization
- **Attack Telemetry Feed** — Scrolling feed of intercepted exploits
- **Threat Map** — Geographic visualization of attack sources
- **Risk Score Gauge** — Dynamic risk assessment per token
- **Validation Flow** — Animated pipeline showing token journey

---

## 🔒 Security Model

AegisJWT implements a **Positive Security Model**:

1. **Allowlist algorithms** — Only RS256/ES256 are accepted (never HS256 for asymmetric keys)
2. **Server controls validation** — Ignores `alg`, `kid`, `typ` from token header
3. **Pre-crypto sanitization** — Validates structure, format, and size before cryptography
4. **Immutable audit trail** — Every validation attempt logged to PostgreSQL

---

## 📜 License

MIT License — See LICENSE file for details.

---

*Built with ❤️ for the Technotsav Cybersecurity Track*
# AegisJWT_project
