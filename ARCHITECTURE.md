# AegisJWT — Detailed Architecture Document

## System Architecture

### Overview

AegisJWT is built on a layered security architecture where each layer serves as a defense-in-depth checkpoint. The system is designed around the principle of **Positive Security**: explicitly defining what is allowed rather than blocking what is known to be bad.

---

## Layer 1: Pre-Validation Shield

```
Incoming Token
      │
      ▼
┌─────────────────────────────────────┐
│         Structure Validator         │
│  • Verify 3-part dot-separated fmt  │
│  • Check base64url encoding         │
│  • Enforce max token size (8KB)     │
│  • Reject null/empty tokens         │
└────────────────┬────────────────────┘
                 │
      ▼
┌─────────────────────────────────────┐
│         Rate Limit Engine           │
│  • Per-IP request limits (Redis)    │
│  • Sliding window algorithm         │
│  • Auto-ban after 10 failures/min   │
└────────────────┬────────────────────┘
                 │
      ▼
┌─────────────────────────────────────┐
│         Header Strip & Lock         │
│  • Decode header (read-only)        │
│  • DROP all header instructions     │
│  • Apply server-side alg/kid policy │
└─────────────────────────────────────┘
```

**Key Principle**: The token header is treated as **untrusted user input**. All validation parameters are sourced exclusively from the server's configuration.

---

## Layer 2: Crypto Trust Engine

```
Sanitized Token
      │
      ▼
┌─────────────────────────────────────┐
│      Algorithm Enforcement          │
│  • Allowlist: [RS256, ES256]        │
│  • REJECT if alg = none             │
│  • REJECT if alg = HS256 (high-risk)│
│  • REJECT any unlisted algorithm    │
└────────────────┬────────────────────┘
                 │
      ▼
┌─────────────────────────────────────┐
│      KID Resolution Engine          │
│  • Lookup kid in server-side map    │
│  • REJECT unknown/missing KIDs      │
│  • No filesystem access from KID    │
│  • JWKS endpoint for key discovery  │
└────────────────┬────────────────────┘
                 │
      ▼
┌─────────────────────────────────────┐
│      Signature Verification         │
│  • Verify with resolved public key  │
│  • Constant-time comparison         │
│  • Reject on any verification error │
└─────────────────────────────────────┘
```

---

## Layer 3: Post-Validation Security

```
Cryptographically Valid Token
      │
      ▼
┌─────────────────────────────────────┐
│      JTI Replay Prevention          │
│  • Check Redis for jti existence    │
│  • REJECT if jti already seen       │
│  • Store jti with TTL = token exp   │
└────────────────┬────────────────────┘
                 │
      ▼
┌─────────────────────────────────────┐
│      Context Binding Check          │
│  • Compare client IP fingerprint    │
│  • Compare User-Agent fingerprint   │
│  • REJECT if context mismatch       │
└────────────────┬────────────────────┘
                 │
      ▼
┌─────────────────────────────────────┐
│      Claims Validation              │
│  • exp: not expired                 │
│  • nbf: not before current time     │
│  • iss: matches known issuers       │
│  • aud: matches expected audience   │
└─────────────────────────────────────┘
                 │
      ▼
    VALID ✅
```

---

## Data Flow Diagram

```
Browser ──HTTPS──► FastAPI App
                        │
            ┌───────────┼───────────────┐
            │           │               │
         Redis       PostgreSQL      JWKS Store
      (JTI cache)  (Attack logs)   (Public keys)
      (IP bans)    (Audit trail)   (Key rotation)
      (Rate limits)(Risk scores)
```

---

## Attack Neutralization Matrix

| Attack Vector | Detection Layer | Mitigation Method |
|---|---|---|
| `alg: none` | Layer 2 (Crypto) | Hardcoded algorithm allowlist |
| Algorithm Confusion (RS→HS) | Layer 2 (Crypto) | Server-enforced algorithm per key type |
| KID Path Traversal | Layer 2 (Crypto) | Safe KID→Key internal mapping |
| KID SQL Injection | Layer 2 (Crypto) | No SQL queries using KID |
| Expired Token | Layer 3 (Claims) | Strict `exp` validation |
| Replay Attack | Layer 3 (JTI) | Redis-backed JTI uniqueness |
| Brute Force | Layer 1 (Rate) | Redis sliding window rate limit |
| DDoS | Layer 1 (Pre-Crypto) | Fail fast before expensive crypto |
| Context Theft | Layer 3 (Binding) | Device fingerprint binding |
| Public Key Confusion | Layer 2 (Crypto) | Algorithm↔Key type enforcement |

---

## Key Management Architecture

```
┌─────────────────────────────────────────────────┐
│              KEY MANAGEMENT SYSTEM              │
│                                                 │
│  ┌─────────────┐    ┌───────────────────────┐  │
│  │ RSA Key Pair│    │  EC Key Pair (ES256)  │  │
│  │             │    │                       │  │
│  │ private.pem │    │  ec_private.pem       │  │
│  │ public.pem  │    │  ec_public.pem        │  │
│  └──────┬──────┘    └───────────┬───────────┘  │
│         │                       │               │
│         └──────────┬────────────┘               │
│                    │                            │
│         ┌──────────▼──────────────┐             │
│         │   KID → Key Mapping     │             │
│         │  {"rsa-2024": <pubkey>} │             │
│         │  {"ec-2024":  <pubkey>} │             │
│         └──────────┬──────────────┘             │
│                    │                            │
│         ┌──────────▼──────────────┐             │
│         │    JWKS Endpoint        │             │
│         │  GET /api/.well-known/  │             │
│         │      jwks.json          │             │
│         └─────────────────────────┘             │
└─────────────────────────────────────────────────┘
```

### Key Rotation Strategy
- Keys are named with year suffix (e.g., `rsa-2024`, `rsa-2025`)
- Old keys remain in mapping for token expiry grace period
- New key promoted via config update (zero-downtime rotation)
- HSM integration point: replace filesystem keys with HSM calls

---

## WebSocket Real-Time Feed

```
FastAPI Backend
      │
      │  WebSocket (/ws/threats)
      ▼
┌─────────────────────────────────────┐
│  Event: token_validated             │
│  Event: attack_detected             │
│  Event: ip_banned                   │
│  Event: rate_limit_exceeded         │
│  Event: replay_detected             │
└────────────────┬────────────────────┘
                 │
      ▼
Frontend SOC Dashboard
  • Threat feed scrolling log
  • Attack counter widgets
  • Risk score gauge update
  • Geographic threat map (future)
```

---

## Database Schema

### attack_logs table
```sql
CREATE TABLE attack_logs (
    id          SERIAL PRIMARY KEY,
    timestamp   TIMESTAMPTZ DEFAULT NOW(),
    ip_address  VARCHAR(45),
    attack_type VARCHAR(100),
    token_hash  VARCHAR(64),
    alg_claimed VARCHAR(20),
    kid_claimed VARCHAR(255),
    risk_score  INTEGER,
    blocked     BOOLEAN DEFAULT true,
    details     JSONB
);
```

### audit_trail table
```sql
CREATE TABLE audit_trail (
    id              SERIAL PRIMARY KEY,
    timestamp       TIMESTAMPTZ DEFAULT NOW(),
    ip_address      VARCHAR(45),
    jti             VARCHAR(255),
    subject         VARCHAR(255),
    issuer          VARCHAR(255),
    validation_result VARCHAR(20),
    processing_ms   FLOAT,
    fingerprint_hash VARCHAR(64)
);
```

---

## Performance Characteristics

| Metric | Target | Notes |
|---|---|---|
| Pre-crypto rejection latency | < 1ms | Structure check only |
| Full validation latency | < 10ms | Including Redis JTI check |
| WebSocket event latency | < 50ms | Broadcast to connected clients |
| Throughput | > 10,000 req/s | With Redis caching |
| IP ban TTL | 15 minutes | Configurable |
| JTI cache TTL | Token expiry | Auto-cleanup |

---

## Future Roadmap

1. **HSM Integration** — Replace PEM key files with PKCS#11 HSM calls
2. **AI Anomaly Detection** — ML model scoring on token claims patterns
3. **Geographic Threat Map** — Real-time IP geolocation visualization
4. **SIEM Integration** — Splunk/ELK stack event forwarding
5. **mTLS Support** — Mutual TLS for service-to-service tokens
6. **Token Transparency Log** — Append-only immutable audit blockchain
