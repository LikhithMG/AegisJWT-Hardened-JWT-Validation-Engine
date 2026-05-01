# 🛡️ AegisJWT — How to Use the Dashboard

Welcome to the **AegisJWT Hardened Validation Engine**! Since the application is now running locally on your machine, you can interact with the dynamic "Cyber-Aegis" dashboard to observe how the engine protects against JWT vulnerabilities in real-time.

You can access the interface by opening **http://localhost:3000** or **http://localhost:8000** in your web browser.

The interface is divided into four main sections (accessible via the tabs at the top):

---

## 1. 📊 SOC Dashboard
This is your Security Operations Center (SOC). It provides a real-time, high-level overview of the engine's status.

*   **Live Metrics:** View total requests, valid tokens processed, attacks neutralized, and the current security block rate.
*   **Live Threat Feed:** As tokens are validated or attacks are intercepted (e.g., from the Attack Simulator), they appear here instantly via WebSockets.
*   **Attack Breakdown:** Visualizes the most common types of attacks that have been blocked by the system.

*(Tip: Keep this tab open in one window, and trigger attacks from another window to watch the telemetry update live!)*

---

## 2. 🔐 JWT Validator
This section functions as a manual testing ground for JSON Web Tokens.

*   **Generate Test Token:** Click this to automatically create a valid, cryptographically signed token (using RS256).
*   **Validate Token:** Paste any JWT (valid or malicious) into the text box and click "Validate". 
*   **Results:** The engine will break down the token, show you the decoded claims, print the untrusted header, calculate a Risk Score, and tell you exactly how long the validation took (usually under 10ms!).

---

## 3. 💣 Attack Simulator
To prove the resilience of the AegisJWT engine, you can launch simulated attacks against it. This demonstrates the transition from a vulnerable "client-led" trust model to a hardened "Positive Security Model".

*   **Select an Vector:** Click on one of the attack cards:
    *   **Algorithm None:** Simulates a token where the attacker changed the algorithm header to 'none' to bypass the signature.
    *   **Algorithm Confusion (RS→HS):** Simulates an attempt to trick the server into using a public key symmetrically.
    *   **KID Path Traversal:** Attempts to inject a filesystem path into the Key ID header.
    *   **Expired / Invalid Signature:** Tests basic tampering and time-based flaws.
*   **Launch Attack:** Click the red button to fire the payload at the engine.
*   **Observe the Block:** The engine will stop the attack. The UI will show you exactly *which* security layer (1, 2, or 3) caught the exploit, along with the precise error message.

---

## 4. 🔗 Security Flow Visualizer
This is an interactive diagram showing the 3-Layer architecture of AegisJWT:
1.  **Pre-Validation Shield:** Structural checks, size limits, and rate limiting.
2.  **Crypto Trust Engine:** Strict algorithm verification and secure signature checking.
3.  **Post-Validation Security:** Replay prevention and claims validation.

**How to use it:**
*   You can click **Simulate Valid Token Flow** to watch the visual representation of a clean token passing safely through all layers.
*   You can click **Simulate Attack Flow** to see how a malicious token gets caught mid-flight.
*   **Auto-Sync integration:** When you validate a token in the *Validator* tab or run an attack in the *Simulator* tab, the animation on the Security Flow tab will automatically sync with the actual backend results!

---

### 🛑 Stopping the System
When you are done testing, you can easily turn off the backend servers by running:
```bash
./stop.sh
```
(Inside the `Technotsav_project` folder in your terminal).
