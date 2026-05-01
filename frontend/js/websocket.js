/**
 * AegisJWT — WebSocket Manager
 * Manages real-time connection to the backend threat feed.
 * Supports demo mode when backend is unavailable (e.g. GitHub Pages).
 */

// Detect if we're running on a static host (GitHub Pages, etc.)
const IS_STATIC_HOST = window.location.hostname.includes('github.io') ||
                       window.location.protocol === 'file:';
const WS_URL = IS_STATIC_HOST ? null : `ws://${window.location.hostname}:8000/ws/threats`;

class ThreatWebSocket {
    constructor() {
        this.ws = null;
        this.isConnected = false;
        this.reconnectAttempts = 0;
        this.maxReconnectAttempts = IS_STATIC_HOST ? 0 : 3;
        this.reconnectDelay = 2000;
        this.listeners = [];
        this.pingInterval = null;
        this.demoMode = IS_STATIC_HOST;
    }

    connect() {
        // If on static host, go straight to demo mode
        if (this.demoMode || !WS_URL) {
            console.log('[AegisWS] Running in Demo Mode (no backend)');
            this.updateStatusUI(false, true);
            return;
        }

        try {
            this.ws = new WebSocket(WS_URL);

            this.ws.onopen = () => {
                this.isConnected = true;
                this.reconnectAttempts = 0;
                this.updateStatusUI(true);
                console.log('[AegisWS] Connected to threat feed');

                // Start ping interval
                this.pingInterval = setInterval(() => {
                    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
                        this.ws.send('ping');
                    }
                }, 30000);
            };

            this.ws.onmessage = (event) => {
                try {
                    const data = JSON.parse(event.data);
                    if (data.type === 'pong') return;
                    if (data.type === 'connected') {
                        this.updateClientCount(data.clients);
                        return;
                    }
                    // Dispatch to all listeners
                    this.listeners.forEach(fn => fn(data));
                } catch (e) {
                    console.warn('[AegisWS] Failed to parse message:', e);
                }
            };

            this.ws.onclose = () => {
                this.isConnected = false;
                clearInterval(this.pingInterval);
                console.log('[AegisWS] Disconnected');
                this.attemptReconnect();
            };

            this.ws.onerror = (err) => {
                console.warn('[AegisWS] Connection error');
            };
        } catch (e) {
            console.warn('[AegisWS] Failed to connect:', e);
            this.updateStatusUI(false, true);
        }
    }

    attemptReconnect() {
        if (this.reconnectAttempts >= this.maxReconnectAttempts) {
            console.log('[AegisWS] Backend unavailable — entering Demo Mode');
            this.demoMode = true;
            this.updateStatusUI(false, true);
            return;
        }
        this.reconnectAttempts++;
        const delay = this.reconnectDelay * Math.min(this.reconnectAttempts, 5);
        console.log(`[AegisWS] Reconnecting in ${delay}ms (attempt ${this.reconnectAttempts})`);
        setTimeout(() => this.connect(), delay);
    }

    onEvent(callback) {
        this.listeners.push(callback);
    }

    updateStatusUI(online, demo) {
        const dot = document.getElementById('statusDot');
        const status = document.getElementById('engineStatus');
        if (dot && status) {
            if (online) {
                dot.className = 'status-dot';
                status.textContent = 'Engine Online';
            } else if (demo) {
                dot.className = 'status-dot demo';
                status.textContent = 'Demo Mode';
            } else {
                dot.className = 'status-dot offline';
                status.textContent = 'Reconnecting...';
            }
        }
    }

    updateClientCount(count) {
        const el = document.getElementById('wsClientCount');
        if (el) el.textContent = `${count} client${count !== 1 ? 's' : ''}`;
    }
}

// Global instance
const threatWS = new ThreatWebSocket();
