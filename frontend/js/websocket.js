/**
 * AegisJWT — WebSocket Manager
 * Manages real-time connection to the backend threat feed.
 */

const WS_URL = `ws://${window.location.hostname}:8000/ws/threats`;

class ThreatWebSocket {
    constructor() {
        this.ws = null;
        this.isConnected = false;
        this.reconnectAttempts = 0;
        this.maxReconnectAttempts = 10;
        this.reconnectDelay = 2000;
        this.listeners = [];
        this.pingInterval = null;
    }

    connect() {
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
                this.updateStatusUI(false);
                clearInterval(this.pingInterval);
                console.log('[AegisWS] Disconnected');
                this.attemptReconnect();
            };

            this.ws.onerror = (err) => {
                console.warn('[AegisWS] Connection error');
            };
        } catch (e) {
            console.warn('[AegisWS] Failed to connect:', e);
            this.updateStatusUI(false);
        }
    }

    attemptReconnect() {
        if (this.reconnectAttempts >= this.maxReconnectAttempts) {
            console.warn('[AegisWS] Max reconnect attempts reached');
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

    updateStatusUI(online) {
        const dot = document.getElementById('statusDot');
        const status = document.getElementById('engineStatus');
        if (dot && status) {
            if (online) {
                dot.className = 'status-dot';
                status.textContent = 'Engine Online';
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
