/**
 * AegisJWT — SOC Dashboard Manager
 * Handles statistics polling, threat feed rendering, and attack charts.
 * Supports demo mode when backend is unavailable (e.g. GitHub Pages).
 */

const API_BASE = (typeof IS_STATIC_HOST !== 'undefined' && IS_STATIC_HOST)
    ? null
    : `http://${window.location.hostname}:8000`;

class Dashboard {
    constructor() {
        this.stats = {
            total_requests: 0,
            valid_tokens: 0,
            attacks_blocked: 0,
            block_rate: 0,
            attack_types: {},
            banned_ips: 0,
            tracked_ips: 0,
            uptime_seconds: 0
        };
        this.threatItems = [];
        this.maxThreatItems = 50;
        this.pollingInterval = null;
    }

    init() {
        // Start stats polling
        this.fetchStats();
        this.pollingInterval = setInterval(() => this.fetchStats(), 5000);

        // Subscribe to WebSocket events
        threatWS.onEvent((data) => this.handleWSEvent(data));
    }

    async fetchStats() {
        // Skip polling in demo mode (no backend)
        if (!API_BASE) return;
        try {
            const res = await fetch(`${API_BASE}/api/dashboard/stats`);
            if (!res.ok) return;
            this.stats = await res.json();
            this.renderStats();
            this.renderAttackBreakdown();
        } catch (e) {
            // Backend may be offline — silent fail
        }
    }

    renderStats() {
        const s = this.stats;
        this.setText('statTotalRequests', this.formatNumber(s.total_requests));
        this.setText('statValidTokens', this.formatNumber(s.valid_tokens));
        this.setText('statAttacksBlocked', this.formatNumber(s.attacks_blocked));
        this.setText('statBannedIPs', this.formatNumber(s.banned_ips || 0));
        this.setText('statTrackedIPs', `${s.tracked_ips || 0} tracked`);

        const total = s.total_requests || 1;
        const validRate = ((s.valid_tokens / total) * 100).toFixed(1);
        const blockRate = ((s.attacks_blocked / total) * 100).toFixed(1);
        this.setText('statValidRate', `${validRate}% pass rate`);
        this.setText('statBlockRate', `${blockRate}% block rate`);

        // Uptime
        const uptime = Math.floor(s.uptime_seconds || 0);
        const hours = Math.floor(uptime / 3600);
        const mins = Math.floor((uptime % 3600) / 60);
        const secs = uptime % 60;
        this.setText('statUptime', `Uptime: ${hours}h ${mins}m ${secs}s`);
    }

    renderAttackBreakdown() {
        const container = document.getElementById('attackBreakdown');
        if (!container) return;

        const types = this.stats.attack_types || {};
        const entries = Object.entries(types);

        if (entries.length === 0) {
            container.innerHTML = `
                <div class="empty-state">
                    <div class="icon">🛡️</div>
                    <div class="title">No Attacks Detected</div>
                    <div class="desc">All systems nominal. Use the attack simulator to test defenses.</div>
                </div>
            `;
            return;
        }

        const maxCount = Math.max(...entries.map(([, c]) => c), 1);
        container.innerHTML = entries.map(([type, count]) => {
            const pct = ((count / maxCount) * 100).toFixed(0);
            const label = type.replace(/_/g, ' ').replace('ATTACK', '').trim();
            return `
                <div class="attack-bar-row">
                    <span class="attack-bar-label" title="${type}">${label}</span>
                    <div class="attack-bar-track">
                        <div class="attack-bar-fill" style="width: ${pct}%"></div>
                    </div>
                    <span class="attack-bar-count">${count}</span>
                </div>
            `;
        }).join('');
    }

    handleWSEvent(data) {
        switch (data.type) {
            case 'attack_detected':
                this.addThreatItem({
                    type: 'attack',
                    icon: '🚨',
                    title: `Attack Blocked: ${this.formatAttackType(data.attack)}`,
                    detail: data.detail,
                    time: data.timestamp,
                    ip: data.ip,
                    risk: data.risk_score,
                });
                this.flashAttackOverlay();
                this.stats.attacks_blocked++;
                this.stats.total_requests++;
                if (!this.stats.attack_types[data.attack]) {
                    this.stats.attack_types[data.attack] = 0;
                }
                this.stats.attack_types[data.attack]++;
                this.renderStats();
                this.renderAttackBreakdown();
                break;

            case 'token_validated':
                this.addThreatItem({
                    type: 'valid',
                    icon: '✅',
                    title: 'Token Validated Successfully',
                    detail: `JTI: ${data.jti || 'N/A'} | ${data.processing_ms?.toFixed(2) || '0'}ms`,
                    time: data.timestamp,
                    ip: data.ip,
                });
                this.stats.valid_tokens++;
                this.stats.total_requests++;
                this.renderStats();
                break;

            case 'ip_banned':
                this.addThreatItem({
                    type: 'ban',
                    icon: '⛔',
                    title: `IP Banned: ${data.ip}`,
                    detail: `TTL: ${data.ttl}s`,
                    time: data.timestamp,
                    ip: data.ip,
                });
                break;

            case 'rate_limit_exceeded':
                this.addThreatItem({
                    type: 'warning',
                    icon: '⚠️',
                    title: `Rate Limit Exceeded`,
                    detail: `IP: ${data.ip}`,
                    time: data.timestamp,
                    ip: data.ip,
                });
                break;
        }
    }

    addThreatItem(item) {
        this.threatItems.unshift(item);
        if (this.threatItems.length > this.maxThreatItems) {
            this.threatItems = this.threatItems.slice(0, this.maxThreatItems);
        }
        this.renderThreatFeed();
    }

    renderThreatFeed() {
        const container = document.getElementById('threatFeed');
        if (!container) return;

        if (this.threatItems.length === 0) {
            container.innerHTML = `
                <div class="empty-state">
                    <div class="icon">🔍</div>
                    <div class="title">Monitoring Active</div>
                    <div class="desc">Waiting for incoming token validation requests...</div>
                </div>
            `;
            return;
        }

        container.innerHTML = this.threatItems.map(item => {
            const timeStr = item.time ? new Date(item.time).toLocaleTimeString() : '';
            return `
                <div class="threat-item ${item.type}">
                    <span class="threat-icon">${item.icon}</span>
                    <div class="threat-content">
                        <div class="threat-title">${item.title}</div>
                        <div class="threat-detail">${item.detail || ''} ${item.ip ? `• IP: ${item.ip}` : ''}</div>
                    </div>
                    <span class="threat-time">${timeStr}</span>
                </div>
            `;
        }).join('');
    }

    flashAttackOverlay() {
        const flash = document.getElementById('attackFlash');
        if (flash) {
            flash.classList.add('show');
            setTimeout(() => flash.classList.remove('show'), 600);
        }
    }

    formatAttackType(type) {
        if (!type) return 'Unknown';
        return type.replace(/_/g, ' ').replace('ATTACK', '').trim();
    }

    formatNumber(n) {
        if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
        if (n >= 1000) return (n / 1000).toFixed(1) + 'K';
        return String(n);
    }

    setText(id, text) {
        const el = document.getElementById(id);
        if (el) el.textContent = text;
    }
}

// Global instance
const dashboard = new Dashboard();
