/**
 * AegisJWT — Main Application Controller
 * Initializes all modules and handles tab navigation.
 */

document.addEventListener('DOMContentLoaded', () => {
    console.log('🛡️ AegisJWT Dashboard Loading...');

    // Initialize tab navigation
    initTabs();

    // Connect WebSocket
    threatWS.connect();

    // Initialize dashboard
    dashboard.init();

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
        // Ctrl/Cmd + Enter — validate token
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            const activeTab = document.querySelector('.tab-content.active');
            if (activeTab && activeTab.id === 'panelValidator') {
                e.preventDefault();
                validateToken();
            }
        }
    });

    console.log('🛡️ AegisJWT Dashboard Ready');
});

// ═══════════════════════════════════════════════════════════════
// TAB NAVIGATION
// ═══════════════════════════════════════════════════════════════

function initTabs() {
    const tabs = document.querySelectorAll('.tab-btn');

    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            const targetId = tab.dataset.tab;

            // Deactivate all tabs
            tabs.forEach(t => t.classList.remove('active'));
            document.querySelectorAll('.tab-content').forEach(p => p.classList.remove('active'));

            // Activate clicked tab
            tab.classList.add('active');
            const panel = document.getElementById(`panel${capitalize(targetId)}`);
            if (panel) panel.classList.add('active');
        });
    });
}

function capitalize(str) {
    return str.charAt(0).toUpperCase() + str.slice(1);
}

// ═══════════════════════════════════════════════════════════════
// UTILITY
// ═══════════════════════════════════════════════════════════════

function formatTimestamp(ts) {
    if (!ts) return '';
    const d = new Date(ts);
    return d.toLocaleTimeString();
}
