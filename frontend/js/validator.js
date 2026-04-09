/**
 * AegisJWT — JWT Validator & Attack Simulator UI Logic
 * Handles token validation, attack simulation, and result rendering.
 */

const VALIDATOR_API = `http://${window.location.hostname}:8000/api`;

let selectedAttackType = null;

// ═══════════════════════════════════════════════════════════════
// JWT VALIDATOR
// ═══════════════════════════════════════════════════════════════

async function validateToken() {
    const input = document.getElementById('tokenInput');
    const resultDiv = document.getElementById('validationResult');
    const btn = document.getElementById('btnValidate');

    const token = input.value.trim();
    if (!token) {
        showValidatorError('Please enter a JWT token to validate.');
        return;
    }

    // Loading state
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Validating...';
    resultDiv.innerHTML = '<div class="result-placeholder"><div class="spinner" style="width:40px;height:40px;border-width:3px;"></div><p>Running through hardened validation engine...</p></div>';

    try {
        const res = await fetch(`${VALIDATOR_API}/validate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token }),
        });

        // Handle rate limit / ban
        if (res.status === 429 || res.status === 403) {
            const err = await res.json();
            showValidatorError(err.detail || 'Request blocked.');
            return;
        }

        const data = await res.json();
        renderValidationResult(data);

    } catch (e) {
        showValidatorError('Backend offline. Start the server with: uvicorn main:app --reload');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '🔍 Validate Token';
    }
}

async function generateToken() {
    const btn = document.getElementById('btnGenerate');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Generating...';

    try {
        const res = await fetch(`${VALIDATOR_API}/generate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ subject: 'demo-user', expire_minutes: 30 }),
        });
        const data = await res.json();
        const input = document.getElementById('tokenInput');
        if (input && data.token) {
            input.value = data.token;
            input.style.borderColor = 'var(--cyan-dim)';
            setTimeout(() => input.style.borderColor = '', 1500);
        }
    } catch (e) {
        showValidatorError('Backend offline. Cannot generate tokens.');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '🔑 Generate Test Token';
    }
}

function clearValidator() {
    const input = document.getElementById('tokenInput');
    const result = document.getElementById('validationResult');
    if (input) input.value = '';
    if (result) {
        result.innerHTML = `
            <div class="result-placeholder">
                <div class="icon">🛡️</div>
                <p>Enter a JWT token and click <strong>Validate</strong> to run it through the hardened validation engine.</p>
            </div>
        `;
    }
}

function renderValidationResult(data) {
    const resultDiv = document.getElementById('validationResult');
    if (!resultDiv) return;

    const isValid = data.valid;
    const badgeClass = isValid ? 'valid' : 'invalid';
    const badgeIcon = isValid ? '🛡️' : '🚨';
    const badgeText = isValid ? 'TOKEN ACCEPTED' : (data.attack_detected ? 'ATTACK NEUTRALIZED' : 'TOKEN REJECTED');

    let html = `
        <div class="result-badge ${badgeClass}">
            <span class="result-icon">${badgeIcon}</span>
            <span class="result-text">${badgeText}</span>
        </div>
    `;

    // Risk Score
    const riskColor = data.risk_score >= 70 ? 'var(--crimson)' : data.risk_score >= 30 ? 'var(--amber)' : 'var(--green)';
    html += `
        <div class="risk-score-display">
            <span class="risk-label">Risk Score</span>
            <div class="risk-bar-track">
                <div class="risk-bar-fill" style="width: ${data.risk_score}%; background: ${riskColor};"></div>
            </div>
            <span class="risk-value" style="color: ${riskColor};">${data.risk_score}</span>
        </div>
    `;

    // Attack detail
    if (data.attack_detected) {
        html += `
            <div style="margin-top: 12px; padding: 12px 16px; background: var(--crimson-bg); border: 1px solid var(--crimson-border); border-radius: var(--radius-sm);">
                <div style="font-size: 12px; font-weight: 700; color: var(--crimson); margin-bottom: 4px;">
                    ⚠️ ${data.attack_detected}
                </div>
                <div style="font-size: 11px; color: var(--text-secondary); font-family: var(--font-mono);">
                    ${data.attack_detail || ''}
                </div>
                <div style="font-size: 10px; color: var(--text-tertiary); margin-top: 4px;">
                    Stopped at: ${data.layer_stopped || 'N/A'}
                </div>
            </div>
        `;
    }

    // Steps pipeline
    if (data.steps && data.steps.length > 0) {
        html += '<div class="validation-steps">';
        data.steps.forEach((step, i) => {
            const stepClass = step.status === 'PASSED' ? 'passed' : step.status === 'BLOCKED' ? 'blocked' : 'checking';
            const stepIcon = step.status === 'PASSED' ? '✅' : step.status === 'BLOCKED' ? '❌' : '⏳';
            html += `
                <div class="step-item ${stepClass}" style="animation-delay: ${i * 0.1}s">
                    <span class="step-icon">${stepIcon}</span>
                    <span class="step-name">${step.layer}</span>
                    <span class="step-status ${stepClass}">${step.status}</span>
                </div>
            `;
        });
        html += '</div>';
    }

    // Processing time
    html += `
        <div style="margin-top: 12px; font-size: 11px; color: var(--text-tertiary); font-family: var(--font-mono); text-align: center;">
            Processed in ${data.processing_ms?.toFixed(3) || '0'}ms
        </div>
    `;

    // Claims (if valid)
    if (data.claims) {
        html += `
            <div style="margin-top: 16px;">
                <div style="font-size: 12px; font-weight: 600; color: var(--text-secondary); margin-bottom: 8px;">Decoded Claims:</div>
                <div class="claims-display">${JSON.stringify(data.claims, null, 2)}</div>
            </div>
        `;
    }

    // Header claims (if available)
    if (data.header_claims) {
        html += `
            <div style="margin-top: 12px;">
                <div style="font-size: 12px; font-weight: 600; color: var(--text-secondary); margin-bottom: 8px;">Token Header (untrusted):</div>
                <div class="claims-display" style="color: var(--amber);">${JSON.stringify(data.header_claims, null, 2)}</div>
            </div>
        `;
    }

    resultDiv.innerHTML = html;
}

function showValidatorError(message) {
    const resultDiv = document.getElementById('validationResult');
    if (resultDiv) {
        resultDiv.innerHTML = `
            <div class="result-badge invalid">
                <span class="result-icon">⚠️</span>
                <span class="result-text" style="font-size: 13px; letter-spacing: 0.5px;">${message}</span>
            </div>
        `;
    }
}

// ═══════════════════════════════════════════════════════════════
// ATTACK SIMULATOR
// ═══════════════════════════════════════════════════════════════

function selectAttack(card) {
    document.querySelectorAll('.attack-card').forEach(c => c.classList.remove('selected'));
    card.classList.add('selected');
    selectedAttackType = card.dataset.attack;
}

async function launchAttack() {
    if (!selectedAttackType) {
        const resultDiv = document.getElementById('attackResult');
        if (resultDiv) {
            resultDiv.innerHTML = `
                <div class="result-badge invalid">
                    <span class="result-icon">⚠️</span>
                    <span class="result-text" style="font-size: 13px;">Select an attack type first</span>
                </div>
            `;
        }
        return;
    }

    const btn = document.getElementById('btnLaunchAttack');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Generating Attack Token...';

    const resultDiv = document.getElementById('attackResult');
    resultDiv.innerHTML = '<div class="result-placeholder"><div class="spinner" style="width:40px;height:40px;border-width:3px;"></div><p>Crafting attack payload...</p></div>';

    try {
        // Step 1: Generate attack token
        const simRes = await fetch(`${VALIDATOR_API}/simulate-attack`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ attack_type: selectedAttackType }),
        });
        const simData = await simRes.json();

        if (simData.error || !simData.token) {
            resultDiv.innerHTML = `
                <div class="result-badge invalid">
                    <span class="result-icon">⚠️</span>
                    <span class="result-text" style="font-size: 13px;">${simData.error || 'Failed to generate attack token'}</span>
                </div>
            `;
            return;
        }

        resultDiv.innerHTML = '<div class="result-placeholder"><div class="spinner" style="width:40px;height:40px;border-width:3px;"></div><p>Submitting to validation engine...</p></div>';

        // Small delay for dramatic effect
        await new Promise(r => setTimeout(r, 800));

        // Step 2: Submit to validation engine
        const valRes = await fetch(`${VALIDATOR_API}/validate`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token: simData.token }),
        });

        if (valRes.status === 429 || valRes.status === 403) {
            const err = await valRes.json();
            resultDiv.innerHTML = `
                <div class="result-badge invalid">
                    <span class="result-icon">⛔</span>
                    <span class="result-text" style="font-size: 13px;">${err.detail}</span>
                </div>
            `;
            return;
        }

        const valData = await valRes.json();

        // Render attack result with description
        let html = `
            <div style="padding: 12px 16px; background: var(--obsidian); border-radius: var(--radius-sm); margin-bottom: 16px; border: 1px solid var(--glass-border);">
                <div style="font-size: 11px; color: var(--text-tertiary); font-family: var(--font-mono); margin-bottom: 4px;">ATTACK DESCRIPTION:</div>
                <div style="font-size: 12px; color: var(--amber); font-family: var(--font-mono);">${simData.description || ''}</div>
            </div>
        `;

        resultDiv.innerHTML = html;
        renderValidationResult.call(null, valData);
        // Re-add description above result
        const existingContent = resultDiv.innerHTML;
        resultDiv.innerHTML = html + existingContent;

        // Now re-render using the proper function
        // Actually let's use a separate approach:
        const tempDiv = document.createElement('div');
        const isValid = valData.valid;
        const badgeClass = isValid ? 'valid' : 'invalid';
        const badgeIcon = isValid ? '🛡️' : '🚨';
        const badgeText = isValid ? 'TOKEN ACCEPTED' : (valData.attack_detected ? 'EXPLOIT NEUTRALIZED ⚡' : 'TOKEN REJECTED');

        resultDiv.innerHTML = html;

        const badge = document.createElement('div');
        badge.className = `result-badge ${badgeClass}`;
        badge.innerHTML = `<span class="result-icon">${badgeIcon}</span><span class="result-text">${badgeText}</span>`;
        resultDiv.appendChild(badge);

        if (valData.attack_detected) {
            const attackInfo = document.createElement('div');
            attackInfo.style.cssText = 'margin-top: 12px; padding: 12px 16px; background: var(--crimson-bg); border: 1px solid var(--crimson-border); border-radius: var(--radius-sm);';
            attackInfo.innerHTML = `
                <div style="font-size: 12px; font-weight: 700; color: var(--crimson); margin-bottom: 4px;">🚨 ${valData.attack_detected}</div>
                <div style="font-size: 11px; color: var(--text-secondary); font-family: var(--font-mono);">${valData.attack_detail || ''}</div>
                <div style="font-size: 10px; color: var(--text-tertiary); margin-top: 4px;">Blocked at: ${valData.layer_stopped || 'N/A'} | Risk: ${valData.risk_score}/100 | ${valData.processing_ms?.toFixed(3) || '0'}ms</div>
            `;
            resultDiv.appendChild(attackInfo);
        }

        // Steps
        if (valData.steps && valData.steps.length > 0) {
            const stepsDiv = document.createElement('div');
            stepsDiv.className = 'validation-steps';
            stepsDiv.style.marginTop = '16px';
            valData.steps.forEach((step, i) => {
                const stepClass = step.status === 'PASSED' ? 'passed' : step.status === 'BLOCKED' ? 'blocked' : 'checking';
                const stepIcon = step.status === 'PASSED' ? '✅' : step.status === 'BLOCKED' ? '❌' : '⏳';
                stepsDiv.innerHTML += `
                    <div class="step-item ${stepClass}" style="animation-delay: ${i * 0.15}s">
                        <span class="step-icon">${stepIcon}</span>
                        <span class="step-name">${step.layer}</span>
                        <span class="step-status ${stepClass}">${step.status}</span>
                    </div>
                `;
            });
            resultDiv.appendChild(stepsDiv);
        }

    } catch (e) {
        resultDiv.innerHTML = `
            <div class="result-badge invalid">
                <span class="result-icon">⚠️</span>
                <span class="result-text" style="font-size: 13px;">Backend offline. Start the server first.</span>
            </div>
        `;
    } finally {
        btn.disabled = false;
        btn.innerHTML = '⚡ Launch Attack Simulation';
    }
}

// ═══════════════════════════════════════════════════════════════
// SECURITY FLOW VISUALIZATION
// ═══════════════════════════════════════════════════════════════

const flowLayers = ['flowInput', 'flowLayer1', 'flowLayer2', 'flowLayer3', 'flowFinal'];
const connectors = ['connector1', 'connector2', 'connector3', 'connector4'];

function resetFlow() {
    flowLayers.forEach(id => {
        const el = document.getElementById(id);
        if (el) {
            el.classList.remove('active', 'passed', 'blocked');
            const status = el.querySelector('.flow-status');
            if (status) {
                status.className = 'flow-status waiting';
                status.textContent = 'WAITING';
            }
        }
    });
    connectors.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.classList.remove('active');
    });
}

async function runFlowDemo(type) {
    resetFlow();
    const delay = (ms) => new Promise(r => setTimeout(r, ms));

    // Animate token entry
    setFlowState('flowInput', 'active', 'PROCESSING');
    await delay(600);
    setFlowState('flowInput', 'passed', 'RECEIVED');
    document.getElementById('connector1')?.classList.add('active');
    await delay(400);

    // Layer 1: Pre-Validation
    setFlowState('flowLayer1', 'active', 'CHECKING');
    await delay(800);

    if (type === 'attack') {
        // Random chance of stopping at different layers
        const stopLayer = Math.random() > 0.5 ? 1 : 2;

        if (stopLayer === 1) {
            setFlowState('flowLayer1', 'blocked', 'BLOCKED');
            return;
        }
    }

    setFlowState('flowLayer1', 'passed', 'PASSED');
    document.getElementById('connector2')?.classList.add('active');
    await delay(400);

    // Layer 2: Crypto
    setFlowState('flowLayer2', 'active', 'VERIFYING');
    await delay(1000);

    if (type === 'attack') {
        setFlowState('flowLayer2', 'blocked', 'BLOCKED');
        return;
    }

    setFlowState('flowLayer2', 'passed', 'PASSED');
    document.getElementById('connector3')?.classList.add('active');
    await delay(400);

    // Layer 3: Post-Validation
    setFlowState('flowLayer3', 'active', 'CHECKING');
    await delay(700);
    setFlowState('flowLayer3', 'passed', 'PASSED');
    document.getElementById('connector4')?.classList.add('active');
    await delay(400);

    // Final
    setFlowState('flowFinal', 'passed', 'ACCEPTED');
}

function setFlowState(layerId, state, statusText) {
    const layer = document.getElementById(layerId);
    if (!layer) return;

    layer.classList.remove('active', 'passed', 'blocked');
    layer.classList.add(state);

    const status = layer.querySelector('.flow-status');
    if (status) {
        status.className = `flow-status ${state === 'active' ? 'processing' : state}`;
        status.textContent = statusText;
    }
}
