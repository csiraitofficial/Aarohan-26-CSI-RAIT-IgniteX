// ============================================================
// AegisAI Content Script v3.0
// Hover over any link for on-device phishing analysis & details.
// Dual-mode compatible: unified Extension/ and standalone exten-webdomain/.
// ============================================================

(function () {
    'use strict';

    if (window.__AEGIS_CONTENT_LOADED__) return;
    window.__AEGIS_CONTENT_LOADED__ = true;

    const EXT_PREFIX = chrome.runtime.getManifest().version_name?.includes('unified') ? 'exten-webdomain/' : '';

    // ---------- State ----------
    let currentTooltip = null;
    const analysisCache = new Map();
    let settings = { hoverEnabled: true, blockThreshold: 70 };
    let lastHoveredUrl = null;
    let hoverTimer = null;
    let hideTimer = null;

    // ---------- Neural Model State ----------
    let classifier = null;
    let modelLoading = false;
    let modelReady = false;

    const SHIELD_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`;
    const CLOSE_ICON = `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>`;

    const escapeHtml = (value) => {
        const div = document.createElement('div');
        div.textContent = String(value ?? '');
        return div.innerHTML;
    };

    if (typeof window.transformers !== 'undefined') {
        const { env } = window.transformers;
        env.allowLocalModels = true;
        env.allowRemoteModels = false;
        env.useBrowserCache = false;
        env.localModelPath = chrome.runtime.getURL(`${EXT_PREFIX}models/`);
        env.backends.onnx.wasm.wasmPaths = chrome.runtime.getURL(EXT_PREFIX || '/');
    }

    function formatUrlForModel(rawUrl) {
        try {
            const parsed = new URL(rawUrl);
            const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
            const path = parsed.pathname === '/' ? '/' : parsed.pathname;
            return `${host}${path}`.slice(0, 60);
        } catch {
            return String(rawUrl).replace(/^https?:\/\//i, '').replace(/^www\./i, '').slice(0, 60);
        }
    }

    function getPhishingProbability(result) {
        const list = Array.isArray(result?.[0]) ? result[0] : result;
        if (!Array.isArray(list) || list.length === 0) return 0;
        const phishEntry = list.find((r) => {
            const lbl = String(r.label || '').toLowerCase();
            return lbl === 'phishing' || lbl === 'label_1' || lbl === 'malicious' || lbl === 'malware';
        });
        if (phishEntry) return phishEntry.score;
        const safeEntry = list.find((r) => {
            const lbl = String(r.label || '').toLowerCase();
            return lbl === 'safe' || lbl === 'label_0' || lbl === 'benign' || lbl === 'good';
        });
        if (safeEntry) return Math.max(0, 1 - safeEntry.score);
        return 0;
    }

    async function loadModel() {
        if (classifier || modelLoading || typeof window.transformers === 'undefined') return;
        modelLoading = true;
        try {
            const { pipeline } = window.transformers;
            classifier = await pipeline('text-classification', 'urlbert-tiny-v4-phishing', { quantized: true });
            modelReady = true;
        } catch (e) {
            console.warn('[AegisAI] Hover model unavailable, using background checks:', e?.message);
        } finally {
            modelLoading = false;
        }
    }

    // ---------- Feature Attribution ----------
    async function explainUrl(url, hostname, baseScore) {
        if (!classifier || baseScore < 0.35) return [];
        const modelInput = formatUrlForModel(url);
        const phrases = hostname.split(/[.\/-]/).filter(p => p.length > 2);
        const shapValues = [];

        for (const phrase of phrases) {
            const maskedInput = modelInput.replace(phrase, 'x');
            try {
                const res = await classifier(maskedInput, { topk: 2 });
                const maskedScore = getPhishingProbability(res);
                const contribution = baseScore - maskedScore;
                if (contribution > 0.1) {
                    shapValues.push({
                        phrase,
                        impact: Math.round(contribution * 100),
                        explanation: getHumanExplanation(phrase)
                    });
                }
            } catch {
                // Skip token on error
            }
        }
        return shapValues.sort((a, b) => b.impact - a.impact).slice(0, 2);
    }

    function getHumanExplanation(phrase) {
        if (/(login|signin|secure|account|verify)/i.test(phrase)) return 'Security-themed term commonly used to imply legitimacy.';
        if (/(urgent|action|expire|prize|offer)/i.test(phrase)) return 'Urgency phrasing intended to rush a click.';
        if (/(update|payment|bill|card|bank)/i.test(phrase)) return 'Targets financial or credential details.';
        return 'Identified by the local model as a common phishing cue.';
    }

    // ---------- Regex Patterns for Instant Detection ----------
    const INSTANT_PATTERNS = [
        { pattern: /(\d{1,3}\.){3}\d{1,3}/, reason: 'Uses a numeric IP address instead of a domain name.', weight: 30 },
        { pattern: /https?:\/\/[^/]*@/, reason: 'Contains an "@" redirect symbol in the URL.', weight: 25 },
        { pattern: /(login|signin|secure|verify|confirm|update|account|password|banking).*\.(xyz|tk|ml|ga|cf|gq|pw|top|click|download|win|bid|stream)/, reason: 'Sensitive keyword paired with an unusual domain ending.', weight: 45 },
        { pattern: /([a-z0-9-]+\.){4,}[a-z]+/, reason: 'Contains deeply nested subdomains.', weight: 20 },
        { pattern: /%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}.*%[0-9a-fA-F]{2}/, reason: 'Uses multiple encoded characters to obscure the link.', weight: 15 },
        { pattern: /\.(exe|php|asp|zip|rar|cmd|bat|vbs|ps1|jar)(\?|$|#)/, reason: 'Points to a potentially risky file extension.', weight: 20 },
        { pattern: /(paypa[^.]*\.|micros[0o]ft[^.]*\.|g[o0]{2}gle[^.]*\.|faceb[o0]{2}k[^.]*\.|amaz[o0]n[^.]*\.)/, reason: 'Resembles a misspelled brand domain.', weight: 38 },
        { pattern: /\/\/{2,}/, reason: 'Contains unexpected double slashes in the path.', weight: 12 },
        { pattern: /[а-яА-Я]/, reason: 'Contains lookalike Cyrillic characters.', weight: 35 },
    ];

    function quickRegexCheck(url) {
        const hits = [];
        for (const { pattern, reason, weight } of INSTANT_PATTERNS) {
            if (pattern.test(url)) hits.push({ reason, weight });
        }
        return hits;
    }

    // ---------- Tooltip HTML Builder ----------
    function buildTooltipHTML(result, isLoading) {
        if (isLoading) {
            return `
                <div class="aegis-tooltip-wrap">
                    <div class="aegis-header">
                        <div class="aegis-logo">${SHIELD_ICON}<span>AegisAI</span></div>
                        <div class="aegis-scanning">Checking link…</div>
                    </div>
                    <div class="aegis-loading-bar"><div class="aegis-loading-bar-inner"></div></div>
                </div>
            `;
        }

        const score = Math.max(0, Math.min(100, Math.round(result.score || 0)));
        const level = result.level || 'safe';
        const labelMap = { safe: 'Safe', low: 'Low risk', medium: 'Caution', high: 'High risk', critical: 'Dangerous' };
        const label = labelMap[level] || result.label || 'Unknown';
        const levelColors = { safe: '#22c55e', low: '#38bdf8', medium: '#eab308', high: '#ef4444', critical: '#ef4444' };
        const color = levelColors[level] || '#868e9c';
        const flags = Array.isArray(result.flags) ? result.flags : [];

        let flagsHTML = flags.length > 0
            ? flags.slice(0, 4).map(f => `
                <div class="aegis-flag aegis-flag-${escapeHtml(level)}">
                    <span>${escapeHtml(f.text)}</span>
                </div>`).join('')
            : `<div class="aegis-flag aegis-flag-safe"><span>No suspicious indicators detected.</span></div>`;

        if (Array.isArray(result.shap) && result.shap.length > 0) {
            const top = result.shap[0];
            flagsHTML = `
                <div class="aegis-flag aegis-flag-high">
                    <span class="aegis-flag-phrase-head">Flagged segment</span>
                    <span class="aegis-flag-phrase-term">"${escapeHtml(top.phrase)}"</span>
                    <span class="aegis-flag-phrase-desc">${escapeHtml(top.explanation)}</span>
                </div>` + flagsHTML;
        }

        let ageChip = '';
        if (result.domainAge !== null && result.domainAge !== undefined) {
            const ageClass = result.domainAge < 30 ? 'aegis-age-chip-new' : result.domainAge < 180 ? 'aegis-age-chip-recent' : 'aegis-age-chip-old';
            const ageText = result.domainAge < 1
                ? 'New today'
                : result.domainAge < 30
                    ? `${result.domainAge}d old`
                    : result.domainAge < 365
                        ? `${Math.floor(result.domainAge / 30)}mo old`
                        : `${Math.floor(result.domainAge / 365)}y old`;
            ageChip = `<span class="aegis-chip ${ageClass}">${escapeHtml(ageText)}</span>`;
        }

        return `
            <div class="aegis-tooltip-wrap">
                <div class="aegis-header">
                    <div class="aegis-logo">${SHIELD_ICON}<span>AegisAI</span><span class="aegis-mode-tag">Local</span></div>
                    <button class="aegis-close-btn" id="aegis-close" type="button" aria-label="Close link preview">${CLOSE_ICON}</button>
                </div>
                <div class="aegis-score-row">
                    <svg class="aegis-ring" viewBox="0 0 36 36" aria-hidden="true">
                        <circle cx="18" cy="18" r="15.9" fill="none" stroke="rgba(255,255,255,0.1)" stroke-width="3"/>
                        <circle cx="18" cy="18" r="15.9" fill="none" stroke="${color}" stroke-width="3" stroke-dasharray="${score} ${100 - score}" stroke-dashoffset="25" stroke-linecap="round" transform="rotate(-90 18 18)"/>
                        <text x="18" y="18.6" text-anchor="middle" dominant-baseline="middle" fill="${color}" font-size="9" font-weight="700" font-family="Consolas, monospace">${score}</text>
                    </svg>
                    <div class="aegis-score-info">
                        <div class="aegis-label" style="color:${color}">${escapeHtml(label)}</div>
                        <div class="aegis-hostname">${escapeHtml(result.hostname)}</div>
                        <div class="aegis-badges">
                            <span class="aegis-chip ${result.isHttps ? 'aegis-https-ok' : 'aegis-https-bad'}">${result.isHttps ? 'HTTPS' : 'HTTP'}</span>
                            ${ageChip}
                        </div>
                    </div>
                </div>
                <div class="aegis-divider"></div>
                <div class="aegis-flags-list">${flagsHTML}</div>
                ${score >= 45 ? `<div class="aegis-actions">
                    <button class="aegis-btn aegis-btn-block" id="aegis-block-btn" type="button" data-hostname="${escapeHtml(result.hostname)}">Block domain</button>
                    <button class="aegis-btn aegis-btn-proceed" id="aegis-proceed-btn" type="button" data-url="${encodeURIComponent(result.url || '')}">Open link</button>
                </div>` : ''}
            </div>
        `;
    }

    // ---------- Tooltip Management ----------
    function createTooltip(clientX, clientY, htmlContent, level = '') {
        removeTooltip();
        const div = document.createElement('div');
        div.id = 'aegis-tooltip';
        div.setAttribute('role', 'dialog');
        div.setAttribute('aria-label', 'AegisAI link safety report');
        if (level) div.classList.add(`aegis-${level}`);
        div.innerHTML = htmlContent;
        document.body.appendChild(div);
        positionTooltip(div, clientX, clientY);
        currentTooltip = div;

        div.addEventListener('mouseenter', () => clearTimeout(hideTimer));
        div.addEventListener('mouseleave', () => {
            hideTimer = setTimeout(removeTooltip, 260);
        });

        wireButtons(div);
        return div;
    }

    function wireButtons(el) {
        el.querySelector('#aegis-close')?.addEventListener('click', removeTooltip);
        el.querySelector('#aegis-block-btn')?.addEventListener('click', (e) => {
            const hostname = e.currentTarget.dataset.hostname;
            if (!hostname) return;
            chrome.runtime.sendMessage({ type: 'ADD_TO_BLOCKLIST', hostname });
            showNotification(`Blocked ${hostname}`, 'danger');
            removeTooltip();
        });
        el.querySelector('#aegis-proceed-btn')?.addEventListener('click', (e) => {
            const raw = e.currentTarget.dataset.url;
            if (raw) window.open(decodeURIComponent(raw), '_blank', 'noopener,noreferrer');
            removeTooltip();
        });
    }

    function positionTooltip(el, clientX, clientY) {
        const margin = 12;
        const rect = el.getBoundingClientRect();
        const w = rect.width || Math.min(340, window.innerWidth - margin * 2);
        const h = rect.height || 220;

        let left = clientX + 14;
        let top = clientY + 14;

        if (left + w > window.innerWidth - margin) {
            left = Math.max(margin, clientX - w - 12);
        }
        if (top + h > window.innerHeight - margin) {
            top = Math.max(margin, clientY - h - 12);
        }

        el.style.left = `${Math.max(margin, Math.min(left, window.innerWidth - w - margin))}px`;
        el.style.top = `${Math.max(margin, Math.min(top, window.innerHeight - h - margin))}px`;
    }

    function removeTooltip() {
        clearTimeout(hideTimer);
        if (currentTooltip) {
            currentTooltip.remove();
            currentTooltip = null;
        }
    }

    function showNotification(msg, type = 'info') {
        const el = document.createElement('div');
        el.className = `aegis-notif aegis-notif-${type}`;
        el.setAttribute('role', 'status');
        el.textContent = msg;
        document.body.appendChild(el);
        requestAnimationFrame(() => el.classList.add('aegis-notif-show'));
        setTimeout(() => {
            el.classList.remove('aegis-notif-show');
            setTimeout(() => el.remove(), 220);
        }, 3200);
    }

    function getHoveredLink(e) {
        let el = e.target;
        while (el && el !== document.body) {
            if (el.tagName === 'A' && el.href && el.href.startsWith('http')) return el;
            el = el.parentElement;
        }
        return null;
    }

    document.addEventListener('mouseover', (e) => {
        if (!settings.hoverEnabled) return;
        const link = getHoveredLink(e);
        if (!link) return;
        clearTimeout(hideTimer);
        if (link.href === lastHoveredUrl && currentTooltip) return;
        lastHoveredUrl = link.href;
        clearTimeout(hoverTimer);
        const cx = e.clientX;
        const cy = e.clientY;
        hoverTimer = setTimeout(() => {
            loadModel();
            showAnalysis(link.href, cx, cy);
        }, 180);
    });

    document.addEventListener('mouseout', (e) => {
        if (!getHoveredLink(e)) {
            clearTimeout(hoverTimer);
            hideTimer = setTimeout(() => {
                if (currentTooltip && !currentTooltip.matches(':hover')) removeTooltip();
            }, 600);
        }
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && currentTooltip) removeTooltip();
    });

    async function showAnalysis(url, clientX, clientY) {
        if (analysisCache.has(url)) {
            const cached = analysisCache.get(url);
            createTooltip(clientX, clientY, buildTooltipHTML(cached, false), cached.level);
            return;
        }

        createTooltip(clientX, clientY, buildTooltipHTML(null, true));

        const quickHits = quickRegexCheck(url);
        if (quickHits.length > 0 && quickHits.reduce((s, h) => s + h.weight, 0) >= settings.blockThreshold) {
            showNotification('Suspicious link detected', 'warning');
        }

        if (modelReady) {
            try {
                const parsed = new URL(url);
                const modelInput = formatUrlForModel(url);
                const res = await classifier(modelInput, { topk: 2 });
                const prob = getPhishingProbability(res);
                const heuristicBoost = Math.min(30, quickHits.reduce((s, h) => s + h.weight, 0));
                const score = Math.min(100, Math.round(prob * 100) + Math.round(heuristicBoost * 0.5));
                const level = score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'medium' : score > 0 ? 'low' : 'safe';
                const flags = quickHits.map(h => ({ type: 'heuristic', text: h.reason }));
                if (prob >= 0.55) {
                    flags.unshift({ type: 'ai_model', text: `URLBERT-tiny-v4: ${(prob * 100).toFixed(1)}% phishing probability` });
                }
                const localResult = {
                    url,
                    hostname: parsed.hostname,
                    score,
                    level,
                    flags,
                    isHttps: url.startsWith('https'),
                    shap: await explainUrl(url, parsed.hostname, prob)
                };
                if (currentTooltip && lastHoveredUrl === url) {
                    currentTooltip.className = `aegis-${localResult.level}`;
                    currentTooltip.innerHTML = buildTooltipHTML(localResult, false);
                    positionTooltip(currentTooltip, clientX, clientY);
                    wireButtons(currentTooltip);
                }
                analysisCache.set(url, localResult);
                return;
            } catch {
                // Fall through to background check
            }
        }

        chrome.runtime.sendMessage({ type: 'ANALYZE_URL', url }, (result) => {
            if (!chrome.runtime.lastError && result) {
                analysisCache.set(url, result);
                if (currentTooltip && lastHoveredUrl === url) {
                    currentTooltip.className = `aegis-${result.level}`;
                    currentTooltip.innerHTML = buildTooltipHTML(result, false);
                    positionTooltip(currentTooltip, clientX, clientY);
                    wireButtons(currentTooltip);
                }
            }
        });
    }

    function analyzeCurrentPage() {
        chrome.runtime.sendMessage({ type: 'ANALYZE_URL', url: window.location.href }, (result) => {
            if (!chrome.runtime.lastError && result && result.score >= 45) injectAmbientRisk(result);
        });
    }

    function injectAmbientRisk(result) {
        document.getElementById('aegis-ambient')?.remove();
        const color = { medium: '#eab308', high: '#ef4444', critical: '#ef4444' }[result.level] || '#ef4444';
        const div = document.createElement('div');
        div.id = 'aegis-ambient';
        div.style.cssText = `position:fixed;inset:0;pointer-events:none;z-index:2147483640;box-shadow:inset 0 0 0 2px ${color}99;`;
        document.body.appendChild(div);
    }

    document.addEventListener('click', (e) => {
        const link = getHoveredLink(e);
        if (!link) return;
        const cached = analysisCache.get(link.href);
        if (cached && cached.score >= (settings.blockThreshold || 70)) {
            e.preventDefault();
            window.location.href = chrome.runtime.getURL(`blocked.html?data=${encodeURIComponent(JSON.stringify(cached))}`);
        }
    }, true);

    chrome.storage?.onChanged?.addListener((changes, area) => {
        if (area === 'local' && changes.settings?.newValue) {
            settings = { ...settings, ...changes.settings.newValue };
        }
    });

    chrome.runtime.sendMessage({ type: 'GET_SETTINGS' }, (s) => {
        if (!chrome.runtime.lastError && s) settings = { ...settings, ...s };
    });

    analyzeCurrentPage();
})();
