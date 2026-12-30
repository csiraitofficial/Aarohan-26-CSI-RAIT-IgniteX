/* ============================================================
 * AegisAI Unified Popup Logic (Web Shield + Gmail Scanner)
 * Zero external requests, XSS-safe DOM updates, keyboard tabs.
 * ============================================================ */

(() => {
  'use strict';

  const SUSPICIOUS_TLDS = new Set([
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.top', '.click', '.link',
    '.download', '.win', '.bid', '.stream', '.science', '.racing', '.accountant',
    '.date', '.faith', '.loan', '.party', '.review', '.trade', '.webcam',
    '.men', '.gdn', '.kim', '.country', '.cricket', '.work', '.ninja',
    '.space', '.website', '.site', '.online', '.tech', '.live', '.fun'
  ]);

  const SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'secure', 'account', 'update', 'verify', 'confirm',
    'banking', 'password', 'credential', 'paypal', 'apple', 'amazon', 'google',
    'microsoft', 'netflix', 'facebook', 'instagram', 'ebay', 'support', 'helpdesk',
    'alert', 'warning', 'suspended', 'locked', 'billing', 'payment', 'invoice',
    'refund', 'prize', 'winner', 'gift', 'free', 'click', 'urgent'
  ];

  const BRAND_DOMAINS = {
    google: ['google.com', 'googleapis.com', 'google.co.in', 'google.co.uk'],
    facebook: ['facebook.com', 'fb.com', 'instagram.com'],
    microsoft: ['microsoft.com', 'office.com', 'live.com', 'outlook.com'],
    apple: ['apple.com', 'icloud.com'],
    amazon: ['amazon.com', 'amazon.in', 'amazonaws.com'],
    paypal: ['paypal.com'],
    netflix: ['netflix.com']
  };

  const ALL_LEGIT = new Set(Object.values(BRAND_DOMAINS).flat());
  const HOMOGRAPH_MAP = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's'
  };

  const LEVEL_META = {
    safe: { label: 'Safe', color: '#22c55e', chip: 'chip-safe' },
    low: { label: 'Low risk', color: '#38bdf8', chip: 'chip-info' },
    medium: { label: 'Caution', color: '#eab308', chip: 'chip-warn' },
    high: { label: 'High risk', color: '#ef4444', chip: 'chip-danger' },
    critical: { label: 'Dangerous', color: '#ef4444', chip: 'chip-danger' }
  };

  const SIGNAL_COPY = {
    suspicious_tld: {
      title: 'Unusual domain ending',
      body: 'Low-cost or disposable domain extensions are frequently used for short-lived phishing pages.',
      tip: 'Confirm the official domain before entering credentials.'
    },
    ip_address: {
      title: 'Raw IP address',
      body: 'The link points directly to a numeric IP instead of a registered company domain.',
      tip: 'Avoid signing in on sites without a recognizable domain name.'
    },
    many_subdomains: {
      title: 'Deeply nested subdomains',
      body: 'Extra subdomains can push a real destination to the right side of the URL.',
      tip: 'Check the last two segments before the first slash.'
    },
    suspicious_keywords: {
      title: 'Sensitive keywords in domain',
      body: 'Words like "login", "verify", or "secure" inside the hostname often mimic official portals.',
      tip: 'Official services rarely need security keywords in the root domain.'
    },
    long_url: {
      title: 'Unusually long URL',
      body: 'Long URLs can hide redirect targets or deceptive query parameters.',
      tip: 'Inspect the full domain before clicking or submitting data.'
    },
    at_sign: {
      title: 'Contains @ redirect symbol',
      body: 'Everything before "@" may look trustworthy while the browser connects after "@".',
      tip: 'Do not follow web links containing "@" outside email fields.'
    },
    no_https: {
      title: 'Unencrypted HTTP connection',
      body: 'Traffic sent over plain HTTP can be read or altered on shared networks.',
      tip: 'Never enter passwords or card numbers without HTTPS.'
    },
    homograph: {
      title: 'Lookalike character spoofing',
      body: 'The hostname mixes visually similar characters that can imitate a legitimate brand.',
      tip: 'Type the trusted address manually instead of following this link.'
    },
    brand_impersonation: {
      title: 'Possible brand impersonation',
      body: 'The URL references a known brand but does not belong to its verified domain.',
      tip: 'Open the service directly from your bookmarks.'
    },
    high_entropy: {
      title: 'Machine-generated domain pattern',
      body: 'The domain name has high randomness typical of automated phishing infrastructure.',
      tip: 'Proceed carefully if you do not recognize the sender.'
    }
  };

  const escapeHtml = (value) => {
    const div = document.createElement('div');
    div.textContent = String(value ?? '');
    return div.innerHTML;
  };

  function shannonEntropy(str) {
    if (!str.length) return 0;
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    return -Object.values(freq).reduce((sum, count) => {
      const p = count / str.length;
      return sum + p * Math.log2(p);
    }, 0);
  }

  function normalizeHomograph(str) {
    return str.split('').map((c) => HOMOGRAPH_MAP[c] || c).join('');
  }

  function analyzeUrlLocal(rawUrl) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return null;
    }
    if (!['http:', 'https:'].includes(parsed.protocol)) return null;

    const hostname = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const parts = hostname.split('.');
    const tld = '.' + parts[parts.length - 1];
    const subcount = Math.max(0, parts.length - 2);
    const domainBody = parts.slice(0, -1).join('.');
    const flags = [];

    if (SUSPICIOUS_TLDS.has(tld)) flags.push({ type: 'suspicious_tld', text: `Suspicious ending "${tld}"` });
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) flags.push({ type: 'ip_address', text: 'Direct numeric IP address' });
    if (subcount > 2) flags.push({ type: 'many_subdomains', text: `${subcount} subdomain levels detected` });

    const kw = SUSPICIOUS_KEYWORDS.filter((word) => domainBody.includes(word));
    if (kw.length) flags.push({ type: 'suspicious_keywords', text: `Keywords: ${kw.slice(0, 3).join(', ')}` });
    if (rawUrl.length > 85) flags.push({ type: 'long_url', text: `Length ${rawUrl.length} characters` });
    if (rawUrl.includes('@')) flags.push({ type: 'at_sign', text: 'Contains "@" character in URL' });

    const isHttps = parsed.protocol === 'https:';
    if (!isHttps) flags.push({ type: 'no_https', text: 'Connection is plain HTTP' });

    if (normalizeHomograph(hostname) !== hostname) {
      flags.push({ type: 'homograph', text: 'Lookalike characters in hostname' });
    }

    for (const [brand, domains] of Object.entries(BRAND_DOMAINS)) {
      const isLegit = domains.some((d) => hostname === d || hostname.endsWith('.' + d));
      if (isLegit) break;
      if (hostname.includes(brand)) {
        flags.push({ type: 'brand_impersonation', text: `References "${brand}" on an unverified domain` });
        break;
      }
    }

    if (shannonEntropy(domainBody) > 4.2) {
      flags.push({ type: 'high_entropy', text: 'Unusually random domain characters' });
    }

    const weights = {
      suspicious_tld: 25, ip_address: 35, many_subdomains: 20, suspicious_keywords: 20,
      long_url: 10, at_sign: 30, no_https: 20, homograph: 40, brand_impersonation: 45, high_entropy: 15
    };

    const score = ALL_LEGIT.has(hostname)
      ? 0
      : Math.min(flags.reduce((sum, f) => sum + (weights[f.type] || 15), 0), 100);

    let level = 'safe';
    if (score >= 70) level = 'critical';
    else if (score >= 45) level = 'high';
    else if (score >= 20) level = 'medium';
    else if (score > 0) level = 'low';

    return {
      url: rawUrl,
      hostname,
      score,
      level,
      label: LEVEL_META[level].label,
      flags,
      isHttps,
      shouldBlock: score >= 70,
      timestamp: Date.now()
    };
  }

  /* ── Theme ──────────────────────────────────────────────── */
  const moonIcon = document.getElementById('moon-icon');
  const sunIcon = document.getElementById('sun-icon');

  function applyTheme(mode) {
    const isLight = mode === 'light';
    document.documentElement.setAttribute('data-theme', isLight ? 'light' : 'dark');
    if (moonIcon) moonIcon.hidden = isLight;
    if (sunIcon) sunIcon.hidden = !isLight;
  }

  chrome.storage.local.get(['aegisTheme'], (data) => {
    const fallback = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    applyTheme(data.aegisTheme || fallback);
  });

  document.getElementById('theme-toggle')?.addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    applyTheme(next);
    chrome.storage.local.set({ aegisTheme: next });
  });

  /* ── Accessible Tabs with Arrow Keys ────────────────────── */
  const tabs = Array.from(document.querySelectorAll('.nav-tab'));
  const panes = Array.from(document.querySelectorAll('.pane'));

  function activateTab(tab, focusIt = false) {
    tabs.forEach((t) => {
      const selected = t === tab;
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
    });
    panes.forEach((p) => {
      const match = p.id === 'pane-' + tab.dataset.tab;
      p.hidden = !match;
      p.classList.toggle('active', match);
    });
    if (focusIt) tab.focus();
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => activateTab(tab));
    tab.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') {
        e.preventDefault();
        activateTab(tabs[(idx + 1) % tabs.length], true);
      } else if (e.key === 'ArrowLeft') {
        e.preventDefault();
        activateTab(tabs[(idx - 1 + tabs.length) % tabs.length], true);
      } else if (e.key === 'Home') {
        e.preventDefault();
        activateTab(tabs[0], true);
      } else if (e.key === 'End') {
        e.preventDefault();
        activateTab(tabs[tabs.length - 1], true);
      }
    });
  });

  /* ── Score Dial Animation ───────────────────────────────── */
  let currentDisplayedScore = 0;
  let scoreRaf = null;

  function animateScore(target, color) {
    const arc = document.getElementById('score-arc');
    const text = document.getElementById('score-text');
    if (!arc || !text) return;

    const start = currentDisplayedScore;
    const end = Math.max(0, Math.min(100, Math.round(target)));
    const startTime = performance.now();
    const duration = window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 1 : 450;

    if (scoreRaf) cancelAnimationFrame(scoreRaf);

    function frame(now) {
      const t = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      const value = Math.round(start + (end - start) * eased);
      arc.style.stroke = color;
      arc.setAttribute('stroke-dasharray', `${value}, 100`);
      text.textContent = String(value);
      text.style.color = color;
      if (t < 1) {
        scoreRaf = requestAnimationFrame(frame);
      } else {
        currentDisplayedScore = end;
      }
    }
    scoreRaf = requestAnimationFrame(frame);
  }

  /* ── Current Tab Analysis ───────────────────────────────── */
  function renderDomainAge(days, firstCertDate) {
    const labelEl = document.getElementById('domain-age-label');
    const certEl = document.getElementById('domain-age-cert');
    if (!labelEl) return;

    if (days === null || days === undefined) {
      labelEl.textContent = 'Domain age unavailable';
      if (certEl) certEl.textContent = '';
      return;
    }

    if (days < 1) labelEl.textContent = 'Registered today (very new)';
    else if (days < 30) labelEl.textContent = `${days} days old · Very new domain`;
    else if (days < 180) labelEl.textContent = `${days} days old · Recently created`;
    else if (days < 365) labelEl.textContent = `${days} days old · Under 1 year`;
    else labelEl.textContent = `${Math.floor(days / 365)}y ${Math.floor((days % 365) / 30)}m old · Established`;

    if (certEl) certEl.textContent = firstCertDate || '';
  }

  function applyAnalysisResult(result) {
    const meta = LEVEL_META[result.level] || LEVEL_META.safe;
    animateScore(result.score, meta.color);

    const levelEl = document.getElementById('score-level');
    if (levelEl) {
      levelEl.textContent = meta.label;
      levelEl.className = 'verdict-label ' + result.level;
    }

    const hostEl = document.getElementById('score-host');
    if (hostEl) hostEl.textContent = result.hostname || 'Unknown site';

    const httpsEl = document.getElementById('score-https');
    const httpsText = document.getElementById('score-https-text');
    if (httpsEl && httpsText) {
      httpsEl.className = 'chip ' + (result.isHttps ? 'chip-safe' : 'chip-danger');
      httpsText.textContent = result.isHttps ? 'HTTPS' : 'HTTP (unencrypted)';
    }

    const modelBadge = document.getElementById('score-model-badge');
    if (modelBadge) {
      if (result.modelDriven) {
        modelBadge.textContent = `On-device AI · ${result.modelConfidence}%`;
        modelBadge.className = 'chip chip-info';
      } else {
        modelBadge.textContent = 'Heuristic check';
        modelBadge.className = 'chip';
      }
    }

    if (result.domainAge !== null && result.domainAge !== undefined) {
      renderDomainAge(result.domainAge, result.firstCertDate);
    } else if (result.hostname) {
      chrome.runtime.sendMessage({ type: 'GET_DOMAIN_AGE', hostname: result.hostname }, (res) => {
        if (chrome.runtime.lastError || !res) {
          renderDomainAge(null, '');
          return;
        }
        renderDomainAge(res.ageInDays, res.firstCertDate);
      });
    }
  }

  function inspectActiveTab() {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs?.[0];
      if (!tab?.url || !tab.url.startsWith('http')) {
        const levelEl = document.getElementById('score-level');
        const hostEl = document.getElementById('score-host');
        const ageEl = document.getElementById('domain-age-label');
        if (levelEl) levelEl.textContent = 'Browser page';
        if (hostEl) hostEl.textContent = 'No external domain to inspect';
        if (ageEl) ageEl.textContent = 'Protection resumes on web pages';
        return;
      }

      chrome.runtime.sendMessage({ type: 'ANALYZE_URL', url: tab.url }, (res) => {
        if (chrome.runtime.lastError || !res) {
          const local = analyzeUrlLocal(tab.url);
          if (local) applyAnalysisResult(local);
          return;
        }
        applyAnalysisResult(res);
      });
    });
  }

  /* ── Manual URL Scanner ─────────────────────────────────── */
  document.getElementById('scan-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const input = document.getElementById('scan-url-input');
    const feedback = document.getElementById('scan-feedback');
    const resultBox = document.getElementById('scan-result');
    if (!input || !feedback || !resultBox) return;

    const raw = input.value.trim();
    if (!raw) {
      feedback.textContent = 'Enter a URL or domain to check.';
      input.focus();
      return;
    }

    const normalized = /^https?:\/\//i.test(raw) ? raw : 'https://' + raw;
    const result = analyzeUrlLocal(normalized);
    if (!result) {
      feedback.textContent = 'Please enter a valid http or https URL.';
      input.focus();
      return;
    }

    feedback.textContent = '';

    chrome.storage.local.get(['recentScans'], (data) => {
      const scans = Array.isArray(data.recentScans) ? data.recentScans : [];
      scans.unshift(result);
      chrome.storage.local.set({ recentScans: scans.slice(0, 30) }, renderActivity);
    });

    const meta = LEVEL_META[result.level] || LEVEL_META.safe;
    const badge = document.getElementById('result-badge');
    const score = document.getElementById('result-score-text');
    const summary = document.getElementById('result-summary');
    const flagsEl = document.getElementById('result-flags');

    if (badge) {
      badge.textContent = meta.label;
      badge.className = 'chip ' + meta.chip;
    }
    if (score) score.textContent = `${result.score} / 100`;

    if (summary) {
      if (result.flags.length === 0) {
        summary.textContent = 'No suspicious structural indicators were found in this URL.';
      } else if (result.score >= 70) {
        summary.textContent = `${result.flags.length} strong risk indicators detected. Avoid entering personal or payment details.`;
      } else if (result.score >= 20) {
        summary.textContent = `${result.flags.length} minor to moderate risk indicator${result.flags.length === 1 ? '' : 's'} found. Verify the domain before proceeding.`;
      } else {
        summary.textContent = 'Only minor signals detected. Review the details below if unexpected.';
      }
    }

    if (flagsEl) {
      if (result.flags.length === 0) {
        flagsEl.innerHTML = `<div class="signal-item"><div class="signal-item-title">Clean domain structure</div><div class="signal-item-body">Hostname matches standard patterns with no impersonation cues.</div></div>`;
      } else {
        flagsEl.innerHTML = result.flags.map((flag) => {
          const copy = SIGNAL_COPY[flag.type];
          return `
            <div class="signal-item">
              <div class="signal-item-head">
                <span class="signal-item-title">${escapeHtml(copy ? copy.title : flag.text)}</span>
              </div>
              <div class="signal-item-body">${escapeHtml(copy ? copy.body : flag.text)}</div>
              ${copy?.tip ? `<div class="signal-item-tip">${escapeHtml(copy.tip)}</div>` : ''}
            </div>
          `;
        }).join('');
      }
    }

    resultBox.classList.add('show');
  });

  /* ── Activity & Combined Stats ──────────────────────────── */
  function renderActivity() {
    chrome.runtime.sendMessage({ type: 'GET_STATS' }, (stats) => {
      if (chrome.runtime.lastError || !stats) return;
      const setText = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.textContent = String(val ?? 0);
      };
      setText('stat-scanned', stats.scanned || 0);
      setText('stat-threats', stats.threats || 0);
      setText('stat-blocked', stats.blocked || 0);
    });

    chrome.storage.local.get(['recentScans', 'emailStats', 'recentEmailScans'], (data) => {
      const emailStats = data.emailStats || { scanned: 0, flagged: 0 };
      const emailsEl = document.getElementById('stat-emails');
      if (emailsEl) emailsEl.textContent = String(emailStats.scanned || 0);

      const emailDesc = document.getElementById('mod-email-desc');
      if (emailDesc) {
        emailDesc.textContent = emailStats.scanned > 0
          ? `${emailStats.scanned} scanned · ${emailStats.flagged || 0} flagged`
          : 'On-device email & IP checks';
      }

      const scans = Array.isArray(data.recentScans) ? data.recentScans : [];
      const countEl = document.getElementById('recent-count');
      if (countEl) countEl.textContent = String(scans.length);

      const listEl = document.getElementById('scan-list');
      if (listEl) {
        if (!scans.length) {
          listEl.innerHTML = `<div class="empty-state">No manual URL checks yet. Use the Scan tab to inspect a link.</div>`;
        } else {
          listEl.innerHTML = scans.slice(0, 8).map((item) => {
            const meta = LEVEL_META[item.level] || LEVEL_META.safe;
            const time = new Date(item.timestamp || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            return `
              <div class="list-row">
                <span class="list-row-dot" style="background:${meta.color}" aria-hidden="true"></span>
                <div class="list-row-main">
                  <div class="list-row-title">${escapeHtml(item.hostname || item.url)}</div>
                  <div class="list-row-sub">${escapeHtml(meta.label)} · ${escapeHtml(time)}</div>
                </div>
                <span class="list-row-score" style="color:${meta.color}">${escapeHtml(item.score ?? 0)}</span>
              </div>
            `;
          }).join('');
        }
      }

      const emailScans = Array.isArray(data.recentEmailScans) ? data.recentEmailScans : [];
      const eCountEl = document.getElementById('email-recent-count');
      if (eCountEl) eCountEl.textContent = String(emailScans.length);

      const eListEl = document.getElementById('email-scan-list');
      if (eListEl) {
        if (!emailScans.length) {
          eListEl.innerHTML = `<div class="empty-state">Open an email in Gmail to see on-device analysis results here.</div>`;
        } else {
          eListEl.innerHTML = emailScans.slice(0, 6).map((item) => {
            const mapped = item.level === 'high' ? 'high' : item.level === 'medium' ? 'medium' : 'safe';
            const meta = LEVEL_META[mapped];
            const time = new Date(item.timestamp || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            return `
              <div class="list-row">
                <span class="list-row-dot" style="background:${meta.color}" aria-hidden="true"></span>
                <div class="list-row-main">
                  <div class="list-row-title">${escapeHtml(item.senderIp && item.senderIp !== 'Not Detected' ? item.senderIp : 'Gmail message')}</div>
                  <div class="list-row-sub">${escapeHtml(meta.label)} · ${escapeHtml(item.sentenceCount || 0)} sentences · ${escapeHtml(time)}</div>
                </div>
                <span class="list-row-score" style="color:${meta.color}">${escapeHtml(item.peakScore ?? 0)}</span>
              </div>
            `;
          }).join('');
        }
      }
    });
  }

  /* ── Blocklist ──────────────────────────────────────────── */
  function renderBlocklist() {
    chrome.storage.local.get(['blocklist'], (data) => {
      const items = Array.isArray(data.blocklist) ? data.blocklist : [];
      const container = document.getElementById('blocklist-items');
      if (!container) return;

      if (!items.length) {
        container.innerHTML = `<div class="empty-state">Your blocklist is empty. Domains you add here will be blocked across all tabs.</div>`;
        return;
      }

      container.innerHTML = items.map((domain) => `
        <div class="list-row">
          <span class="list-row-dot" style="background:#ef4444" aria-hidden="true"></span>
          <div class="list-row-main">
            <div class="list-row-title">${escapeHtml(domain)}</div>
            <div class="list-row-sub">Blocked locally</div>
          </div>
          <button class="remove-btn" type="button" data-domain="${escapeHtml(domain)}" aria-label="Remove ${escapeHtml(domain)} from blocklist" title="Remove domain">
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
              <path d="M18 6 6 18M6 6l12 12" />
            </svg>
          </button>
        </div>
      `).join('');

      container.querySelectorAll('.remove-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          chrome.runtime.sendMessage({ type: 'REMOVE_FROM_BLOCKLIST', hostname: btn.dataset.domain }, () => renderBlocklist());
        });
      });
    });
  }

  document.getElementById('blocklist-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const input = document.getElementById('blocklist-input');
    const feedback = document.getElementById('blocklist-feedback');
    if (!input || !feedback) return;

    const domain = input.value.trim().toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/^www\./, '')
      .replace(/\/.*$/, '');

    if (!domain || !domain.includes('.')) {
      feedback.className = 'inline-feedback';
      feedback.textContent = 'Enter a valid domain name (for example, example.xyz).';
      input.focus();
      return;
    }

    chrome.runtime.sendMessage({ type: 'ADD_TO_BLOCKLIST', hostname: domain }, () => {
      input.value = '';
      feedback.className = 'inline-feedback ok';
      feedback.textContent = `Blocked ${domain}.`;
      renderBlocklist();
    });
  });

  /* ── Settings ───────────────────────────────────────────── */
  function syncModuleIndicators(s) {
    const blockingOn = s.blockingEnabled !== false;
    const emailOn = s.emailScannerEnabled !== false;

    const pill = document.getElementById('system-pill');
    const status = document.getElementById('system-status');
    if (pill && status) {
      const active = blockingOn || emailOn;
      pill.classList.toggle('is-paused', !active);
      status.textContent = active ? 'Active' : 'Paused';
    }

    const webState = document.getElementById('mod-web-state');
    if (webState) {
      webState.textContent = blockingOn ? 'On' : 'Paused';
      webState.classList.toggle('off', !blockingOn);
    }

    const emailState = document.getElementById('mod-email-state');
    if (emailState) {
      emailState.textContent = emailOn ? 'On' : 'Paused';
      emailState.classList.toggle('off', !emailOn);
    }
  }

  function loadSettings() {
    chrome.runtime.sendMessage({ type: 'GET_SETTINGS' }, (s) => {
      const settings = s || {};
      const setChecked = (id, value) => {
        const el = document.getElementById(id);
        if (el) el.checked = value;
      };
      setChecked('set-blocking', settings.blockingEnabled !== false);
      setChecked('set-hover', settings.hoverEnabled !== false);
      setChecked('set-email', settings.emailScannerEnabled !== false);
      setChecked('set-notify', settings.notifyOnBlock !== false);

      const threshold = settings.blockThreshold || 70;
      const rangeEl = document.getElementById('set-threshold');
      const valEl = document.getElementById('threshold-val');
      if (rangeEl) rangeEl.value = String(threshold);
      if (valEl) valEl.textContent = String(threshold);
      syncModuleIndicators(settings);
    });
  }

  function saveSettings() {
    const thresh = parseInt(document.getElementById('set-threshold')?.value || '70', 10);
    const valEl = document.getElementById('threshold-val');
    if (valEl) valEl.textContent = String(thresh);

    const settings = {
      blockingEnabled: Boolean(document.getElementById('set-blocking')?.checked),
      hoverEnabled: Boolean(document.getElementById('set-hover')?.checked),
      emailScannerEnabled: Boolean(document.getElementById('set-email')?.checked),
      notifyOnBlock: Boolean(document.getElementById('set-notify')?.checked),
      blockThreshold: thresh
    };
    syncModuleIndicators(settings);
    chrome.runtime.sendMessage({ type: 'SET_SETTINGS', settings });
  }

  ['set-blocking', 'set-hover', 'set-email', 'set-notify', 'set-threshold'].forEach((id) => {
    const el = document.getElementById(id);
    el?.addEventListener('input', saveSettings);
    el?.addEventListener('change', saveSettings);
  });

  document.getElementById('reset-stats-btn')?.addEventListener('click', () => {
    const feedback = document.getElementById('settings-feedback');
    if (!confirm('Clear all scan history and counters? Your blocklist will be kept.')) return;
    chrome.runtime.sendMessage({ type: 'RESET_STATS' }, () => {
      chrome.storage.local.set({
        recentScans: [],
        recentEmailScans: [],
        emailStats: { scanned: 0, flagged: 0 }
      }, () => {
        renderActivity();
        if (feedback) {
          feedback.className = 'inline-feedback ok';
          feedback.textContent = 'Scan history cleared.';
        }
      });
    });
  });

  document.getElementById('expand-view-btn')?.addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('popup.html') });
  });

  /* ── Live updates ───────────────────────────────────────── */
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === 'STATS_UPDATED') renderActivity();
    if (msg.type === 'URL_ANALYZED' && msg.result) {
      applyAnalysisResult(msg.result);
      renderActivity();
    }
  });

  chrome.storage.onChanged?.addListener((changes, area) => {
    if (area === 'local' && (changes.emailStats || changes.recentEmailScans || changes.recentScans)) {
      renderActivity();
    }
  });

  document.addEventListener('DOMContentLoaded', () => {
    inspectActiveTab();
    renderActivity();
    renderBlocklist();
    loadSettings();
  });
})();
