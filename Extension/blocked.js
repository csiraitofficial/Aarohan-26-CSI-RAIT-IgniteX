/* ============================================================
 * AegisAI Blocked Page Script (CSP-safe, zero inline JS)
 * ============================================================ */

(() => {
  'use strict';

  const prefersLight = window.matchMedia('(prefers-color-scheme: light)').matches;
  document.documentElement.setAttribute('data-theme', prefersLight ? 'light' : 'dark');

  if (typeof chrome !== 'undefined' && chrome.storage?.local) {
    chrome.storage.local.get(['aegisTheme'], (data) => {
      if (data?.aegisTheme) {
        document.documentElement.setAttribute('data-theme', data.aegisTheme);
      }
    });
  }

  let parsedData = null;

  try {
    const params = new URLSearchParams(window.location.search);
    const raw = params.get('data');
    if (raw) {
      parsedData = JSON.parse(decodeURIComponent(raw));
    }
  } catch {
    parsedData = null;
  }

  const urlEl = document.getElementById('blocked-url');
  const flagsList = document.getElementById('flags-list');
  const eduText = document.getElementById('edu-text');

  if (urlEl) {
    urlEl.textContent = parsedData?.url || parsedData?.hostname || 'Unknown address';
  }

  const WARN_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4m0 4h.01"/></svg>`;

  if (flagsList) {
    const flags = Array.isArray(parsedData?.flags) ? parsedData.flags.slice(0, 5) : [];
    flagsList.innerHTML = '';

    const items = flags.length ? flags : [{ text: 'This domain scored above your blocking threshold.' }];
    for (const flag of items) {
      const row = document.createElement('div');
      row.className = 'reason-row';
      row.innerHTML = WARN_ICON;
      const span = document.createElement('span');
      span.textContent = flag.text || 'Suspicious domain indicator detected.';
      row.appendChild(span);
      flagsList.appendChild(row);
    }
  }

  const eduMap = {
    homograph: 'This domain uses lookalike characters that can impersonate a legitimate website. Type the trusted address manually instead.',
    brand_impersonation: 'This URL mentions a known brand but does not match its official domain. Open the service directly from your bookmarks.',
    blocklist: 'This domain is on your local blocklist. You can manage blocked domains anytime inside the AegisAI popup.'
  };

  if (eduText && Array.isArray(parsedData?.flags)) {
    const matched = parsedData.flags.find((f) => eduMap[f.type]);
    if (matched) eduText.textContent = eduMap[matched.type];
  }

  document.getElementById('btn-back')?.addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.href = 'about:blank';
    }
  });

  document.getElementById('btn-proceed')?.addEventListener('click', () => {
    const targetUrl = parsedData?.url;
    if (!targetUrl) return;
    if (!confirm('This page was flagged as risky. Continue anyway?')) return;
    try {
      sessionStorage.setItem('aegis_bypass_' + targetUrl, '1');
    } catch {
      // Ignore storage errors
    }
    window.location.href = targetUrl;
  });
})();
