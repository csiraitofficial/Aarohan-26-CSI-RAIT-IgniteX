
// ============================================================
// AegisAI Background Service Worker v2.0
// All inference runs client-side - NO backend required
// ============================================================

// ---- Phishing Feature Extraction ----

const SUSPICIOUS_TLDS = new Set([
    '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.top', '.click', '.link',
    '.download', '.win', '.bid', '.stream', '.science', '.racing', '.accountant',
    '.date', '.faith', '.loan', '.party', '.review', '.trade', '.webcam',
    '.men', '.gdn', '.kim', '.country', '.cricket', '.work', '.ninja',
    '.space', '.website', '.site', '.online', '.tech', '.live', '.fun', '.buzz', '.club',
]);

const SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'secure', 'account', 'update', 'verify', 'confirm',
    'banking', 'password', 'credential', 'paypal', 'apple', 'amazon', 'google',
    'microsoft', 'netflix', 'facebook', 'instagram', 'ebay', 'support', 'helpdesk',
    'alert', 'warning', 'suspended', 'locked', 'billing', 'payment', 'invoice',
    'refund', 'prize', 'winner', 'congratulation', 'gift', 'free', 'click', 'urgent',
    'immediate', 'action', 'required', 'expire', 'limited', 'offer', 'bonus',
    'kyc', 'redeem', 'netbanking', 'parcel', 'redelivery', 'unlock', 'wallet',
];

const BRAND_DOMAINS = {
    'google': ['google.com', 'google.co.in', 'google.co.uk', 'googleapis.com', 'googlevideo.com'],
    'facebook': ['facebook.com', 'fb.com', 'instagram.com', 'whatsapp.com'],
    'microsoft': ['microsoft.com', 'microsoftonline.com', 'office.com', 'live.com', 'outlook.com', 'azure.com'],
    'apple': ['apple.com', 'icloud.com'],
    'icloud': ['icloud.com', 'apple.com'],
    'amazon': ['amazon.com', 'amazon.in', 'aws.amazon.com', 'amazonaws.com'],
    'paypal': ['paypal.com', 'paypal.me'],
    'netflix': ['netflix.com'],
    'dhl': ['dhl.com', 'dhl.de'],
    'sbi': ['sbi.co.in', 'onlinesbi.sbi'],
    'hdfc': ['hdfcbank.com', 'hdfc.com'],
    'bank': ['chase.com', 'bankofamerica.com', 'wellsfargo.com', 'citibank.com', 'hdfcbank.com', 'hdfc.com', 'sbi.co.in'],
};

const TRUSTED_ROOT_DOMAINS = new Set([
    ...Object.values(BRAND_DOMAINS).flat(),
    'github.com', 'githubusercontent.com', 'gitlab.com', 'wikipedia.org', 'wikimedia.org',
    'mozilla.org', 'cloudflare.com', 'linkedin.com', 'x.com', 'twitter.com',
    'youtube.com', 'stackoverflow.com', 'stripe.com', 'openai.com', 'huggingface.co',
    'python.org', 'npmjs.com', 'reddit.com', 'dropbox.com', 'adobe.com'
]);

function isTrustedDomain(hostname) {
    for (const root of TRUSTED_ROOT_DOMAINS) {
        if (hostname === root || hostname.endsWith('.' + root)) return true;
    }
    return false;
}

const ALL_LEGIT_DOMAINS = TRUSTED_ROOT_DOMAINS;

// Dynamic blocklist stored in memory + chrome.storage
let dynamicBlocklist = new Set();
let phishingStats = { blocked: 0, scanned: 0, threats: 0 };

// Convert hostname to a unique numeric rule ID for declarativeNetRequest
// Uses a counter stored alongside the blocklist to avoid hash collisions
let ruleIdCounter = 10000;
let hostnameToRuleId = {};

function getRuleIdForHostname(hostname) {
    if (hostnameToRuleId[hostname]) return hostnameToRuleId[hostname];
    ruleIdCounter++;
    hostnameToRuleId[hostname] = ruleIdCounter;
    return ruleIdCounter;
}

// Create the blocking rules for a hostname (blocks ALL traffic including subdomains)
function createBlockRulesForHost(hostname) {
    const baseId = getRuleIdForHostname(hostname);
    return [
        {
            id: baseId,
            priority: 1,
            action: { type: 'block' },
            condition: {
                requestDomains: [hostname],
                resourceTypes: [
                    'main_frame', 'sub_frame', 'stylesheet', 'script', 'image',
                    'font', 'object', 'xmlhttprequest', 'ping', 'media',
                    'websocket', 'other'
                ]
            }
        }
    ];
}

// Rebuild ALL network-level block rules from storage on startup
async function rebuildBlockRules() {
    try {
        const data = await chrome.storage.local.get(['blocklist', 'ruleIdMap']);
        const blocklist = data.blocklist || [];

        // Restore rule ID mapping
        if (data.ruleIdMap) {
            hostnameToRuleId = data.ruleIdMap;
            ruleIdCounter = Math.max(10000, ...Object.values(hostnameToRuleId));
        }

        // Remove ALL existing dynamic rules first
        const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
        const removeIds = existingRules.map(r => r.id);

        if (blocklist.length === 0) {
            if (removeIds.length > 0) {
                await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: removeIds });
            }
            return;
        }

        // Build rules for every blocked hostname
        const addRules = [];
        for (const hostname of blocklist) {
            addRules.push(...createBlockRulesForHost(hostname));
        }

        await chrome.declarativeNetRequest.updateDynamicRules({
            removeRuleIds: removeIds,
            addRules: addRules,
        });

        // Persist the rule ID mapping
        chrome.storage.local.set({ ruleIdMap: hostnameToRuleId });

        console.log(`[AegisAI] Hard-blocked ${blocklist.length} domains (${addRules.length} network rules active)`);
    } catch (e) {
        console.error('[AegisAI] Failed to rebuild block rules:', e);
    }
}

// ---- Levenshtein Distance ----
function levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = Array.from({ length: m + 1 }, (_, i) => [i]);
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++)
        for (let j = 1; j <= n; j++)
            dp[i][j] = a[i - 1] === b[j - 1] ? dp[i - 1][j - 1]
                : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    return dp[m][n];
}

// ---- Domain Entropy ----
function shannonEntropy(str) {
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    const len = str.length;
    return -Object.values(freq).reduce((s, f) => {
        const p = f / len; return s + p * Math.log2(p);
    }, 0);
}

// ---- Homograph Detection ----
const HOMOGRAPH_MAP = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',  // Cyrillic lookalikes
    'ı': 'i', 'ĺ': 'l', 'ó': 'o', 'á': 'a', 'ú': 'u',
    '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b',
};
function normalizeHomograph(str) {
    return str.split('').map(c => HOMOGRAPH_MAP[c] || c).join('');
}

// ---- Real Domain Registration + SSL Fallback Check ----
const _domainAgeCache = new Map();

async function checkDomainAge(hostname) {
    if (_domainAgeCache.has(hostname)) return _domainAgeCache.get(hostname);

    const defaultResult = { creationDate: null, ageInDays: null, tooNew: false, isRecent: false, source: 'unknown' };

    try {
        // ---- 1. Try RDAP (True Domain Registration Date) ----
        const baseDomain = getBaseDomain(hostname); // Try to strip subdomains if possible, or just query
        const rdapResp = await fetchWithTimeout(`https://rdap.org/domain/${encodeURIComponent(baseDomain)}`, 4000);

        if (rdapResp && rdapResp.ok) {
            const rdapData = await rdapResp.json();
            if (rdapData.events && rdapData.events.length > 0) {
                const regEvent = rdapData.events.find(e => e.eventAction === 'registration');
                if (regEvent && regEvent.eventDate) {
                    const rDate = new Date(regEvent.eventDate);
                    return processDomainAge(rDate, hostname, 'rdap');
                }
            }
        }
    } catch (e) { console.warn('[AegisAI] RDAP check failed:', e.message); }

    try {
        // ---- 2. Fallback to crt.sh (First SSL Cert Date) ----
        const crtResp = await fetchWithTimeout(`https://crt.sh/?q=${encodeURIComponent(hostname)}&output=json`, 5000);

        if (crtResp && crtResp.ok) {
            const certs = await crtResp.json();
            if (Array.isArray(certs) && certs.length > 0) {
                const earliest = certs.reduce((best, cur) => {
                    if (!cur.entry_timestamp) return best;
                    if (!best) return cur;
                    return new Date(cur.entry_timestamp) < new Date(best.entry_timestamp) ? cur : best;
                }, null);

                if (earliest && earliest.entry_timestamp) {
                    const cDate = new Date(earliest.entry_timestamp);
                    return processDomainAge(cDate, hostname, 'ssl_cert');
                }
            }
        }
    } catch (e) { console.warn(`[AegisAI] SSL cert check failed for ${hostname}:`, e.message); }

    return defaultResult;
}

// Helper to calculate age + format result
function processDomainAge(dateObj, hostname, source) {
    if (isNaN(dateObj.getTime())) return { creationDate: null, ageInDays: null, tooNew: false, isRecent: false, source };

    const ageInDays = Math.floor((Date.now() - dateObj.getTime()) / 86400000);
    const creationDateStr = dateObj.toISOString().split('T')[0];

    const result = {
        creationDate: creationDateStr,
        ageInDays,
        tooNew: ageInDays < 30,
        isRecent: ageInDays < 180,
        source
    };
    _domainAgeCache.set(hostname, result);
    console.log(`[AegisAI] Domain age for ${hostname}: ${ageInDays} days (from ${source}: ${creationDateStr})`);
    return result;
}

// Wrap fetch with timeout
function fetchWithTimeout(url, timeoutMs) {
    const timeoutPromise = new Promise((_, reject) => setTimeout(() => reject(new Error('Fetch timeout')), timeoutMs));
    const fetchPromise = fetch(url, { headers: { 'Accept': 'application/json' } });
    return Promise.race([fetchPromise, timeoutPromise]);
}

// Basic TLD-based root domain extractor (primitive)
function getBaseDomain(hostname) {
    const parts = hostname.split('.');
    if (parts.length <= 2) return hostname;
    // VERY primitive check for simple ccTLDs (e.g. co.uk, com.au) vs normal TLDs.
    // For a robust implementation, a public suffix list library should be used.
    if (parts[parts.length - 2].length <= 3 && parts[parts.length - 1].length <= 2) {
        return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
}

// ---- URL Feature Extraction ----
function extractFeatures(url) {
    let parsed;
    try { parsed = new URL(url); } catch { return null; }

    const hostname = parsed.hostname.toLowerCase().replace(/^www\./, '');
    const path = parsed.pathname + parsed.search;
    const fullUrl = url.toLowerCase();

    // Basic parts
    const tld = '.' + hostname.split('.').slice(-1)[0];
    const domainParts = hostname.split('.');
    const subdomainCount = domainParts.length - 2;
    const domainWithoutTld = domainParts.slice(0, -1).join('.');

    // Feature flags with reasons
    const flags = [];

    // 1. Suspicious TLD
    const hasSuspiciousTld = SUSPICIOUS_TLDS.has(tld);
    if (hasSuspiciousTld) flags.push({
        type: 'suspicious_tld',
        text: `Uses a suspicious web ending (${tld}). Legitimate sites rarely use these "cheap" endings for sensitive services.`
    });

    // 2. IP address in URL (standard IPv4, hex 0x.., or integer IP)
    const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    const hexOrIntIp = /^(0x[0-9a-f]+|\d{8,10})$/i;
    const hasIp = ipPattern.test(hostname) || hexOrIntIp.test(hostname);
    if (hasIp) flags.push({
        type: 'ip_address',
        text: 'This site uses a numeric address (IP) instead of a name. Real websites always use names like "google.com".'
    });

    // 2b. Punycode / IDN Homograph (xn-- labels)
    const hasPunycode = domainParts.some(p => p.startsWith('xn--'));
    if (hasPunycode) flags.push({
        type: 'homograph',
        text: 'Uses Punycode (xn--) internationalized characters, often used to spoof well-known domain names.'
    });

    // 2c. Open Redirect / Embedded URL in query parameters
    try {
        for (const [key, val] of parsed.searchParams.entries()) {
            if (/^(redirect|url|next|target|dest|destination|return|continue|goto|link|r)$/i.test(key) &&
                /^https?:\/\//i.test(val)) {
                const targetHost = new URL(val).hostname.toLowerCase().replace(/^www\./, '');
                if (targetHost && targetHost !== hostname && !isTrustedDomain(targetHost)) {
                    flags.push({
                        type: 'open_redirect',
                        text: `Redirects through query parameter "${key}" to external domain "${targetHost}".`
                    });
                    break;
                }
            }
        }
    } catch { }

    // 3. Excessive subdomains
    if (subdomainCount > 2) flags.push({
        type: 'many_subdomains',
        text: 'The web address is buried under too many sections. Attackers do this to hide where the link actually goes.'
    });

    // 4. Suspicious keywords in domain
    const kwFound = SUSPICIOUS_KEYWORDS.filter(kw => domainWithoutTld.includes(kw));
    if (kwFound.length > 0) flags.push({
        type: 'suspicious_keywords',
        text: `Contains "internal" words like (${kwFound.slice(0, 2).join(', ')}) in the wrong place. This is a common trick to look official.`
    });

    // 5. URL length
    if (url.length > 100) flags.push({
        type: 'long_url',
        text: 'The link is abnormally long. Scammers use long links to hide the malicious parts from your view.'
    });

    // 6. Multiple redirects / @
    if (fullUrl.includes('@')) flags.push({
        type: 'at_sign',
        text: 'URL contains a "hidden redirect" symbol (@). Your browser will be sent to a different site than what you see at the start.'
    });

    // 7. Double slashes in path
    if (path.includes('//')) flags.push({
        type: 'double_slash',
        text: 'Unusual double slashes found. This technique is often used to bypass security filters.'
    });

    // 8. Excessive dots
    const dotCount = hostname.split('.').length - 1;
    if (dotCount > 4) flags.push({
        type: 'many_dots',
        text: 'Too many dots in the site name. This is often used to impersonate large brands by nesting their names.'
    });

    // 9. HTTPS check
    const isHttps = parsed.protocol === 'https:';
    if (!isHttps) flags.push({ type: 'no_https', text: 'Not using HTTPS — your data could be intercepted' });

    // 10. Special characters
    if (/[<>{}|\\^`]/.test(url)) flags.push({ type: 'special_chars', text: 'Special characters in URL — potential injection attack' });

    // 11. Homograph attack
    const normalizedDomain = normalizeHomograph(hostname);
    if (normalizedDomain !== hostname) {
        flags.push({
            type: 'homograph',
            text: 'Site uses lookalike characters (e.g., using a "0" instead of "O"). It is trying to trick you into thinking it' + "'" + 's a real brand.'
        });
    }

    // 12. Brand impersonation
    let brandMatch = null;
    for (const [brand, domains] of Object.entries(BRAND_DOMAINS)) {
        const isLegit = domains.some(d => hostname === d || hostname.endsWith('.' + d));
        if (isLegit) break;
        // Check if brand name appears in domain but it's not the real domain
        if (hostname.includes(brand) && !domains.some(d => hostname === d)) {
            brandMatch = brand;
            flags.push({
                type: 'brand_impersonation',
                text: `Impersonating "${brand}". The real website address is "${domains[0]}". Do not trust this clone.`
            });
            break;
        }
        // Levenshtein check
        const mainDomain = domainParts.slice(-2, -1)[0] || '';
        for (const legit of domains) {
            const legitMain = legit.split('.')[0];
            const dist = levenshtein(normalizeHomograph(mainDomain), legitMain);
            if (dist > 0 && dist <= 2 && mainDomain.length > 3) {
                brandMatch = brand;
                flags.push({ type: 'typosquatting', text: `Typosquatting "${legitMain}" — very similar domain name (${dist} char diff)` });
                break;
            }
        }
        if (brandMatch) break;
    }

    // 13. Entropy
    const entropy = shannonEntropy(domainWithoutTld);
    if (entropy > 4.0) flags.push({
        type: 'high_entropy',
        text: 'The site name looks randomly generated. This is common for short-lived criminal domains.'
    });

    // 14. Dashes
    const dashCount = (hostname.match(/-/g) || []).length;
    if (dashCount > 3) flags.push({
        type: 'many_dashes',
        text: 'The link contains too many dashes. This layout is used to make the real destination harder to read.'
    });

    // 15. New Check: "https" in subdomain
    if (hostname.includes('https-') || hostname.includes('secure-')) {
        flags.push({
            type: 'https_subdomain',
            text: 'Tries to look "Secure" by adding security words into the name. This is a common social engineering tactic.'
        });
    }

    // 16. Brand in path (only flag when paired with auth/credential intent on untrusted domain)
    const hasAuthPath = /(login|signin|verify|auth|account|password|update|billing|wallet|confirm)/i.test(path);
    if (hasAuthPath && !isTrustedDomain(hostname)) {
        for (const brand of Object.keys(BRAND_DOMAINS)) {
            if (path.toLowerCase().includes(brand) && !hostname.includes(brand)) {
                flags.push({
                    type: 'brand_in_path',
                    text: `Mentions "${brand}" inside a credential/login path on an unrelated domain.`
                });
                break;
            }
        }
    }

    // 15. Hex/Encoded chars in URL
    const encodedPct = (url.match(/%[0-9a-fA-F]{2}/g) || []).length;
    if (encodedPct > 3) flags.push({ type: 'encoded_chars', text: `${encodedPct} URL-encoded characters — hiding suspicious content` });

    // 16. Suspicious file extensions in path
    const suspExt = ['.exe', '.php', '.asp', '.zip', '.rar', '.cmd', '.bat', '.js', '.vbs', '.ps1', '.jar'];
    const pathExt = suspExt.find(e => path.includes(e));
    if (pathExt) flags.push({ type: 'suspicious_extension', text: `Suspicious file type "${pathExt}" in URL path` });

    // 17. Query string length
    if (parsed.search.length > 100) flags.push({ type: 'long_query', text: `Very long query string (${parsed.search.length} chars) — data exfiltration concern` });

    // 18. Dynamic blocklist
    if (dynamicBlocklist.has(hostname)) flags.push({ type: 'blocklist', text: 'Domain is on the phishing blocklist — previously reported' });

    // Trusted domain override (only when no obfuscation/redirect flags triggered)
    const hasObfuscation = flags.some(f => f.type === 'at_sign' || f.type === 'homograph' || f.type === 'open_redirect' || f.type === 'ip_address');
    const isDefinitelyLegit = isTrustedDomain(hostname) && !hasObfuscation && !dynamicBlocklist.has(hostname);

    return { hostname, flags, isHttps, entropy, dotCount, subdomainCount, url, isDefinitelyLegit };
}

// ---- Real-Time Risk Score Calculation ----
// Heuristics produce an "amplifier" (max +30pts) that boosts the AI base score.
// The AI model (DistilBERT) always drives the primary 0-100 score.
function calcHeuristicAmplifier(features) {
    if (!features) return { amplifier: 0, flags: [] };
    if (features.isDefinitelyLegit) return { amplifier: 0, flags: [] };

    // Weights represent how much each flag *amplifies* the AI confidence signal
    const weights = {
        suspicious_tld: 5,
        ip_address: 8,
        many_subdomains: 4,
        suspicious_keywords: 5,
        long_url: 2,
        at_sign: 7,
        double_slash: 3,
        many_dots: 3,
        no_https: 4,
        special_chars: 5,
        homograph: 9,
        open_redirect: 8,
        brand_impersonation: 10,
        typosquatting: 9,
        brand_in_path: 6,
        https_subdomain: 6,
        high_entropy: 3,
        many_dashes: 2,
        encoded_chars: 3,
        suspicious_extension: 4,
        long_query: 1,
        new_domain: 10,     // Brand new domain: heavy weight
        recent_domain: 4,   // Less than 6 months: moderate weight
        blocklist: 30,      // Blocklisted domains always push to max
    };

    let amplifier = 0;
    for (const flag of features.flags) {
        amplifier += weights[flag.type] || 2;
    }
    return { amplifier: Math.min(amplifier, 30), flags: features.flags };
}

// Legacy wrapper for popup.js which calls calcRiskScore directly on local features
function calcRiskScore(features) {
    if (!features) return { score: 0, level: 'safe', label: 'SECURE' };
    if (features.isDefinitelyLegit) return { score: 0, level: 'safe', label: 'SECURE', flags: [] };
    const { amplifier } = calcHeuristicAmplifier(features);
    // Without model, use amplifier scaled to 0-100 as the score
    const score = Math.min(Math.round(amplifier * 3.33), 100);
    let level, label;
    if (score >= 70) { level = 'critical'; label = 'CRITICAL'; }
    else if (score >= 45) { level = 'high'; label = 'HIGH RISK'; }
    else if (score >= 20) { level = 'medium'; label = 'WARNING'; }
    else if (score > 0) { level = 'low'; label = 'LOW RISK'; }
    else { level = 'safe'; label = 'SECURE'; }
    return { score, level, label, flags: features.flags };
}

import { pipeline, env } from './transformers.js';

// Detect unified root manifest vs standalone exten-webdomain manifest
const EXT_PREFIX = chrome.runtime.getManifest().version_name?.includes('unified') ? 'exten-webdomain/' : '';

// Configure transformers for strictly local, privacy-first Chrome extension inference
env.allowLocalModels = true;
env.allowRemoteModels = false;
env.useBrowserCache = false;
env.localModelPath = chrome.runtime.getURL(`${EXT_PREFIX}models/`);
env.backends.onnx.wasm.wasmPaths = chrome.runtime.getURL(EXT_PREFIX || '/');

let urlbertClassifier = null;
let bastionClassifier = null;
let modelsLoadingPromise = null;

function extractPhishProb(rawResult) {
    const result = Array.isArray(rawResult?.[0]) ? rawResult[0] : rawResult;
    if (!Array.isArray(result) || result.length === 0) return null;
    const phishEntry = result.find((r) => {
        const lbl = String(r.label || '').toLowerCase();
        return lbl === 'phishing' || lbl === 'label_1' || lbl === 'malicious' || lbl === 'malware';
    });
    if (phishEntry) return phishEntry.score;
    const safeEntry = result.find((r) => {
        const lbl = String(r.label || '').toLowerCase();
        return lbl === 'safe' || lbl === 'label_0' || lbl === 'benign' || lbl === 'good' || lbl === 'legitimate';
    });
    if (safeEntry) return Math.max(0, 1 - safeEntry.score);
    return null;
}

async function ensureUrlModelsLoaded() {
    if (urlbertClassifier && bastionClassifier) return;
    if (!modelsLoadingPromise) {
        modelsLoadingPromise = (async () => {
            if (!urlbertClassifier) {
                try {
                    urlbertClassifier = await pipeline('text-classification', 'urlbert-tiny-v4-phishing', { quantized: true });
                    console.log('[AegisAI] URLBERT-tiny-v4 phishing model loaded');
                } catch (e) {
                    console.warn('[AegisAI] URLBERT load failed:', e?.message);
                }
            }
            if (!bastionClassifier) {
                try {
                    bastionClassifier = await pipeline('text-classification', 'bastion-url-distilroberta', { quantized: true });
                    console.log('[AegisAI] DistilRoBERTa phishing model loaded');
                } catch (e) {
                    console.warn('[AegisAI] DistilRoBERTa load failed (continuing with URLBERT):', e?.message);
                }
            }
        })().finally(() => {
            modelsLoadingPromise = null;
        });
    }
    await modelsLoadingPromise;
}

// Format URL specifically for urlbert-tiny-v4-phishing-classifier (max_position_embeddings: 64)
function formatUrlForUrlbert(rawUrl) {
    try {
        const parsed = new URL(rawUrl);
        const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
        const path = parsed.pathname === '/' ? '/' : parsed.pathname;
        return `${host}${path}`.slice(0, 60);
    } catch {
        return String(rawUrl).replace(/^https?:\/\//i, '').replace(/^www\./i, '').slice(0, 60);
    }
}

// ---- Full Analysis (2-Model Ensemble: DistilRoBERTa + URLBERT-tiny-v4 + Heuristics + Domain Age) ----
async function analyzeUrl(url) {
    const features = extractFeatures(url);
    if (!features) return { error: 'Invalid URL', score: 0, level: 'safe', flags: [], label: 'SECURE' };

    // Definite legit shortcut
    if (features.isDefinitelyLegit) {
        return { url, hostname: features.hostname, score: 0, level: 'safe', label: 'SECURE', flags: [], isHttps: features.isHttps, isDefinitelyLegit: true, shouldBlock: false, timestamp: Date.now(), modelDriven: false };
    }

    // Step 1: Heuristic amplifier (max +30)
    const { amplifier } = calcHeuristicAmplifier(features);

    // Step 2: Industry-grade 2-model ensemble (DistilRoBERTa 82M + URLBERT-tiny-v4 3.7M)
    let modelBaseScore = 0;
    let modelConfidence = 0;
    let modelDriven = false;
    let sslInfo = { firstCertDate: null, ageInDays: null, tooNew: false, isRecent: false };

    // Run ensemble + SSL check in parallel with a 12s safety timeout
    const ANALYSIS_TIMEOUT = 12000;
    let sslResult = null;
    try {
        const results = await Promise.race([
            Promise.all([
                (async () => {
                    try {
                        await ensureUrlModelsLoaded();

                        let urlbertProb = null;
                        let bastionProb = null;

                        if (urlbertClassifier) {
                            const rawU = await urlbertClassifier(formatUrlForUrlbert(url), { topk: 2 });
                            urlbertProb = extractPhishProb(rawU);
                        }
                        if (bastionClassifier) {
                            const rawB = await bastionClassifier(String(url).slice(0, 256), { topk: 2 });
                            bastionProb = extractPhishProb(rawB);
                        }

                        let ensembleProb = null;
                        let modelLabel = 'URLBERT-tiny-v4';
                        if (bastionProb !== null && urlbertProb !== null) {
                            // Weighted fusion: DistilRoBERTa (0.65) + URLBERT-tiny-v4 (0.35)
                            ensembleProb = 0.65 * bastionProb + 0.35 * urlbertProb;
                            modelLabel = 'DistilRoBERTa + URLBERT ensemble';
                        } else if (bastionProb !== null) {
                            ensembleProb = bastionProb;
                            modelLabel = 'DistilRoBERTa-phish';
                        } else if (urlbertProb !== null) {
                            ensembleProb = urlbertProb;
                            modelLabel = 'URLBERT-tiny-v4';
                        }

                        if (ensembleProb !== null) {
                            modelConfidence = ensembleProb >= 0.5 ? ensembleProb : (1 - ensembleProb);
                            modelBaseScore = Math.round(ensembleProb * 100);
                            modelDriven = true;

                            if (ensembleProb >= 0.65) {
                                features.flags.push({
                                    type: 'ai_model',
                                    text: `${modelLabel}: ${(ensembleProb * 100).toFixed(1)}% phishing probability`
                                });
                            }
                        }
                    } catch (e) {
                        console.error('[AegisAI] Model execution failed:', e);
                    }
                })(),
                checkDomainAge(features.hostname)
            ]),
            new Promise((_, reject) => setTimeout(() => reject(new Error('Analysis timeout')), ANALYSIS_TIMEOUT))
        ]);
        sslResult = results[1];
    } catch (e) {
        console.warn('[AegisAI] Analysis timed out, using heuristics only:', e.message);
    }

    sslInfo = sslResult || sslInfo;

    // Inject domain age flags based on SSL cert data
    if (sslInfo.ageInDays !== null) {
        if (sslInfo.tooNew) {
            features.flags.push({
                type: 'new_domain',
                text: `Domain is only ${sslInfo.ageInDays} day${sslInfo.ageInDays === 1 ? '' : 's'} old based on its first SSL certificate. Criminals create fresh domains just before attacks.`
            });
        } else if (sslInfo.isRecent) {
            features.flags.push({
                type: 'recent_domain',
                text: `Domain was first seen ${sslInfo.ageInDays} days ago. Newly registered domains are higher risk than established sites.`
            });
        }
    }

    // Step 3: Combine scores (+ domain age penalty)
    let score;
    if (modelDriven) {
        score = Math.min(modelBaseScore + amplifier, 100);
    } else {
        score = Math.min(Math.round(amplifier * 3.33), 100);
    }

    // Apply domain age penalty on top of base score
    if (sslInfo.tooNew) score = Math.min(score + 20, 100);      // < 30 days: heavy penalty
    else if (sslInfo.isRecent) score = Math.min(score + 8, 100); // < 180 days: moderate penalty

    // Step 4: Level assignment (unified thresholds)
    let level, label;
    if (score >= 70) { level = 'critical'; label = 'CRITICAL'; }
    else if (score >= 45) { level = 'high'; label = 'HIGH RISK'; }
    else if (score >= 20) { level = 'medium'; label = 'WARNING'; }
    else if (score > 0) { level = 'low'; label = 'LOW RISK'; }
    else { level = 'safe'; label = 'SECURE'; }

    return {
        url,
        hostname: features.hostname,
        score,
        level,
        label,
        flags: features.flags,
        isHttps: features.isHttps,
        isDefinitelyLegit: features.isDefinitelyLegit,
        modelDriven,
        modelConfidence: Math.round(modelConfidence * 100),
        shouldBlock: score >= 70,
        domainAge: sslInfo.ageInDays,
        firstCertDate: sslInfo.creationDate || null,
        timestamp: Date.now(),
    };
}

// ---- Storage Init ----
async function initStorage() {
    const data = await chrome.storage.local.get(['blocklist', 'stats', 'settings']);
    if (data.blocklist) dynamicBlocklist = new Set(data.blocklist);
    if (data.stats) phishingStats = data.stats;
    if (!data.settings) {
        await chrome.storage.local.set({
            settings: {
                blockingEnabled: true,
                hoverEnabled: true,
                emailScannerEnabled: true,
                showBadge: true,
                blockThreshold: 70,
                notifyOnBlock: true,
            }
        });
    }
}

// ---- Message Handler ----
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === 'ANALYZE_URL') {
        analyzeUrl(msg.url).then(result => {
            phishingStats.scanned++;
            if (result.level === 'critical' || result.level === 'high') phishingStats.threats++;
            chrome.storage.local.set({ stats: phishingStats });
            sendResponse(result);
        });
        return true; // Keep message channel open for async response
    }

    if (msg.type === 'GET_DOMAIN_AGE') {
        checkDomainAge(msg.hostname).then(result => {
            sendResponse({
                ageInDays: result.ageInDays,
                firstCertDate: result.creationDate || null,
                tooNew: result.tooNew,
                isRecent: result.isRecent
            });
        }).catch(() => sendResponse({ ageInDays: null, firstCertDate: null, tooNew: false, isRecent: false }));
        return true;
    }

    if (msg.type === 'GET_STATS') {
        sendResponse(phishingStats);
        return true;
    }

    if (msg.type === 'ADD_TO_BLOCKLIST') {
        dynamicBlocklist.add(msg.hostname);
        chrome.storage.local.set({ blocklist: [...dynamicBlocklist] });

        // ---- HARD BLOCK: Add a network-level rule that blocks ALL requests to this domain ----
        const ruleId = getRuleIdForHostname(msg.hostname);
        chrome.storage.local.set({ ruleIdMap: hostnameToRuleId });
        chrome.declarativeNetRequest.updateDynamicRules({
            addRules: [{
                id: ruleId,
                priority: 1,
                action: { type: 'block' },
                condition: {
                    requestDomains: [msg.hostname],
                    resourceTypes: [
                        'main_frame', 'sub_frame', 'stylesheet', 'script', 'image',
                        'font', 'object', 'xmlhttprequest', 'ping', 'media',
                        'websocket', 'webtransport', 'webbundle', 'other'
                    ]
                }
            }],
            removeRuleIds: [ruleId]
        }).catch(() => { });

        // Immediately close/block any currently open tabs with this domain
        chrome.tabs.query({}, (tabs) => {
            for (const tab of tabs) {
                if (!tab.url || !tab.url.startsWith('http')) continue;
                try {
                    const tabHost = new URL(tab.url).hostname.toLowerCase().replace(/^www\./, '');
                    if (tabHost === msg.hostname) {
                        const blockResult = {
                            url: tab.url,
                            hostname: msg.hostname,
                            score: 100,
                            level: 'critical',
                            label: 'Blocked Domain',
                            flags: [{ type: 'blocklist', text: `Domain "${msg.hostname}" is on your blocklist — access permanently denied` }],
                            shouldBlock: true,
                            timestamp: Date.now(),
                        };
                        phishingStats.blocked++;
                        chrome.storage.local.set({ stats: phishingStats });
                        const encodedResult = encodeURIComponent(JSON.stringify(blockResult));
                        const blockedUrl = chrome.runtime.getURL(`blocked.html?data=${encodedResult}`);
                        chrome.tabs.update(tab.id, { url: blockedUrl });
                    }
                } catch (_) { }
            }
        });

        sendResponse({ ok: true });
        return true;
    }

    if (msg.type === 'REMOVE_FROM_BLOCKLIST') {
        dynamicBlocklist.delete(msg.hostname);
        chrome.storage.local.set({ blocklist: [...dynamicBlocklist] });

        // Remove the network-level block rule
        const ruleId = getRuleIdForHostname(msg.hostname);
        delete hostnameToRuleId[msg.hostname];
        chrome.storage.local.set({ ruleIdMap: hostnameToRuleId });
        chrome.declarativeNetRequest.updateDynamicRules({
            removeRuleIds: [ruleId]
        }).catch(() => { });

        sendResponse({ ok: true });
        return true;
    }

    if (msg.type === 'BLOCK_PAGE') {
        phishingStats.blocked++;
        chrome.storage.local.set({ stats: phishingStats, lastBlocked: msg });
        sendResponse({ ok: true });
        return true;
    }

    if (msg.type === 'GET_SETTINGS') {
        chrome.storage.local.get('settings', d => sendResponse(d.settings || {}));
        return true;
    }

    if (msg.type === 'SET_SETTINGS') {
        chrome.storage.local.set({ settings: msg.settings }, () => sendResponse({ ok: true }));
        return true;
    }

    if (msg.type === 'RESET_STATS') {
        phishingStats = { blocked: 0, scanned: 0, threats: 0 };
        chrome.storage.local.set({ stats: phishingStats });
        sendResponse({ ok: true });
        return true;
    }
});

// ---- Navigation Blocking ----
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (details.frameId !== 0) return;
    const settings = (await chrome.storage.local.get('settings')).settings || {};
    if (!settings.blockingEnabled) return;

    // ---- INSTANT BLOCK: Check blocklist FIRST (no AI needed) ----
    try {
        const urlObj = new URL(details.url);
        const hostname = urlObj.hostname.toLowerCase().replace(/^www\./, '');
        if (dynamicBlocklist.has(hostname)) {
            phishingStats.blocked++;
            const blockResult = {
                url: details.url,
                hostname,
                score: 100,
                level: 'critical',
                label: 'Blocked Domain',
                flags: [{ type: 'blocklist', text: `Domain "${hostname}" is on your blocklist — access denied` }],
                isHttps: urlObj.protocol === 'https:',
                shouldBlock: true,
                timestamp: Date.now(),
            };
            chrome.storage.local.set({ stats: phishingStats, lastBlocked: { url: details.url, result: blockResult } });
            const encodedResult = encodeURIComponent(JSON.stringify(blockResult));
            const blockedUrl = chrome.runtime.getURL(`blocked.html?data=${encodedResult}`);
            chrome.tabs.update(details.tabId, { url: blockedUrl });
            return; // Stop here, no need for AI analysis
        }
    } catch (_) { }

    // ---- AI + HEURISTIC BLOCK ----
    const result = await analyzeUrl(details.url);
    if (result.shouldBlock || result.score >= (settings.blockThreshold || 70)) {
        phishingStats.blocked++;
        chrome.storage.local.set({ stats: phishingStats, lastBlocked: { url: details.url, result } });

        // Redirect to blocked page
        const encodedResult = encodeURIComponent(JSON.stringify(result));
        const blockedUrl = chrome.runtime.getURL(`blocked.html?data=${encodedResult}`);
        chrome.tabs.update(details.tabId, { url: blockedUrl });
    }
});

// ---- Also block on tab URL change (catches redirects, typed URLs) ----
chrome.tabs.onUpdated.addListener(async (tabId, change, tab) => {
    if (!change.url || !change.url.startsWith('http')) return;
    const settings = (await chrome.storage.local.get('settings')).settings || {};
    if (!settings.blockingEnabled) return;

    try {
        const urlObj = new URL(change.url);
        const hostname = urlObj.hostname.toLowerCase().replace(/^www\./, '');
        if (dynamicBlocklist.has(hostname)) {
            phishingStats.blocked++;
            const blockResult = {
                url: change.url,
                hostname,
                score: 100,
                level: 'critical',
                label: 'Blocked Domain',
                flags: [{ type: 'blocklist', text: `Domain "${hostname}" is on your blocklist — access denied` }],
                isHttps: urlObj.protocol === 'https:',
                shouldBlock: true,
                timestamp: Date.now(),
            };
            chrome.storage.local.set({ stats: phishingStats, lastBlocked: { url: change.url, result: blockResult } });
            const encodedResult = encodeURIComponent(JSON.stringify(blockResult));
            const blockedUrl = chrome.runtime.getURL(`blocked.html?data=${encodedResult}`);
            chrome.tabs.update(tabId, { url: blockedUrl });
        }
    } catch (_) { }
});

// ---- Badge Update ----
chrome.tabs.onActivated.addListener(async (info) => {
    try {
        const tab = await chrome.tabs.get(info.tabId);
        if (!tab.url || !tab.url.startsWith('http')) return;
        const result = await analyzeUrl(tab.url);
        updateBadge(result, info.tabId);
    } catch (_) { }
});

chrome.tabs.onUpdated.addListener(async (tabId, change, tab) => {
    if (change.status !== 'complete') return;
    if (!tab.url || !tab.url.startsWith('http')) return;
    const result = await analyzeUrl(tab.url);
    updateBadge(result, tabId);
});

function updateBadge(result, tabId) {
    const colors = { safe: '#22c55e', low: '#84cc16', medium: '#f59e0b', high: '#ef4444', critical: '#7c3aed' };
    const color = colors[result.level] || '#6b7280';
    const text = result.score > 0 ? `${result.score}%` : '';
    chrome.action.setBadgeBackgroundColor({ color, tabId });
    chrome.action.setBadgeText({ text, tabId });

    // Real-time broadcast to open popups so score animates live
    chrome.runtime.sendMessage({ type: 'URL_ANALYZED', result }).catch(() => { });

    // Cache this result so popup can retrieve it instantly
    chrome.storage.session?.set({ lastAnalysis: result }).catch(() => { });
}

// ---- Init ----
initStorage();
rebuildBlockRules();
console.log('[AegisAI] Background service worker started');
