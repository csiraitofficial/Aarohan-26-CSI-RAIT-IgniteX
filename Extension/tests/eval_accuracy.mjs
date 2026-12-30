import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webdomainDir = path.resolve(__dirname, '../exten-webdomain');

// Load pure feature-extraction & scoring functions from background.js in a sandboxed VM
const bgSource = fs.readFileSync(path.join(webdomainDir, 'background.js'), 'utf8');
const cutIdx = bgSource.indexOf('import { pipeline, env }');
if (cutIdx === -1) throw new Error('Could not locate import boundary in background.js');

const pureCode = bgSource.slice(0, cutIdx) + `
;globalThis.__exports = {
  extractFeatures,
  calcHeuristicAmplifier,
  calcRiskScore,
  isTrustedDomain,
  normalizeHomograph,
  shannonEntropy
};
`;

const ctx = vm.createContext({
  URL,
  Set,
  Map,
  Math,
  Date,
  Object,
  Array,
  String,
  Number,
  Boolean,
  RegExp,
  Promise,
  console,
  chrome: {
    storage: { local: { get: async () => ({}), set: async () => {} } },
    declarativeNetRequest: { getDynamicRules: async () => [], updateDynamicRules: async () => {} },
  },
});
vm.runInContext(pureCode, ctx);
const { extractFeatures, calcRiskScore } = ctx.__exports;

const URL_CASES = [
  // Benign (20) — including auth/brand-mentioning URLs that used to false-positive
  { url: 'https://www.google.com/search?q=security', y: 0 },
  { url: 'https://accounts.google.com/signin/v2/identifier', y: 0 },
  { url: 'https://en.wikipedia.org/wiki/PayPal', y: 0 },
  { url: 'https://github.com/login', y: 0 },
  { url: 'https://login.microsoftonline.com/common/oauth2/authorize', y: 0 },
  { url: 'https://stripe.com/docs/api/authentication', y: 0 },
  { url: 'https://www.paypal.com/us/signin', y: 0 },
  { url: 'https://www.apple.com/icloud/', y: 0 },
  { url: 'https://www.amazon.in/gp/css/homepage.html', y: 0 },
  { url: 'https://stackoverflow.com/questions/tagged/javascript', y: 0 },
  { url: 'https://developer.mozilla.org/en-US/docs/Web/API', y: 0 },
  { url: 'https://www.cloudflare.com/learning/security/what-is-phishing/', y: 0 },
  { url: 'https://huggingface.co/models?sort=downloads', y: 0 },
  { url: 'https://www.linkedin.com/feed/', y: 0 },
  { url: 'https://www.netflix.com/browse', y: 0 },
  { url: 'https://www.python.org/downloads/', y: 0 },
  { url: 'https://www.npmjs.com/package/onnxruntime-web', y: 0 },
  { url: 'https://www.reddit.com/r/cybersecurity/', y: 0 },
  { url: 'https://openai.com/research/', y: 0 },
  { url: 'https://docs.python.org/3/library/urllib.parse.html', y: 0 },

  // Phishing (20) — typosquatting, TLDs, brand-in-path, redirects, IP, punycode, homograph
  { url: 'http://secure-login.paypa1-verify.xyz/account/update', y: 1 },
  { url: 'https://appleid-support-verify.tk/auth/signin', y: 1 },
  { url: 'http://192.168.1.100/paypal/login.php', y: 1 },
  { url: 'https://login.microsoft.com.verify-account.top/session', y: 1 },
  { url: 'https://amaz0n-billing-update.click/confirm', y: 1 },
  { url: 'https://netflix-payment-declined.site/update-card', y: 1 },
  { url: 'https://google.com@evil-login-portal.xyz/auth', y: 1 },
  { url: 'https://portal-verify.ml/chase/banking/login', y: 1 },
  { url: 'https://xn--pypal-4ve.com/signin', y: 1 },
  { url: 'https://helpdesk-account-suspended.online/verify', y: 1 },
  { url: 'https://office365-auth-expired.work/relogin', y: 1 },
  { url: 'https://dhl-parcel-redelivery-fee.win/track', y: 1 },
  { url: 'https://secure-wallet-connect.gq/metamask/seed', y: 1 },
  { url: 'https://dropbox-shared-invoice.pw/download.exe', y: 1 },
  { url: 'https://facebook-security-checkpoint.cf/appeal', y: 1 },
  { url: 'https://instagram-copyright-notice.ga/verify-badge', y: 1 },
  { url: 'https://sbi-kyc-update-alert.buzz/netbanking', y: 1 },
  { url: 'https://hdfc-reward-points-redeem.club/login', y: 1 },
  { url: 'https://irs-tax-refund-claim.link/form-w2', y: 1 },
  { url: 'https://icloud-findmy-location.space/unlock-device', y: 1 },
  { url: 'https://example-portal.com/auth?redirect=https://evil-phish.tk/login', y: 1 },
];

let tp = 0, fp = 0, tn = 0, fn = 0;
const errors = [];

for (const row of URL_CASES) {
  const feats = extractFeatures(row.url);
  const res = calcRiskScore(feats);
  const pred = res.score >= 20 ? 1 : 0; // WARNING+ in heuristic-only mode
  if (pred === 1 && row.y === 1) tp++;
  else if (pred === 1 && row.y === 0) { fp++; errors.push({ url: row.url, score: res.score, flags: res.flags.map(f => f.type), type: 'FP' }); }
  else if (pred === 0 && row.y === 0) tn++;
  else { fn++; errors.push({ url: row.url, score: res.score, flags: res.flags.map(f => f.type), type: 'FN' }); }
}

const total = URL_CASES.length;
const acc = (tp + tn) / total;
const prec = tp / Math.max(1, tp + fp);
const rec = tp / Math.max(1, tp + fn);
const f1 = (2 * prec * rec) / Math.max(1e-9, prec + rec);
const fpr = fp / Math.max(1, fp + tn);

console.log(`URL Feature + Anti-Evasion Suite (${total} URLs)`);
console.log(`TP=${tp} FP=${fp} TN=${tn} FN=${fn}`);
console.log(`Accuracy : ${(acc * 100).toFixed(2)}%`);
console.log(`Precision: ${(prec * 100).toFixed(2)}%`);
console.log(`Recall   : ${(rec * 100).toFixed(2)}%`);
console.log(`F1 Score : ${(f1 * 100).toFixed(2)}%`);
console.log(`FPR      : ${(fpr * 100).toFixed(2)}%`);
if (errors.length) {
  console.log('Misclassified:', JSON.stringify(errors, null, 2));
}
