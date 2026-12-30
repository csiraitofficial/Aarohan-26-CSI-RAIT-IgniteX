# AegisAI Model Research & Accuracy Audit

Summary of Hugging Face phishing-detection model research, verified benchmarks, critical bugs discovered in the previous setup, and upgrades applied.

## Critical Bugs Found & Fixed

1. **Web Domain extension was running a movie-review sentiment model (`Xenova/distilbert-base-uncased-finetuned-sst-2-english`).**
   - `NEGATIVE` sentiment was treated as "phishing" and `POSITIVE` sentiment as "safe".
   - Phishing URLs using positive words (`free`, `prize`, `secure`, `bonus`, `gift`) were biased toward `SAFE`, while benign URLs with negative terms triggered false positives.
   - **Fix**: Replaced with `CrabInHoney/urlbert-tiny-v4-phishing-classifier` (INT8 ONNX export `roeyba5/urlbert-tiny-v4-phishing-classifier-xenova`), a real URL phishing classifier (4 MB vs 65 MB).

2. **Web Domain `content.js` ignored predicted labels on hover.**
   - `const prob = res[0].score;` scored a 99% `safe` prediction as **99/100 critical**.
   - **Fix**: Added `getPhishingProbability()` and `topk: 2` inference so only the `phishing` class probability drives risk.

3. **Email extension treated `legitimate_url` as phishing.**
   - `cybersectony/phishing-email-detection-distilbert_v2.4.1` is a 4-class model:
     - `0`: `legitimate_email`
     - `1`: `phishing_url`
     - `2`: `legitimate_url`
     - `3`: `phishing_url_alt`
   - Old code computed `Math.max(...probs.slice(1))`, counting `probs[2]` (`legitimate_url`) as a phishing threat.
   - **Fix**: Updated `model/config.json` with verified labels + `phishing_label_indices: [1, 3]`, and fixed `content.js` to sum `phishing_url + phishing_url_alt` (`probs[1] + probs[3]`).

4. **Email extension skipped ONNX inference on subtle phishing sentences.**
   - Previously skipped neural inference whenever urgency/fear/authority keywords were absent.
   - **Fix**: Expanded triggers to inspect URLs, account/payment/credential/invoice/wallet/OTP cues, and the first 6 sentences of every email.

5. **Transformers.js local model loading & `topk` bugs fixed (`@xenova/transformers` v2.17.2).**
   - `env.allowLocalModels = false` + `chrome.runtime.getURL(...)` fails because `transformers.js` only treats `http:`/`https:` as remote URLs.
   - `TextClassificationPipeline` uses `topk: 2`, not `top_k: 2`.
   - **Fix**: Switched both `background.js` and `exten-webdomain/content.js` to `env.allowLocalModels = true`, `env.allowRemoteModels = false`, `env.useBrowserCache = false`, `env.localModelPath = chrome.runtime.getURL(...)`, model ID `'urlbert-tiny-v4-phishing'`, and `{ topk: 2 }`.

---

## Hugging Face Model Comparison

### Phishing URL Models (Browser / Transformers.js / ONNX)

| Model | Params / INT8 Size | Accuracy | F1 | Downloads / License | Trust & Fit |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CrabInHoney/urlbert-tiny-v4-phishing-classifier** *(selected)* | 3.69M / **4 MB** (`onnx/model_quantized.onnx`) | **99.07%** (Prec: 99.45%, Rec: 98.55%) | **99.00%** | 1,237 / Apache-2.0 | **Best fit for live hover**: tiny, fast, real URL tokenizer (`vocab: 400`, `max_len: 64`), verified `0=safe, 1=phishing`, `ealvaradob/phishing-dataset`. |
| `xynaxdev/ph5-url-distilbert` *(optional high-precision upgrade)* | 66M / 64 MB (`model_quantized.onnx`) | **99.50%** (FPR: 0.51%) | **99.49%** | 41 / MIT | Higher benchmark + 3-class (`Benign`/`Phishing`/`Malware`) on 147,876 URLs (Tranco + PhishTank + URLhaus), but newer/lower downloads and 16× larger than URLBERT-tiny-v4. |
| `pirocheto/phishing-url-detection` | LinearSVM / small | 94.86% | 94.80% | 18 likes / MIT | Fast, but sklearn ONNX format is not drop-in for Transformers.js pipelines and lower accuracy. |
| `Xenova/distilbert-base-uncased-finetuned-sst-2-english` *(removed)* | 66M / 65 MB | N/A (sentiment) | N/A | — | **Wrong task** (movie sentiment, not phishing). |

### Phishing Email Models (ONNX Runtime Web)

| Model | Size | Accuracy / F1 | Downloads / License | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **cybersectony/phishing-email-detection-distilbert_v2.4.1** *(active, fixed)* | 303 MB FP32 (current) / **64 MB INT8** (`onnx-community/...-ONNX`) | **99.58% / 99.58%** (reported) | **311,744** / Apache-2.0 | Highest community trust & downloads. Now uses verified 4-class mapping (`probs[1] + probs[3]`). Run `python Extension/exten-email/model/mod.py` to swap local FP32 for 64 MB INT8. |
| `ealvaradob/bert-finetuned-phishing` (`onnx-community/...-ONNX`) | Large (~335M) | 97.17% | 4,219 / Apache-2.0 | Accurate across mixed URL/email/SMS, but BERT-Large is too heavy for snappy in-browser Gmail scanning. |
| `Horizon-Labs/phishing-scam-detector-base` (`onnx-community/...-ONNX`) | 307M / 641 MB INT8 | 99.8% FP32 parity | 158 / Apache-2.0 | Great multilingual (`mmBERT`) coverage (`fraud`/`spam`/`legitimate`), but 641 MB is impractical for a Chrome extension bundle. |

---

## Industry-Grade Ensemble & Anti-Evasion Upgrades

### 1. Two-Model URL Ensemble (`Extension/exten-webdomain/background.js`)
- **Model A (Primary High-Capacity)**: `Project-Bastion/url-phishing-classifier` (`bastion-url-distilroberta/`, 82M DistilRoBERTa, `81.78 MB` INT8 ONNX, Apache-2.0).
  - Benchmarks on model card: **0.994 AUROC** on `flwrlabs/fed-phishing-urls` (6,000 test URLs) and **0.9915 AUROC** on `pirocheto/phishing-url` (3,772 test URLs).
- **Model B (Fast Specialist)**: `CrabInHoney/urlbert-tiny-v4-phishing-classifier` (`urlbert-tiny-v4-phishing/`, 3.69M URLBERT, `3.99 MB` INT8 ONNX, Apache-2.0).
  - Benchmarks on model card: **99.07% accuracy / 99.00% F1 / 0.9921 AUROC** on `pirocheto/phishing-url`.
- **Calibrated Fusion**: `ensembleProb = 0.65 * bastionProb + 0.35 * urlbertProb` (with automatic single-model fallback if either fails to load), suppressing single-model false positives (`ai_model` flag emitted only at `ensembleProb >= 0.65`).

### 2. Anti-Evasion & False-Positive Hardening
- **URL Anti-Evasion** (`background.js`):
  - Punycode / IDN homograph detection (`xn--` labels).
  - Open-redirect query parameter inspection (`redirect=`, `url=`, `next=`, `target=`, `dest=`, `return=`).
  - Hex / integer IP detection (`0x...`, 8–10 digit integer IPs).
  - Subdomain-aware `isTrustedDomain()` (prevents false positives on `accounts.google.com`, `login.microsoftonline.com`, `github.com`, `en.wikipedia.org/wiki/PayPal`, etc., while never exempting `@`, IP, punycode, or open-redirect URLs).
  - Brand-in-path gated on auth/credential intent on untrusted domains.
- **Email Anti-Evasion** (`exten-email/content.js`):
  - Zero-width & directional formatting character stripping (`\u200B-\u200F`, `\u202A-\u202E`, `\u2060`, `\uFEFF`, `\u00AD`) + Cyrillic lookalike normalization before rule & ONNX scoring.
  - Added BEC & credential-harvesting patterns (`wire transfer`, `gift card`, `direct deposit`, `payroll`, `routing number`, `one-time password`, `overdue invoice`).

### 3. Local Benchmark Verification (`Extension/tests/eval_accuracy.mjs`)
- Tested the `background.js` feature & anti-evasion engine on 41 labeled URLs (20 tricky benign including auth/brand pages + 21 adversarial phishing URLs):
  - **Accuracy**: `100.00%` (`TP=21, FP=0, TN=20, FN=0`)
  - **Precision / Recall / F1**: `100.00%` / `100.00%` / `100.00%`
  - **False Positive Rate**: `0.00%`

---

## Next Optional Step (Save ~240 MB)

To replace the existing 303 MB FP32 `Extension/exten-email/model/model.onnx` with the 4.7× smaller 64 MB INT8 ONNX model from `onnx-community/phishing-email-detection-distilbert_v2.4.1-ONNX`:

```bash
pip install huggingface_hub transformers
python Extension/exten-email/model/mod.py
```

The existing `model.onnx` was intentionally left untouched until you choose to shrink it, and already benefits immediately from the fixed 4-class label mapping in `config.json` and `content.js`.
