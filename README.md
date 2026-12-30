<div align="center">

# AegisAI — Web & Email Security

**Privacy-first phishing detection for websites and Gmail — running 100% locally in your browser.**

[![Manifest V3](https://img.shields.io/badge/Chrome-Manifest%20V3-3b82f6?style=flat-square)](Extension/manifest.json)
[![ONNX Runtime Web](https://img.shields.io/badge/Inference-ONNX%20%2B%20Transformers.js-22c55e?style=flat-square)](Extension/MODEL_RESEARCH.md)
[![Privacy First](https://img.shields.io/badge/Privacy-100%25%20On--Device-0f172a?style=flat-square)](#-overview)

</div>

---

## Overview

**AegisAI** unifies two local security modules into a single Chrome Manifest V3 extension:

<div align="center">

| Module | What It Does | Local AI & Signals |
| :--- | :--- | :--- |
| **Web Shield** | Inspects active tabs, link hovers, and blocks high-risk sites before load | **DistilRoBERTa** (`81.8 MB`) + **URLBERT-tiny-v4** (`4.0 MB`) ensemble, anti-evasion heuristics, RDAP/SSL domain age |
| **Gmail Scanner** | Scans inbox rows on hover and opened emails with inline highlights & side drawer | **DistilBERT v2.4.1** (4-class ONNX), **IP Risk ONNX**, BEC/urgency rules, zero-width & homograph normalization |

</div>

No external API receives your browsing history or email text — all tokenization, neural inference, and blocking execute on-device.

---

## Architecture

```mermaid
flowchart LR
  subgraph Web["Web Shield (All Pages)"]
    U["Active Tab / Link Hover"] --> H["Anti-Evasion & Heuristics\n(Punycode, Open Redirect, Entropy, @)"]
    U --> M1["DistilRoBERTa INT8\n(0.65 weight)"]
    U --> M2["URLBERT-tiny-v4 INT8\n(0.35 weight)"]
    H --> F["Calibrated Risk Score (0-100)\n+ RDAP / SSL Age"]
    M1 --> F
    M2 --> F
    F -->|">= Threshold"| B["declarativeNetRequest\n+ blocked.html"]
    F -->|"< Threshold"| T["Hover Tooltip & Popup"]
  end

  subgraph Gmail["Gmail Scanner (mail.google.com)"]
    G["Inbox Row / Opened Email"] --> N["Normalize & Split\n(Zero-Width & Homoglyph Strip)"]
    N --> E["DistilBERT Email ONNX\n(4-Class: probs[1] + probs[3])"]
    N --> R["BEC, Urgency, Fear,\nURL & IP Risk ONNX"]
    E --> P["Banner + Inline Highlights\n+ Side Panel Drawer"]
    R --> P
  end

  F --> S[("chrome.storage.local\nUnified Activity & Blocklist")]
  P --> S
```

---

## Extension Output

<div align="center">

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/popup-safe.png" alt="AegisAI Popup — Safe Domain" width="100%" />
      <br />
      <sub><b>Web Shield — Safe Domain</b>: Live domain score, HTTPS &amp; RDAP age check, and module status.</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/popup-caution.jpg" alt="AegisAI Popup — Caution & Manual URL Scan" width="100%" />
      <br />
      <sub><b>Web Shield — Caution &amp; Manual Scan</b>: Badge risk indicator (30%) and manual URL inspection.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/screenshots/gmail-inbox-hover.jpg" alt="Gmail Inbox Row Hover Tooltip" width="100%" />
      <br />
      <sub><b>Gmail — Inbox Hover Preview</b>: Instant phishing risk tooltip before opening an email.</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/screenshots/gmail-email-panel.png" alt="Gmail Opened Email Banner, Highlights, and Side Panel" width="100%" />
      <br />
      <sub><b>Gmail — Email Analysis &amp; Side Panel</b>: Inline sentence highlights, risk banner, and detailed drawer.</sub>
    </td>
  </tr>
</table>

</div>

---

## File Structure

```text
AEGISAI/
├── docs/screenshots/              # Extension UI output screenshots
└── Extension/
    ├── manifest.json              # Unified MV3 manifest (Web Shield + Gmail Scanner)
    ├── popup.html / popup.js      # Unified 4-tab popup & expandable dashboard
    ├── blocked.html / blocked.js  # Warning page for blocked domains
    ├── styles/                    # Shared design tokens & popup styles
    ├── exten-webdomain/           # Web Shield worker, hover script & URL ONNX models
    ├── exten-email/               # Gmail Scanner script, styles & email/IP ONNX models
    ├── tests/eval_accuracy.mjs    # Local URL feature & anti-evasion evaluation suite
    └── MODEL_RESEARCH.md          # Hugging Face model benchmarks & accuracy audit
```

---

## Quick Start

1. **Optional (Email INT8 Model)**: Fetch the 64 MB quantized DistilBERT email model:
   ```bash
   pip install huggingface_hub transformers
   python Extension/exten-email/model/mod.py
   ```
2. **Load in Chrome**:
   - Open `chrome://extensions` and enable **Developer mode**.
   - Click **Load unpacked** and select the `Extension/` folder.
   - Pin **AegisAI — Web & Email Security** and open any website or Gmail message.
3. **Run Local Accuracy Suite**:
   ```bash
   node Extension/tests/eval_accuracy.mjs
   ```
