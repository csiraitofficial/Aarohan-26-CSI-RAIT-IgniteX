"""
PhishLens — Quantized ONNX Email Model Setup Script
===================================================

Downloads the verified INT8 quantized ONNX version of
`cybersectony/phishing-email-detection-distilbert_v2.4.1` from
`onnx-community/phishing-email-detection-distilbert_v2.4.1-ONNX` (~64 MB vs ~303 MB FP32)
and writes the verified 4-class label mapping into config.json.

Verified label order (per model card):
    0: legitimate_email
    1: phishing_url
    2: legitimate_url
    3: phishing_url_alt

Requirements:
    pip install huggingface_hub transformers

Usage:
    python model/mod.py
"""

import json
import os
import shutil

from huggingface_hub import hf_hub_download

ONNX_REPO = "onnx-community/phishing-email-detection-distilbert_v2.4.1-ONNX"
BASE_REPO = "cybersectony/phishing-email-detection-distilbert_v2.4.1"
OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))

ID2LABEL = {
    "0": "legitimate_email",
    "1": "phishing_url",
    "2": "legitimate_url",
    "3": "phishing_url_alt",
}


def main():
    print(f"[AegisAI] Downloading quantized INT8 ONNX model from {ONNX_REPO}...")
    model_path = hf_hub_download(
        repo_id=ONNX_REPO,
        filename="onnx/model_quantized.onnx",
    )
    dest_model = os.path.join(OUTPUT_DIR, "model.onnx")
    shutil.copy2(model_path, dest_model)
    print(f"  Saved {dest_model} ({os.path.getsize(dest_model) / (1024 * 1024):.1f} MB)")

    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(BASE_REPO)
    vocab_path = os.path.join(OUTPUT_DIR, "vocab.json")
    with open(vocab_path, "w", encoding="utf-8") as f:
        json.dump(tokenizer.get_vocab(), f, ensure_ascii=False)
    print(f"  Saved {vocab_path} ({len(tokenizer.get_vocab())} tokens)")

    config_data = {
        "id2label": ID2LABEL,
        "label2id": {v: int(k) for k, v in ID2LABEL.items()},
        "phishing_label_indices": [1, 3],
        "max_position_embeddings": 512,
        "model_type": "distilbert",
        "source_model": BASE_REPO,
    }
    config_path = os.path.join(OUTPUT_DIR, "config.json")
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config_data, f, indent=2)
    print(f"  Saved {config_path} with verified labels: {ID2LABEL}")


if __name__ == "__main__":
    main()
