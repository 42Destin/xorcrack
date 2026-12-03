<div align="center">

<img src="assets/demo.svg" width="100%" alt="xorcrack demo"/>

<img src="https://img.shields.io/badge/Python-0a0e14?style=for-the-badge&labelColor=0a0e14&logo=python&logoColor=b388ff"/>
<img src="https://img.shields.io/badge/crypto-CTF-b388ff?style=for-the-badge&labelColor=0a0e14"/>
<img src="https://img.shields.io/badge/dependencies-0-00d4ff?style=for-the-badge&labelColor=0a0e14"/>

**Break single-byte and repeating-key XOR with zero hints.**

</div>

## ✨ Features

- 🔓 **Automatic key recovery**: key size, then key bytes, then refinement, no input needed
- 📏 Finds the **key length** by scoring every candidate size and keeping the smallest that reads like English
- 📊 **Frequency analysis** per key column, then a **bigram pass** (th, he, in, er…) to fix the last wrong bytes
- 🧷 **Known-plaintext mode**: `--crib "flag{"` derives the key straight from the keystream
- 📥 Accepts **hex, base64, raw files or stdin**

## 🚀 Quick start

```bash
git clone https://github.com/42Destin/xorcrack && cd xorcrack
python3 xorcrack.py <hex|base64>
python3 xorcrack.py -f cipher.bin --format raw
python3 xorcrack.py <cipher> --crib "flag{"
python3 xorcrack.py <cipher> -k "known key"
```

## 🧠 How it works

```
ciphertext ─► for each key size: split into columns ─► best single-byte XOR per column
           ─► keep smallest size scoring ≥ 85% of the best ─► bigram refinement ─► minimal period
```
