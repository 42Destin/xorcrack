# xorcrack

Recover XOR keys from ciphertext, the classic CTF crypto warm-up. Pure Python, no dependencies.

- single-byte and repeating-key XOR
- key size detection + per-column frequency analysis + bigram refinement
- known-plaintext mode (`--crib 'flag{'`)
- accepts hex, base64, raw files or stdin

```console
$ python3 xorcrack.py 005546113f1637...
[*] key (6 bytes): b'R00tMe'  hex=523030744d65
[*] score: 6.65

Reverse engineering is the art of understanding how a program works without its source code. flag{x0r_1s_n0t_crypt0}
```

## Usage

```bash
python3 xorcrack.py <hex|base64>
python3 xorcrack.py -f cipher.bin --format raw
python3 xorcrack.py <cipher> --crib "flag{"
python3 xorcrack.py <cipher> -k "known key"
```
