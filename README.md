# CipherSafe

Multi-algorithm cipher app: two classical ciphers for comparison (Caesar, Vigenère — both trivially breakable) and two real modern algorithms (AES-256-GCM, RSA-2048-OAEP).

## Setup

```bash
pip install -r requirements.txt
python server.py
```

Open http://127.0.0.1:5000

## Algorithms

| Algorithm | Type | Real security? |
|---|---|---|
| Caesar | Classical shift cipher | No — 26 possible keys, broken instantly |
| Vigenère | Classical polyalphabetic | No — broken by frequency/Kasiski analysis |
| AES-256-GCM | Modern symmetric, authenticated | Yes |
| RSA-2048-OAEP | Modern asymmetric | Yes (short messages only, ~190 bytes — that's inherent to RSA, not a bug) |

## Notes

The RSA keypair is generated fresh per browser session and kept server-side only — it's lost when the session ends. This mirrors how RSA is actually used in practice (encrypt a symmetric key, not the whole message) rather than pretending RSA is a general-purpose cipher.
