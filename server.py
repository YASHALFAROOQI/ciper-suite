"""
CipherSafe — multi-algorithm cipher app — Flask backend
Run with: python server.py   then open http://127.0.0.1:5000

Includes two classical ciphers (Caesar, Vigenere — for comparison, not
for real security) and two real modern algorithms:
  - AES-256-GCM  (symmetric, authenticated)
  - RSA-2048-OAEP (asymmetric — generates a real keypair per session)
"""
from flask import Flask, render_template, request, session
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes
import base64

app = Flask(__name__)
app.secret_key = "dev-only-change-me-and-set-a-real-one"


# ---------- Classical ciphers ----------

def caesar(text, shift, decode=False):
    if decode:
        shift = -shift
    out = []
    for c in text:
        if c.isupper():
            out.append(chr((ord(c) - 65 + shift) % 26 + 65))
        elif c.islower():
            out.append(chr((ord(c) - 97 + shift) % 26 + 97))
        else:
            out.append(c)
    return "".join(out)


def vigenere(text, key, decode=False):
    if not key or not key.isalpha():
        raise ValueError("Vigenère key must be letters only.")
    key = key.upper()
    out = []
    ki = 0
    for c in text:
        if c.isalpha():
            shift = ord(key[ki % len(key)]) - 65
            if decode:
                shift = -shift
            base = 65 if c.isupper() else 97
            out.append(chr((ord(c) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(c)
    return "".join(out)


# ---------- AES-256-GCM ----------

def aes_encrypt(text, password):
    salt = get_random_bytes(16)
    nonce = get_random_bytes(12)
    key = scrypt(password.encode(), salt, key_len=32, N=2**14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(text.encode("utf-8"))
    return base64.b64encode(salt + nonce + tag + ct).decode()


def aes_decrypt(b64, password):
    blob = base64.b64decode(b64)
    salt, nonce, tag, ct = blob[:16], blob[16:28], blob[28:44], blob[44:]
    key = scrypt(password.encode(), salt, key_len=32, N=2**14, r=8, p=1)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


# ---------- RSA-2048-OAEP ----------

def get_or_create_rsa_keys():
    """Generates a real RSA keypair once per browser session (kept server-side in memory)."""
    if "rsa_priv" not in session:
        key = RSA.generate(2048)
        session["rsa_priv"] = key.export_key().decode()
        session["rsa_pub"] = key.publickey().export_key().decode()
    return session["rsa_pub"], session["rsa_priv"]


def rsa_encrypt(text, pub_pem):
    pub = RSA.import_key(pub_pem)
    cipher = PKCS1_OAEP.new(pub)
    # RSA-OAEP with a 2048-bit key can only encrypt small payloads (~190 bytes) — that's expected.
    ct = cipher.encrypt(text.encode("utf-8"))
    return base64.b64encode(ct).decode()


def rsa_decrypt(b64, priv_pem):
    priv = RSA.import_key(priv_pem)
    cipher = PKCS1_OAEP.new(priv)
    ct = base64.b64decode(b64)
    return cipher.decrypt(ct).decode("utf-8")


@app.route("/", methods=["GET", "POST"])
def index():
    algorithm = request.form.get("algorithm", "caesar")
    mode = request.form.get("mode", "enc")
    text = request.form.get("text", "Meet at the old bridge, midnight.")
    key_input = request.form.get("key", "3")
    output = ""
    error = None

    pub_pem, priv_pem = get_or_create_rsa_keys()

    if request.method == "POST":
        try:
            if algorithm == "caesar":
                shift = int(key_input or 3)
                output = caesar(text, shift, decode=(mode == "dec"))
            elif algorithm == "vigenere":
                output = vigenere(text, key_input, decode=(mode == "dec"))
            elif algorithm == "aes":
                if not key_input:
                    raise ValueError("Enter a password.")
                output = aes_encrypt(text, key_input) if mode == "enc" else aes_decrypt(text, key_input)
            elif algorithm == "rsa":
                output = rsa_encrypt(text, pub_pem) if mode == "enc" else rsa_decrypt(text, priv_pem)
        except Exception as e:
            error = str(e)

    return render_template(
        "index.html", algorithm=algorithm, mode=mode, text=text, key_input=key_input,
        output=output, error=error, pub_pem=pub_pem
    )


if __name__ == "__main__":
    app.run(debug=True)
