#!/usr/bin/env python3

import json
import base64
import uuid
import sys
from pathlib import Path
from getpass import getpass
from datetime import datetime, timezone
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

# ---------- helpers ----------
def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()

def unb64(s: str) -> bytes:
    return base64.b64decode(s)

def write_text(path: Path, data: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding="utf8")

def write_bytes(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)

def fingerprint_pem(data: bytes) -> str:
    """Short fingerprint (first 16 hex chars of SHA-256)"""
    return SHA256.new(data).hexdigest()[:16]

# ---------- key utilities ----------
def generate_keys():
    print("\n=== GENERATE KEYS ===")
    folder = input("Enter folder path to save keys: ").strip()
    if not folder:
        print("Invalid folder.")
        return
    folder = Path(folder)
    key_dir = folder / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)

    key_size_input = input("Enter key size in bits [2048]: ").strip() or "2048"
    try:
        key_size = int(key_size_input)
    except:
        key_size = 2048

    passphrase = getpass("Enter passphrase for private key (Enter to skip): ")

    key = RSA.generate(key_size)
    pub_pem = key.publickey().export_key()
    if passphrase:
        priv_pem = key.export_key(passphrase=passphrase, pkcs=8, protection="scryptAndAES128-CBC")
    else:
        priv_pem = key.export_key()

    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    pub_path = key_dir / f"public_{ts}.pem"
    priv_path = key_dir / f"private_{ts}.pem"

    write_bytes(pub_path, pub_pem)
    write_bytes(priv_path, priv_pem)

    print("Keys generated successfully.")
    print("Public key :", pub_path)
    print("Private key:", priv_path)
    print("Public key fingerprint:", fingerprint_pem(pub_pem))
    print("Keep the private key secure.\n")

def load_public(path: str):
    try:
        return RSA.import_key(Path(path).read_bytes())
    except Exception as e:
        print("Failed to load public key:", e)
        return None

def load_private(path: str):
    p = Path(path)
    if not p.exists() or not p.is_file():
        print("Private key path is not a file or does not exist:", path)
        return None
    try:
        data = p.read_bytes()
    except Exception as e:
        print("Failed to read private key file:", e)
        return None
    # try no-passphrase first
    try:
        return RSA.import_key(data)
    except (ValueError, TypeError, IndexError):
        pw = getpass("Private key appears encrypted. Enter passphrase (or press Enter to cancel): ")
        if not pw:
            print("No passphrase provided; cannot load encrypted key.")
            return None
        try:
            return RSA.import_key(data, passphrase=pw)
        except Exception as e2:
            print("Failed to import private key with provided passphrase:", e2)
            return None
    except Exception as e:
        print("Failed to import private key:", e)
        return None

# ---------- OAEP chunking ----------
def max_chunk_size(rsa_key):
    k = rsa_key.size_in_bytes()
    hlen = SHA256.new().digest_size
    return k - 2 * hlen - 2

def rsa_encrypt_chunks(pub_key, data_bytes):
    cipher = PKCS1_OAEP.new(pub_key, hashAlgo=SHA256)
    max_chunk = max_chunk_size(pub_key)
    blocks = []
    for i in range(0, len(data_bytes), max_chunk):
        chunk = data_bytes[i:i+max_chunk]
        enc = cipher.encrypt(chunk)
        blocks.append(enc)   # keep raw bytes, encoding applied later
    return blocks

def rsa_decrypt_chunks(priv_key, blocks_bytes):
    cipher = PKCS1_OAEP.new(priv_key, hashAlgo=SHA256)
    out = bytearray()
    for enc in blocks_bytes:
        dec = cipher.decrypt(enc)
        out.extend(dec)
    return bytes(out)

# ---------- Format selection helper ----------
def choose_format_prompt():
    print("\nChoose your Encryption Format")
    print("1) Base64 (recommended)")
    print("2) Hex")
    fmt = input("Select [1/2]: ").strip() or "1"
    return "base64" if fmt == "1" else "hex"

# ---------- Encryption flow ----------
def encrypt_flow():
    print("\n=== ENCRYPT ===")
    pub_path = input("Enter recipient PUBLIC key path: ").strip()
    pub = load_public(pub_path)
    if pub is None:
        return

    recipient_fp = fingerprint_pem(pub.export_key())

    print("\nEncrypt:")
    print("1) File")
    print("2) Text")
    choice = input("Select [1/2]: ").strip() or "1"

    if choice == "1":
        fpath = input("Enter full file path to encrypt: ").strip()
        p = Path(fpath)
        if not p.exists() or not p.is_file():
            print("File not found.")
            return
        data = p.read_bytes()
        payload_type = "file"
        filename = p.name
    else:
        txt = input("Enter text to encrypt: ")
        data = txt.encode()
        payload_type = "text"
        filename = None

    if len(data) == 0:
        print("Nothing to encrypt.")
        return

    max_chunk = max_chunk_size(pub)
    if max_chunk <= 0:
        print("Incompatible key/padding configuration.")
        return

    # If text fits in one OAEP block and user chose text -> allow direct single-block output
    if payload_type == "text" and len(data) <= max_chunk:
        fmt_choice = choose_format_prompt()
        cipher = PKCS1_OAEP.new(pub, hashAlgo=SHA256)
        try:
            ct = cipher.encrypt(data)
        except Exception as e:
            print("Encryption failed:", e)
            return
        if fmt_choice == "hex":
            out_str = ct.hex()
        else:
            out_str = b64(ct)
        print("\n--- ENCRYPTION RESULT ---")
        print(out_str)
        # Optionally save audit log
        save_log = input("\nSave audit log? [Y/n]: ").strip().lower() or "y"
        if save_log != "n":
            log_folder = input("Enter folder path to save audit log: ").strip() or "."
            rec = {
                "id": str(uuid.uuid4()),
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "recipient_public_fp": recipient_fp,
                "cipher_format": fmt_choice,
                "plaintext_sha256": SHA256.new(data).hexdigest()
            }
            if fmt_choice == "hex":
                rec["ciphertext_hex"] = out_str
            else:
                rec["ciphertext_b64"] = out_str
            log_dir = Path(log_folder) / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / f"{rec['id']}.json"
            write_text(log_path, json.dumps(rec, indent=2))
            print("Audit saved to:", log_path)
        return

    # Chunking required (files or long text)
    print(f"RSA key {pub.size_in_bits()} bits | chunk size = {max_chunk} bytes")
    raw_blocks = rsa_encrypt_chunks(pub, data)  # list of bytes
    sha_hex = SHA256.new(data).hexdigest()
    fmt_choice = choose_format_prompt()

    # Encode blocks to chosen format (only one form will be stored)
    if fmt_choice == "hex":
        encoded_blocks = [blk.hex() for blk in raw_blocks]
        container_field = "cipher_blocks_hex"
    else:
        encoded_blocks = [b64(blk) for blk in raw_blocks]
        container_field = "cipher_blocks_b64"

    container = {
        "id": str(uuid.uuid4()),
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "type": payload_type,
        "filename": filename,
        "sha256": sha_hex,
        "rsa_bits": pub.size_in_bits(),
        "recipient_pub_fp": recipient_fp,
        "chunk_count": len(encoded_blocks),
        container_field: encoded_blocks
    }

    out_input = input("\nEnter output file path for container (file or folder): ").strip()
    if not out_input:
        print("No output provided. Aborting.")
        return
    out_path = Path(out_input)
    if out_path.exists() and out_path.is_dir():
        out_file = out_path / f"rsa_container_{container['id']}.json"
    else:
        if str(out_input).endswith(("/", "\\")):
            out_path.mkdir(parents=True, exist_ok=True)
            out_file = out_path / f"rsa_container_{container['id']}.json"
        else:
            out_file = out_path
            out_file.parent.mkdir(parents=True, exist_ok=True)

    try:
        write_text(out_file, json.dumps(container, indent=2))
    except Exception as e:
        print("Failed to save container:", e)
        return

    print("\nEncryption completed.")
    print("Container saved to:", out_file)
    print("Record ID:", container["id"])
    print("Warning: pure RSA produces large ciphertext; hybrid RSA+AES recommended for large files.")

# ---------- Decrypt ----------
def decrypt_flow():
    print("\n=== DECRYPT ===")
    priv_path = input("Enter YOUR PRIVATE key path: ").strip()
    priv = load_private(priv_path)
    if priv is None:
        return

    cont_or_text = input("Enter path to container JSON file OR paste ciphertext (Base64/Hex): ").strip()
    p = Path(cont_or_text)
    # If path exists and is file -> container mode
    if p.exists() and p.is_file():
        try:
            container = json.loads(p.read_text(encoding="utf8"))
        except Exception as e:
            print("Failed to read/parse container:", e)
            return
        expected_fp = container.get("recipient_pub_fp")
        pub_from_priv = priv.publickey().export_key()
        actual_fp = SHA256.new(pub_from_priv).hexdigest()[:16]
        if expected_fp and actual_fp != expected_fp:
            print("ERROR: provided private key does NOT match recipient public key used for encryption.")
            print("Expected fp:", expected_fp)
            print("Derived fp :", actual_fp)
            return
        # Determine which container field exists
        if "cipher_blocks_b64" in container:
            encoded_blocks = container["cipher_blocks_b64"]
            raw_blocks = [unb64(b) for b in encoded_blocks]
        elif "cipher_blocks_hex" in container:
            encoded_blocks = container["cipher_blocks_hex"]
            try:
                raw_blocks = [bytes.fromhex(h) for h in encoded_blocks]
            except Exception as e:
                print("Invalid hex blocks in container:", e)
                return
        else:
            print("Container missing cipher_blocks_b64 or cipher_blocks_hex.")
            return

        try:
            plaintext = rsa_decrypt_chunks(priv, raw_blocks)
        except Exception as e:
            print("Decryption failed (wrong key or corrupted container):", e)
            return

        sha_actual = SHA256.new(plaintext).hexdigest()
        sha_expected = container.get("sha256")
        print("\nDecryption successful.")
        print("Integrity check:", "OK" if sha_actual == sha_expected else "FAILED")
        if container.get("type") == "file":
            save_folder = input("Enter folder to save recovered file (or press Enter for current folder): ").strip()
            save_folder = Path(save_folder) if save_folder else Path.cwd()
            save_folder.mkdir(parents=True, exist_ok=True)
            out_path = save_folder / container.get("filename", f"recovered_{container['id']}")
            try:
                write_bytes(out_path, plaintext)
            except Exception as e:
                print("Failed to write recovered file:", e)
                return
            print("Recovered file saved to:", out_path)
        else:
            try:
                print("\nRecovered text:\n")
                print(plaintext.decode())
            except:
                print("<binary data>")
        return

    # else: treat cont_or_text as single-block ciphertext (Base64 or Hex)
    cipher_in = cont_or_text.strip()
    try:
        if all(c in "0123456789abcdefABCDEF" for c in cipher_in) and len(cipher_in) % 2 == 0:
            ct = bytes.fromhex(cipher_in)
        else:
            ct = unb64(cipher_in)
    except Exception:
        print("Invalid ciphertext format.")
        return

    cipher = PKCS1_OAEP.new(priv, hashAlgo=SHA256)
    try:
        pt = cipher.decrypt(ct)
    except Exception as e:
        print("Decryption failed:", e)
        return

    plaintext_hash = SHA256.new(pt).hexdigest()
    print("\n--- DECRYPTION SUCCESSFUL ---")
    try:
        print("Plaintext:")
        print(pt.decode())
    except:
        print("Plaintext (binary):", pt)
    print("\nPlaintext SHA-256:")
    print(plaintext_hash)

# ---------- main ----------
def main():
    while True:
        print("\nRSA Encryption and Decryption")
        print("1) Generate Keys")
        print("2) Encrypt")
        print("3) Decrypt")
        print("4) Exit")
        choice = input("Select [1-4]: ").strip()

        if choice == "1":
            generate_keys()
        elif choice == "2":
            encrypt_flow()
        elif choice == "3":
            decrypt_flow()
        elif choice == "4":
            print("Exiting.")
            sys.exit(0)
        else:
            print("Invalid selection.")

if __name__ == "__main__":
    main()
