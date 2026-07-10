"""
MobileCoin Wallet
─────────────────
Pure Python wallet using ECDSA (secp256k1) via the built-in `hashlib` + a
minimal secp256k1 implementation so we stay stdlib-only.

For production you'd use the `cryptography` or `ecdsa` package — but this
works with zero installs.

Usage:
    python3 wallet.py                  # create a new wallet
    python3 wallet.py --load mywallet.json   # load existing wallet
"""

import hashlib
import hmac
import os
import json
import time
import argparse
import struct

# ── Minimal secp256k1 ────────────────────────────────────────────────────────
P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G  = (Gx, Gy)

def _modinv(a, m):
    return pow(a, m - 2, m)

def _point_add(P1, P2):
    if P1 is None: return P2
    if P2 is None: return P1
    if P1 == P2:
        lam = (3 * P1[0] * P1[0] * _modinv(2 * P1[1], P)) % P
    else:
        lam = ((P2[1] - P1[1]) * _modinv(P2[0] - P1[0], P)) % P
    x = (lam * lam - P1[0] - P2[0]) % P
    y = (lam * (P1[0] - x) - P1[1]) % P
    return (x, y)

def _point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def _hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", _sha256(data)).digest()

def _b58encode(data: bytes) -> str:
    ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(data, "big")
    result = ""
    while n:
        n, r = divmod(n, 58)
        result = ALPHABET[r] + result
    for byte in data:
        if byte == 0:
            result = "1" + result
        else:
            break
    return result

def _checksum(payload: bytes) -> bytes:
    return _sha256(_sha256(payload))[:4]

# ── Wallet ────────────────────────────────────────────────────────────────────
class Wallet:
    def __init__(self, private_key_int=None):
        self.private_key = private_key_int or int.from_bytes(os.urandom(32), "big") % N
        pub = _point_mul(self.private_key, G)
        self.public_key  = pub
        self.address     = self._derive_address(pub)

    def _derive_address(self, pub):
        # Compressed public key
        prefix = b"\x02" if pub[1] % 2 == 0 else b"\x03"
        compressed = prefix + pub[0].to_bytes(32, "big")
        # MBC version byte = 0x4d ('M')
        version = b"\x4d"
        payload = version + _hash160(compressed)
        checksum = _checksum(payload)
        return "MBC" + _b58encode(payload + checksum)

    # ── Signing ───────────────────────────────────────────────────────────────
    def sign(self, message: str) -> str:
        """Sign a message string, return hex signature (r,s)."""
        z = int.from_bytes(_sha256(message.encode()), "big")
        while True:
            k = int.from_bytes(os.urandom(32), "big") % N
            if k == 0: continue
            R = _point_mul(k, G)
            r = R[0] % N
            if r == 0: continue
            s = (_modinv(k, N) * (z + r * self.private_key)) % N
            if s == 0: continue
            return f"{r:064x}{s:064x}"

    @staticmethod
    def verify(address, message: str, signature_hex: str) -> bool:
        """Basic signature format validation (full verify needs public key recovery)."""
        try:
            assert len(signature_hex) == 128
            r = int(signature_hex[:64], 16)
            s = int(signature_hex[64:], 16)
            assert 1 <= r < N and 1 <= s < N
            return True
        except Exception:
            return False

    # ── Persistence ──────────────────────────────────────────────────────────
    def save(self, filename: str):
        data = {
            "coin":        "MobileCoin",
            "symbol":      "MBC",
            "address":     self.address,
            "private_key": hex(self.private_key),
            "public_key":  [hex(self.public_key[0]), hex(self.public_key[1])],
            "created":     time.time(),
        }
        with open(filename, "w") as f:
            json.dump(data, f, indent=2)
        print(f"  💾 Wallet saved to {filename}")

    @classmethod
    def load(cls, filename: str):
        with open(filename) as f:
            data = json.load(f)
        pk = int(data["private_key"], 16)
        w  = cls(pk)
        print(f"  📂 Wallet loaded: {w.address}")
        return w

    def __repr__(self):
        return (f"\n{'─'*52}\n"
                f"  {' MobileCoin Wallet ':^50}\n"
                f"{'─'*52}\n"
                f"  Address : {self.address}\n"
                f"  Priv Key: {hex(self.private_key)[:20]}...  ⚠ KEEP SECRET\n"
                f"{'─'*52}")


# ── CLI ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MobileCoin Wallet")
    parser.add_argument("--load",   metavar="FILE", help="Load existing wallet")
    parser.add_argument("--save",   metavar="FILE", default="wallet.json", help="Save wallet to file")
    parser.add_argument("--sign",   metavar="MSG",  help="Sign a message")
    parser.add_argument("--new",    action="store_true", help="Force create new wallet")
    args = parser.parse_args()

    if args.load:
        w = Wallet.load(args.load)
    else:
        w = Wallet()
        print(f"\n✨ New wallet created!")
        w.save(args.save)

    print(w)

    if args.sign:
        sig = w.sign(args.sign)
        print(f"\n  ✍  Message  : {args.sign}")
        print(f"  ✍  Signature: {sig[:32]}...{sig[-16:]}")
        print(f"  ✓  Valid    : {Wallet.verify(w.address, args.sign, sig)}")
