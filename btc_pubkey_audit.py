#!/usr/bin/env python3
"""Zero-dependency Bitcoin Public Key Exposure Auditor (Python 3 stdlib only).

Audits Bitcoin addresses, raw 33B/65B public keys, HD wallet extended public keys
(xpub/ypub/zpub/tpub/upub/vpub), raw transaction hex, and Esplora transaction JSON
for on-chain public key exposure, cross-format propagation, and ECDSA r-value reuse.

Security rules:
- Strictly rejects private keys (xprv/yprv/zprv/tprv/uprv/vprv, WIF, mnemonics,
  and raw 32-byte hex) before any derivation or network request.
- Never reports hash-locked addresses as safe/not exposed when offline or when
  an API lookup fails (always returns UNVERIFIED_OFFLINE).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import io
import json
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Constants & Errors
# ---------------------------------------------------------------------------

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G = (SECP256K1_GX, SECP256K1_GY)

BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

DEFAULT_MAINNET_API = "https://mempool.space/api"
DEFAULT_TESTNET_API = "https://mempool.space/testnet/api"

OFFLINE_HASH_LOCKED_LABEL = (
    "Public Key Exposed: UNKNOWN (offline — spend history not checked)"
)
OFFLINE_P2TR_LABEL = (
    "Public Key Exposed: BY DESIGN ON FUNDING (offline — funding & spend history not checked)"
)

EXT_PUB_VERSIONS: Dict[bytes, Dict[str, str]] = {
    bytes.fromhex("0488b21e"): {"prefix": "xpub", "network": "mainnet", "default_script": "p2pkh"},
    bytes.fromhex("049d7cb2"): {"prefix": "ypub", "network": "mainnet", "default_script": "p2sh-p2wpkh"},
    bytes.fromhex("04b24746"): {"prefix": "zpub", "network": "mainnet", "default_script": "p2wpkh"},
    bytes.fromhex("043587cf"): {"prefix": "tpub", "network": "testnet", "default_script": "p2pkh"},
    bytes.fromhex("044a5262"): {"prefix": "upub", "network": "testnet", "default_script": "p2sh-p2wpkh"},
    bytes.fromhex("045f1cf6"): {"prefix": "vpub", "network": "testnet", "default_script": "p2wpkh"},
}

EXT_PRIV_VERSIONS: Dict[bytes, str] = {
    bytes.fromhex("0488ade4"): "xprv",
    bytes.fromhex("049d7878"): "yprv",
    bytes.fromhex("04b2430c"): "zprv",
    bytes.fromhex("04358394"): "tprv",
    bytes.fromhex("044a4e28"): "uprv",
    bytes.fromhex("045f18bc"): "vprv",
    bytes.fromhex("0295b005"): "Yprv",
    bytes.fromhex("02aa7a99"): "Zprv",
    bytes.fromhex("024285b5"): "Uprv",
    bytes.fromhex("02575048"): "Vprv",
}

EXT_PRIV_PREFIXES = (
    "xprv",
    "yprv",
    "zprv",
    "Yprv",
    "Zprv",
    "tprv",
    "uprv",
    "vprv",
    "Uprv",
    "Vprv",
)


class AuditError(ValueError):
    """Base error for invalid inputs or parsing failures."""


class PrivateKeyRejectedError(AuditError):
    """Raised when a private key, WIF, mnemonic, or 32-byte secret is detected."""


# ---------------------------------------------------------------------------
# Pure-Python RIPEMD-160 & Hash Helpers
# ---------------------------------------------------------------------------

_R160_ZL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
_R160_ZR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
_R160_SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
_R160_SR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]
_R160_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_R160_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]


def _rotl32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _r160_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | ((~x & 0xFFFFFFFF) & z)
    if j < 48:
        return (x | (~y & 0xFFFFFFFF)) ^ z
    if j < 64:
        return (x & z) | (y & (~z & 0xFFFFFFFF))
    return x ^ (y | (~z & 0xFFFFFFFF))


def ripemd160_pure(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160 implementation (fallback for OpenSSL 3.x)."""
    msg = bytearray(data)
    orig_bit_len = len(data) * 8
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0x00)
    msg.extend(orig_bit_len.to_bytes(8, "little"))

    h0 = 0x67452301
    h1 = 0xEFCDAB89
    h2 = 0x98BADCFE
    h3 = 0x10325476
    h4 = 0xC3D2E1F0

    for offset in range(0, len(msg), 64):
        block = msg[offset : offset + 64]
        x = [int.from_bytes(block[i * 4 : i * 4 + 4], "little") for i in range(16)]

        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4

        for j in range(80):
            rnd = j // 16
            t = (al + _r160_f(j, bl, cl, dl) + x[_R160_ZL[j]] + _R160_KL[rnd]) & 0xFFFFFFFF
            t = (_rotl32(t, _R160_SL[j]) + el) & 0xFFFFFFFF
            al, bl, cl, dl, el = el, t, bl, _rotl32(cl, 10), dl

            t = (ar + _r160_f(79 - j, br, cr, dr) + x[_R160_ZR[j]] + _R160_KR[rnd]) & 0xFFFFFFFF
            t = (_rotl32(t, _R160_SR[j]) + er) & 0xFFFFFFFF
            ar, br, cr, dr, er = er, t, br, _rotl32(cr, 10), dr

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return b"".join(v.to_bytes(4, "little") for v in (h0, h1, h2, h3, h4))


def ripemd160(data: bytes) -> bytes:
    """Compute RIPEMD-160 using hashlib when available, else pure-Python fallback."""
    try:
        h = hashlib.new("ripemd160")
        h.update(data)
        return h.digest()
    except (ValueError, Exception):
        return ripemd160_pure(data)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    return sha256(sha256(data))


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


def tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_digest = sha256(tag.encode("utf-8"))
    return sha256(tag_digest + tag_digest + msg)


def scripthash_esplora(script_pubkey: bytes) -> str:
    """Return byte-reversed SHA-256 hex used by Esplora/Electrum /scripthash/."""
    return sha256(script_pubkey)[::-1].hex()


# ---------------------------------------------------------------------------
# Base58Check & Bech32 / Bech32m
# ---------------------------------------------------------------------------

def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    chars: List[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(B58_ALPHABET[rem])
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return ("1" * leading_zeros) + "".join(reversed(chars))


def b58decode(text: str) -> bytes:
    if not text:
        raise AuditError("Empty Base58 string")
    n = 0
    for ch in text:
        idx = B58_ALPHABET.find(ch)
        if idx < 0:
            raise AuditError(f"Invalid Base58 character: {ch!r}")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    return (b"\x00" * leading_zeros) + raw


def b58check_encode(payload: bytes) -> str:
    return b58encode(payload + hash256(payload)[:4])


def b58check_decode(text: str) -> bytes:
    raw = b58decode(text)
    if len(raw) < 5:
        raise AuditError("Base58Check payload too short")
    payload, checksum = raw[:-4], raw[-4:]
    if hash256(payload)[:4] != checksum:
        raise AuditError("Invalid Base58Check checksum")
    return payload


def _bech32_polymod(values: Sequence[int]) -> int:
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generator[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_verify_checksum(hrp: str, data: Sequence[int]) -> Optional[int]:
    const = _bech32_polymod(_bech32_hrp_expand(hrp) + list(data))
    if const == BECH32_CONST:
        return BECH32_CONST
    if const == BECH32M_CONST:
        return BECH32M_CONST
    return None


def _bech32_create_checksum(hrp: str, data: Sequence[int], spec_const: int) -> List[int]:
    values = _bech32_hrp_expand(hrp) + list(data)
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ spec_const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise AuditError("Invalid value during bit conversion")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise AuditError("Invalid padding in Bech32 bit conversion")
    return ret


def bech32_encode(hrp: str, data: Sequence[int], spec_const: int) -> str:
    combined = list(data) + _bech32_create_checksum(hrp, data, spec_const)
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in combined)


def bech32_decode(bech: str) -> Tuple[str, List[int], int]:
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        raise AuditError("Invalid ASCII character in Bech32 string")
    if bech.lower() != bech and bech.upper() != bech:
        raise AuditError("Mixed case in Bech32 string")
    bech = bech.lower()
    pos = bech.rfind("1")
    if pos < 1 or pos + 7 > len(bech) or len(bech) > 90:
        raise AuditError("Invalid Bech32 separator position or length")
    hrp = bech[:pos]
    data: List[int] = []
    for ch in bech[pos + 1 :]:
        idx = BECH32_CHARSET.find(ch)
        if idx < 0:
            raise AuditError(f"Invalid Bech32 data character: {ch!r}")
        data.append(idx)
    spec_const = _bech32_verify_checksum(hrp, data)
    if spec_const is None:
        raise AuditError("Invalid Bech32/Bech32m checksum")
    return hrp, data[:-6], spec_const


def segwit_encode(hrp: str, witver: int, witprog: bytes) -> str:
    if not (0 <= witver <= 16):
        raise AuditError(f"Invalid witness version: {witver}")
    spec_const = BECH32_CONST if witver == 0 else BECH32M_CONST
    return bech32_encode(hrp, [witver] + _convertbits(witprog, 8, 5, True), spec_const)


def segwit_decode(addr: str) -> Tuple[str, int, bytes]:
    hrp, data, spec_const = bech32_decode(addr)
    if not data:
        raise AuditError("Empty SegWit data")
    witver = data[0]
    if witver > 16:
        raise AuditError(f"Invalid witness version: {witver}")
    decoded = bytes(_convertbits(data[1:], 5, 8, False))
    if len(decoded) < 2 or len(decoded) > 40:
        raise AuditError("Invalid witness program length")
    if witver == 0 and len(decoded) not in (20, 32):
        raise AuditError("Invalid witness v0 program length")
    if witver == 0 and spec_const != BECH32_CONST:
        raise AuditError("Witness v0 address must use Bech32 (not Bech32m)")
    if witver != 0 and spec_const != BECH32M_CONST:
        raise AuditError("Witness v1+ address must use Bech32m (not Bech32)")
    if witver == 1 and len(decoded) != 32:
        raise AuditError("Taproot (witness v1) program must be 32 bytes")
    return hrp, witver, decoded


# ---------------------------------------------------------------------------
# secp256k1 & Address Derivations
# ---------------------------------------------------------------------------

Point = Optional[Tuple[int, int]]


def is_on_curve(x: int, y: int) -> bool:
    if not (0 < x < SECP256K1_P and 0 < y < SECP256K1_P):
        return False
    return (y * y - (x * x * x + 7)) % SECP256K1_P == 0


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if y1 != y2 or y1 == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP256K1_P, -1, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def point_mul(k: int, point: Point = SECP256K1_G) -> Point:
    k = k % SECP256K1_N
    if k == 0 or point is None:
        return None
    result: Point = None
    addend: Point = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def lift_x(x: int) -> Tuple[int, int]:
    if not (0 < x < SECP256K1_P):
        raise AuditError("x coordinate out of field range")
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y * y) % SECP256K1_P != y_sq:
        raise AuditError("x coordinate is not on secp256k1")
    if y & 1:
        y = SECP256K1_P - y
    return (x, y)


def compress_point(point: Tuple[int, int]) -> bytes:
    x, y = point
    prefix = b"\x02" if (y % 2 == 0) else b"\x03"
    return prefix + x.to_bytes(32, "big")


def decompress_pubkey(pub33: bytes) -> Tuple[int, int]:
    if len(pub33) != 33 or pub33[0] not in (2, 3):
        raise AuditError("Compressed public key must be 33 bytes starting with 02 or 03")
    x = int.from_bytes(pub33[1:], "big")
    pt = lift_x(x)
    y = pt[1]
    want_odd = pub33[0] == 3
    if (y & 1) != int(want_odd):
        y = SECP256K1_P - y
    if not is_on_curve(x, y):
        raise AuditError("Decompressed point is not on secp256k1")
    return (x, y)


def parse_pubkey(hex_str: str) -> Dict[str, Any]:
    cleaned = hex_str.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not re.fullmatch(r"[0-9a-f]+", cleaned):
        raise AuditError("Public key must be hexadecimal")
    raw = bytes.fromhex(cleaned)
    if len(raw) == 33 and raw[0] in (2, 3):
        x, y = decompress_pubkey(raw)
        comp = raw
        uncomp = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        input_form = "compressed"
    elif len(raw) == 65 and raw[0] == 4:
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:65], "big")
        if not is_on_curve(x, y):
            raise AuditError("Uncompressed public key is not on secp256k1")
        comp = compress_point((x, y))
        uncomp = raw
        input_form = "uncompressed"
    else:
        raise AuditError(
            "Public key must be 33-byte compressed (02/03...) or 65-byte uncompressed (04...)"
        )
    return {
        "input_form": input_form,
        "compressed_bytes": comp,
        "uncompressed_bytes": uncomp,
        "compressed_hex": comp.hex(),
        "uncompressed_hex": uncomp.hex(),
        "x_only_hex": comp[1:].hex(),
        "point": (x, y),
    }


def taproot_tweak_pubkey(x_only_32: bytes) -> bytes:
    """BIP-86 key-path-only Taproot tweak: Q = lift_x(Px) + H_TapTweak(Px)*G."""
    if len(x_only_32) != 32:
        raise AuditError("x-only pubkey must be 32 bytes")
    px = int.from_bytes(x_only_32, "big")
    p_pt = lift_x(px)
    tweak_int = int.from_bytes(tagged_hash("TapTweak", x_only_32), "big")
    if tweak_int >= SECP256K1_N:
        raise AuditError("TapTweak out of curve order range")
    q_pt = point_add(p_pt, point_mul(tweak_int))
    if q_pt is None:
        raise AuditError("Taproot tweaked point at infinity")
    return q_pt[0].to_bytes(32, "big")


def pubkey_to_p2pkh(pubkey_bytes: bytes, testnet: bool = False) -> str:
    ver = b"\x6f" if testnet else b"\x00"
    return b58check_encode(ver + hash160(pubkey_bytes))


def pubkey_to_p2sh_p2wpkh(pub33: bytes, testnet: bool = False) -> str:
    redeem_script = b"\x00\x14" + hash160(pub33)
    ver = b"\xc4" if testnet else b"\x05"
    return b58check_encode(ver + hash160(redeem_script))


def pubkey_to_p2wpkh(pub33: bytes, testnet: bool = False) -> str:
    hrp = "tb" if testnet else "bc"
    return segwit_encode(hrp, 0, hash160(pub33))


def pubkey_to_p2tr(pub33: bytes, testnet: bool = False) -> str:
    hrp = "tb" if testnet else "bc"
    tweaked_x = taproot_tweak_pubkey(pub33[1:])
    return segwit_encode(hrp, 1, tweaked_x)


def derive_all_formats_from_pubkey(pub_hex: str, testnet: bool = False) -> Dict[str, Any]:
    parsed = parse_pubkey(pub_hex)
    comp = parsed["compressed_bytes"]
    uncomp = parsed["uncompressed_bytes"]
    hrp = "tb" if testnet else "bc"
    h160_comp = hash160(comp)
    h160_uncomp = hash160(uncomp)
    tweaked_x = taproot_tweak_pubkey(comp[1:])

    p2pk_comp_script = bytes([len(comp)]) + comp + b"\xac"
    p2pk_uncomp_script = bytes([len(uncomp)]) + uncomp + b"\xac"
    p2pkh_comp_script = b"\x76\xa9\x14" + h160_comp + b"\x88\xac"
    p2pkh_uncomp_script = b"\x76\xa9\x14" + h160_uncomp + b"\x88\xac"
    redeem = b"\x00\x14" + h160_comp
    p2sh_script = b"\xa9\x14" + hash160(redeem) + b"\x87"
    p2wpkh_script = b"\x00\x14" + h160_comp
    p2tr_script = b"\x51\x20" + tweaked_x

    formats = [
        {
            "format": "P2PK (Compressed)",
            "key_id": "p2pk_compressed",
            "address": f"P2PK:{scripthash_esplora(p2pk_comp_script)[:16]}...",
            "lookup_kind": "scripthash",
            "lookup_id": scripthash_esplora(p2pk_comp_script),
            "script_pubkey_hex": p2pk_comp_script.hex(),
            "hash_locked": False,
        },
        {
            "format": "P2PK (Uncompressed)",
            "key_id": "p2pk_uncompressed",
            "address": f"P2PK:{scripthash_esplora(p2pk_uncomp_script)[:16]}...",
            "lookup_kind": "scripthash",
            "lookup_id": scripthash_esplora(p2pk_uncomp_script),
            "script_pubkey_hex": p2pk_uncomp_script.hex(),
            "hash_locked": False,
        },
        {
            "format": "P2PKH (Compressed)",
            "key_id": "p2pkh_compressed",
            "address": pubkey_to_p2pkh(comp, testnet=testnet),
            "lookup_kind": "address",
            "lookup_id": pubkey_to_p2pkh(comp, testnet=testnet),
            "script_pubkey_hex": p2pkh_comp_script.hex(),
            "hash_locked": True,
        },
        {
            "format": "P2PKH (Uncompressed)",
            "key_id": "p2pkh_uncompressed",
            "address": pubkey_to_p2pkh(uncomp, testnet=testnet),
            "lookup_kind": "address",
            "lookup_id": pubkey_to_p2pkh(uncomp, testnet=testnet),
            "script_pubkey_hex": p2pkh_uncomp_script.hex(),
            "hash_locked": True,
        },
        {
            "format": "P2SH-P2WPKH (Nested SegWit)",
            "key_id": "p2sh_p2wpkh",
            "address": pubkey_to_p2sh_p2wpkh(comp, testnet=testnet),
            "lookup_kind": "address",
            "lookup_id": pubkey_to_p2sh_p2wpkh(comp, testnet=testnet),
            "script_pubkey_hex": p2sh_script.hex(),
            "hash_locked": True,
        },
        {
            "format": "P2WPKH (Native SegWit)",
            "key_id": "p2wpkh",
            "address": pubkey_to_p2wpkh(comp, testnet=testnet),
            "lookup_kind": "address",
            "lookup_id": pubkey_to_p2wpkh(comp, testnet=testnet),
            "script_pubkey_hex": p2wpkh_script.hex(),
            "hash_locked": True,
        },
        {
            "format": "P2TR (Taproot BIP-86)",
            "key_id": "p2tr",
            "address": segwit_encode(hrp, 1, tweaked_x),
            "lookup_kind": "address",
            "lookup_id": segwit_encode(hrp, 1, tweaked_x),
            "script_pubkey_hex": p2tr_script.hex(),
            "hash_locked": False,
        },
    ]
    return {
        "pubkey_compressed": parsed["compressed_hex"],
        "pubkey_uncompressed": parsed["uncompressed_hex"],
        "x_only": parsed["x_only_hex"],
        "network": "testnet" if testnet else "mainnet",
        "formats": formats,
    }


# ---------------------------------------------------------------------------
# BIP-32 Public Key Derivation
# ---------------------------------------------------------------------------

def parse_ext_pubkey(extkey: str) -> Dict[str, Any]:
    check_not_private_key(extkey)
    raw = b58check_decode(extkey.strip())
    if len(raw) != 78:
        raise AuditError(f"Extended public key must decode to 78 bytes (got {len(raw)})")
    version = raw[:4]
    if version in EXT_PRIV_VERSIONS:
        raise PrivateKeyRejectedError(
            f"Extended PRIVATE key ({EXT_PRIV_VERSIONS[version]}) rejected. Provide xpub/ypub/zpub/tpub/upub/vpub only."
        )
    if version not in EXT_PUB_VERSIONS:
        raise AuditError(f"Unsupported extended key version: {version.hex()}")
    meta = EXT_PUB_VERSIONS[version]
    depth = raw[4]
    parent_fp = raw[5:9]
    child_num = int.from_bytes(raw[9:13], "big")
    chain_code = raw[13:45]
    key_data = raw[45:78]
    decompress_pubkey(key_data)
    return {
        "prefix": meta["prefix"],
        "network": meta["network"],
        "default_script": meta["default_script"],
        "depth": depth,
        "parent_fingerprint": parent_fp.hex(),
        "child_number": child_num,
        "chain_code": chain_code,
        "pubkey": key_data,
    }


def ckd_pub(pub33: bytes, chain_code: bytes, index: int) -> Tuple[bytes, bytes]:
    if index < 0 or index >= 0x80000000:
        raise AuditError("Hardened derivation is impossible from an extended public key")
    parent_pt = decompress_pubkey(pub33)
    data = pub33 + index.to_bytes(4, "big")
    digest = hmac.new(chain_code, data, hashlib.sha512).digest()
    il = int.from_bytes(digest[:32], "big")
    ir = digest[32:]
    if il >= SECP256K1_N:
        raise AuditError("BIP-32 derived tweak >= secp256k1 curve order")
    child_pt = point_add(point_mul(il), parent_pt)
    if child_pt is None:
        raise AuditError("BIP-32 derived point at infinity")
    return compress_point(child_pt), ir


def derive_address_for_script(pub33: bytes, script_type: str, testnet: bool) -> str:
    if script_type == "p2pkh":
        return pubkey_to_p2pkh(pub33, testnet=testnet)
    if script_type == "p2sh-p2wpkh":
        return pubkey_to_p2sh_p2wpkh(pub33, testnet=testnet)
    if script_type == "p2wpkh":
        return pubkey_to_p2wpkh(pub33, testnet=testnet)
    if script_type == "p2tr":
        return pubkey_to_p2tr(pub33, testnet=testnet)
    raise AuditError(f"Unsupported script type: {script_type}")


def derive_hd_addresses(
    extkey: str,
    script_type: str = "auto",
    count: int = 20,
    chains: Sequence[int] = (0, 1),
) -> Dict[str, Any]:
    parsed = parse_ext_pubkey(extkey)
    resolved_script = parsed["default_script"] if script_type == "auto" else script_type
    if resolved_script not in ("p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"):
        raise AuditError(f"Invalid script_type: {resolved_script}")
    testnet = parsed["network"] == "testnet"

    derived: List[Dict[str, Any]] = []
    for chain in chains:
        if chain not in (0, 1):
            raise AuditError(f"Invalid BIP-32 chain index: {chain} (expected 0 or 1)")
        chain_pub, chain_cc = ckd_pub(parsed["pubkey"], parsed["chain_code"], chain)
        chain_label = "receive" if chain == 0 else "change"
        for idx in range(count):
            child_pub, _ = ckd_pub(chain_pub, chain_cc, idx)
            addr = derive_address_for_script(child_pub, resolved_script, testnet=testnet)
            derived.append(
                {
                    "chain": chain,
                    "chain_label": chain_label,
                    "index": idx,
                    "path": f"{chain}/{idx}",
                    "script_type": resolved_script.upper(),
                    "address": addr,
                    "pubkey_hex": child_pub.hex(),
                }
            )
    return {
        "extkey_prefix": parsed["prefix"],
        "network": parsed["network"],
        "script_type": resolved_script,
        "count_per_chain": count,
        "chains": list(chains),
        "addresses": derived,
    }


# ---------------------------------------------------------------------------
# Private Key Rejection
# ---------------------------------------------------------------------------

def check_not_private_key(value: str) -> None:
    """Reject extended private keys, WIFs, mnemonics, and 32-byte raw secrets."""
    s = value.strip()
    if not s:
        return

    # 1. Extended private key prefix check
    for prefix in EXT_PRIV_PREFIXES:
        if s.startswith(prefix) and len(s) >= 20:
            raise PrivateKeyRejectedError(
                f"Rejected private key material ({prefix}...). Never paste extended private keys; use xpub/ypub/zpub/tpub/upub/vpub."
            )

    # 2. Mnemonic / seed phrase check (12, 15, 18, 21, 24 lowercase words)
    words = s.split()
    if len(words) in (12, 15, 18, 21, 24) and all(re.fullmatch(r"[a-z]{2,12}", w) for w in words):
        raise PrivateKeyRejectedError(
            "Rejected mnemonic seed phrase. Never enter seed words into an exposure auditor."
        )

    # 3. Raw 32-byte (64-hex-char) secret check
    hex_candidate = s[2:] if s.lower().startswith("0x") else s
    if len(hex_candidate) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", hex_candidate):
        raise PrivateKeyRejectedError(
            "Rejected 64-hex-character (32-byte) input because it may be a raw private key. "
            "Provide a 33-byte compressed (02/03...), 65-byte uncompressed (04...) public key, or a bc1p... address."
        )

    # 4. Base58Check decode check for WIF or xprv/yprv/zprv headers
    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{30,120}", s):
        try:
            payload = b58check_decode(s)
            if len(payload) >= 4 and payload[:4] in EXT_PRIV_VERSIONS:
                raise PrivateKeyRejectedError(
                    f"Rejected extended private key ({EXT_PRIV_VERSIONS[payload[:4]]})."
                )
            if payload[0] in (0x80, 0xEF) and (
                len(payload) == 33 or (len(payload) == 34 and payload[-1] == 0x01)
            ):
                raise PrivateKeyRejectedError(
                    "Rejected WIF private key. Never input WIF secrets; derive and audit only public keys or addresses."
                )
        except PrivateKeyRejectedError:
            raise
        except AuditError:
            pass


# ---------------------------------------------------------------------------
# Address Classification
# ---------------------------------------------------------------------------

def classify_address(addr: str) -> Dict[str, Any]:
    s = addr.strip()
    check_not_private_key(s)
    lower = s.lower()
    if lower.startswith(("bc1", "tb1", "bcrt1")):
        hrp, witver, prog = segwit_decode(s)
        if hrp == "bc":
            network = "mainnet"
        elif hrp in ("tb", "bcrt"):
            network = "testnet"
        else:
            raise AuditError(f"Unsupported Bech32 HRP: {hrp}")

        if witver == 0 and len(prog) == 20:
            addr_type = "P2WPKH"
            hash_locked = True
            spk = b"\x00\x14" + prog
        elif witver == 0 and len(prog) == 32:
            addr_type = "P2WSH"
            hash_locked = True
            spk = b"\x00\x20" + prog
        elif witver == 1 and len(prog) == 32:
            addr_type = "P2TR"
            hash_locked = False
            spk = b"\x51\x20" + prog
        else:
            addr_type = f"WITNESS_V{witver}"
            hash_locked = False
            op_ver = 0x00 if witver == 0 else (0x50 + witver)
            spk = bytes([op_ver, len(prog)]) + prog

        return {
            "address": s,
            "type": addr_type,
            "network": network,
            "hash_locked": hash_locked,
            "script_pubkey_hex": spk.hex(),
            "scripthash": scripthash_esplora(spk),
        }

    payload = b58check_decode(s)
    if len(payload) != 21:
        raise AuditError(f"Invalid legacy/P2SH address payload length: {len(payload)}")
    ver = payload[0]
    h = payload[1:]
    if ver == 0x00:
        addr_type, network = "P2PKH", "mainnet"
        spk = b"\x76\xa9\x14" + h + b"\x88\xac"
    elif ver == 0x6F:
        addr_type, network = "P2PKH", "testnet"
        spk = b"\x76\xa9\x14" + h + b"\x88\xac"
    elif ver == 0x05:
        addr_type, network = "P2SH", "mainnet"
        spk = b"\xa9\x14" + h + b"\x87"
    elif ver == 0xC4:
        addr_type, network = "P2SH", "testnet"
        spk = b"\xa9\x14" + h + b"\x87"
    else:
        raise AuditError(f"Unsupported Base58Check address version byte: 0x{ver:02x}")

    return {
        "address": s,
        "type": addr_type,
        "network": network,
        "hash_locked": True,
        "script_pubkey_hex": spk.hex(),
        "scripthash": scripthash_esplora(spk),
    }


# ---------------------------------------------------------------------------
# Esplora HTTP Client
# ---------------------------------------------------------------------------

class EsploraClient:
    """Minimal stdlib HTTP client for Esplora-compatible APIs (Mempool / Blockstream)."""

    def __init__(self, api_url: str = DEFAULT_MAINNET_API, timeout: float = 15.0, delay: float = 0.15):
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self.delay = delay
        self._last_req = 0.0

    def _get_json(self, path: str) -> Any:
        elapsed = time.monotonic() - self._last_req
        if self.delay > 0 and elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        url = f"{self.api_url}{path}"
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "btc-pubkey-audit/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                self._last_req = time.monotonic()
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"HTTP {exc.code} fetching {url}") from exc
        except Exception as exc:
            raise RuntimeError(f"Network error fetching {url}: {exc}") from exc

    def get_address(self, addr: str) -> Dict[str, Any]:
        return self._get_json(f"/address/{addr}")

    def get_address_txs(self, addr: str) -> List[Dict[str, Any]]:
        return self._get_json(f"/address/{addr}/txs")

    def get_scripthash(self, scripthash: str) -> Dict[str, Any]:
        return self._get_json(f"/scripthash/{scripthash}")

    def get_scripthash_txs(self, scripthash: str) -> List[Dict[str, Any]]:
        return self._get_json(f"/scripthash/{scripthash}/txs")


# ---------------------------------------------------------------------------
# Raw Transaction Parser & ECDSA Forensics
# ---------------------------------------------------------------------------

def _read_varint(buf: bytes, offset: int) -> Tuple[int, int]:
    if offset >= len(buf):
        raise AuditError("Unexpected end of buffer reading varint")
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        if offset + 2 > len(buf):
            raise AuditError("Truncated uint16 varint")
        return int.from_bytes(buf[offset : offset + 2], "little"), offset + 2
    if first == 0xFE:
        if offset + 4 > len(buf):
            raise AuditError("Truncated uint32 varint")
        return int.from_bytes(buf[offset : offset + 4], "little"), offset + 4
    if offset + 8 > len(buf):
        raise AuditError("Truncated uint64 varint")
    return int.from_bytes(buf[offset : offset + 8], "little"), offset + 8


def parse_raw_tx(tx_hex: str) -> Dict[str, Any]:
    cleaned = re.sub(r"\s+", "", tx_hex.strip())
    if not cleaned or not re.fullmatch(r"[0-9a-fA-F]+", cleaned) or len(cleaned) % 2 != 0:
        raise AuditError("Raw transaction must be valid even-length hexadecimal")
    raw = bytes.fromhex(cleaned)
    if len(raw) < 10:
        raise AuditError("Raw transaction too short")

    offset = 0
    version = int.from_bytes(raw[offset : offset + 4], "little")
    offset += 4

    segwit = False
    if offset + 2 <= len(raw) and raw[offset] == 0x00 and raw[offset + 1] != 0x00:
        segwit = True
        offset += 2

    vin_count, offset = _read_varint(raw, offset)
    vin_start = offset
    vins: List[Dict[str, Any]] = []
    for _ in range(vin_count):
        if offset + 36 > len(raw):
            raise AuditError("Truncated tx input")
        prev_txid = raw[offset : offset + 32][::-1].hex()
        offset += 32
        vout_idx = int.from_bytes(raw[offset : offset + 4], "little")
        offset += 4
        script_len, offset = _read_varint(raw, offset)
        if offset + script_len + 4 > len(raw):
            raise AuditError("Truncated input scriptSig")
        scriptsig = raw[offset : offset + script_len]
        offset += script_len
        sequence = int.from_bytes(raw[offset : offset + 4], "little")
        offset += 4
        vins.append(
            {
                "txid": prev_txid,
                "vout": vout_idx,
                "scriptsig": scriptsig.hex(),
                "sequence": sequence,
                "witness": [],
            }
        )

    vout_count, offset = _read_varint(raw, offset)
    vouts: List[Dict[str, Any]] = []
    for _ in range(vout_count):
        if offset + 8 > len(raw):
            raise AuditError("Truncated tx output")
        value = int.from_bytes(raw[offset : offset + 8], "little")
        offset += 8
        spk_len, offset = _read_varint(raw, offset)
        if offset + spk_len > len(raw):
            raise AuditError("Truncated scriptPubKey")
        spk = raw[offset : offset + spk_len]
        offset += spk_len
        vouts.append({"value": value, "scriptpubkey": spk.hex()})

    vout_end = offset
    if segwit:
        for i in range(vin_count):
            wit_items_count, offset = _read_varint(raw, offset)
            items: List[str] = []
            for _ in range(wit_items_count):
                item_len, offset = _read_varint(raw, offset)
                if offset + item_len > len(raw):
                    raise AuditError("Truncated witness item")
                items.append(raw[offset : offset + item_len].hex())
                offset += item_len
            vins[i]["witness"] = items

    if offset + 4 != len(raw):
        raise AuditError(f"Trailing or missing bytes at locktime (offset={offset}, len={len(raw)})")
    locktime = int.from_bytes(raw[offset : offset + 4], "little")

    if segwit:
        # Legacy serialization without marker/flag and witness for txid
        legacy_bytes = raw[:4] + raw[6:vout_end] + raw[offset : offset + 4]
        txid = hash256(legacy_bytes)[::-1].hex()
        wtxid = hash256(raw)[::-1].hex()
    else:
        txid = hash256(raw)[::-1].hex()
        wtxid = txid

    return {
        "txid": txid,
        "wtxid": wtxid,
        "version": version,
        "segwit": segwit,
        "vin": vins,
        "vout": vouts,
        "locktime": locktime,
    }


def parse_script_pushes(script_bytes: bytes) -> List[bytes]:
    """Extract pushed byte arrays from a Bitcoin script (best-effort)."""
    pushes: List[bytes] = []
    i = 0
    n = len(script_bytes)
    while i < n:
        op = script_bytes[i]
        i += 1
        if 1 <= op <= 75:
            if i + op > n:
                break
            pushes.append(script_bytes[i : i + op])
            i += op
        elif op == 0x4C:  # OP_PUSHDATA1
            if i >= n:
                break
            length = script_bytes[i]
            i += 1
            if i + length > n:
                break
            pushes.append(script_bytes[i : i + length])
            i += length
        elif op == 0x4D:  # OP_PUSHDATA2
            if i + 2 > n:
                break
            length = int.from_bytes(script_bytes[i : i + 2], "little")
            i += 2
            if i + length > n:
                break
            pushes.append(script_bytes[i : i + length])
            i += length
        elif op == 0x4E:  # OP_PUSHDATA4
            if i + 4 > n:
                break
            length = int.from_bytes(script_bytes[i : i + 4], "little")
            i += 4
            if i + length > n:
                break
            pushes.append(script_bytes[i : i + length])
            i += length
    return pushes


def _is_valid_secp256k1_pubkey_bytes(data: bytes) -> bool:
    if len(data) == 33 and data[0] in (2, 3):
        try:
            decompress_pubkey(data)
            return True
        except AuditError:
            return False
    if len(data) == 65 and data[0] == 4:
        x = int.from_bytes(data[1:33], "big")
        y = int.from_bytes(data[33:65], "big")
        return is_on_curve(x, y)
    return False


def parse_der_ecdsa_sig(sig_bytes: bytes) -> Optional[Dict[str, Any]]:
    """Parse a Bitcoin DER-encoded ECDSA signature (+ 1-byte sighash flag)."""
    if len(sig_bytes) < 9 or len(sig_bytes) > 73:
        return None
    sighash = sig_bytes[-1]
    der = sig_bytes[:-1]
    if der[0] != 0x30 or der[1] + 2 != len(der):
        return None
    idx = 2
    if idx + 2 > len(der) or der[idx] != 0x02:
        return None
    r_len = der[idx + 1]
    idx += 2
    if r_len == 0 or idx + r_len + 2 > len(der):
        return None
    r_bytes = der[idx : idx + r_len]
    idx += r_len
    if der[idx] != 0x02:
        return None
    s_len = der[idx + 1]
    idx += 2
    if s_len == 0 or idx + s_len != len(der):
        return None
    s_bytes = der[idx : idx + s_len]
    r_int = int.from_bytes(r_bytes, "big")
    s_int = int.from_bytes(s_bytes, "big")
    if not (1 <= r_int < SECP256K1_N and 1 <= s_int < SECP256K1_N):
        return None
    return {
        "r": r_int.to_bytes(32, "big").hex(),
        "s": s_int.to_bytes(32, "big").hex(),
        "sighash": sighash,
    }


def analyze_transactions(tx_list: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Extract exposed pubkeys and detect ECDSA r-value nonce reuse across transactions."""
    exposed_pubkeys: List[Dict[str, Any]] = []
    seen_pubkey_records = set()
    signatures: List[Dict[str, Any]] = []

    def add_pubkey(pk_hex: str, source: str, txid: str, index: int, key_kind: str = "secp256k1") -> None:
        key = (pk_hex, source, txid, index)
        if key in seen_pubkey_records:
            return
        seen_pubkey_records.add(key)
        exposed_pubkeys.append(
            {
                "pubkey": pk_hex,
                "key_kind": key_kind,
                "source": source,
                "txid": txid,
                "index": index,
            }
        )

    for tx in tx_list:
        txid = tx.get("txid", "unknown")
        for vin_idx, vin in enumerate(tx.get("vin", [])):
            if vin.get("is_coinbase"):
                continue
            scriptsig_hex = vin.get("scriptsig") or ""
            witness_items = vin.get("witness") or []

            vin_pubkeys: List[str] = []
            vin_sigs: List[Dict[str, Any]] = []

            if scriptsig_hex:
                try:
                    pushes = parse_script_pushes(bytes.fromhex(scriptsig_hex))
                    for p in pushes:
                        sig = parse_der_ecdsa_sig(p)
                        if sig is not None:
                            vin_sigs.append({**sig, "location": "scriptSig"})
                        elif _is_valid_secp256k1_pubkey_bytes(p):
                            pk_hex = p.hex()
                            vin_pubkeys.append(pk_hex)
                            add_pubkey(pk_hex, "scriptSig", txid, vin_idx)
                    # Check last push as potential P2SH redeemScript
                    if pushes and len(pushes[-1]) >= 34:
                        for sub in parse_script_pushes(pushes[-1]):
                            if _is_valid_secp256k1_pubkey_bytes(sub):
                                pk_hex = sub.hex()
                                vin_pubkeys.append(pk_hex)
                                add_pubkey(pk_hex, "P2SH redeemScript", txid, vin_idx)
                except ValueError:
                    pass

            if witness_items:
                for w_idx, item_hex in enumerate(witness_items):
                    if not item_hex:
                        continue
                    try:
                        item = bytes.fromhex(item_hex)
                    except ValueError:
                        continue
                    sig = parse_der_ecdsa_sig(item)
                    if sig is not None:
                        vin_sigs.append({**sig, "location": "witness"})
                    elif _is_valid_secp256k1_pubkey_bytes(item):
                        pk_hex = item.hex()
                        vin_pubkeys.append(pk_hex)
                        add_pubkey(pk_hex, "witness", txid, vin_idx)
                    elif w_idx == len(witness_items) - 1 and len(item) >= 34:
                        # Taproot control block check: (leaf_version & 0xfe) == 0xc0, len == 33 + 32*k
                        if (item[0] & 0xFE) in (0xC0, 0xC2, 0xC4) and (len(item) - 33) % 32 == 0:
                            internal_x = item[1:33]
                            try:
                                lift_x(int.from_bytes(internal_x, "big"))
                                add_pubkey(
                                    internal_x.hex(),
                                    "Taproot control block (internal x-only)",
                                    txid,
                                    vin_idx,
                                    key_kind="x-only",
                                )
                            except AuditError:
                                pass
                        # P2WSH witnessScript check
                        for sub in parse_script_pushes(item):
                            if _is_valid_secp256k1_pubkey_bytes(sub):
                                pk_hex = sub.hex()
                                vin_pubkeys.append(pk_hex)
                                add_pubkey(pk_hex, "P2WSH witnessScript", txid, vin_idx)

            associated_pk = vin_pubkeys[0] if len(vin_pubkeys) == 1 else (
                ", ".join(dict.fromkeys(vin_pubkeys)) if vin_pubkeys else None
            )
            for s in vin_sigs:
                signatures.append(
                    {
                        "txid": txid,
                        "vin": vin_idx,
                        "r": s["r"],
                        "s": s["s"],
                        "sighash": s["sighash"],
                        "location": s["location"],
                        "pubkey": associated_pk,
                    }
                )

        for vout_idx, vout in enumerate(tx.get("vout", [])):
            spk_hex = vout.get("scriptpubkey") or ""
            if not spk_hex:
                continue
            try:
                spk = bytes.fromhex(spk_hex)
            except ValueError:
                continue
            # P2PK: <33B pubkey> OP_CHECKSIG or <65B pubkey> OP_CHECKSIG
            if len(spk) in (35, 67) and spk[0] == len(spk) - 2 and spk[-1] == 0xAC:
                cand = spk[1:-1]
                if _is_valid_secp256k1_pubkey_bytes(cand):
                    add_pubkey(cand.hex(), "scriptPubKey (P2PK)", txid, vout_idx)
            # P2TR: OP_1 (0x51) PUSH32 (0x20) <32B x-only>
            elif len(spk) == 34 and spk[0] == 0x51 and spk[1] == 0x20:
                x_bytes = spk[2:]
                try:
                    lift_x(int.from_bytes(x_bytes, "big"))
                    add_pubkey(
                        x_bytes.hex(),
                        "scriptPubKey (P2TR tweaked x-only)",
                        txid,
                        vout_idx,
                        key_kind="x-only",
                    )
                except AuditError:
                    pass
            # Bare multisig: OP_M <pub1> ... <pubN> OP_N OP_CHECKMULTISIG (0xae)
            elif len(spk) >= 37 and spk[-1] == 0xAE:
                for sub in parse_script_pushes(spk[:-2]):
                    if _is_valid_secp256k1_pubkey_bytes(sub):
                        add_pubkey(sub.hex(), "scriptPubKey (Bare Multisig)", txid, vout_idx)

    # Group signatures by normalized r value
    by_r: Dict[str, List[Dict[str, Any]]] = {}
    for sig in signatures:
        by_r.setdefault(sig["r"], []).append(sig)

    r_reuse_alerts: List[Dict[str, Any]] = []
    for r_hex, entries in by_r.items():
        if len(entries) >= 2:
            distinct_s = {e["s"] for e in entries}
            r_reuse_alerts.append(
                {
                    "severity": "CRITICAL",
                    "code": "ECDSA_NONCE_REUSE_CRITICAL",
                    "r": r_hex,
                    "count": len(entries),
                    "distinct_s_count": len(distinct_s),
                    "entries": entries,
                    "detail": (
                        f"ECDSA nonce (r) reused across {len(entries)} signatures! "
                        "Private key recovery via classical algebra is trivial if signed by the same key."
                    ),
                }
            )

    return {
        "transactions_analyzed": len(tx_list),
        "exposed_pubkeys": exposed_pubkeys,
        "signatures": signatures,
        "r_reuse_alerts": r_reuse_alerts,
        "has_r_reuse": len(r_reuse_alerts) > 0,
    }


# ---------------------------------------------------------------------------
# Exposure Evaluation & Auditing
# ---------------------------------------------------------------------------

def _extract_stats(payload: Dict[str, Any]) -> Dict[str, int]:
    chain = payload.get("chain_stats") or {}
    mempool = payload.get("mempool_stats") or {}
    funded_txo_count = int(chain.get("funded_txo_count", 0)) + int(mempool.get("funded_txo_count", 0))
    spent_txo_count = int(chain.get("spent_txo_count", 0)) + int(mempool.get("spent_txo_count", 0))
    funded_sum = int(chain.get("funded_txo_sum", 0)) + int(mempool.get("funded_txo_sum", 0))
    spent_sum = int(chain.get("spent_txo_sum", 0)) + int(mempool.get("spent_txo_sum", 0))
    tx_count = int(chain.get("tx_count", 0)) + int(mempool.get("tx_count", 0))
    return {
        "funded_txo_count": funded_txo_count,
        "spent_txo_count": spent_txo_count,
        "funded_sum_sats": funded_sum,
        "spent_sum_sats": spent_sum,
        "balance_sats": funded_sum - spent_sum,
        "tx_count": tx_count,
    }


def evaluate_exposure(
    target_label: str,
    script_type: str,
    hash_locked: bool,
    stats: Optional[Dict[str, int]],
    offline_or_error: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Classify public key exposure strictly adhering to offline truthfulness."""
    record: Dict[str, Any] = {
        "target": target_label,
        "script_type": script_type,
        "hash_locked": hash_locked,
        "propagated_from": [],
    }
    if extra:
        record.update(extra)

    if offline_or_error is not None or stats is None:
        record.update(
            {
                "status": "UNVERIFIED_OFFLINE",
                "public_key_exposed": None,
                "at_risk": None,
                "exposure_label": OFFLINE_HASH_LOCKED_LABEL if hash_locked else OFFLINE_P2TR_LABEL,
                "funded_txo_count": None,
                "spent_txo_count": None,
                "balance_sats": None,
                "error": offline_or_error,
            }
        )
        return record

    funded = stats["funded_txo_count"]
    spent = stats["spent_txo_count"]
    bal = stats["balance_sats"]

    if not hash_locked:
        # P2PK or P2TR: pubkey is in scriptPubKey once funded
        if funded > 0 and bal > 0:
            status = "EXPOSED_AT_RISK"
            exposed: Optional[bool] = True
            at_risk: Optional[bool] = True
            label = "Public Key Exposed: YES (visible in scriptPubKey & holds funds)"
        elif funded > 0:
            status = "EXPOSED_SPENT_EMPTY"
            exposed = True
            at_risk = False
            label = "Public Key Exposed: YES (visible in scriptPubKey, 0 balance)"
        else:
            status = "EXPOSED_BY_DESIGN_UNUSED"
            exposed = False
            at_risk = False
            label = "Public Key Exposed: NO ON-CHAIN TXS (by design exposed upon funding)"
    else:
        if spent > 0 and bal > 0:
            status = "EXPOSED_AT_RISK"
            exposed = True
            at_risk = True
            label = "Public Key Exposed: YES (spent previously & currently holds funds — address reuse)"
        elif spent > 0:
            status = "EXPOSED_SPENT_EMPTY"
            exposed = True
            at_risk = False
            label = "Public Key Exposed: YES (spent, 0 balance — do not reuse)"
        elif funded > 0:
            status = "HASH_LOCKED_UNSPENT"
            exposed = False
            at_risk = False
            label = "Public Key Exposed: NO (hash-locked & unspent)"
        else:
            status = "UNUSED"
            exposed = False
            at_risk = False
            label = "Public Key Exposed: NO (unused)"

    record.update(
        {
            "status": status,
            "public_key_exposed": exposed,
            "at_risk": at_risk,
            "exposure_label": label,
            "funded_txo_count": funded,
            "spent_txo_count": spent,
            "balance_sats": bal,
            "tx_count": stats["tx_count"],
            "error": None,
        }
    )
    return record


def audit_address(
    addr: str,
    client: Optional[EsploraClient],
    offline: bool = False,
    check_txs: bool = False,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    info = classify_address(addr)
    merged_extra = {
        "address": info["address"],
        "network": info["network"],
        "script_pubkey_hex": info["script_pubkey_hex"],
        "scripthash": info["scripthash"],
    }
    if extra:
        merged_extra.update(extra)

    if offline or client is None:
        return evaluate_exposure(
            info["address"],
            info["type"],
            info["hash_locked"],
            None,
            offline_or_error="offline mode",
            extra=merged_extra,
        )

    try:
        data = client.get_address(info["address"])
        stats = _extract_stats(data)
        res = evaluate_exposure(
            info["address"],
            info["type"],
            info["hash_locked"],
            stats,
            extra=merged_extra,
        )
        if check_txs and stats["tx_count"] > 0:
            txs = client.get_address_txs(info["address"])
            res["tx_forensics"] = analyze_transactions(txs)
        return res
    except Exception as exc:
        return evaluate_exposure(
            info["address"],
            info["type"],
            info["hash_locked"],
            None,
            offline_or_error=str(exc),
            extra=merged_extra,
        )


def audit_raw_pubkey(
    pub_hex: str,
    client: Optional[EsploraClient],
    testnet: bool = False,
    offline: bool = False,
    check_txs: bool = False,
) -> Dict[str, Any]:
    check_not_private_key(pub_hex)
    derived = derive_all_formats_from_pubkey(pub_hex, testnet=testnet)
    results: List[Dict[str, Any]] = []
    collected_txs: List[Dict[str, Any]] = []

    for fmt in derived["formats"]:
        extra = {
            "format": fmt["format"],
            "key_id": fmt["key_id"],
            "address": fmt["address"],
            "lookup_kind": fmt["lookup_kind"],
            "lookup_id": fmt["lookup_id"],
            "script_pubkey_hex": fmt["script_pubkey_hex"],
            "network": derived["network"],
        }
        if offline or client is None:
            results.append(
                evaluate_exposure(
                    fmt["address"],
                    fmt["format"],
                    fmt["hash_locked"],
                    None,
                    offline_or_error="offline mode",
                    extra=extra,
                )
            )
            continue

        try:
            if fmt["lookup_kind"] == "scripthash":
                payload = client.get_scripthash(fmt["lookup_id"])
            else:
                payload = client.get_address(fmt["lookup_id"])
            stats = _extract_stats(payload)
            rec = evaluate_exposure(
                fmt["address"],
                fmt["format"],
                fmt["hash_locked"],
                stats,
                extra=extra,
            )
            if check_txs and stats["tx_count"] > 0:
                txs = (
                    client.get_scripthash_txs(fmt["lookup_id"])
                    if fmt["lookup_kind"] == "scripthash"
                    else client.get_address_txs(fmt["lookup_id"])
                )
                collected_txs.extend(txs)
            results.append(rec)
        except Exception as exc:
            results.append(
                evaluate_exposure(
                    fmt["address"],
                    fmt["format"],
                    fmt["hash_locked"],
                    None,
                    offline_or_error=str(exc),
                    extra=extra,
                )
            )

    # Cross-format exposure propagation
    exposed_sources = [
        f"{r['format']} ({r['address']})"
        for r in results
        if r.get("public_key_exposed") is True
    ]
    if exposed_sources:
        for r in results:
            if r.get("public_key_exposed") is not True:
                r["propagated_from"] = list(exposed_sources)
                r["public_key_exposed"] = True
                r["status"] = "EXPOSED_CROSS_FORMAT"
                bal = r.get("balance_sats")
                r["at_risk"] = bool(bal and bal > 0)
                if r["at_risk"]:
                    r["exposure_label"] = (
                        "Public Key Exposed: YES (cross-format propagation — sibling format exposed & this address holds funds)"
                    )
                else:
                    r["exposure_label"] = (
                        "Public Key Exposed: YES (cross-format propagation from sibling format)"
                    )

    forensics = analyze_transactions(collected_txs) if collected_txs else None
    return {
        "mode": "raw_pubkey",
        "pubkey_compressed": derived["pubkey_compressed"],
        "pubkey_uncompressed": derived["pubkey_uncompressed"],
        "x_only": derived["x_only"],
        "network": derived["network"],
        "cross_format_exposed": len(exposed_sources) > 0,
        "exposed_sources": exposed_sources,
        "results": results,
        "tx_forensics": forensics,
    }


def audit_xpub(
    extkey: str,
    client: Optional[EsploraClient],
    script_type: str = "auto",
    count: int = 20,
    chains: Sequence[int] = (0, 1),
    offline: bool = False,
) -> Dict[str, Any]:
    derived = derive_hd_addresses(extkey, script_type=script_type, count=count, chains=chains)
    results: List[Dict[str, Any]] = []
    for item in derived["addresses"]:
        res = audit_address(
            item["address"],
            client=client,
            offline=offline,
            extra={
                "path": item["path"],
                "chain": item["chain"],
                "chain_label": item["chain_label"],
                "index": item["index"],
                "pubkey_hex": item["pubkey_hex"],
            },
        )
        results.append(res)

    return {
        "mode": "xpub",
        "extkey_prefix": derived["extkey_prefix"],
        "network": derived["network"],
        "script_type": derived["script_type"],
        "count_per_chain": derived["count_per_chain"],
        "chains": derived["chains"],
        "results": results,
    }


# ---------------------------------------------------------------------------
# Output Formatting (Human, JSON, CSV)
# ---------------------------------------------------------------------------

def _flatten_records(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    if "results" in report:
        return list(report["results"])
    if "items" in report:
        rows: List[Dict[str, Any]] = []
        for item in report["items"]:
            if "results" in item:
                rows.extend(item["results"])
            else:
                rows.append(item)
        return rows
    return [report]


def format_csv(report: Dict[str, Any]) -> str:
    rows = _flatten_records(report)
    fieldnames = [
        "target",
        "path",
        "script_type",
        "network",
        "status",
        "public_key_exposed",
        "at_risk",
        "balance_sats",
        "funded_txo_count",
        "spent_txo_count",
        "propagated_from",
        "exposure_label",
        "error",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        out = dict(row)
        if isinstance(out.get("propagated_from"), list):
            out["propagated_from"] = "; ".join(out["propagated_from"])
        writer.writerow(out)
    return buf.getvalue()


def format_human(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    mode = report.get("mode", "audit")
    if mode == "forensics":
        lines.append(f"Transactions analyzed: {report['transactions_analyzed']}")
        lines.append(f"Exposed public keys found: {len(report['exposed_pubkeys'])}")
        for pk in report["exposed_pubkeys"]:
            lines.append(
                f"  - [{pk['source']}] {pk['pubkey']} (tx={pk['txid'][:16]}... idx={pk['index']})"
            )
        lines.append(f"ECDSA signatures parsed: {len(report['signatures'])}")
        if report["has_r_reuse"]:
            lines.append("CRITICAL: ECDSA r-value nonce reuse detected!")
            for alert in report["r_reuse_alerts"]:
                lines.append(f"  r={alert['r']} ({alert['count']} signatures):")
                for entry in alert["entries"]:
                    lines.append(
                        f"    tx={entry['txid']} vin={entry['vin']} s={entry['s']} pubkey={entry['pubkey']}"
                    )
        else:
            lines.append("ECDSA r-value reuse: None detected among analyzed signatures.")
        return "\n".join(lines)

    if mode == "raw_pubkey":
        lines.append(f"Raw Public Key Audit ({report['network']})")
        lines.append(f"  Compressed (33B):   {report['pubkey_compressed']}")
        lines.append(f"  Uncompressed (65B): {report['pubkey_uncompressed']}")
        lines.append(f"  Taproot x-only:     {report['x_only']}")
        if report.get("cross_format_exposed"):
            lines.append(
                f"  WARNING: Cross-format exposure active from: {', '.join(report['exposed_sources'])}"
            )
        lines.append("")
    elif mode == "xpub":
        lines.append(
            f"HD Wallet Audit ({report['extkey_prefix']}, {report['network']}, script={report['script_type']}, "
            f"chains={report['chains']}, count={report['count_per_chain']}/chain)"
        )
        lines.append("")

    for r in _flatten_records(report):
        path_prefix = f"[{r['path']}] " if r.get("path") else ""
        bal = f"{r['balance_sats']} sats" if r.get("balance_sats") is not None else "n/a"
        lines.append(
            f"{path_prefix}{r.get('target')} | {r.get('script_type')} | {r.get('status')} | bal={bal}"
        )
        lines.append(f"  {r.get('exposure_label')}")
        if r.get("propagated_from"):
            lines.append(f"  Propagated from: {', '.join(r['propagated_from'])}")
        if r.get("error") and r.get("error") != "offline mode":
            lines.append(f"  Lookup note: {r['error']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Bitcoin Public Key Exposure Auditor (stdlib only)."
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="Bitcoin addresses (1..., 3..., bc1q..., bc1p..., tb1...) to audit.",
    )
    parser.add_argument("--pubkey", help="Raw 33-byte (02/03) or 65-byte (04) hex public key.")
    parser.add_argument("--xpub", help="Extended public key (xpub/ypub/zpub/tpub/upub/vpub).")
    parser.add_argument(
        "--script-type",
        default="auto",
        choices=["auto", "p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"],
        help="Override HD script derivation (useful for Ledger/Sparrow xpub Native SegWit bc1q).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=20,
        help="Number of addresses per chain to derive for --xpub (default: 20).",
    )
    parser.add_argument(
        "--chain",
        default="both",
        choices=["both", "receive", "change"],
        help="Chains to derive for --xpub (default: both 0/i and 1/i).",
    )
    parser.add_argument(
        "--raw-tx",
        action="append",
        default=[],
        help="Raw transaction hex (or path to file containing hex lines) for offline forensics.",
    )
    parser.add_argument(
        "--esplora-json",
        help="Path to Esplora transaction JSON file (object or array) for offline forensics.",
    )
    parser.add_argument(
        "--api-url",
        help=f"Esplora API base URL (default: {DEFAULT_MAINNET_API} or testnet equivalent).",
    )
    parser.add_argument(
        "--testnet",
        action="store_true",
        help="Use testnet derivation/API defaults (for --pubkey or default --api-url).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Disable all network requests (hash-locked addresses report UNVERIFIED_OFFLINE).",
    )
    parser.add_argument(
        "--check-txs",
        action="store_true",
        help="Fetch transactions for funded/spent addresses/pubkeys to check ECDSA r-reuse.",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.15,
        help="Delay in seconds between Esplora API calls (default: 0.15).",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON report.")
    parser.add_argument("--csv", action="store_true", help="Output CSV report.")
    return parser


def _load_raw_tx_inputs(items: Sequence[str]) -> List[Dict[str, Any]]:
    txs: List[Dict[str, Any]] = []
    for item in items:
        s = item.strip()
        if not s:
            continue
        # Treat as file path if it does not look like raw hex and exists
        if not re.fullmatch(r"[0-9a-fA-F\s]+", s):
            with open(s, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        txs.append(parse_raw_tx(line))
        else:
            txs.append(parse_raw_tx(s))
    return txs


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not (args.targets or args.pubkey or args.xpub or args.raw_tx or args.esplora_json):
        parser.print_help(sys.stderr)
        return 1

    try:
        # Reject private keys before anything else
        for t in args.targets:
            check_not_private_key(t)
        if args.pubkey:
            check_not_private_key(args.pubkey)
        if args.xpub:
            check_not_private_key(args.xpub)

        api_url = args.api_url or (DEFAULT_TESTNET_API if args.testnet else DEFAULT_MAINNET_API)
        client = None if args.offline else EsploraClient(api_url=api_url, delay=args.delay)

        if args.raw_tx or args.esplora_json:
            tx_list: List[Dict[str, Any]] = []
            if args.raw_tx:
                tx_list.extend(_load_raw_tx_inputs(args.raw_tx))
            if args.esplora_json:
                with open(args.esplora_json, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, list):
                    tx_list.extend(loaded)
                elif isinstance(loaded, dict):
                    tx_list.append(loaded)
                else:
                    raise AuditError("Esplora JSON must be a transaction object or list of transactions")
            report: Dict[str, Any] = {"mode": "forensics", **analyze_transactions(tx_list)}
        elif args.pubkey:
            report = audit_raw_pubkey(
                args.pubkey,
                client=client,
                testnet=args.testnet,
                offline=args.offline,
                check_txs=args.check_txs,
            )
        elif args.xpub:
            chains = (0, 1) if args.chain == "both" else ((0,) if args.chain == "receive" else (1,))
            report = audit_xpub(
                args.xpub,
                client=client,
                script_type=args.script_type,
                count=args.count,
                chains=chains,
                offline=args.offline,
            )
        else:
            items: List[Dict[str, Any]] = []
            for t in args.targets:
                info = classify_address(t)
                addr_client = client
                if not args.offline and not args.api_url and info["network"] == "testnet":
                    addr_client = EsploraClient(api_url=DEFAULT_TESTNET_API, delay=args.delay)
                items.append(
                    audit_address(
                        t,
                        client=addr_client,
                        offline=args.offline,
                        check_txs=args.check_txs,
                    )
                )
            report = {"mode": "addresses", "results": items}

        if args.json:
            print(json.dumps(report, indent=2))
        elif args.csv:
            if report.get("mode") == "forensics":
                print(json.dumps(report, indent=2))
            else:
                print(format_csv(report), end="")
        else:
            print(format_human(report))
        return 0
    except PrivateKeyRejectedError as exc:
        print(f"SECURITY ERROR: {exc}", file=sys.stderr)
        return 2
    except (AuditError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
