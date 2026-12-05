# Bitcoin Public Key Exposure Auditor

A **zero-dependency** Bitcoin public key exposure auditor available as both a 100% self-contained static web application (`index.html`) and a Python 3 stdlib-only CLI (`btc_pubkey_audit.py`).

**Live Web App:** [https://baref00t-au.github.io/btc-pubkey-audit/](https://baref00t-au.github.io/btc-pubkey-audit/)

## Features

1. **Self-Contained Web App (`index.html`)**
   - Zero external CDNs, fonts, or third-party scripts; embedded CSS with Light/Dark theme toggle.
   - Pure-JS SHA-256, SHA-512, HMAC-SHA512, RIPEMD-160, Base58Check, Bech32/Bech32m, `BigInt` secp256k1, and BIP-32/BIP-84/BIP-86 local derivation.
   - **Address & Raw PubKey Audit**: Supports `1...`, `3...`, `bc1q...`, `bc1p...`, `tb1...`, and raw 33-byte (`02`/`03`) / 65-byte (`04`) hex public keys via Esplora `/address/` + `/scripthash/` (for legacy P2PK) with automatic cross-format exposure propagation.
   - **HD Wallet Audit**: Strictly local derivation from `xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub` (defaulting to both Receive `0/i` and Change `1/i`, 20 addresses per chain) with a **Script Type** selector supporting Ledger/Sparrow `xpub` Native SegWit (`bc1q`) and Taproot (`bc1p`) accounts.
   - **Offline Raw Tx Hex & Esplora JSON Forensics**: Extracts exposed pubkeys from `scriptSig`, P2SH `redeemScript`, `witness`, P2WSH `witnessScript`, Taproot control blocks, and `scriptPubKey` (P2PK / Bare Multisig / P2TR), and detects classical ECDSA `r`-value nonce reuse.
   - **Exposure Threat Matrix & Hardening Guide**.

2. **Zero-Dependency Python 3 CLI (`btc_pubkey_audit.py`)**
   - Standard library only, including a pure-Python RIPEMD-160 fallback (works cleanly on Python 3.13 / OpenSSL 3.x).
   - Supports `--pubkey`, `--xpub`, `--script-type`, `--count`, `--chain`, `--raw-tx`, `--esplora-json`, `--api-url` (for self-hosted Mempool/Electrs), `--testnet`, `--offline`, `--check-txs`, `--json`, and `--csv`.

## Security & Privacy Guarantees

- **Private Keys Strictly Rejected**: `xprv`/`yprv`/`zprv`/`tprv`/`uprv`/`vprv`, WIF private keys, mnemonic seed phrases, and raw 32-byte (64-hex-character) values are rejected before any derivation or network request (CLI exits with code `2`).
- **Truthful Offline Reporting**: When offline or if an API request fails, hash-locked addresses (`1...`, `3...`, `bc1q...`) are **never** marked safe or unexposed—they always report `UNVERIFIED_OFFLINE` and `Public Key Exposed: UNKNOWN (offline — spend history not checked)`.

## CLI Usage

```bash
# Audit one or more addresses (live via mempool.space/api)
python btc_pubkey_audit.py 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4

# Audit a raw 33-byte or 65-byte hex public key across all 7 formats (including P2PK scripthash)
python btc_pubkey_audit.py --pubkey 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798 --check-txs

# Audit an HD wallet (defaults to both 0/i and 1/i, 20 addresses per chain)
python btc_pubkey_audit.py --xpub zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs --offline --csv

# Audit a Ledger/Sparrow xpub exported for Native SegWit (bc1q) against a self-hosted Mempool instance
python btc_pubkey_audit.py --xpub xpub6... --script-type p2wpkh --api-url http://localhost:3006/api

# Offline raw transaction hex or Esplora JSON forensics (ECDSA r-reuse detection)
python btc_pubkey_audit.py --esplora-json txs.json --json
```

## Running Tests

```bash
python -m unittest test_btc_pubkey_audit.py -v
```
