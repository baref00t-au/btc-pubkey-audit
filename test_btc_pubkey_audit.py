#!/usr/bin/env python3
"""Unit tests for btc_pubkey_audit.py."""

import contextlib
import io
import json
import unittest

import btc_pubkey_audit as audit

G_COMPRESSED = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
G_UNCOMPRESSED = (
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
)


class MockEsploraClient:
    """In-memory Esplora API double for deterministic offline testing."""

    def __init__(self, addresses=None, scripthashes=None, txs=None, fail_on=None):
        self.addresses = addresses or {}
        self.scripthashes = scripthashes or {}
        self.txs = txs or {}
        self.fail_on = set(fail_on or [])

    def get_address(self, addr):
        if addr in self.fail_on:
            raise RuntimeError("Simulated API failure")
        return self.addresses.get(addr, {"chain_stats": {}, "mempool_stats": {}})

    def get_address_txs(self, addr):
        return self.txs.get(addr, [])

    def get_scripthash(self, sh):
        if sh in self.fail_on:
            raise RuntimeError("Simulated scripthash failure")
        return self.scripthashes.get(sh, {"chain_stats": {}, "mempool_stats": {}})

    def get_scripthash_txs(self, sh):
        return self.txs.get(sh, [])


def make_stats(funded_count=0, spent_count=0, funded_sum=0, spent_sum=0, tx_count=0):
    return {
        "chain_stats": {
            "funded_txo_count": funded_count,
            "spent_txo_count": spent_count,
            "funded_txo_sum": funded_sum,
            "spent_txo_sum": spent_sum,
            "tx_count": tx_count,
        },
        "mempool_stats": {},
    }


def make_legacy_tx_hex(prev_txid_hex, vout_idx, scriptsig_hex, value_sats, spk_hex):
    prev_txid_le = bytes.fromhex(prev_txid_hex)[::-1]
    ss = bytes.fromhex(scriptsig_hex)
    spk = bytes.fromhex(spk_hex)
    return (
        (1).to_bytes(4, "little")
        + b"\x01"
        + prev_txid_le
        + vout_idx.to_bytes(4, "little")
        + bytes([len(ss)])
        + ss
        + b"\xff\xff\xff\xff"
        + b"\x01"
        + value_sats.to_bytes(8, "little")
        + bytes([len(spk)])
        + spk
        + (0).to_bytes(4, "little")
    ).hex()


def make_segwit_tx_hex(prev_txid_hex, vout_idx, witness_hex_items, value_sats, spk_hex):
    prev_txid_le = bytes.fromhex(prev_txid_hex)[::-1]
    spk = bytes.fromhex(spk_hex)
    wit_bytes = bytes([len(witness_hex_items)])
    for item_hex in witness_hex_items:
        item = bytes.fromhex(item_hex)
        wit_bytes += bytes([len(item)]) + item
    return (
        (2).to_bytes(4, "little")
        + b"\x00\x01"
        + b"\x01"
        + prev_txid_le
        + vout_idx.to_bytes(4, "little")
        + b"\x00"
        + b"\xff\xff\xff\xff"
        + b"\x01"
        + value_sats.to_bytes(8, "little")
        + bytes([len(spk)])
        + spk
        + wit_bytes
        + (0).to_bytes(4, "little")
    ).hex()


class TestCryptoPrimitives(unittest.TestCase):
    def test_ripemd160_official_vectors(self):
        vectors = {
            b"": "9c1185a5c5e9fc54612808977ee8f548b2258d31",
            b"abc": "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
            b"message digest": "5d0689ef49d2fae572b881b123a85ffa21595f36",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq": "12a053384a9c0c88e405a06c27dcf49ada62eb2b",
        }
        for msg, expected in vectors.items():
            self.assertEqual(audit.ripemd160_pure(msg).hex(), expected)
            self.assertEqual(audit.ripemd160(msg).hex(), expected)

    def test_generator_g_hash160_and_all_formats(self):
        comp_bytes = bytes.fromhex(G_COMPRESSED)
        self.assertEqual(audit.hash160(comp_bytes).hex(), "751e76e8199196d454941c45d1b3a323f1433bd6")

        derived = audit.derive_all_formats_from_pubkey(G_UNCOMPRESSED)
        by_id = {f["key_id"]: f for f in derived["formats"]}
        self.assertEqual(by_id["p2pkh_compressed"]["address"], "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")
        self.assertEqual(by_id["p2pkh_uncompressed"]["address"], "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm")
        self.assertEqual(by_id["p2sh_p2wpkh"]["address"], "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN")
        self.assertEqual(by_id["p2wpkh"]["address"], "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        self.assertTrue(by_id["p2tr"]["address"].startswith("bc1p"))

    def test_bech32_and_bech32m_strict_validation(self):
        # Witness v0 must use Bech32; v1 must use Bech32m
        hrp, ver, prog = audit.segwit_decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        self.assertEqual((hrp, ver, len(prog)), ("bc", 0, 20))

        # Re-encoding v0 with Bech32m must fail decode
        bad_v0 = audit.bech32_encode("bc", [0] + audit._convertbits(prog, 8, 5, True), audit.BECH32M_CONST)
        with self.assertRaises(audit.AuditError):
            audit.segwit_decode(bad_v0)

        # Taproot v1 with Bech32 must fail decode
        hrp1, ver1, prog1 = audit.segwit_decode("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
        self.assertEqual((hrp1, ver1, len(prog1)), ("bc", 1, 32))
        bad_v1 = audit.bech32_encode("bc", [1] + audit._convertbits(prog1, 8, 5, True), audit.BECH32_CONST)
        with self.assertRaises(audit.AuditError):
            audit.segwit_decode(bad_v1)


class TestBipVectors(unittest.TestCase):
    def test_bip84_zpub_official_vectors(self):
        zpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
        res = audit.derive_hd_addresses(zpub, script_type="auto", count=2, chains=(0, 1))
        by_path = {a["path"]: a["address"] for a in res["addresses"]}
        self.assertEqual(by_path["0/0"], "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")
        self.assertEqual(by_path["0/1"], "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g")
        self.assertEqual(by_path["1/0"], "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el")

    def test_bip86_taproot_official_vectors(self):
        xpub = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"
        res = audit.derive_hd_addresses(xpub, script_type="p2tr", count=2, chains=(0, 1))
        by_path = {a["path"]: a["address"] for a in res["addresses"]}
        self.assertEqual(by_path["0/0"], "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
        self.assertEqual(by_path["0/1"], "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh")
        self.assertEqual(by_path["1/0"], "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7")

    def test_bip44_bip49_and_ledger_xpub_override(self):
        xpub44 = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj"
        res44 = audit.derive_hd_addresses(xpub44, script_type="auto", count=1, chains=(0,))
        self.assertEqual(res44["addresses"][0]["address"], "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA")

        # Override xpub to Native SegWit bc1q (Ledger/Sparrow behavior)
        res_override = audit.derive_hd_addresses(xpub44, script_type="p2wpkh", count=1, chains=(0,))
        self.assertTrue(res_override["addresses"][0]["address"].startswith("bc1q"))

    def test_bip49_real_vector(self):
        # Re-encode the official BIP-84 zpub's pubkey as ypub (049d7cb2) to verify P2SH-P2WPKH derivation
        parsed = audit.parse_ext_pubkey(
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
        )
        raw_ypub = (
            bytes.fromhex("049d7cb2")
            + bytes([parsed["depth"]])
            + bytes.fromhex(parsed["parent_fingerprint"])
            + parsed["child_number"].to_bytes(4, "big")
            + parsed["chain_code"]
            + parsed["pubkey"]
        )
        ypub_str = audit.b58check_encode(raw_ypub)
        res = audit.derive_hd_addresses(ypub_str, script_type="auto", count=1, chains=(0, 1))
        self.assertTrue(res["addresses"][0]["address"].startswith("3"))
        self.assertEqual(res["script_type"], "p2sh-p2wpkh")
        self.assertEqual(len(res["addresses"]), 2)


class TestPropagationAndOfflineTruthfulness(unittest.TestCase):
    def test_p2pk_cross_format_propagation(self):
        derived = audit.derive_all_formats_from_pubkey(G_COMPRESSED)
        by_id = {f["key_id"]: f for f in derived["formats"]}
        p2pk_sh = by_id["p2pk_compressed"]["lookup_id"]
        bc1q_addr = by_id["p2wpkh"]["address"]

        # P2PK has 1 funded UTXO (0 spends!), while bc1q holds unspent funds (0 spends)
        client = MockEsploraClient(
            addresses={bc1q_addr: make_stats(funded_count=1, spent_count=0, funded_sum=500000, spent_sum=0, tx_count=1)},
            scripthashes={p2pk_sh: make_stats(funded_count=1, spent_count=0, funded_sum=100000, spent_sum=0, tx_count=1)},
        )
        report = audit.audit_raw_pubkey(G_COMPRESSED, client=client)
        self.assertTrue(report["cross_format_exposed"])
        rows = {r["key_id"]: r for r in report["results"]}
        self.assertEqual(rows["p2pk_compressed"]["status"], "EXPOSED_AT_RISK")
        self.assertTrue(rows["p2pk_compressed"]["public_key_exposed"])

        # Unspent bc1q MUST be elevated to EXPOSED_CROSS_FORMAT with at_risk=True
        self.assertEqual(rows["p2wpkh"]["status"], "EXPOSED_CROSS_FORMAT")
        self.assertTrue(rows["p2wpkh"]["public_key_exposed"])
        self.assertTrue(rows["p2wpkh"]["at_risk"])
        self.assertTrue(any("P2PK (Compressed)" in s for s in rows["p2wpkh"]["propagated_from"]))

    def test_offline_and_api_failure_never_claim_safe(self):
        addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        res_off = audit.audit_address(addr, client=None, offline=True)
        self.assertEqual(res_off["status"], "UNVERIFIED_OFFLINE")
        self.assertIsNone(res_off["public_key_exposed"])
        self.assertEqual(res_off["exposure_label"], audit.OFFLINE_HASH_LOCKED_LABEL)

        failing_client = MockEsploraClient(fail_on={addr})
        res_err = audit.audit_address(addr, client=failing_client, offline=False)
        self.assertEqual(res_err["status"], "UNVERIFIED_OFFLINE")
        self.assertIsNone(res_err["public_key_exposed"])
        self.assertEqual(res_err["exposure_label"], audit.OFFLINE_HASH_LOCKED_LABEL)


class TestTxForensicsAndECDSAReuse(unittest.TestCase):
    def test_raw_tx_parsing_and_ecdsa_r_reuse(self):
        r_val = "11" * 32
        s1_val = "22" * 32
        s2_val = "33" * 32
        sig1 = "30440220" + r_val + "0220" + s1_val + "01"
        sig2 = "30440220" + r_val + "0220" + s2_val + "01"

        # Legacy P2PKH input in tx1
        scriptsig1 = (
            bytes([len(bytes.fromhex(sig1))]).hex()
            + sig1
            + bytes([33]).hex()
            + G_COMPRESSED
        )
        tx1_hex = make_legacy_tx_hex("aa" * 32, 0, scriptsig1, 10000, "0014" + "00" * 20)
        # SegWit P2WPKH input in tx2 reusing same r_val
        tx2_hex = make_segwit_tx_hex("bb" * 32, 1, [sig2, G_COMPRESSED], 9000, "5120" + G_COMPRESSED[2:])

        parsed1 = audit.parse_raw_tx(tx1_hex)
        parsed2 = audit.parse_raw_tx(tx2_hex)
        self.assertFalse(parsed1["segwit"])
        self.assertTrue(parsed2["segwit"])

        forensics = audit.analyze_transactions([parsed1, parsed2])
        self.assertTrue(forensics["has_r_reuse"])
        self.assertEqual(len(forensics["r_reuse_alerts"]), 1)
        self.assertEqual(forensics["r_reuse_alerts"][0]["code"], "ECDSA_NONCE_REUSE_CRITICAL")
        self.assertEqual(forensics["r_reuse_alerts"][0]["r"], r_val)
        self.assertGreaterEqual(len(forensics["exposed_pubkeys"]), 3)

    def test_distinct_r_values_no_reuse_alert(self):
        sig1 = "30440220" + ("12" * 32) + "0220" + ("22" * 32) + "01"
        sig2 = "30440220" + ("34" * 32) + "0220" + ("33" * 32) + "01"
        tx2_hex = make_segwit_tx_hex("bb" * 32, 0, [sig1, G_COMPRESSED], 9000, "0014" + "11" * 20)
        tx3_hex = make_segwit_tx_hex("cc" * 32, 0, [sig2, G_COMPRESSED], 9000, "0014" + "11" * 20)
        forensics = audit.analyze_transactions([audit.parse_raw_tx(tx2_hex), audit.parse_raw_tx(tx3_hex)])
        self.assertFalse(forensics["has_r_reuse"])


class TestPrivateKeyRejectionAndCLI(unittest.TestCase):
    def test_private_keys_rejected(self):
        wif_compressed = audit.b58check_encode(b"\x80" + (b"\x01" * 32) + b"\x01")
        wif_uncompressed = audit.b58check_encode(b"\x80" + (b"\x01" * 32))
        xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        zprv = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE"
        mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        raw_priv_hex = "0000000000000000000000000000000000000000000000000000000000000001"

        for secret in (wif_compressed, wif_uncompressed, xprv, zprv, mnemonic, raw_priv_hex):
            with self.assertRaises(audit.PrivateKeyRejectedError):
                audit.check_not_private_key(secret)

    def test_cli_rejects_private_key_with_exit_code_2(self):
        xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = audit.main(["--xpub", xprv, "--offline"])
        self.assertEqual(code, 2)
        self.assertIn("SECURITY ERROR", err.getvalue())

    def test_cli_offline_json_and_csv(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = audit.main(["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "--offline", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["results"][0]["status"], "UNVERIFIED_OFFLINE")
        self.assertIsNone(data["results"][0]["public_key_exposed"])

        out_csv = io.StringIO()
        with contextlib.redirect_stdout(out_csv):
            code_csv = audit.main([
                "--xpub",
                "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs",
                "--count",
                "2",
                "--offline",
                "--csv",
            ])
        self.assertEqual(code_csv, 0)
        lines = out_csv.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 5)  # header + 2 receive + 2 change
        self.assertIn("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", out_csv.getvalue())


if __name__ == "__main__":
    unittest.main()
