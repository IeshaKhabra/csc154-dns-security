"""
Iesha Khabra test_crypto.py 
offline tests of the crypto module (no network needed)

    python3 test_crypto.py

covers valid signature, modified record, modified IP, incorrect key,
corrupted signature, unsigned response, stale response, replay (txid/nonce
mismatch), wrong name, and that error responses are signed 
"""

import copy
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa

import dns_crypto as dc


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class DNSCryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = make_key()
        cls.pub = cls.key.public_key()
        cls.anchor = dc.fingerprint(cls.pub)
        cls.attacker = make_key()

    def setUp(self):
        self.query = {"type": "DNS_QUERY", "transaction_id": dc.new_transaction_id(),
                      "name": "www.example.com", "record_type": "A", "nonce": dc.new_nonce()}
        self.resp = dc.build_response(self.query, "192.168.1.10", "SUCCESS", 300,
                                      self.key, self.pub)

    def assertRejected(self, response, query=None, contains=""):
        with self.assertRaises(dc.ValidationError) as ctx:
            dc.validate_response(response, query or self.query, self.anchor)
        self.assertIn(contains.lower(), str(ctx.exception).lower())
        print(f"   rejected as expected: {ctx.exception}")

    def test_01_valid_signature(self):
        dc.validate_response(self.resp, self.query, self.anchor)

    def test_02_canonical_is_deterministic(self):
        self.assertEqual(dc.canonical(self.resp), dc.canonical(copy.deepcopy(self.resp)))
        self.assertTrue(dc.canonical(self.resp).startswith(b"www.example.com|A|192.168.1.10|300|"))

    def test_03_modified_ip(self):
        bad = dict(self.resp, address="6.6.6.6")
        self.assertRejected(bad, contains="signature invalid")

    def test_04_modified_record_name(self):
        bad = dict(self.resp, name="mail.example.com")
        self.assertRejected(bad, contains="signature invalid")

    def test_05_modified_ttl(self):
        bad = dict(self.resp, ttl=999999)
        self.assertRejected(bad, contains="signature invalid")

    def test_06_corrupted_signature(self):
        sig = bytearray(dc.b64d(self.resp["signature"]))
        sig[10] ^= 0x01
        bad = dict(self.resp, signature=dc.b64e(bytes(sig)))
        self.assertRejected(bad, contains="signature invalid")

    def test_07_incorrect_key(self):
        # attacker signs a record with their own key and ships their own public key
        bad = dc.build_response(self.query, "6.6.6.6", "SUCCESS", 300,
                                self.attacker, self.attacker.public_key())
        self.assertRejected(bad, contains="untrusted key")

    def test_08_incorrect_key_with_trusted_key_attached(self):
        # attacker signs with their key but attaches the real public key
        bad = dc.build_response(self.query, "6.6.6.6", "SUCCESS", 300, self.attacker, self.pub)
        self.assertRejected(bad, contains="signature invalid")

    def test_09_unsigned(self):
        bad = dict(self.resp)
        bad.pop("signature")
        self.assertRejected(bad, contains="unsigned")

    def test_10_stale(self):
        old = dc.build_response(self.query, "192.168.1.10", "SUCCESS", 300, self.key, self.pub,
                                now=int(time.time()) - 3600)
        self.assertRejected(old, contains="stale")

    def test_11_extended_expiration(self):
        bad = dict(self.resp, expiration=self.resp["expiration"] + 10**6)
        self.assertRejected(bad, contains="signature invalid")

    def test_12_replay_new_query(self):
        new_query = dict(self.query, transaction_id=dc.new_transaction_id(), nonce=dc.new_nonce())
        self.assertRejected(self.resp, query=new_query, contains="transaction_id")

    def test_13_nonce_mismatch(self):
        new_query = dict(self.query, nonce=dc.new_nonce())
        self.assertRejected(self.resp, query=new_query, contains="nonce")

    def test_14_wrong_question(self):
        other = dict(self.query, name="mail.example.com")
        self.assertRejected(self.resp, query=other, contains="different domain")

    def test_15_signed_error_response(self):
        q = dict(self.query, name="nope.example.com")
        err = dc.build_response(q, "", "NXDOMAIN", 300, self.key, self.pub)
        dc.validate_response(err, q, self.anchor)
        forged = dict(err, status="SUCCESS", address="6.6.6.6")
        self.assertRejected(forged, query=q, contains="signature invalid")

    def test_16_key_roundtrip(self):
        import os, tempfile
        d = tempfile.mkdtemp()
        priv, pub = dc.generate_keypair(os.path.join(d, "p.pem"), os.path.join(d, "q.pem"), b"pw")
        loaded = dc.load_private_key(os.path.join(d, "p.pem"), b"pw")
        self.assertEqual(dc.fingerprint(loaded.public_key()), dc.fingerprint(pub))
        with self.assertRaises((ValueError, TypeError)):
            dc.load_private_key(os.path.join(d, "p.pem"), b"wrong")


if __name__ == "__main__":
    unittest.main(verbosity=2)
