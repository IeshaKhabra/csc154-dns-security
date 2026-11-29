# CSC154 DNS Security Simulation

This is a simple version of DNSSEC built in Python. The server signs every DNS answer with its RSA-2048 private key (SHA-256 + RSA-PSS, same as the sample code). The client only accepts the answer if the signature checks out against a key it already trusts (the trust anchor). Nothing is encrypted since DNSSEC is about making sure the data is real and unchanged, not hiding it.

## Files
- `dns_crypto.py` - all the crypto (keys, fingerprint, signing, verifying, validation checks)
- `server.py` - the DNS server, plus attack modes for testing
- `client.py` - the DNS client that checks every response
- `protocol.py` - sends/receives JSON over TCP
- `records.json` - the DNS records
- `test_crypto.py` - tests for the crypto without any networking

## Setup (Mac)
```bash
cd ~/"154 project"
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## How to run
**1. Run the tests**
```bash
python3 test_crypto.py
```
All 16 should pass.

**2. Start the server (terminal 1)**
```bash
python3 server.py
```
The first time, it makes a key pair and asks you to pick a password to lock the private key. After that it just asks for the password. It also saves the public key's fingerprint to `trust_anchor.txt` for the client.

**3. Run the client (terminal 2, and 3 for a second client)**
```bash
source .venv/bin/activate
python3 client.py www.example.com     # should say VERIFIED -> 192.168.1.10
python3 client.py nope.example.com    # signed "does not exist" error
python3 client.py                     # interactive mode, type names at dns>
```

## Attack testing
While the server is running, type one of these in the server window and then look up a name again from the client:

- `mode modify_ip` - the server changes the IP after signing, and the client says **signature INVALID**
- `mode modify_name` - the server changes the domain after signing, and the client says **signature INVALID**
- `mode corrupt_sig` - the server flips a byte in the signature, and the client says **signature INVALID**
- `mode wrong_key` - the server signs with a fake key, and the client says **UNTRUSTED KEY**
- `mode stale` - the server sends an expired record, and the client says **STALE response**
- `mode replay` - the server resends an old response, and the client says **transaction_id mismatch**
- `mode unsigned` - the server removes the signature, and the client says **UNSIGNED**
- `mode none` - the server goes back to normal, and the client says **VERIFIED**

For replay, use interactive mode and look up the same name twice. The first one passes and the second one gets rejected.

## What gets signed
The server builds this string and signs its SHA-256 hash:
```
name|record_type|address|ttl|key_id|inception|expiration|transaction_id|nonce|status
```
The client rebuilds the same string from the response, so if anything in it changes, the signature fails. The public key isn't signed, but the client checks it against the trust anchor instead.

## Client checks (in order)
1. The response has a signature
2. The public key matches the trust anchor
3. The signature is valid
4. The transaction ID and nonce match what the client sent
5. The name and type match what was asked
6. The record isn't expired

If any check fails, the client says why and doesn't use the IP.

## Notes
- The private key never leaves the server and is stored password-protected.
- Keys and `trust_anchor.txt` are in `.gitignore`, so they don't get uploaded.
- Limitations: there's only one key and one zone (no full DNSSEC chain of trust), it uses JSON instead of real DNS format, and the trust anchor is shared by copying a file.
