"""
Iesha Khabra server.py 
authoritative DNS server that signs every response

    python3 server.py                       # honest server on 127.0.0.1:5300
    python3 server.py --attack modify_ip    # start in an attack mode

While running you can type at the server prompt:
    modes            list attack modes
    mode <name>      switch mode (e.g.  mode stale,  mode none)
    quit             stop the server

the private signing key stays in keys/server_private.pem (password protected)
and is never sent to a client and only the public key goes on the wire
"""

import argparse
import getpass
import json
import os
import socket
import sys
import threading
import time
import copy

import dns_crypto as dc
from protocol import recv_json, send_json

KEY_DIR = "keys"
PRIVATE_PATH = os.path.join(KEY_DIR, "server_private.pem")
PUBLIC_PATH = os.path.join(KEY_DIR, "server_public.pem")
TRUST_ANCHOR_PATH = "trust_anchor.txt"
SUPPORTED_TYPES = {"A"}
TTL = 300

ATTACK_MODES = {
    "none":        "honest server",
    "modify_ip":   "change the signed IP address after signing (spoofed record)",
    "modify_name": "change the domain name after signing",
    "corrupt_sig": "flip one byte of the signature",
    "wrong_key":   "sign with an attacker's key and send the attacker's public key (key substitution)",
    "stale":       "send a correctly signed record whose validity period has expired",
    "replay":      "resend the first valid response it ever sent for that name (old txid/nonce)",
    "unsigned":    "remove the signature entirely",
}


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


class DNSServer:
    def __init__(self, host, port, records, private_key, public_key, mode="none"):
        self.host, self.port = host, port
        self.records = records
        self.private_key, self.public_key = private_key, public_key
        self.mode = mode
        self.replay_cache = {}  # (name, type) -> first response sent
        self.lock = threading.Lock()
        self.attacker_key = None  # created for wrong_key mode

    # answering
    def answer(self, query: dict) -> dict:
        name = str(query.get("name", "")).strip().lower().rstrip(".")
        rtype = str(query.get("record_type", "")).strip().upper()

        if rtype not in SUPPORTED_TYPES:
            status, address = "NOTIMP", ""
        elif name not in self.records or rtype not in self.records[name]:
            status, address = "NXDOMAIN", ""
        else:
            status, address = "SUCCESS", self.records[name][rtype]

        # error responses are signed too so a client can trust "does not exist"
        if self.mode == "stale":
            response = dc.build_response(query, address, status, TTL, self.private_key,
                                         self.public_key, now=int(time.time()) - 3600)
        elif self.mode == "wrong_key":
            if self.attacker_key is None:
                from cryptography.hazmat.primitives.asymmetric import rsa
                self.attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            response = dc.build_response(query, address, status, TTL, self.attacker_key,
                                         self.attacker_key.public_key())
            if status == "SUCCESS":
                response["address"] = "6.6.6.6"
                response["signature"] = dc.sign_fields(response, self.attacker_key)
        else:
            response = dc.build_response(query, address, status, TTL,
                                         self.private_key, self.public_key)
        return self.apply_attack(response, (name, rtype))

    def apply_attack(self, response: dict, cache_key) -> dict:
        mode = self.mode
        if mode == "modify_ip" and response["status"] == "SUCCESS":
            response["address"] = "6.6.6.6"
        elif mode == "modify_name":
            response["name"] = "evil.example.com"
        elif mode == "corrupt_sig":
            sig = bytearray(dc.b64d(response["signature"]))
            sig[0] ^= 0xFF
            response["signature"] = dc.b64e(bytes(sig))
        elif mode == "unsigned":
            response.pop("signature", None)
        elif mode == "replay":
            with self.lock:
                if cache_key in self.replay_cache:
                    return copy.deepcopy(self.replay_cache[cache_key])
                self.replay_cache[cache_key] = copy.deepcopy(response)
        return response

    # networking 
    def handle_client(self, conn, addr):
        log(f"client connected from {addr[0]}:{addr[1]}")
        with conn:
            while True:
                try:
                    query = recv_json(conn)
                except (ConnectionError, OSError):
                    break
                except (ValueError, json.JSONDecodeError):
                    send_json(conn, {"type": "ERROR", "status": "FORMERR",
                                     "message": "malformed query"})
                    continue

                if query.get("type") != "DNS_QUERY":
                    send_json(conn, {"type": "ERROR", "status": "FORMERR",
                                     "message": "expected type DNS_QUERY"})
                    continue

                log(f"QUERY    from {addr[0]}:{addr[1]}  txid={query.get('transaction_id')} "
                    f"name={query.get('name')} type={query.get('record_type')} "
                    f"nonce={query.get('nonce')}")
                response = self.answer(query)
                send_json(conn, response)
                sig = response.get("signature", "<none>")
                log(f"RESPONSE to   {addr[0]}:{addr[1]}  txid={response.get('transaction_id')} "
                    f"status={response['status']} address={response.get('address') or '-'} "
                    f"key_id={response.get('key_id')} mode={self.mode} "
                    f"sig={sig[:24]}...")
        log(f"client {addr[0]}:{addr[1]} disconnected")

    def serve_forever(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen()
        log(f"DNS server listening on {self.host}:{self.port}  (mode: {self.mode})")
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True).start()


def get_password(prompt: str) -> bytes:
    pw = os.environ.get("DNS_KEY_PASSWORD")
    if pw is None:
        pw = getpass.getpass(prompt)
    return pw.encode()


def load_or_create_keys():
    if os.path.exists(PRIVATE_PATH):
        password = get_password("Password for server private key: ")
        try:
            private_key = dc.load_private_key(PRIVATE_PATH, password)
        except (ValueError, TypeError):
            sys.exit("Wrong password for keys/server_private.pem")
        public_key = private_key.public_key()
    else:
        print("No signing key found - generating a new RSA-2048 key pair.")
        password = get_password("Choose a password to protect the private key: ")
        if not password:
            sys.exit("Password may not be empty.")
        private_key, public_key = dc.generate_keypair(PRIVATE_PATH, PUBLIC_PATH, password)
        print(f"  saved {PRIVATE_PATH} (encrypted) and {PUBLIC_PATH}")

    fp = dc.fingerprint(public_key)
    with open(TRUST_ANCHOR_PATH, "w") as f:
        f.write(fp + "\n")
    print(f"Public key fingerprint (trust anchor): {fp}")
    print(f"Key ID: {fp[:16]}   (written to {TRUST_ANCHOR_PATH} for the client)")
    return private_key, public_key


def print_signed_fields():
    print("Signed fields (in canonical order): " + " | ".join(dc.SIGNED_FIELDS))
    for field, why in dc.UNSIGNED_FIELDS.items():
        print(f"Unsigned field '{field}': {why}")


def console(server: DNSServer):
    """Lets you switch attack modes while the server runs (handy for the demo)."""
    while True:
        try:
            line = input().strip()
        except EOFError:
            # no terminal attached (e.g. running in the background): keep serving
            threading.Event().wait()
        if not line:
            continue
        parts = line.split()
        if parts[0] == "quit":
            os._exit(0)
        elif parts[0] == "modes":
            for m, desc in ATTACK_MODES.items():
                print(f"  {m:12} {desc}")
        elif parts[0] == "mode" and len(parts) == 2 and parts[1] in ATTACK_MODES:
            server.mode = parts[1]
            server.replay_cache.clear()
            log(f"*** mode is now: {server.mode} - {ATTACK_MODES[server.mode]}")
        else:
            print("commands: modes | mode <name> | quit")


def main():
    parser = argparse.ArgumentParser(description="DNSSEC-style signing DNS server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5300)
    parser.add_argument("--records", default="records.json")
    parser.add_argument("--attack", default="none", choices=ATTACK_MODES.keys())
    args = parser.parse_args()

    with open(args.records) as f:
        records = {k.lower().rstrip("."): v for k, v in json.load(f).items()}
    log(f"loaded {len(records)} records from {args.records}")

    private_key, public_key = load_or_create_keys()
    print_signed_fields()
    server = DNSServer(args.host, args.port, records, private_key, public_key, args.attack)
    if args.attack != "none":
        log(f"*** ATTACK MODE: {args.attack} - {ATTACK_MODES[args.attack]}")
    print("Type 'modes' to list attack modes, 'mode <name>' to switch, 'quit' to stop.")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    console(server)


if __name__ == "__main__":
    main()
