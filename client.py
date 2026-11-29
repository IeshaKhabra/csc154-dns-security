"""
Iesha Khabra client.py 
DNS client that validates every signed response before trusting it

    python3 client.py www.example.com            # one A-record lookup
    python3 client.py mail.example.com A
    python3 client.py                            # interactive: type names at the prompt

the client will trust only the key whose SHA-256 fingerprint is in trust_anchor.txt
it never invents/creates an address and will never accept an unsigned response
"""

import argparse
import socket
import sys
import time

import dns_crypto as dc
from protocol import recv_json, send_json

GREEN, RED, YELLOW, RESET = "\033[92m", "\033[91m", "\033[93m", "\033[0m"


def load_trust_anchor(path: str) -> str:
    try:
        with open(path) as f:
            fp = f.read().strip().lower()
    except FileNotFoundError:
        sys.exit(f"Trust anchor file {path} not found - start the server once to create it.")
    if len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
        sys.exit(f"{path} does not contain a valid SHA-256 fingerprint")
    return fp


def lookup(sock, name: str, rtype: str, anchor: str, verbose: bool = True):
    query = {
        "type": "DNS_QUERY",
        "transaction_id": dc.new_transaction_id(),
        "name": name,
        "record_type": rtype,
        "nonce": dc.new_nonce(),
    }
    send_json(sock, query)
    print(f"\n-> QUERY  txid={query['transaction_id']}  {name} {rtype}  nonce={query['nonce']}")

    response = recv_json(sock)
    if verbose:
        print(f"<- RESPONSE txid={response.get('transaction_id')}  status={response.get('status')}  "
              f"address={response.get('address') or '-'}  key_id={response.get('key_id')}")
        print(f"   validity {fmt(response.get('inception'))} -> {fmt(response.get('expiration'))}")

    if response.get("type") == "ERROR":
        print(f"{RED}[X] Server error: {response.get('message')} - nothing accepted.{RESET}")
        return None

    try:
        dc.validate_response(response, query, anchor)
    except dc.ValidationError as e:
        print(f"{RED}[X] REJECTED: {e}{RESET}")
        print(f"{RED}    The returned address is NOT trusted and will not be used.{RESET}")
        return None

    print(f"{GREEN}[OK] trust anchor matches   [OK] signature valid   "
          f"[OK] txid + nonce match   [OK] within validity period{RESET}")
    status = response["status"]
    if status == "SUCCESS":
        print(f"{GREEN}VERIFIED: {response['name']} {response['record_type']} -> "
              f"{response['address']}  (TTL {response['ttl']}s){RESET}")
        return response["address"]
    if status == "NXDOMAIN":
        print(f"{YELLOW}VERIFIED (signed) error: {name} does not exist (NXDOMAIN){RESET}")
    elif status == "NOTIMP":
        print(f"{YELLOW}VERIFIED (signed) error: record type {rtype} not supported (NOTIMP){RESET}")
    else:
        print(f"{YELLOW}Server status: {status}{RESET}")
    return None


def fmt(ts):
    try:
        return time.strftime("%H:%M:%S", time.localtime(int(ts)))
    except (TypeError, ValueError):
        return "?"


def main():
    parser = argparse.ArgumentParser(description="Validating DNS client")
    parser.add_argument("name", nargs="?", help="domain name, e.g. www.example.com")
    parser.add_argument("record_type", nargs="?", default="A")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5300)
    parser.add_argument("--anchor", default="trust_anchor.txt")
    args = parser.parse_args()

    anchor = load_trust_anchor(args.anchor)
    print(f"Trust anchor (server key fingerprint): {anchor[:16]}...")

    try:
        sock = socket.create_connection((args.host, args.port), timeout=10)
    except OSError as e:
        sys.exit(f"Could not connect to {args.host}:{args.port} - is server.py running? ({e})")

    with sock:
        if args.name:
            ok = lookup(sock, args.name, args.record_type, anchor)
            sys.exit(0 if ok else 1)
        print("Enter a name (optionally followed by a type), or 'quit'.  e.g.  www.example.com A")
        while True:
            try:
                line = input("dns> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                continue
            if line.lower() in ("quit", "exit"):
                break
            parts = line.split()
            try:
                lookup(sock, parts[0], parts[1] if len(parts) > 1 else "A", anchor)
            except (ConnectionError, OSError) as e:
                print(f"{RED}Connection lost: {e}{RESET}")
                break


if __name__ == "__main__":
    main()
