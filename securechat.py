#!/usr/bin/env python3
"""
CSE722 Project 1 - Encrypted console chat (reference implementation).

Protocol summary
  * Identity:   RSA-2048 long-term key pair per client, generated on first run,
                stored as PEM. Fingerprint = SHA-256(DER SubjectPublicKeyInfo).
  * Transport:  TCP, each frame = 4-byte big-endian length + UTF-8 JSON.
  * Phase 1:    CHAT frames in clear text.
  * Phase 2:    /sendkey  -> PUBKEY exchange, fingerprints verified out-of-band
                (/accept or /reject on each side).
  * Phase 3:    /keyex    -> initiator generates a random AES-256 session key K and sends
                    C   = RSA-OAEP-SHA256_{pk_B}( K || fp_A )
                    sig = RSA-PSS-SHA256_{sk_A}( "KEYEX" || fp_A || fp_B || ts || nonce || C )
                Receiver checks: verified peer key, fingerprints, signature,
                freshness (timestamp + nonce), OAEP decryption, embedded sender id.
                Receiver then proves possession of K with
                    KEYEX_ACK = AES-GCM_K( "KEY-CONFIRM", aad = SHA-256(transcript) ).
  * Phase 4:    ENC frames: AES-256-GCM, random 96-bit nonce,
                aad = "MSG" || sender_fp || seq ; seq must strictly increase (anti-replay).

Library: pyca/cryptography (https://cryptography.io).
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROTO = b"CSE722-CHAT-v1"
MAX_SKEW = 300  # seconds of clock difference allowed for KEYEX freshness (Kerberos uses 5 min)


# ---------------------------------------------------------------- helpers
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode())


def lp(*parts: bytes) -> bytes:
    """Unambiguous length-prefixed concatenation (avoids field-boundary confusion)."""
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def fingerprint(pub) -> bytes:
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).digest()


def fmt_fp(fp: bytes) -> str:
    h = fp.hex().upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def say(msg: str = ""):
    print(f"\r{msg}\n> ", end="", flush=True)


OK = "  [✓]"
BAD = "  [✗]"


# ---------------------------------------------------------------- identity
def load_or_create_identity(path: str, protect: bool):
    if os.path.exists(path):
        data = open(path, "rb").read()
        pw = None
        if b"ENCRYPTED" in data:
            pw = getpass.getpass("Passphrase for identity key: ").encode()
        key = serialization.load_pem_private_key(data, password=pw)
        print(f"Loaded identity key from {path}")
        return key
    print("No identity key found - generating RSA-2048 key pair (first launch)...")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    enc = serialization.NoEncryption()
    if protect:
        pw = getpass.getpass("Choose a passphrase to protect the key: ").encode()
        enc = serialization.BestAvailableEncryption(pw)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, enc)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    print(f"Saved identity key to {path}")
    return key


# ---------------------------------------------------------------- chat client
class Client:
    def __init__(self, sock: socket.socket, priv, out=None, on_close=None):
        self.sock = sock
        self.out = out or say                   # where status text goes (console or GUI)
        self.on_close = on_close or (lambda: os._exit(0))
        self.priv = priv
        self.pub = priv.public_key()
        self.my_fp = fingerprint(self.pub)
        self.send_lock = threading.Lock()

        self.peer_pub = None          # peer key after out-of-band verification
        self.pending_peer_pub = None  # received but not yet verified
        self.session_key = None
        self.pending_key = None       # initiator's K until KEYEX_ACK arrives
        self.pending_transcript = None
        self.send_seq = 0
        self.recv_seq = -1
        self.seen_nonces = set()
        self.running = True

    # ---------- framing
    def send(self, obj: dict):
        data = json.dumps(obj).encode()
        with self.send_lock:
            self.sock.sendall(struct.pack(">I", len(data)) + data)

    def recv_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("peer closed connection")
            buf += chunk
        return buf

    def recv(self) -> dict:
        (n,) = struct.unpack(">I", self.recv_exact(4))
        if n > 1 << 20:
            raise ValueError("frame too large")
        return json.loads(self.recv_exact(n))

    # ---------- user commands
    def cmd_sendkey(self, reply=True):
        pem = self.pub.public_bytes(serialization.Encoding.PEM,
                                    serialization.PublicFormat.SubjectPublicKeyInfo)
        self.send({"type": "PUBKEY", "pem": pem.decode(), "reply": reply})
        self.out(f"Sent my public key. My fingerprint:\n    {fmt_fp(self.my_fp)}")

    def cmd_accept(self):
        if not self.pending_peer_pub:
            self.out("No peer key is waiting for verification.")
            return
        self.peer_pub = self.pending_peer_pub
        self.pending_peer_pub = None
        self.out("Peer public key marked as VERIFIED (out-of-band fingerprint match).")

    def cmd_reject(self):
        self.pending_peer_pub = None
        self.out("Peer key rejected and discarded.")

    def cmd_keyex(self, tamper=False):
        if not self.peer_pub:
            self.out("Exchange and verify public keys first (/sendkey, then /accept).")
            return
        peer_fp = fingerprint(self.peer_pub)
        K = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(16)
        ts = int(time.time())

        # Confidentiality: only the holder of the peer's private key can recover K.
        # The sender's fingerprint is sealed inside, binding K to its creator.
        C = self.peer_pub.encrypt(
            K + self.my_fp,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=PROTO))

        # Authenticity + integrity: sign everything, including both identities.
        signed = lp(PROTO, b"KEYEX", self.my_fp, peer_fp,
                    struct.pack(">Q", ts), nonce, C)
        sig = self.priv.sign(
            signed,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256())

        if tamper:  # demo: flip one bit of the ciphertext AFTER signing
            C = bytes([C[0] ^ 1]) + C[1:]

        self.pending_key = K
        self.pending_transcript = hashlib.sha256(signed).digest()
        self.send({"type": "KEYEX", "C": b64e(C), "sig": b64e(sig),
                   "nonce": b64e(nonce), "ts": ts,
                   "from": b64e(self.my_fp), "to": b64e(peer_fp)})
        self.out("Generated AES-256 session key and sent KEYEX "
            "(RSA-OAEP encrypted, RSA-PSS signed)"
            + (" [TAMPERED for demo]" if tamper else "")
            + ". Waiting for key confirmation...")

    def cmd_message(self, text: str):
        if self.session_key:
            nonce = os.urandom(12)
            seq = self.send_seq
            self.send_seq += 1
            aad = lp(PROTO, b"MSG", self.my_fp, struct.pack(">Q", seq))
            ct = AESGCM(self.session_key).encrypt(nonce, text.encode(), aad)
            self.send({"type": "ENC", "seq": seq, "nonce": b64e(nonce),
                       "ct": b64e(ct)})
        else:
            self.send({"type": "CHAT", "text": text})

    # ---------- incoming frames
    def on_pubkey(self, m):
        pub = serialization.load_pem_public_key(m["pem"].encode())
        if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
            self.out("Received an unacceptable public key; ignored.")
            return
        self.pending_peer_pub = pub
        self.peer_pub = None
        self.session_key = None
        self.out("Received peer public key. Fingerprint:\n"
            f"    {fmt_fp(fingerprint(pub))}\n"
            "Compare it with the peer OUT-OF-BAND (read aloud / on their screen).\n"
            "Confirm: /accept if it matches exactly, otherwise /reject (GUI: answer the dialog).")
        if m.get("reply"):
            self.cmd_sendkey(reply=False)

    def on_keyex(self, m):
        if self.pending_key is not None and self.peer_pub is not None:
            # Both sides started a key exchange at once. Keep exactly one key:
            # the side with the larger fingerprint wins, the other yields.
            if self.my_fp > fingerprint(self.peer_pub):
                self.send({"type": "KEYEX_FAIL",
                           "reason": "simultaneous key exchange - using the other side's key"})
                return
            self.pending_key = None
        lines = ["Received KEYEX - verifying:"]
        try:
            if not self.peer_pub:
                raise ValueError("no VERIFIED peer key on file (use /sendkey + /accept)")
            peer_fp = fingerprint(self.peer_pub)
            lines.append(f"{OK} Peer key is verified: {fmt_fp(peer_fp)[:19]}...")

            if b64d(m["from"]) != peer_fp:
                raise ValueError("sender fingerprint does not match verified peer")
            if b64d(m["to"]) != self.my_fp:
                raise ValueError("message is addressed to a different recipient")
            lines.append(f"{OK} Sender/recipient fingerprints match")

            C, sig, nonce, ts = b64d(m["C"]), b64d(m["sig"]), b64d(m["nonce"]), int(m["ts"])
            signed = lp(PROTO, b"KEYEX", peer_fp, self.my_fp,
                        struct.pack(">Q", ts), nonce, C)
            try:
                self.peer_pub.verify(
                    sig, signed,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256())
            except InvalidSignature:
                raise ValueError("RSA-PSS signature INVALID - tampered or forged")
            lines.append(f"{OK} RSA-PSS-SHA256 signature valid "
                         "(authenticity + integrity)")

            if abs(time.time() - ts) > MAX_SKEW:
                raise ValueError("timestamp outside allowed window (possible replay)")
            if nonce in self.seen_nonces:
                raise ValueError("nonce already seen (replay)")
            self.seen_nonces.add(nonce)
            lines.append(f"{OK} Fresh: timestamp within {MAX_SKEW}s, nonce unseen")

            pt = self.priv.decrypt(
                C, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                algorithm=hashes.SHA256(), label=PROTO))
            K, inner_fp = pt[:32], pt[32:]
            lines.append(f"{OK} RSA-OAEP decryption succeeded (confidentiality)")

            if inner_fp != peer_fp:
                raise ValueError("embedded sender id mismatch")
            lines.append(f"{OK} Embedded sender id matches signer")

            transcript = hashlib.sha256(signed).digest()
            n2 = os.urandom(12)
            ack = AESGCM(K).encrypt(n2, b"KEY-CONFIRM", transcript)
            self.session_key = K
            self.send_seq, self.recv_seq = 0, -1
            self.send({"type": "KEYEX_ACK", "nonce": b64e(n2), "ct": b64e(ack)})
            lines.append(f"{OK} Session key installed; key confirmation sent")
            lines.append("Secure channel ESTABLISHED. Messages are now AES-256-GCM encrypted.")
        except Exception as e:
            lines.append(f"{BAD} {e}")
            lines.append("KEY EXCHANGE REJECTED.")
            self.send({"type": "KEYEX_FAIL", "reason": str(e)})
        self.out("\n".join(lines))

    def on_keyex_ack(self, m):
        if not self.pending_key:
            return
        try:
            AESGCM(self.pending_key).decrypt(
                b64d(m["nonce"]), b64d(m["ct"]), self.pending_transcript)
        except InvalidTag:
            self.out(f"{BAD} Key confirmation FAILED - session key not installed.")
            self.pending_key = None
            return
        self.session_key = self.pending_key
        self.pending_key = None
        self.send_seq, self.recv_seq = 0, -1
        self.out(f"{OK} Key confirmation valid: peer holds the same AES-256 key.\n"
            "Secure channel ESTABLISHED. Messages are now AES-256-GCM encrypted.")

    def on_enc(self, m):
        if not self.session_key or not self.peer_pub:
            self.out("Encrypted message received but no session key; dropped.")
            return
        seq = int(m["seq"])
        aad = lp(PROTO, b"MSG", fingerprint(self.peer_pub), struct.pack(">Q", seq))
        try:
            pt = AESGCM(self.session_key).decrypt(b64d(m["nonce"]), b64d(m["ct"]), aad)
        except InvalidTag:
            self.out(f"{BAD} GCM tag invalid - message tampered; dropped.")
            return
        if seq <= self.recv_seq:
            self.out(f"{BAD} Replayed/out-of-order message (seq {seq}); dropped.")
            return
        self.recv_seq = seq
        self.out(f"Peer [encrypted ✓]: {pt.decode()}")

    def receive_loop(self):
        handlers = {"PUBKEY": self.on_pubkey, "KEYEX": self.on_keyex,
                    "KEYEX_ACK": self.on_keyex_ack, "ENC": self.on_enc}
        try:
            while self.running:
                m = self.recv()
                t = m.get("type")
                if t == "CHAT":
                    self.out(f"Peer [plaintext]: {m['text']}")
                elif t == "KEYEX_FAIL":
                    self.pending_key = None
                    self.out(f"{BAD} Peer rejected key exchange: {m.get('reason')}")
                elif t in handlers:
                    try:
                        handlers[t](m)
                    except (KeyError, ValueError, TypeError) as e:
                        self.out(f"{BAD} Malformed {t} frame ignored ({e.__class__.__name__}).")
        except (ConnectionError, OSError) as e:
            if self.running:
                self.out(f"Connection closed: {e}")
        finally:
            self.running = False
            self.on_close()


HELP = """Commands:
  /fp            show my identity-key fingerprint
  /peerfp        show the verified peer fingerprint
  /sendkey       exchange public keys with the peer
  /accept        accept peer key after out-of-band fingerprint check
  /reject        reject the pending peer key
  /keyex         generate AES-256 session key and send it securely
  /keyex tamper  same, but corrupt it in transit (verification demo)
  /status        show channel state
  /quit          exit
Anything else is sent as a chat message (plaintext until /keyex succeeds)."""


def connect(args) -> socket.socket:
    target = input("Peer IP[:port] to connect to (Enter = wait for incoming): ").strip()
    if target:
        host, _, port = target.partition(":")
        port = int(port or args.port)
        print(f"Connecting to {host}:{port} ...")
        return socket.create_connection((host, port))
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.port))
    srv.listen(1)
    print(f"Waiting for peer on port {args.port} ...")
    s, addr = srv.accept()
    srv.close()
    print(f"Peer connected from {addr[0]}:{addr[1]}")
    return s


def main():
    ap = argparse.ArgumentParser(description="CSE722 encrypted chat")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--key", default="identity_key.pem",
                    help="path of the identity private key (PEM)")
    ap.add_argument("--protect", action="store_true",
                    help="encrypt the stored private key with a passphrase")
    args = ap.parse_args()

    priv = load_or_create_identity(args.key, args.protect)
    print(f"My fingerprint: {fmt_fp(fingerprint(priv.public_key()))}")
    client = Client(connect(args), priv)
    print(HELP)
    threading.Thread(target=client.receive_loop, daemon=True).start()

    print("> ", end="", flush=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            print("> ", end="", flush=True)
            continue
        try:
            if line == "/quit":
                break
            elif line == "/help":
                say(HELP)
            elif line == "/fp":
                say(f"My fingerprint: {fmt_fp(client.my_fp)}")
            elif line == "/peerfp":
                say(f"Peer fingerprint: {fmt_fp(fingerprint(client.peer_pub))}"
                    if client.peer_pub else "No verified peer key yet.")
            elif line == "/sendkey":
                client.cmd_sendkey()
            elif line == "/accept":
                client.cmd_accept()
            elif line == "/reject":
                client.cmd_reject()
            elif line.startswith("/keyex"):
                client.cmd_keyex(tamper=line.endswith("tamper"))
            elif line == "/status":
                say(f"Peer key verified: {bool(client.peer_pub)} | "
                    f"Encrypted channel: {bool(client.session_key)}")
            elif line.startswith("/"):
                say("Unknown command. /help for the list.")
            else:
                client.cmd_message(line)
                print("> ", end="", flush=True)
        except OSError as e:
            print(f"Send failed: {e}")
            break
    client.running = False
    client.sock.close()


if __name__ == "__main__":
    main()
