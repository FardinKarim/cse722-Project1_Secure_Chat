# CSE722 Project 1 – Encrypted Chat Application

A chat application over TCP that starts in plaintext, exchanges RSA public keys with
out-of-band fingerprint verification, securely transports an AES-256 session key
(confidentiality, integrity, authenticity), and then exchanges AES-256-GCM encrypted
messages. Available as a GUI (Tkinter) and as a console program.

## Files
| File | Purpose |
|---|---|
| `securechat.py` | Protocol, cryptography and networking; also the console version |
| `securechat_gui.py` | Tkinter GUI (uses `securechat.py`) |
| `requirements.txt` | Python dependency (`cryptography`) |
| `cse722_capture.pcapng` | Wireshark capture of a test session: plaintext messages before the key exchange, ciphertext after |

## Requirements covered
| Brief | Feature |
|---|---|
| i. Two instances on two machines | Run the app on each machine; one waits, the other connects |
| ii. Long-term identity key pair + fingerprint | RSA-2048 generated on first launch, saved to `identity_key.pem`; **Show fingerprints** button / `/fp` (SHA-256 of the public key) |
| iii. Ask for peer IP, connect | IP box + **Connect** / **Wait for peer** (TCP, port 5000) |
| iv. Plaintext messages | Messages are sent in clear text until the key exchange |
| v. Public-key exchange + out-of-band fingerprint check on both sides | **1. Exchange public keys** / `/sendkey`; each side confirms the fingerprint in a pop-up (`/accept` / `/reject` in console) |
| vi. AES-256 key transport with C/I/A and visible verification | **2. Start key exchange** / `/keyex`; receiver shows a ✓/✗ checklist; **Tamper demo** / `/keyex tamper` shows a rejected forgery |
| vii. Encrypted messages | AES-256-GCM after the key exchange |

## Protocol
```
Identity : RSA-2048 key pair per client; fingerprint = SHA-256(DER public key)
Transport: TCP; frame = 4-byte length + JSON

Key transport (A -> B), A generates random 256-bit K:
  C   = RSA-OAEP-SHA256_{pk_B}( K || fp_A )                                  confidentiality
  sig = RSA-PSS-SHA256_{sk_A}( "KEYEX" || fp_A || fp_B || timestamp || nonce || C )
                                                                             authenticity, integrity
B verifies: peer key verified out-of-band, fingerprints, signature, freshness
            (timestamp within 5 min, nonce unseen), OAEP decryption, embedded fp_A
Key confirmation (B -> A): AES-GCM_K( "KEY-CONFIRM", aad = SHA-256(signed transcript) )

Messages: AES-256-GCM, random 96-bit nonce, aad = "MSG" || sender_fp || seq
          (sequence number must increase: replayed messages are rejected)
```

## Installation (both machines)
1. Install Python 3.9 or newer from https://www.python.org (Windows: tick
   **Add python.exe to PATH**; keep **tcl/tk and IDLE** ticked).
   Ubuntu/Debian also needs `sudo apt install python3-tk`.
2. In the project folder:
   ```
   pip install -r requirements.txt
   ```
   (macOS/Linux: use `pip3` and `python3`.)

## Running on two machines (Windows)
1. Connect both machines to the same Wi-Fi (a phone hotspot works well) and set the
   network profile to **Private**.
2. On the machine that will wait, find its IPv4 address with `ipconfig` and allow
   TCP port 5000 (run Command Prompt as administrator):
   ```
   netsh advfirewall firewall add rule name="CSE722 chat" dir=in action=allow protocol=TCP localport=5000
   ```
3. Waiting machine: `python securechat_gui.py` → **Wait for peer**.
4. Other machine: `python securechat_gui.py` → type the waiting machine's IP → **Connect**.
5. Chat in plaintext → **1. Exchange public keys** → compare fingerprints aloud and
   click **Yes** on both → **2. Start key exchange** → chat encrypted.

Console version: `python securechat.py` (type `/help` for commands).
Options for both: `--port N`, `--key file.pem` (needed to run two instances on one
machine), `--protect` (encrypt the stored private key with a passphrase).

## Verifying with Wireshark
Capture on the Wi-Fi interface with the filter `tcp.port == 5000`, then right-click a
packet → **Follow → TCP Stream**. Plaintext frames show `{"type": "CHAT", "text": ...}`;
encrypted frames show only `{"type": "ENC", "seq": ..., "nonce": ..., "ct": ...}`.
The display filter `frame contains "<word>"` finds a plaintext word but not an
encrypted one.

## Troubleshooting
| Problem | Fix |
|---|---|
| Connection timed out | Check the firewall rule, Private network profile, and the IP; client-isolating Wi-Fi blocks peers, so use a phone hotspot |
| Connection refused | The other side has not clicked **Wait for peer** yet |
| "timestamp outside allowed window" | The two machines' clocks differ by more than 5 minutes; sync the clocks (Settings → Time → Sync now) |
| `No module named tkinter` | Re-run the Python installer → Modify → tick tcl/tk |

## References
- pyca/cryptography – https://github.com/pyca/cryptography
- RFC 8017 (PKCS #1 v2.2: RSA-OAEP, RSA-PSS); NIST SP 800-38D (AES-GCM)
