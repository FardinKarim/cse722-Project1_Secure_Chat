#!/usr/bin/env python3
"""
CSE722 Project 1 - Tkinter GUI for the encrypted chat.

All cryptography and networking live in securechat.py; this file only draws the
window. Tkinter is not thread-safe, so the network thread never touches widgets:
it puts events on a queue, and the GUI thread drains that queue every 100 ms.
"""

import argparse
import queue
import socket
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

import securechat as sc


class ChatGUI:
    def __init__(self, root: tk.Tk, priv, port: int):
        self.root = root
        self.priv = priv
        self.port = port
        self.client = None
        self.events = queue.Queue()
        self.prompted_key = None  # pending peer key we already asked about

        root.title("CSE722 Secure Chat")
        root.geometry("760x560")
        root.protocol("WM_DELETE_WINDOW", self.quit)

        # --- top: identity + connection -----------------------------------
        top = ttk.Frame(root, padding=6)
        top.pack(fill="x")
        ttk.Label(top, text="My fingerprint:").grid(row=0, column=0, sticky="w")
        fp = ttk.Entry(top, width=82, font=("Courier", 9))
        fp.insert(0, sc.fmt_fp(sc.fingerprint(priv.public_key())))
        fp.configure(state="readonly")
        fp.grid(row=0, column=1, columnspan=4, sticky="we", padx=4)

        ttk.Label(top, text="Peer IP[:port]:").grid(row=1, column=0, sticky="w", pady=4)
        self.ip_entry = ttk.Entry(top, width=24)
        self.ip_entry.grid(row=1, column=1, sticky="w", padx=4)
        self.btn_connect = ttk.Button(top, text="Connect", command=self.connect)
        self.btn_connect.grid(row=1, column=2, padx=2)
        self.btn_listen = ttk.Button(top, text=f"Wait for peer (port {port})",
                                     command=self.listen)
        self.btn_listen.grid(row=1, column=3, padx=2)
        self.status = tk.Label(top, text="Not connected", fg="white", bg="gray",
                               padx=8, font=("TkDefaultFont", 9, "bold"))
        self.status.grid(row=1, column=4, sticky="e", padx=4)

        # --- security actions ----------------------------------------------
        bar = ttk.Frame(root, padding=(6, 0))
        bar.pack(fill="x")
        self.btn_fp = ttk.Button(bar, text="Show fingerprints", command=self.show_fps)
        self.btn_sendkey = ttk.Button(bar, text="1. Exchange public keys",
                                      command=lambda: self.client.cmd_sendkey())
        self.btn_keyex = ttk.Button(bar, text="2. Start key exchange (AES-256)",
                                    command=lambda: self.client.cmd_keyex())
        self.btn_tamper = ttk.Button(bar, text="Tamper demo",
                                     command=lambda: self.client.cmd_keyex(tamper=True))
        for b in (self.btn_fp, self.btn_sendkey, self.btn_keyex, self.btn_tamper):
            b.pack(side="left", padx=2, pady=4)

        # --- chat log --------------------------------------------------------
        self.log = scrolledtext.ScrolledText(root, state="disabled", wrap="word",
                                             font=("Courier", 10))
        self.log.pack(fill="both", expand=True, padx=6)
        self.log.tag_config("plain", foreground="#b35900")
        self.log.tag_config("enc", foreground="#1b7f1b")
        self.log.tag_config("ok", foreground="#1f4fbf")
        self.log.tag_config("bad", foreground="#c62828")
        self.log.tag_config("me", foreground="#555555")
        self.log.tag_config("sys", foreground="#000000")

        # --- message entry ---------------------------------------------------
        bottom = ttk.Frame(root, padding=6)
        bottom.pack(fill="x")
        self.msg = ttk.Entry(bottom)
        self.msg.pack(side="left", fill="x", expand=True)
        self.msg.bind("<Return>", lambda e: self.send())
        self.btn_send = ttk.Button(bottom, text="Send", command=self.send)
        self.btn_send.pack(side="left", padx=4)

        self.refresh_state()
        self.root.after(100, self.poll)

    # ------------------------------------------------------------ logging
    def write(self, text: str, tag: str = None):
        self.log.configure(state="normal")
        for line in text.splitlines() or [""]:
            t = tag
            if t is None:
                if line.startswith("Peer [encrypted"):
                    t = "enc"
                elif line.startswith("Peer [plaintext"):
                    t = "plain"
                elif "[✗]" in line or "REJECTED" in line or "FAILED" in line:
                    t = "bad"
                elif "[✓]" in line or "ESTABLISHED" in line or "VERIFIED" in line:
                    t = "ok"
                else:
                    t = "sys"
            self.log.insert("end", line + "\n", t)
        self.log.see("end")
        self.log.configure(state="disabled")

    # ------------------------------------------------------------ connection
    def connect(self):
        target = self.ip_entry.get().strip()
        if not target:
            messagebox.showwarning("Connect", "Enter the peer's IP address.")
            return
        host, _, p = target.partition(":")
        port = int(p or self.port)
        self.write(f"Connecting to {host}:{port} ...")
        self._busy()

        def work():
            try:
                s = socket.create_connection((host, port), timeout=10)
                s.settimeout(None)
                self.events.put(("connected", s, f"{host}:{port}"))
            except OSError as e:
                self.events.put(("error", f"Connection failed: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def listen(self):
        self.write(f"Waiting for a peer on port {self.port} ...")
        self._busy()

        def work():
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("0.0.0.0", self.port))
                srv.listen(1)
                s, addr = srv.accept()
                srv.close()
                self.events.put(("connected", s, f"{addr[0]}:{addr[1]}"))
            except OSError as e:
                self.events.put(("error", f"Listen failed: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def _busy(self):
        self.btn_connect.configure(state="disabled")
        self.btn_listen.configure(state="disabled")

    def on_connected(self, sock, who):
        self.client = sc.Client(
            sock, self.priv,
            out=lambda text: self.events.put(("log", text)),
            on_close=lambda: self.events.put(("closed",)))
        threading.Thread(target=self.client.receive_loop, daemon=True).start()
        self.write(f"Connected to {who}. Messages are PLAINTEXT until the key exchange.",
                   "ok")
        self.msg.focus_set()

    # ------------------------------------------------------------ actions
    def send(self):
        text = self.msg.get().strip()
        if not text or not self.client:
            return
        encrypted = bool(self.client.session_key)
        try:
            self.client.cmd_message(text)
        except OSError as e:
            self.write(f"Send failed: {e}", "bad")
            return
        self.write(f"Me [{'encrypted' if encrypted else 'plaintext'}]: {text}", "me")
        self.msg.delete(0, "end")

    def show_fps(self):
        mine = sc.fmt_fp(sc.fingerprint(self.priv.public_key()))
        peer = (sc.fmt_fp(sc.fingerprint(self.client.peer_pub))
                if self.client and self.client.peer_pub else "(not verified yet)")
        messagebox.showinfo("Fingerprints (SHA-256 of public key)",
                            f"Mine:\n{mine}\n\nVerified peer:\n{peer}")

    def ask_verify(self, pub):
        """Out-of-band fingerprint check (requirement v)."""
        ok = messagebox.askyesno(
            "Verify peer fingerprint",
            "Received the peer's public key.\n\nPeer fingerprint:\n"
            f"{sc.fmt_fp(sc.fingerprint(pub))}\n\n"
            "Ask the peer to read their fingerprint aloud (or compare screens).\n"
            "Does it match EXACTLY?")
        if self.client.pending_peer_pub is pub:
            self.client.cmd_accept() if ok else self.client.cmd_reject()

    # ------------------------------------------------------------ event loop
    def poll(self):
        try:
            while True:
                ev = self.events.get_nowait()
                if ev[0] == "log":
                    self.write(ev[1])
                elif ev[0] == "connected":
                    self.on_connected(ev[1], ev[2])
                elif ev[0] == "error":
                    self.write(ev[1], "bad")
                    self.btn_connect.configure(state="normal")
                    self.btn_listen.configure(state="normal")
                elif ev[0] == "closed":
                    self.write("Connection closed by peer. You can connect again.", "bad")
                    self.client = None
                    self.prompted_key = None
                    self.btn_connect.configure(state="normal")
                    self.btn_listen.configure(state="normal")
        except queue.Empty:
            pass
        c = self.client
        if c and c.pending_peer_pub is not None and c.pending_peer_pub is not self.prompted_key:
            self.prompted_key = c.pending_peer_pub
            self.root.after(50, lambda pub=c.pending_peer_pub: self.ask_verify(pub))
        self.refresh_state()
        self.root.after(100, self.poll)

    def refresh_state(self):
        c = self.client
        connected = c is not None
        verified = connected and c.peer_pub is not None
        secure = connected and c.session_key is not None
        if not connected:
            self.status.configure(text="Not connected", bg="gray")
        elif secure:
            self.status.configure(text="ENCRYPTED  AES-256-GCM", bg="#1b7f1b")
        elif verified:
            self.status.configure(text="Peer verified - PLAINTEXT", bg="#b35900")
        else:
            self.status.configure(text="PLAINTEXT", bg="#c62828")
        on = lambda flag: "normal" if flag else "disabled"
        self.btn_sendkey.configure(state=on(connected))
        self.btn_keyex.configure(state=on(verified))
        self.btn_tamper.configure(state=on(verified))
        self.btn_send.configure(state=on(connected))

    def quit(self):
        if self.client:
            self.client.running = False
            try:
                self.client.sock.close()
            except OSError:
                pass
        self.root.destroy()


def main():
    ap = argparse.ArgumentParser(description="CSE722 encrypted chat (GUI)")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--key", default="identity_key.pem")
    ap.add_argument("--protect", action="store_true")
    args = ap.parse_args()
    priv = sc.load_or_create_identity(args.key, args.protect)
    root = tk.Tk()
    ChatGUI(root, priv, args.port)
    root.mainloop()


if __name__ == "__main__":
    main()
