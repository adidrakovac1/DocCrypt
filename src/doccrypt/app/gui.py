"""Tkinter windows: the home window, devices (send and receive) and Eve (the attacker).

``doccrypt-app`` opens the home window. It runs without an attacker or, with
``--eve`` (or the switch in the window), with one; from it any number of device
windows and, in attacker mode, Eve windows are opened inside the same
application. The same can run on several computers. Network work runs in
background threads; their events go through a queue that each window reads
every 50 ms. Nothing here shows keys, passwords or document contents, only
names, sizes and SHA-256 fingerprints.
"""

from __future__ import annotations

import argparse
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
import uuid
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any

from doccrypt.crypto import DocCryptError, export_key_pem, load_key_pem
from doccrypt.crypto.primitives import backend
from doccrypt.files.manager import write_document

from doccrypt.app import protocol
from doccrypt.app.discovery import Discovery, local_address
from doccrypt.app.eve import ACTIONS, Interceptor
from doccrypt.app.peer import Peer
from doccrypt.app.relay import RelayServer

GREEN, RED, AMBER, GREY = "#1b7f3b", "#b3261e", "#8a5a00", "#555555"
# Light panels carry their own dark text, so they stay readable in dark mode too.
INK = "#1a1a1a"
BG = {"ok": "#e3f4e8", "bad": "#fbe4e2", "wait": "#fff4d6", "info": "#eef1f5"}
KEY_SIZES = (2048, 3072, 4096, 8192)
MONO = ("Menlo", 15, "bold") if sys.platform == "darwin" else ("Courier", 14, "bold")

STATUS_TEXT = {
    "accepted": "✓ primljeno i provjereno",
    "rejected": "✗ ODBIJENO",
    "replay": "✗ ODBIJENO (ponovljen paket)",
    "unverified": "✗ ODBIJENO (otisci nisu potvrđeni)",
}


def human(n: int) -> str:
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return str(n)


def format_timings(timings: dict[str, float]) -> str:
    return "\n".join(f"  {name:<24} {ms:10.2f} ms" for name, ms in timings.items())


def default_base_dir() -> Path:
    """Base folder of the application: every window uses ``<base>/<name>``."""
    base = os.environ.get("DOCCRYPT_APP_DIR")
    return Path(base) if base else Path.home() / "DocCrypt"


def short_path(path: Path) -> str:
    try:
        return "~/" + str(path.relative_to(Path.home()))
    except ValueError:
        return str(path)


def choose_folder(parent: tk.Misc, title: str, current: Path) -> Path | None:
    """Ask for a folder and check that it can be written; None if cancelled or not usable."""
    chosen = filedialog.askdirectory(parent=parent, title=title, initialdir=str(current
                                     if current.exists() else Path.home()), mustexist=False)
    if not chosen:
        return None
    path = Path(chosen).expanduser()
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        probe = path / ".doccrypt-provjera"
        probe.write_bytes(b"")
        probe.unlink()
    except OSError as exc:
        messagebox.showerror("DocCrypt", f"U folder se ne može pisati: {exc}", parent=parent)
        return None
    return path


def open_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    opener = {"darwin": "open", "win32": "explorer"}.get(sys.platform, "xdg-open")
    subprocess.Popen([opener, str(path)])


class Base:
    """Shared plumbing: event queue, discovery, device list, header."""

    title = "DocCrypt"

    def __init__(self, root: tk.Misc, name: str, key_size: int) -> None:
        self.root = root
        self.name = name
        self.key_size = key_size
        self.closed = False
        self.port = 0
        self.home: Home | None = None
        self.events: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue()
        self.discovery = Discovery(uuid.uuid4().hex, lambda: self.post("devices"))
        self.devices: dict[str, Any] = {}
        root.protocol("WM_DELETE_WINDOW", self.close)
        # A window can also disappear with the whole application: stop the network then too.
        root.bind("<Destroy>", lambda e: self._destroyed() if e.widget is root else None, add="+")
        self._poll_id = root.after(50, self._poll)

    def post(self, kind: str, **data: Any) -> None:
        self.events.put((kind, data))

    def _poll(self) -> None:
        if self.closed:
            return
        try:
            while True:
                kind, data = self.events.get_nowait()
                handler = getattr(self, f"on_{kind}", None)
                if handler is not None:
                    handler(**data)
        except queue.Empty:
            pass
        self._poll_id = self.root.after(50, self._poll)

    def in_background(self, func, *args, error_prefix: str = "") -> None:
        def run() -> None:
            try:
                func(*args)
            except (OSError, RuntimeError, ValueError, DocCryptError) as exc:
                self.post("error", text=f"{error_prefix}{exc}")
        threading.Thread(target=run, daemon=True).start()

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.stop_network()
        self.root.destroy()

    def _destroyed(self) -> None:
        if not self.closed:
            self.closed = True
            self.stop_network()

    def stop_network(self) -> None:
        try:  # a pending poll would run after the window's commands are gone
            self.root.after_cancel(self._poll_id)
        except tk.TclError:
            pass
        self.discovery.stop()

    # --- Widgets -----------------------------------------------------------------

    def build_header(self, parent: tk.Widget, title: str, color: str) -> None:
        top = tk.Frame(parent, bg=color, padx=14, pady=10)
        top.pack(fill="x")
        tk.Label(top, text=title, fg="white", bg=color,
                 font=("Helvetica", 20, "bold")).pack(side="left")
        right = tk.Frame(top, bg=color)
        right.pack(side="right")
        tk.Label(right, text="Moj otisak ključa", fg="white", bg=color).pack(anchor="e")
        self.my_fp = tk.Label(right, text="generišem ključ…", fg="white", bg=color, font=MONO)
        self.my_fp.pack(anchor="e")
        self.address = tk.Label(right, text="", fg="white", bg=color)
        self.address.pack(anchor="e")

    def build_devices(self, parent: tk.Widget, connect_label: str) -> ttk.Treeview:
        box = ttk.LabelFrame(parent, text="Uređaji u mreži", padding=8)
        box.pack(fill="both", expand=True)
        tree = ttk.Treeview(box, columns=("name", "address", "fp"), show="headings", height=7)
        for col, text, width in (("name", "Naziv", 140), ("address", "Adresa", 150),
                                 ("fp", "Objavljeni otisak", 200)):
            tree.heading(col, text=text)
            tree.column(col, width=width, anchor="w")
        tree.pack(fill="both", expand=True)
        row = ttk.Frame(box)
        row.pack(fill="x", pady=(6, 0))
        ttk.Button(row, text=connect_label, command=self.connect_selected).pack(side="left")
        self.manual = ttk.Entry(row, width=22)
        self.manual.insert(0, "IP:port")
        self.manual.pack(side="left", padx=(12, 4))
        ttk.Button(row, text="Ručno", command=self.connect_manual).pack(side="left")
        ttk.Label(box, text="Objavljeni otisak nije dokaz: provjera je tek nakon spajanja.",
                  foreground=GREY).pack(anchor="w", pady=(4, 0))
        self.device_tree = tree
        return tree

    def on_devices(self) -> None:
        tree = self.device_tree
        selected = tree.selection()
        tree.delete(*tree.get_children())
        self.devices = {}
        for device in self.discovery.devices():
            iid = device.instance
            self.devices[iid] = device
            tree.insert("", "end", iid=iid, values=(
                device.name, f"{device.host}:{device.port}", device.fingerprint))
        for iid in selected:
            if tree.exists(iid):
                tree.selection_set(iid)

    def selected_target(self) -> tuple[str, int, str, str, str] | None:
        selection = self.device_tree.selection()
        if not selection:
            messagebox.showinfo("DocCrypt", "Odaberite uređaj iz liste.", parent=self.root)
            return None
        device = self.devices[selection[0]]
        return device.host, device.port, device.name, device.fingerprint, device.instance

    def manual_target(self) -> tuple[str, int] | None:
        text = self.manual.get().strip()
        host, _, port = text.rpartition(":")
        if not host or not port.isdigit():
            messagebox.showinfo("DocCrypt", "Upišite adresu kao IP:port, npr. 192.168.1.20:47801", parent=self.root)
            return None
        return host, int(port)

    def show_address(self, port: int) -> None:
        self.port = port
        self.address.config(text=f"{self.name} · {local_address()}:{port}")

    def on_error(self, text: str) -> None:
        messagebox.showerror("DocCrypt", text, parent=self.root)


# --- Device window ------------------------------------------------------------------


class PeerApp(Base):
    role = "Uređaj"

    def __init__(self, root: tk.Misc, name: str, data_dir: Path, port: int, key_size: int,
                 home: Home | None = None) -> None:
        super().__init__(root, name, key_size)
        self.home = home
        self.peer = Peer(name, data_dir, self.post, port=port, approve_incoming=True)
        self.rows: dict[str, dict[str, Any]] = {}
        self._request_windows: dict[str, tk.Toplevel] = {}
        root.title(f"DocCrypt — {name}")
        root.geometry("1180x780")
        root.minsize(980, 640)
        self._build()
        port = self.peer.start()
        self.show_address(port)
        self.discovery.start()
        if self.discovery.error:
            self.log_banner(self.discovery.error + " — koristite ručni unos adrese", "wait")
        self.in_background(self.peer.generate_keys, key_size)

    # --- Layout --------------------------------------------------------------------

    def _build(self) -> None:
        self.build_header(self.root, f"DocCrypt · {self.name}", "#1f3a5f")
        toolbar = ttk.Frame(self.root, padding=(14, 8))
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="Verzija implementacije:").pack(side="left")
        self.backend_var = tk.StringVar(value=backend.current())
        combo = ttk.Combobox(toolbar, textvariable=self.backend_var, state="readonly",
                             values=backend.available(), width=12)
        combo.pack(side="left", padx=6)
        combo.bind("<<ComboboxSelected>>", self.change_backend)
        self.backend_desc = ttk.Label(toolbar, text=backend.DESCRIPTIONS[backend.current()],
                                      foreground=GREY)
        self.backend_desc.pack(side="left")
        keys = ttk.Menubutton(toolbar, text="Ključ ▾")
        menu = tk.Menu(keys, tearoff=False)
        sizes = tk.Menu(menu, tearoff=False)
        for bits in KEY_SIZES:
            sizes.add_command(label=f"RSA-{bits}", command=lambda b=bits: self.new_key(b))
        menu.add_cascade(label="Novi ključ", menu=sizes)
        menu.add_command(label="Sačuvaj ključ (sa lozinkom)…", command=self.save_key)
        menu.add_command(label="Učitaj ključ…", command=self.load_key)
        keys["menu"] = menu
        keys.pack(side="right")
        folder = ttk.Menubutton(toolbar, text="Folder ▾")
        self.folder_menu = tk.Menu(folder, tearoff=False)
        self.folder_menu.add_command(label="", command=lambda: open_folder(self.peer.received_dir))
        self.folder_menu.add_command(label="Promijeni folder primljenih…",
                                     command=self.change_folder)
        folder["menu"] = self.folder_menu
        folder.pack(side="right", padx=6)
        self._folder_label()

        middle = ttk.Frame(self.root, padding=(14, 0))
        middle.pack(fill="x")
        left = ttk.Notebook(middle)
        left.pack(side="left", fill="both", expand=True)
        local = ttk.Frame(left, padding=4)
        left.add(local, text="Lokalna mreža")
        self.build_devices(local, "Spoji")
        left.add(self._build_relay(left), text="Preko servera (relej)")
        self.connection_tabs = left
        right = ttk.LabelFrame(middle, text="Veza", padding=10)
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))
        self.peer_label = ttk.Label(right, text="Nije povezan", font=("Helvetica", 15, "bold"))
        self.peer_label.pack(anchor="w")
        ttk.Label(right, text="Otisak ključa druge strane:").pack(anchor="w", pady=(8, 0))
        self.peer_fp = tk.Label(right, text="—", font=MONO, bg=BG["info"], fg=INK, padx=6)
        self.peer_fp.pack(anchor="w")
        ttk.Label(right, foreground=GREY, wraplength=480, text=(
            "Pročitajte otiske naglas: ono što druga strana vidi kao svoj „Moj otisak“ "
            "mora biti isto kao ovdje. Tek onda potvrdite.")).pack(anchor="w", pady=4)
        buttons = ttk.Frame(right)
        buttons.pack(anchor="w", pady=4)
        self.confirm_btn = ttk.Button(buttons, text="✓ Otisci se poklapaju",
                                      command=self.confirm, state="disabled")
        self.confirm_btn.pack(side="left")
        self.reject_btn = ttk.Button(buttons, text="✗ Ne poklapaju se",
                                     command=self.peer.reject, state="disabled")
        self.reject_btn.pack(side="left", padx=6)
        self.disconnect_btn = ttk.Button(buttons, text="Prekini vezu",
                                         command=self.peer.disconnect, state="disabled")
        self.disconnect_btn.pack(side="left")
        self.session_status = tk.Label(right, text="", anchor="w", font=("Helvetica", 13, "bold"))
        self.session_status.pack(fill="x", pady=(6, 0))
        self.send_btn = ttk.Button(right, text="📄  Pošalji dokument…", command=self.send,
                                   state="disabled")
        self.send_btn.pack(anchor="w", pady=(10, 0), ipady=6)

        self.banner = tk.Label(self.root, text="", anchor="w", padx=14, pady=8,
                               font=("Helvetica", 14, "bold"))
        self.banner.pack(fill="x", padx=14, pady=(10, 0))

        log = ttk.LabelFrame(self.root, text="Poslano i primljeno", padding=8)
        log.pack(fill="both", expand=True, padx=14, pady=(8, 14))
        split = ttk.PanedWindow(log, orient="vertical")
        split.pack(fill="both", expand=True)
        table = ttk.Frame(split)
        cols = (("time", "Vrijeme", 70), ("dir", "Smjer", 150), ("file", "Dokument", 230),
                ("size", "Veličina", 80), ("result", "Ishod", 360))
        self.log = ttk.Treeview(table, columns=[c[0] for c in cols], show="headings", height=7)
        for col, text, width in cols:
            self.log.heading(col, text=text)
            self.log.column(col, width=width, anchor="w")
        for tag, color in BG.items():
            self.log.tag_configure(tag, background=color, foreground=INK)
        self.log.pack(fill="both", expand=True)
        self.log.bind("<<TreeviewSelect>>", self.show_details)
        split.add(table, weight=3)
        details_box = ttk.LabelFrame(split, text="Detalji o paketu (klik na red iznad)", padding=6)
        self.details = tk.Text(details_box, height=11, font=("Menlo", 13), relief="flat",
                               background="#f6f7f9", foreground=INK, state="disabled", wrap="word")
        scroll = ttk.Scrollbar(details_box, orient="vertical", command=self.details.yview)
        self.details.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.details.pack(side="left", fill="both", expand=True)
        split.add(details_box, weight=2)

    def _build_relay(self, parent: tk.Widget) -> ttk.Frame:
        box = ttk.Frame(parent, padding=10)
        form = ttk.Frame(box)
        form.pack(anchor="w")
        ttk.Label(form, text="Server:").grid(row=0, column=0, sticky="w")
        self.relay_entry = ttk.Entry(form, width=26)
        self.relay_entry.insert(0, self.home.relay_address() if self.home else default_relay())
        self.relay_entry.grid(row=0, column=1, sticky="w", padx=6)
        ttk.Label(form, text="Kod sobe:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.room_entry = ttk.Entry(form, width=26)
        self.room_entry.grid(row=1, column=1, sticky="w", padx=6, pady=(8, 0))
        ttk.Button(form, text="Nova soba", command=self.new_room).grid(
            row=1, column=2, sticky="w", pady=(8, 0))
        buttons = ttk.Frame(box)
        buttons.pack(anchor="w", pady=(10, 0))
        self.relay_btn = ttk.Button(buttons, text="Spoji preko servera", command=self.connect_relay)
        self.relay_btn.pack(side="left")
        self.relay_cancel = ttk.Button(buttons, text="Otkaži čekanje", state="disabled",
                                       command=self.peer.cancel_relay)
        self.relay_cancel.pack(side="left", padx=6)
        self.relay_status = ttk.Label(box, text="", foreground=GREY, wraplength=430)
        self.relay_status.pack(anchor="w", pady=(8, 0))
        ttk.Label(box, foreground=GREY, wraplength=430, text=(
            "Za uređaje koji nisu u istoj mreži. Oba se spoje na isti server i upišu isti "
            "kod sobe (jedan klikne „Nova soba“ i javi kod drugome). Server samo prosljeđuje "
            "šifrovane i potpisane pakete: ne vidi sadržaj, a izmjenu primalac odbija. "
            "Otiske i dalje uporedite naglas.")).pack(anchor="w", pady=(8, 0))
        return box

    # --- Actions ---------------------------------------------------------------------

    def new_room(self) -> None:
        self.room_entry.delete(0, "end")
        self.room_entry.insert(0, protocol.new_room_code())

    def connect_relay(self) -> None:
        try:
            host, port = protocol.parse_address(self.relay_entry.get(), protocol.DEFAULT_RELAY_PORT)
        except ValueError as exc:
            messagebox.showinfo("DocCrypt", f"Server: {exc}", parent=self.root)
            return
        room = protocol.clean_room(self.room_entry.get())
        if not protocol.valid_room(room):
            messagebox.showinfo("DocCrypt", "Upišite kod sobe (ili kliknite „Nova soba“) — "
                                f"{protocol.ROOM_MIN}–{protocol.ROOM_MAX} znakova.",
                                parent=self.root)
            return
        self.relay_status.config(text=f"Spajam se na server {host}:{port}…")
        self.relay_btn.config(state="disabled")
        self.relay_cancel.config(state="normal")

        def run() -> None:
            try:
                self.peer.connect_relay(host, port, room)
            except (OSError, RuntimeError, ValueError, protocol.ProtocolError) as exc:
                self.post("relay_failed", text=str(exc))
        threading.Thread(target=run, daemon=True).start()

    def on_relay_waiting(self, room: str, server: str) -> None:
        self.relay_status.config(text=f"Čeka se druga strana u sobi „{room}“ na {server}. "
                                      "Javite joj kod sobe.")
        self.log_banner(f"Soba „{room}“ je otvorena na serveru — čeka se druga strana.", "wait")

    def on_relay_failed(self, text: str) -> None:
        self.relay_btn.config(state="normal")
        self.relay_cancel.config(state="disabled")
        self.relay_status.config(text=f"Nije spojeno: {text}")

    def change_backend(self, _event: object = None) -> None:
        name = self.backend_var.get()
        if self.home is not None:  # one setting for the whole application
            self.home.set_backend(name)
            return
        os.environ["DOCCRYPT_BACKEND"] = name
        self.backend_desc.config(text=backend.DESCRIPTIONS[name])

    def connect_selected(self) -> None:
        target = self.selected_target()
        if target:
            self.in_background(self.peer.connect, target[0], target[1],
                               error_prefix="Spajanje nije uspjelo: ")

    def connect_manual(self) -> None:
        target = self.manual_target()
        if target:
            self.in_background(self.peer.connect, *target, error_prefix="Spajanje nije uspjelo: ")

    def confirm(self) -> None:
        self.peer.confirm()
        self.confirm_btn.config(state="disabled")
        self.update_session_status()

    def send(self) -> None:
        paths = filedialog.askopenfilenames(title="Odaberite dokument(e) za slanje", parent=self.root)
        for path in paths:
            try:
                message_id = self.peer.send_file(Path(path))
            except (OSError, RuntimeError, ValueError) as exc:
                messagebox.showerror("DocCrypt", f"{Path(path).name}: {exc}", parent=self.root)
                continue
            name = protocol.safe_filename(Path(path).name)
            self.add_row(message_id, f"→ {self.session_peer()}", name,
                         human(Path(path).stat().st_size), "šifrujem i šaljem…", "wait")

    def _folder_label(self) -> None:
        self.folder_menu.entryconfig(0, label=f"Otvori {short_path(self.peer.received_dir)}")

    def change_folder(self) -> None:
        path = choose_folder(self.root, "Folder za primljene dokumente", self.peer.received_dir)
        if path is None:
            return
        self.peer.received_dir = path
        self._folder_label()
        self.log_banner(f"Primljeni dokumenti se od sada čuvaju u {short_path(path)}", "info")
        if self.home is not None:
            self.home.refresh()

    @property
    def folder(self) -> Path:
        return self.peer.received_dir

    def session_peer(self) -> str:
        session = self.peer.session
        return session.peer_name if session else "?"

    def new_key(self, bits: int | None = None) -> None:
        if bits:
            self.key_size = bits
        if self.peer.session is not None:
            messagebox.showinfo("DocCrypt", "Prvo prekinite vezu.", parent=self.root)
            return
        self.my_fp.config(text="generišem ključ…")
        self.in_background(self.peer.generate_keys, self.key_size)

    def save_key(self) -> None:
        if self.peer.private_key is None:
            return
        password = simpledialog.askstring("Lozinka", "Lozinka za ključ:", show="•", parent=self.root)
        if not password:
            return
        if password != simpledialog.askstring("Lozinka", "Ponovite lozinku:", show="•", parent=self.root):
            messagebox.showerror("DocCrypt", "Lozinke se ne poklapaju.", parent=self.root)
            return
        path = filedialog.asksaveasfilename(defaultextension=".pem",
                                            initialfile=f"{self.name}-kljuc.pem", parent=self.root)
        if not path:
            return
        try:
            data = export_key_pem(self.peer.private_key, password.encode("utf-8"))
            write_document(Path(path), data, overwrite=True)
        except (OSError, DocCryptError) as exc:
            messagebox.showerror("DocCrypt", f"Ključ nije sačuvan: {exc}", parent=self.root)
            return
        self.log_banner("Ključ je sačuvan šifrovan lozinkom (PBES2).", "info")

    def load_key(self) -> None:
        if self.peer.session is not None:
            messagebox.showinfo("DocCrypt", "Prvo prekinite vezu.", parent=self.root)
            return
        path = filedialog.askopenfilename(filetypes=[("PEM", "*.pem"), ("Svi fajlovi", "*")], parent=self.root)
        if not path:
            return
        password = simpledialog.askstring("Lozinka", "Lozinka (prazno ako je nema):", show="•", parent=self.root)
        if password is None:
            return
        try:
            key = load_key_pem(Path(path).read_bytes(), "private",
                               password.encode("utf-8") if password else None)
            self.peer.set_keys(key)
        except (OSError, DocCryptError, RuntimeError) as exc:
            messagebox.showerror("DocCrypt", f"Ključ nije učitan: {exc}", parent=self.root)

    # --- Log ---------------------------------------------------------------------------

    def add_row(self, message_id: str, direction: str, filename: str, size: str,
                result: str, tag: str, details: str = "") -> None:
        self.rows[message_id] = {"details": details}
        self.log.insert("", 0, iid=message_id, tags=(tag,), values=(
            time.strftime("%H:%M:%S"), direction, filename, size, result))

    def update_row(self, message_id: str, result: str, tag: str, details: str = "") -> None:
        if not self.log.exists(message_id):
            return
        values = list(self.log.item(message_id, "values"))
        values[4] = result
        self.log.item(message_id, values=values, tags=(tag,))
        if details:
            self.rows[message_id]["details"] += details
        self.show_details()

    def show_details(self, _event: object = None) -> None:
        selection = self.log.selection()
        text = self.rows.get(selection[0], {}).get("details", "") if selection else ""
        self.details.config(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.config(state="disabled")

    def log_banner(self, text: str, tag: str) -> None:
        colors = {"ok": GREEN, "bad": RED, "wait": AMBER, "info": "#1f3a5f"}
        self.banner.config(text=text, bg=BG[tag], fg=colors[tag])

    def update_session_status(self) -> None:
        session = self.peer.session
        if session is None:
            text, color = "", GREY
        elif session.verified_local and session.verified_remote:
            text, color = "✓ Obje strane su potvrdile otiske — slanje je dozvoljeno", GREEN
        elif session.verified_local:
            text, color = ("✓ Vi ste potvrdili. Čeka se druga strana "
                           "(dok ne potvrdi, odbija vaše pakete).", AMBER)
        elif session.verified_remote:
            text, color = "Druga strana je potvrdila. Uporedite otiske i potvrdite.", AMBER
        else:
            text, color = "⚠ Otisci još nisu potvrđeni — slanje i prijem su blokirani", AMBER
        self.session_status.config(text=text, fg=color)
        self.send_btn.config(state="normal" if session and session.verified_local else "disabled")

    # --- Events from the background ----------------------------------------------------

    def on_keys(self, fingerprint: str, bits: int) -> None:
        self.my_fp.config(text=fingerprint)
        self.discovery.announce(self.name, self.peer.port, fingerprint)
        self.log_banner(f"Novi RSA-{bits} ključ je spreman.", "info")

    def on_connected(self, name: str, address: str, peer_fingerprint: str,
                     my_fingerprint: str, outgoing: bool) -> None:
        how = "spojili ste se na" if outgoing else "spojio se"
        self.relay_btn.config(state="disabled")
        self.relay_cancel.config(state="disabled")
        if "soba" in address:
            self.relay_status.config(text=f"Spojeno preko servera ({address}).")
        self.peer_label.config(text=f"{name}  ({address}, {how})")
        self.peer_fp.config(text=peer_fingerprint, fg=INK)
        for button in (self.confirm_btn, self.reject_btn, self.disconnect_btn):
            button.config(state="normal")
        self.update_session_status()
        self.log_banner(f"Povezano sa „{name}“. Uporedite otiske naglas prije slanja.", "wait")

    def on_connection_request(self, id: str, address: str, host: str) -> None:
        win = tk.Toplevel(self.root)
        win.title("Zahtjev za spajanje")
        win.transient(self.root)
        win.resizable(False, False)
        frame = ttk.Frame(win, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Zahtjev za spajanje",
                  font=("Helvetica", 15, "bold")).pack(anchor="w")
        ttk.Label(frame, wraplength=380, text=(
            f"Uređaj sa adrese {address} želi da se spoji.")).pack(anchor="w", pady=(6, 0))
        ttk.Label(frame, foreground=GREY, wraplength=380, text=(
            "Ime i otisak ključa se vide tek nakon spajanja i ništa ne dokazuju, pa ovdje "
            "piše samo adresa. Otiske uporedite naglas poslije.")).pack(anchor="w", pady=(4, 10))

        def answer(accept: bool, mute: float = 0.0) -> None:
            self.in_background(self.peer.answer_request, id, accept, mute)
            self._close_request(id)
            if accept:
                self.log_banner(f"Zahtjev sa {host} je prihvaćen.", "wait")
            elif mute:
                self.log_banner(f"Zahtjev sa {host} je odbijen i utišan {int(mute)} min.", "info")
            else:
                self.log_banner(f"Zahtjev sa {host} je odbijen.", "info")

        buttons = ttk.Frame(frame)
        buttons.pack(anchor="e")
        ttk.Button(buttons, text="Prihvati", command=lambda: answer(True)).pack(side="left")
        ttk.Button(buttons, text="Odbij", command=lambda: answer(False)).pack(side="left", padx=6)
        ttk.Button(buttons, text="Odbij i utišaj 10 min",
                   command=lambda: answer(False, 10)).pack(side="left")
        win.protocol("WM_DELETE_WINDOW", lambda: answer(False))
        self._request_windows[id] = win
        self.log_banner(f"Zahtjev za spajanje sa {address} — odobrite ili odbijte.", "wait")

    def on_request_expired(self, id: str, host: str) -> None:
        self._close_request(id)
        self.log_banner(f"Zahtjev sa {host} je istekao bez odgovora.", "info")

    def _close_request(self, id: str) -> None:
        win = self._request_windows.pop(id, None)
        if win is not None:
            try:
                win.destroy()
            except tk.TclError:
                pass

    def on_peer_verified(self, name: str) -> None:
        self.update_session_status()

    def on_disconnected(self, reason: str, name: str) -> None:
        self.relay_btn.config(state="normal")
        self.relay_status.config(text="")
        self.peer_label.config(text="Nije povezan")
        self.peer_fp.config(text="—")
        for button in (self.confirm_btn, self.reject_btn, self.disconnect_btn):
            button.config(state="disabled")
        self.update_session_status()
        tag = "bad" if "ne poklapaju" in reason or "neispravna" in reason else "info"
        self.log_banner(f"Veza prekinuta{f' sa „{name}“' if name else ''}: {reason}", tag)
        for message_id, row in self.rows.items():
            if self.log.exists(message_id) and self.log.item(message_id, "tags") == ("wait",):
                self.update_row(message_id, "? veza prekinuta prije potvrde", "bad")

    def on_sent(self, id: str, timings: dict[str, float], to: str, filename: str,
                size: int, sha256: str, backend: str) -> None:
        self.update_row(id, "poslano, čeka potvrdu primaoca…", "wait",
                        f"Dokument: {filename} ({human(size)})\nSHA-256: {sha256}\n"
                        f"Verzija: {backend}\nVremena kod pošiljaoca:\n{format_timings(timings)}\n")

    def on_send_failed(self, id: str, reason: str, **_: Any) -> None:
        self.update_row(id, f"✗ slanje nije uspjelo: {reason}", "bad")

    def on_receipt(self, id: str, status: str, reason: str, filename: str,
                   round_trip_ms: float) -> None:
        ok = status == "accepted"
        text = STATUS_TEXT[status] + ("" if ok else f": {reason}")
        self.update_row(id, text, "ok" if ok else "bad",
                        f"  {'potvrda primaoca (ukupno)':<24} {round_trip_ms:10.2f} ms\n"
                        f"Odgovor primaoca: {text}\n")
        if ok:
            self.log_banner(f"✓ „{filename}“ je primljen i provjeren kod primaoca.", "ok")
        else:
            self.log_banner(f"✗ Primalac je ODBIO „{filename}“: {reason}", "bad")

    def on_received(self, id: str, sender: str, filename: str, size: int, sha256: str,
                    path: str, timings: dict[str, float], backend: str) -> None:
        self.add_row(id, f"← {sender}", filename, human(size), STATUS_TEXT["accepted"], "ok",
                     f"Dokument: {filename} ({human(size)})\nSHA-256: {sha256}\n"
                     f"Sačuvan: {path}\nVerzija: {backend}\n"
                     f"Provjereno: struktura → OAEP → GCM tag → RSA-PSS potpis\n"
                     f"Vremena kod primaoca:\n{format_timings(timings)}\n")
        self.log_banner(f"✓ Primljen „{filename}“ od „{sender}“: potpis i integritet su ispravni.",
                        "ok")

    def on_rejected(self, id: str, sender: str, status: str, reason: str,
                    timings: dict[str, float]) -> None:
        self.add_row(id, f"← {sender}", "(nije otvoren)", "—", f"{STATUS_TEXT[status]}: {reason}",
                     "bad", f"Paket je odbijen: {reason}\nNijedan fajl nije sačuvan.\n"
                     + (f"Vremena:\n{format_timings(timings)}\n" if timings else ""))
        self.log_banner(f"⚠ ODBIJEN paket od „{sender}“: {reason}", "bad")

    def stop_network(self) -> None:
        self.peer.stop()
        super().stop_network()


# --- Eve window ------------------------------------------------------------------------


class EveApp(Base):
    role = "Napadač"

    def __init__(self, root: tk.Misc, data_dir: Path, port: int, key_size: int,
                 name: str = "Eve") -> None:
        super().__init__(root, name, key_size)
        self.interceptor = Interceptor(data_dir, self.post, port=port)
        root.title(f"DocCrypt — {name} (napadač)")
        root.geometry("1180x800")
        root.minsize(980, 640)
        self.armed = False
        self.stolen: dict[str, str] = {}
        self.packet_details_by_id: dict[str, str] = {}
        self._build()
        port = self.interceptor.start()
        self.show_address(port)
        self.discovery.start()
        if self.discovery.error:
            self.say(self.discovery.error)
        self.in_background(self.interceptor.generate_keys, key_size)

    def _build(self) -> None:
        self.build_header(self.root, f"{self.name} · napadač u mreži", "#7a1f1f")
        middle = ttk.Frame(self.root, padding=(14, 10, 14, 0))
        middle.pack(fill="x")
        left = ttk.Frame(middle)
        left.pack(side="left", fill="both", expand=True)
        self.build_devices(left, "Odaberi metu")
        trap = ttk.LabelFrame(middle, text="Zamka", padding=10)
        trap.pack(side="left", fill="both", expand=True, padx=(12, 0))
        self.target_label = ttk.Label(trap, text="Meta: (nije odabrana)",
                                      font=("Helvetica", 14, "bold"))
        self.target_label.pack(anchor="w")
        row = ttk.Frame(trap)
        row.pack(anchor="w", pady=(6, 0))
        ttk.Label(row, text="Predstavi se kao:").pack(side="left")
        self.fake_name = ttk.Entry(row, width=24)
        self.fake_name.pack(side="left", padx=6)
        self.mode = tk.StringVar(value="relay")
        ttk.Radiobutton(trap, variable=self.mode, value="relay", text=(
            "Prisluškivanje i izmjena — prave ključeve prosljeđuje, otisci se poklapaju")
        ).pack(anchor="w", pady=(6, 0))
        ttk.Radiobutton(trap, variable=self.mode, value="substitute", text=(
            "Zamjena ključeva (MITM) — podmeće svoj ključ, otisci se NE poklapaju")
        ).pack(anchor="w")
        self.hold = tk.BooleanVar(value=True)
        ttk.Checkbutton(trap, variable=self.hold, text="Zadrži pakete (čekaju moju odluku)"
                        ).pack(anchor="w", pady=(6, 0))
        self.hide_target = tk.BooleanVar(value=False)
        self.hide = ttk.Checkbutton(trap, variable=self.hide_target, state="disabled", text=(
            "Sakrij metu — žrtva vidi samo jedan uređaj tog imena (mene)"))
        self.hide.pack(anchor="w")
        self.arm_btn = ttk.Button(trap, text="Postavi zamku", command=self.toggle_trap)
        self.arm_btn.pack(anchor="w", pady=(8, 0))
        folder_row = ttk.Frame(trap)
        folder_row.pack(anchor="w", pady=(6, 0))
        folder = ttk.Menubutton(folder_row, text="Folder ukradenih ▾")
        self.folder_menu = tk.Menu(folder, tearoff=False)
        self.folder_menu.add_command(
            label="", command=lambda: open_folder(self.interceptor.stolen_dir))
        self.folder_menu.add_command(label="Promijeni folder…", command=self.change_folder)
        folder["menu"] = self.folder_menu
        folder.pack(side="left")
        self._folder_label()
        self.status = tk.Label(trap, text="", anchor="w", font=("Helvetica", 13, "bold"),
                               wraplength=480, justify="left")
        self.status.pack(fill="x", pady=(6, 0))

        bottom = ttk.PanedWindow(self.root, orient="vertical")
        bottom.pack(fill="both", expand=True, padx=14, pady=(10, 14))

        packets = ttk.LabelFrame(bottom, text="Presretnuti paketi", padding=8)
        cols = (("time", "Vrijeme", 70), ("dir", "Smjer", 220), ("size", "Šifrat", 90),
                ("state", "Stanje", 470))
        self.items = ttk.Treeview(packets, columns=[c[0] for c in cols], show="headings", height=6)
        for col, text, width in cols:
            self.items.heading(col, text=text)
            self.items.column(col, width=width, anchor="w")
        for tag, color in BG.items():
            self.items.tag_configure(tag, background=color, foreground=INK)
        self.items.pack(fill="x")
        self.items.bind("<<TreeviewSelect>>", self.show_packet)
        actions = ttk.Frame(packets)
        actions.pack(fill="x", pady=(6, 0))
        for i, (action, label) in enumerate(ACTIONS.items()):
            ttk.Button(actions, text=label, command=lambda a=action: self.act(a)).grid(
                row=i // 6, column=i % 6, sticky="ew", padx=2, pady=2)
        for c in range(6):
            actions.columnconfigure(c, weight=1)
        pdet = ttk.LabelFrame(packets, text="Detalji paketa (klik na red iznad)", padding=6)
        pdet.pack(fill="both", expand=True, pady=(8, 0))
        self.packet_details = tk.Text(pdet, height=7, font=("Menlo", 13), relief="flat",
                                      background="#f9f3f3", foreground=INK, state="disabled",
                                      wrap="word")
        pscroll = ttk.Scrollbar(pdet, orient="vertical", command=self.packet_details.yview)
        self.packet_details.configure(yscrollcommand=pscroll.set)
        pscroll.pack(side="right", fill="y")
        self.packet_details.pack(side="left", fill="both", expand=True)
        bottom.add(packets, weight=3)

        seen = ttk.LabelFrame(bottom, text=f"Šta {self.name} vidi", padding=8)
        self.seen = tk.Text(seen, height=8, font=("Menlo", 12), relief="flat",
                            background="#f9f3f3", foreground=INK, state="disabled", wrap="word")
        sscroll = ttk.Scrollbar(seen, orient="vertical", command=self.seen.yview)
        self.seen.configure(yscrollcommand=sscroll.set)
        sscroll.pack(side="right", fill="y")
        self.seen.pack(side="left", fill="both", expand=True)
        bottom.add(seen, weight=2)

    def _folder_label(self) -> None:
        self.folder_menu.entryconfig(0, label=f"Otvori {short_path(self.interceptor.stolen_dir)}")

    def change_folder(self) -> None:
        path = choose_folder(self.root, "Folder za dešifrovane (ukradene) dokumente",
                             self.interceptor.stolen_dir)
        if path is None:
            return
        self.interceptor.stolen_dir = path
        self._folder_label()
        self.say(f"Ukradeni dokumenti se od sada čuvaju u {short_path(path)}")
        if self.home is not None:
            self.home.refresh()

    @property
    def folder(self) -> Path:
        return self.interceptor.stolen_dir

    def say(self, text: str) -> None:
        self.seen.config(state="normal")
        self.seen.insert("end", f"{time.strftime('%H:%M:%S')}  {text}\n")
        self.seen.see("end")
        self.seen.config(state="disabled")

    def set_status(self, text: str, color: str) -> None:
        self.status.config(text=text, fg=color)

    def show_packet(self, _event: object = None) -> None:
        selection = self.items.selection()
        text = self.packet_details_by_id.get(selection[0], "") if selection else ""
        self.packet_details.config(state="normal")
        self.packet_details.delete("1.0", "end")
        self.packet_details.insert("1.0", text)
        self.packet_details.config(state="disabled")

    def _packet_detail(self, id: str, text: str) -> None:
        self.packet_details_by_id[id] = self.packet_details_by_id.get(id, "") + text
        selection = self.items.selection()
        if selection and selection[0] == id:
            self.show_packet()

    # --- Trap ------------------------------------------------------------------------

    def connect_selected(self) -> None:
        target = self.selected_target()
        if target:
            self.choose_target(*target)

    def connect_manual(self) -> None:
        target = self.manual_target()
        if target:
            self.choose_target(target[0], target[1], "", "", "")

    def choose_target(self, host: str, port: int, name: str, fingerprint: str,
                      instance: str = "") -> None:
        if self.armed:
            messagebox.showinfo(self.name, "Prvo uklonite postojeću zamku.", parent=self.root)
            return
        self.target = (host, port, name, fingerprint, instance)
        self.target_label.config(text=f"Meta: {name or 'uređaj'} ({host}:{port})")
        self.fake_name.delete(0, "end")
        self.fake_name.insert(0, name or "DocCrypt")
        self.hide.config(state="normal" if instance else "disabled")
        if not instance:
            self.hide_target.set(False)

    def toggle_trap(self) -> None:
        if self.armed:
            self.armed = False
            self.discovery.announce(None)
            self.interceptor.disconnect()
            self.arm_btn.config(text="Postavi zamku")
            self.set_status("Zamka uklonjena.", GREY)
            return
        target = getattr(self, "target", None)
        if target is None or self.interceptor.private_key is None:
            messagebox.showinfo(self.name, "Odaberite metu (i sačekajte ključ).", parent=self.root)
            return
        host, port, _, fingerprint, instance = target
        self.interceptor.configure(host, port, self.mode.get(), self.hold.get())
        name = protocol.clean_name(self.fake_name.get())
        hide = self.hide_target.get() and bool(instance)
        # The announcement lies: the target's name and its real fingerprint. When
        # hiding, it also borrows the target's instance id, so the two rows merge
        # into one (pointing at Eve) instead of showing a suspicious duplicate.
        self.discovery.announce(name, self.interceptor.port, fingerprint,
                                instance=instance if hide else None, fast=hide)
        self.armed = True
        self.arm_btn.config(text="Ukloni zamku")
        if hide:
            self.set_status(f"Zamka postavljena i meta „{name}“ sakrivena: žrtva vidi samo "
                            f"jedan red „{name}“ koji vodi na mene. Čeka da se žrtva spoji…",
                            AMBER)
            self.say(f"Sakrivam metu: objavljujem se sa njenim instance id-om i češće, pa se "
                     f"njen red i moj spoje u jedan koji vodi na mene (otisak {fingerprint}).")
        else:
            self.set_status(f"Zamka postavljena: {self.name} se u mreži predstavlja kao „{name}“. "
                            "Čeka da se žrtva spoji…", AMBER)
            self.say(f"Objavljujem se kao „{name}“ sa tuđim otiskom {fingerprint or '(nepoznat)'} "
                     f"— objava u mreži se ničim ne provjerava.")

    def act(self, action: str) -> None:
        selection = self.items.selection()
        if not selection:
            messagebox.showinfo(self.name, "Odaberite presretnuti paket.", parent=self.root)
            return
        try:
            self.interceptor.act(selection[0], action)
        except (ValueError, DocCryptError) as exc:
            messagebox.showinfo(self.name, str(exc), parent=self.root)

    # --- Events -----------------------------------------------------------------------

    def on_keys(self, fingerprint: str, bits: int) -> None:
        self.my_fp.config(text=fingerprint)

    def on_connected(self, victim: str, target: str, mode: str) -> None:
        self.set_status(f"Žrtva {victim} je spojena; napadač ({self.name}) je proslijedio vezu na metu {target}.", RED)
        self.say(f"Nova veza: {victim} ⇄ {self.name} ⇄ {target}  (način: "
                 f"{'prisluškivanje' if mode == 'relay' else 'zamjena ključeva'})")

    def on_hello(self, side: str, name: str, real_fingerprint: str,
                 forwarded_fingerprint: str) -> None:
        if real_fingerprint == forwarded_fingerprint:
            self.say(f"Ključ od „{name}“: {real_fingerprint} — proslijeđen nepromijenjen.")
        else:
            self.say(f"Ključ od „{name}“: {real_fingerprint} — ZAMIJENJEN ključem napadača "
                     f"{forwarded_fingerprint}. Ako uporede otiske, vidjeće razliku.")

    def on_verified(self, side: str, name: str, mode: str) -> None:
        if mode == "substitute":
            self.say(f"„{name}“ je potvrdio(la) otiske koji NISU pravi — napadač ({self.name}) ostaje neprimijećen!")
            self.set_status(f"„{name}“ je prihvatio ključ napadača ({self.name}).", RED)
        else:
            self.say(f"„{name}“ je potvrdio(la) otiske (pravi ključevi, {self.name} ih ne može lažirati).")

    def on_intercepted(self, id: str, source: str, target: str, size: int, nonce: str,
                       ciphertext_sha256: str, held: bool) -> None:
        state = "ZADRŽAN — odaberite napad" if held else "proslijeđen"
        self.items.insert("", 0, iid=id, tags=("wait",), values=(
            time.strftime("%H:%M:%S"), f"{source} → {target}", human(size), state))
        self.say(f"Paket {source} → {target}: šifrat {human(size)}, nonce {nonce}, "
                 f"SHA-256(šifrat) {ciphertext_sha256[:16]}…  Sadržaj i ime fajla: nečitljivi.")
        self._packet_detail(id, f"{source} → {target}\nŠifrat: {human(size)}\nnonce: {nonce}\n"
                            f"SHA-256(šifrat): {ciphertext_sha256}\n"
                            f"Sadržaj i ime fajla: nečitljivi (šifrovano).\n")

    def on_decrypted(self, id: str, filename: str, size: int, sha256: str, path: str,
                     source: str) -> None:
        self.say(f"!!! DEŠIFROVANO — napadač ({self.name}) je pročitao dokument od „{source}“: {filename} ({human(size)}), "
                 f"SHA-256 {sha256[:16]}…, sačuvan u {path}")
        self._packet_detail(id, f"DEŠIFROVANO: {filename} ({human(size)})\nSHA-256: {sha256}\n"
                            f"Sačuvano: {path}\n")
        self.stolen[id] = filename
        if self.items.exists(id):
            values = list(self.items.item(id, "values"))
            values[3] = f"DEŠIFROVAN: {filename} — " + values[3]
            self.items.item(id, values=values, tags=("bad",))

    def on_action(self, id: str, action: str, summary: str, new_id: str | None) -> None:
        self.say(summary)
        self._packet_detail(id, summary + "\n")
        if self.items.exists(id):
            values = list(self.items.item(id, "values"))
            if action == "replay":
                values[3] += " · ponovljen"
            else:
                values[3] = ACTIONS[action]
                if id in self.stolen:
                    values[3] = f"DEŠIFROVAN: {self.stolen[id]} — {values[3]}"
            self.items.item(id, values=values, tags=("info",))

    def on_receipt(self, id: str, status: str, reason: str, by: str, action: str | None) -> None:
        accepted = status == "accepted"
        verdict = "PRIHVATIO" if accepted else f"ODBIO ({reason})"
        self.say(f"„{by}“ je {verdict} paket" + (f" [{action}]" if action else ""))
        self._packet_detail(id, f"Odgovor: „{by}“ je {verdict} paket"
                            + (f" [{action}]" if action else "") + "\n")
        if self.items.exists(id):
            values = list(self.items.item(id, "values"))
            values[3] = f"{values[3]} → {'prihvaćen' if accepted else 'ODBIJEN'}"
            # Green: the protection worked. Red: an attack got through.
            if not accepted:
                tag = "ok"
            elif action in (None, ACTIONS["forward"]) and self.interceptor.mode == "relay":
                tag = "info"
            else:
                tag = "bad"
            self.items.item(id, values=values, tags=(tag,))

    def on_disconnected(self) -> None:
        self.say("Veza žrtve je prekinuta.")
        if self.armed:
            self.set_status("Zamka i dalje stoji; čeka sljedeću žrtvu…", AMBER)

    def stop_network(self) -> None:
        self.interceptor.stop()
        super().stop_network()


# --- Home window ----------------------------------------------------------------------

COMMANDS_HELP = """\
Pokretanje (komandna linija)

  doccrypt-app                     početni prozor, bez napadača
  doccrypt-app --eve               početni prozor u načinu sa napadačem
                                   i odmah otvoren prozor „Eve“
  doccrypt-app --name Alice        odmah otvori prozor uređaja „Alice“
  doccrypt-app --name Alice --name Bob
                                   više uređaja odjednom
  doccrypt-app --demo              odmah otvori Alice i Bob
  doccrypt-app --demo --eve        odmah otvori Alice, Bob i Eve
  python -m doccrypt.app ...       isto, bez instalirane komande

Opcije

  --key-size 3072                  RSA ključ za nove prozore (2048–16384)
  --backend python|bitsliced|c     verzija implementacije
  --port 47801                     TCP port prvog uređaja (zauzet -> slobodan)
  --relay HOST:PORT                adresa relej servera (default 127.0.0.1:47900,
                                   ili DOCCRYPT_RELAY)
  --relay-server                   odmah pokreni relej server u aplikaciji
  --data-dir FOLDER                osnovni folder; uređaj čuva u <FOLDER>/<ime>/primljeno,
                                   Eve u <FOLDER>/<ime>/ukradeno
                                   (default ~/DocCrypt, ili DOCCRYPT_APP_DIR)
  -h, --help                       ispis opcija

Sve isto se može i u aplikaciji

  Početni prozor     način rada (bez/sa napadačem), verzija implementacije,
                     relej server (adresa, pokreni/zaustavi ovdje),
                     novi prozor (uloga, ime, ključ, osnovni folder — Odaberi…),
                     brzi start, otvoreni prozori (prikaži, zatvori, otvori folder)
  Meni Prozor        novi uređaj, nova Eve, početni prozor   (Cmd/Ctrl+N)
  Prozor uređaja     spajanje: Lokalna mreža (lista ili IP:port) ili
                     Preko servera (server, kod sobe, Nova soba), poređenje otisaka,
                     slanje dokumenata, Ključ ▾ (novi, sačuvaj, učitaj),
                     Folder ▾ (otvori, promijeni folder primljenih),
                     detalji paketa (klik na red)
  Prozor Eve         meta, lažno ime, način napada, zamka, akcije nad paketima,
                     Folder ukradenih ▾ (otvori, promijeni)

Na više računara: na svakom pokrenite doccrypt-app; uređaji se sami
pronađu u lokalnoj mreži (UDP 47800), a adresa se može upisati i ručno.

Preko interneta (različite mreže): na računaru koji oba vide pokrenite
  doccrypt-relay [--port 47900]      (ili „Pokreni server ovdje“ u aplikaciji)
pa u prozoru uređaja, kartica „Preko servera“: ista adresa servera i isti
kod sobe na obje strane. Server vidi samo šifrovane i potpisane pakete.
"""

DEVICE_NAMES = ("Alice", "Bob", "Carol", "Dave")


def default_relay() -> str:
    """Relay server address to start with: ``--relay``/``DOCCRYPT_RELAY`` or this computer."""
    return os.environ.get("DOCCRYPT_RELAY") or f"127.0.0.1:{protocol.DEFAULT_RELAY_PORT}"


class Home:
    """The application's main window: mode, settings and the open windows."""

    def __init__(self, root: tk.Tk, attacker: bool, key_size: int, port: int) -> None:
        self.root = root
        self.first_port = port
        self.windows: list[Base] = []
        root.title("DocCrypt")
        root.geometry("680x880")
        root.minsize(600, 720)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        self.base_dir = default_base_dir()
        self.attacker = tk.BooleanVar(value=attacker)
        self.role = tk.StringVar(value="peer")
        self.key_var = tk.StringVar(value=str(key_size))
        self.relay: RelayServer | None = None
        self._build()
        self._menus()
        self.show_base()
        self.mode_changed()

    # --- Layout ----------------------------------------------------------------------

    def _build(self) -> None:
        root = self.root
        top = tk.Frame(root, bg="#1f3a5f", padx=14, pady=10)
        top.pack(fill="x")
        tk.Label(top, text="DocCrypt", fg="white", bg="#1f3a5f",
                 font=("Helvetica", 20, "bold")).pack(anchor="w")
        tk.Label(top, text="Šifrovano i potpisano slanje dokumenata", fg="white",
                 bg="#1f3a5f").pack(anchor="w")

        mode = ttk.LabelFrame(root, text="Način rada", padding=10)
        mode.pack(fill="x", padx=14, pady=(10, 0))
        ttk.Radiobutton(mode, variable=self.attacker, value=False, command=self.mode_changed,
                        text="Bez napadača: samo uređaji koji šalju i primaju").pack(anchor="w")
        ttk.Radiobutton(mode, variable=self.attacker, value=True, command=self.mode_changed,
                        text="Sa napadačem: dozvoljen i prozor Eve (napadač u mreži)"
                        ).pack(anchor="w")
        row = ttk.Frame(mode)
        row.pack(anchor="w", pady=(8, 0))
        ttk.Label(row, text="Verzija implementacije:").pack(side="left")
        self.backend_var = tk.StringVar(value=backend.current())
        combo = ttk.Combobox(row, textvariable=self.backend_var, state="readonly",
                             values=backend.available(), width=11)
        combo.pack(side="left", padx=6)
        combo.bind("<<ComboboxSelected>>", lambda _e: self.set_backend(self.backend_var.get()))
        self.backend_desc = ttk.Label(mode, foreground=GREY,
                                      text=backend.DESCRIPTIONS[backend.current()])
        self.backend_desc.pack(anchor="w")

        relay = ttk.LabelFrame(root, text="Povezivanje preko interneta (relej server)", padding=10)
        relay.pack(fill="x", padx=14, pady=(10, 0))
        row = ttk.Frame(relay)
        row.pack(anchor="w")
        ttk.Label(row, text="Server:").pack(side="left")
        self.relay_entry = ttk.Entry(row, width=24)
        self.relay_entry.insert(0, default_relay())
        self.relay_entry.pack(side="left", padx=6)
        self.relay_btn = ttk.Button(row, text="Pokreni server ovdje", command=self.toggle_relay)
        self.relay_btn.pack(side="left")
        self.relay_status = ttk.Label(relay, foreground=GREY, wraplength=600, text=(
            "U lokalnoj mreži uređaji se nađu sami. Ako nisu u istoj mreži, oba se spoje na "
            "isti relej server (kartica „Preko servera“ u prozoru uređaja)."))
        self.relay_status.pack(anchor="w", pady=(6, 0))

        quick = ttk.LabelFrame(root, text="Brzi start", padding=10)
        quick.pack(fill="x", padx=14, pady=(10, 0))
        ttk.Button(quick, text="Alice i Bob",
                   command=lambda: self.open_many(["Alice", "Bob"])).pack(side="left")
        self.quick_eve = ttk.Button(quick, text="Alice, Bob i Eve",
                                    command=lambda: self.open_many(["Alice", "Bob"], eve=True))
        self.quick_eve.pack(side="left", padx=6)

        new = ttk.LabelFrame(root, text="Novi prozor", padding=10)
        new.pack(fill="x", padx=14, pady=(10, 0))
        roles = ttk.Frame(new)
        roles.pack(anchor="w")
        ttk.Label(roles, text="Uloga:").pack(side="left")
        ttk.Radiobutton(roles, variable=self.role, value="peer", text="Uređaj (šalje i prima)",
                        command=self.suggest_name).pack(side="left", padx=6)
        self.eve_radio = ttk.Radiobutton(roles, variable=self.role, value="eve",
                                         text="Napadač (Eve)", command=self.suggest_name)
        self.eve_radio.pack(side="left")
        form = ttk.Frame(new)
        form.pack(anchor="w", pady=(8, 0))
        ttk.Label(form, text="Ime:").grid(row=0, column=0, sticky="w")
        self.name_entry = ttk.Entry(form, width=24)
        self.name_entry.grid(row=0, column=1, sticky="w", padx=6)
        ttk.Label(form, text="RSA ključ:").grid(row=0, column=2, sticky="w", padx=(12, 0))
        ttk.Combobox(form, textvariable=self.key_var, values=[str(b) for b in KEY_SIZES],
                     width=7).grid(row=0, column=3, sticky="w", padx=6)
        ttk.Button(form, text="Otvori prozor", command=self.open_from_form).grid(
            row=0, column=4, padx=(12, 0))
        ttk.Label(form, text="Folder:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.base_label = ttk.Label(form, text="", width=40)
        self.base_label.grid(row=1, column=1, columnspan=3, sticky="w", padx=6, pady=(8, 0))
        ttk.Button(form, text="Odaberi…", command=self.change_base).grid(
            row=1, column=4, padx=(12, 0), pady=(8, 0), sticky="ew")
        self.name_entry.bind("<Return>", lambda _e: self.open_from_form())
        ttk.Label(new, foreground=GREY, wraplength=580, text=(
            "Svaki prozor je jedan uređaj sa svojim ključem, portom i folderom; prozori "
            "se međusobno nalaze kao da su na različitim računarima. Novi prozor čuva "
            "fajlove u <folder>/<ime>/primljeno (Eve: …/ukradeno); folder se može "
            "promijeniti i kasnije, u samom prozoru.")).pack(anchor="w", pady=(6, 0))

        opened = ttk.LabelFrame(root, text="Otvoreni prozori", padding=10)
        opened.pack(fill="both", expand=True, padx=14, pady=(10, 0))
        self.tree = ttk.Treeview(opened, columns=("name", "role", "port", "folder"),
                                 show="headings", height=5)
        for col, text, width in (("name", "Ime", 110), ("role", "Uloga", 90),
                                 ("port", "TCP port", 80), ("folder", "Folder", 300)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Double-1>", lambda _e: self.show_selected())
        buttons = ttk.Frame(opened)
        buttons.pack(fill="x", pady=(6, 0))
        ttk.Button(buttons, text="Prikaži", command=self.show_selected).pack(side="left")
        ttk.Button(buttons, text="Zatvori", command=self.close_selected).pack(side="left", padx=6)
        ttk.Button(buttons, text="Otvori folder", command=self.open_selected_folder
                   ).pack(side="left")

        bottom = ttk.Frame(root, padding=(14, 8, 14, 12))
        bottom.pack(fill="x")
        ttk.Button(bottom, text="Komande i opcije…", command=self.show_help).pack(side="left")
        ttk.Button(bottom, text="Izlaz", command=self.quit).pack(side="right")

    def _menus(self) -> None:
        bar = tk.Menu(self.root)
        windows = tk.Menu(bar, tearoff=False)
        accel = "Cmd+N" if sys.platform == "darwin" else "Ctrl+N"
        windows.add_command(label="Novi uređaj", accelerator=accel,
                            command=lambda: self.open_window("peer"))
        windows.add_command(label="Nova Eve (napadač)", command=lambda: self.open_window("eve"))
        windows.add_separator()
        windows.add_command(label="Početni prozor", command=self.show_home)
        bar.add_cascade(label="Prozor", menu=windows)
        help_menu = tk.Menu(bar, tearoff=False)
        help_menu.add_command(label="Komande i opcije…", command=self.show_help)
        bar.add_cascade(label="Pomoć", menu=help_menu)
        self.windows_menu = windows
        self.menubar = bar
        self.root.config(menu=bar)
        key = "<Command-n>" if sys.platform == "darwin" else "<Control-n>"
        self.root.bind_all(key, lambda _e: self.open_window("peer"))

    # --- Mode and settings -----------------------------------------------------------

    def mode_changed(self) -> None:
        eves = [w for w in self.windows if isinstance(w, EveApp)]
        if not self.attacker.get() and eves:
            if not messagebox.askyesno("DocCrypt", "Način bez napadača zatvara prozore Eve. "
                                       "Nastaviti?", parent=self.root):
                self.attacker.set(True)
                return
            for window in eves:
                window.close()
        state = "normal" if self.attacker.get() else "disabled"
        self.eve_radio.config(state=state)
        self.quick_eve.config(state=state)
        self.windows_menu.entryconfig("Nova Eve (napadač)", state=state)
        if not self.attacker.get() and self.role.get() == "eve":
            self.role.set("peer")
        self.suggest_name()

    def set_backend(self, name: str) -> None:
        os.environ["DOCCRYPT_BACKEND"] = name
        self.backend_var.set(name)
        self.backend_desc.config(text=backend.DESCRIPTIONS[name])
        for window in self.windows:
            if isinstance(window, PeerApp):
                window.backend_var.set(name)
                window.backend_desc.config(text=backend.DESCRIPTIONS[name])

    def relay_address(self) -> str:
        return self.relay_entry.get().strip()

    def toggle_relay(self) -> None:
        if self.relay is not None:
            self.relay.stop()
            self.relay = None
            self.relay_btn.config(text="Pokreni server ovdje")
            self.relay_status.config(text="Relej server je zaustavljen.")
            return
        server = RelayServer(port=protocol.DEFAULT_RELAY_PORT)
        try:
            server.start()
        except OSError:
            server = RelayServer(port=0)  # the usual port is taken
            try:
                server.start()
            except OSError as exc:
                messagebox.showerror("DocCrypt", f"Server nije pokrenut: {exc}", parent=self.root)
                return
        self.relay = server
        address = f"{local_address()}:{server.port}"
        self.relay_entry.delete(0, "end")
        self.relay_entry.insert(0, address)
        for window in self.windows:
            if isinstance(window, PeerApp) and window.peer.session is None:
                window.relay_entry.delete(0, "end")
                window.relay_entry.insert(0, address)
        self.relay_btn.config(text="Zaustavi server")
        self.relay_status.config(text=(
            f"Relej server radi na {address} (TCP). Drugi računari upisuju ovu adresu; "
            "za pristup sa interneta port mora biti dostupan (javni server ili "
            "prosljeđivanje porta)."))

    def show_base(self) -> None:
        self.base_label.config(text=short_path(self.base_dir))

    def change_base(self) -> None:
        path = choose_folder(self.root, "Osnovni folder za nove prozore", self.base_dir)
        if path is not None:
            self.base_dir = path
            self.show_base()

    def names(self) -> set[str]:
        return {window.name for window in self.windows}

    def free_name(self, role: str) -> str:
        if role == "eve":
            candidates = ["Eve"] + [f"Eve {n}" for n in range(2, 100)]
        else:
            candidates = list(DEVICE_NAMES) + [f"Uređaj {n}" for n in range(len(DEVICE_NAMES) + 1, 100)]
        taken = self.names()
        return next(name for name in candidates if name not in taken)

    def suggest_name(self) -> None:
        self.name_entry.delete(0, "end")
        self.name_entry.insert(0, self.free_name(self.role.get()))

    def key_size(self) -> int | None:
        try:
            bits = int(self.key_var.get())
        except ValueError:
            bits = 0
        if not 2048 <= bits <= 16384 or bits % 2:
            messagebox.showerror("DocCrypt", "RSA ključ mora biti paran broj bita, 2048–16384.",
                                 parent=self.root)
            return None
        return bits

    # --- Windows -----------------------------------------------------------------------

    def open_from_form(self) -> None:
        self.open_window(self.role.get(), self.name_entry.get())

    def open_many(self, names: list[str], eve: bool = False) -> None:
        for name in names:
            if name not in self.names():
                self.open_window("peer", name)
        if eve and self.attacker.get() and "Eve" not in self.names():
            self.open_window("eve", "Eve")

    def open_window(self, role: str, name: str | None = None) -> Base | None:
        if role == "eve" and not self.attacker.get():
            messagebox.showinfo("DocCrypt", "Eve je dostupna samo u načinu „Sa napadačem“.",
                                parent=self.root)
            return None
        bits = self.key_size()
        if bits is None:
            return None
        name = protocol.clean_name(name or self.free_name(role))
        if name in self.names():
            messagebox.showerror("DocCrypt", f"Prozor „{name}“ je već otvoren; izaberite drugo ime.",
                                 parent=self.root)
            return None
        window = tk.Toplevel(self.root)
        window.config(menu=self.menubar)
        offset = 30 * (len(self.windows) % 8)
        window.geometry(f"+{60 + offset}+{40 + offset}")
        try:
            if role == "eve":
                app: Base = EveApp(window, self.data_dir(name), 0, bits, name=name)
            else:
                port = self.first_port if not any(isinstance(w, PeerApp) for w in self.windows) else 0
                app = PeerApp(window, name, self.data_dir(name), port, bits, home=self)
        except OSError as exc:
            window.destroy()
            messagebox.showerror("DocCrypt", f"Prozor nije otvoren: {exc}", parent=self.root)
            return None
        app.home = self
        self.windows.append(app)
        window.bind("<Destroy>", lambda e, a=app: self.forget(a) if e.widget is a.root else None,
                    add="+")
        self.refresh()
        self.suggest_name()
        return app

    def data_dir(self, name: str) -> Path:
        return self.base_dir / protocol.safe_filename(name)

    def forget(self, app: Base) -> None:
        if app in self.windows:
            self.windows.remove(app)
            if self.tree.winfo_exists():  # not while the whole application is closing
                self.refresh()
                self.suggest_name()

    def refresh(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for i, window in enumerate(self.windows):
            self.tree.insert("", "end", iid=str(i), values=(
                window.name, window.role, window.port or "—", short_path(window.folder)))

    def selected(self) -> Base | None:
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("DocCrypt", "Odaberite prozor iz liste.", parent=self.root)
            return None
        return self.windows[int(selection[0])]

    def show_selected(self) -> None:
        window = self.selected()
        if window is not None:
            window.root.deiconify()
            window.root.lift()
            window.root.focus_force()

    def open_selected_folder(self) -> None:
        window = self.selected()
        if window is not None:
            open_folder(window.folder)

    def close_selected(self) -> None:
        window = self.selected()
        if window is not None:
            window.close()

    def show_home(self) -> None:
        self.root.deiconify()
        self.root.lift()

    def show_help(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("DocCrypt — komande i opcije")
        win.geometry("700x620")
        text = tk.Text(win, font=("Menlo", 12), relief="flat", padx=12, pady=10,
                       background="#f6f7f9", foreground=INK, wrap="none")
        text.insert("1.0", COMMANDS_HELP)
        text.config(state="disabled")
        text.pack(fill="both", expand=True)
        ttk.Button(win, text="Zatvori", command=win.destroy).pack(pady=8)

    def quit(self) -> None:
        if self.windows and not messagebox.askyesno(
                "DocCrypt", "Zatvoriti aplikaciju i sve otvorene prozore?", parent=self.root):
            return
        for window in list(self.windows):
            window.close()
        if self.relay is not None:
            self.relay.stop()
        self.root.destroy()


# --- Entry point --------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="doccrypt-app",
        description="DocCrypt: šifrovano i potpisano slanje dokumenata. Bez opcija otvara "
                    "početni prozor iz kog se otvaraju uređaji (i Eve u načinu sa napadačem).")
    parser.add_argument("--eve", action="store_true",
                        help="način sa napadačem: dozvoli Eve i odmah otvori njen prozor")
    parser.add_argument("--name", action="append", default=[], metavar="IME",
                        help="odmah otvori prozor uređaja sa ovim imenom (može više puta)")
    parser.add_argument("--demo", action="store_true",
                        help="odmah otvori uređaje Alice i Bob (sa --eve i Eve)")
    parser.add_argument("--port", type=int, default=protocol.DEFAULT_PORT,
                        help=f"TCP port prvog uređaja (default {protocol.DEFAULT_PORT}; "
                             "zauzet -> slobodan)")
    parser.add_argument("--data-dir", type=Path, metavar="FOLDER",
                        help="osnovni folder; svaki prozor koristi <FOLDER>/<ime> "
                             "(default ~/DocCrypt); mijenja se i u aplikaciji")
    parser.add_argument("--relay", metavar="HOST:PORT",
                        help=f"adresa relej servera (default 127.0.0.1:{protocol.DEFAULT_RELAY_PORT})")
    parser.add_argument("--relay-server", action="store_true",
                        help="odmah pokreni relej server u aplikaciji")
    parser.add_argument("--key-size", type=int, default=3072,
                        help="veličina RSA ključa u bitima za nove prozore (default 3072)")
    parser.add_argument("--backend", choices=backend.NAMES,
                        help="verzija implementacije (default: najbrža dostupna)")
    args = parser.parse_args(argv)
    if not 2048 <= args.key_size <= 16384 or args.key_size % 2:
        parser.error("--key-size mora biti paran broj između 2048 i 16384")
    if args.backend:
        os.environ["DOCCRYPT_BACKEND"] = args.backend
    if args.data_dir:
        os.environ["DOCCRYPT_APP_DIR"] = str(args.data_dir.expanduser())
    if args.relay:
        try:
            protocol.parse_address(args.relay, protocol.DEFAULT_RELAY_PORT)
        except ValueError as exc:
            parser.error(f"--relay: {exc}")
        os.environ["DOCCRYPT_RELAY"] = args.relay

    root = tk.Tk()
    home = Home(root, attacker=args.eve, key_size=args.key_size, port=args.port)
    if args.relay_server:
        home.toggle_relay()
    names = list(args.name) + (["Alice", "Bob"] if args.demo else [])
    for name in dict.fromkeys(names):
        home.open_window("peer", name)
    if args.eve:
        home.open_window("eve", "Eve")
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
