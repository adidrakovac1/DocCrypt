"""Desktop application windows: home window, windows inside the app, command line."""

from __future__ import annotations

import gc
import time

import pytest

from doccrypt.app import gui
from doccrypt.crypto.primitives import backend


def test_help_lists_every_option(capsys):
    with pytest.raises(SystemExit):
        gui.main(["--help"])
    out = capsys.readouterr().out
    for option in ("--eve", "--name", "--demo", "--port", "--data-dir", "--key-size", "--backend",
                   "--relay", "--relay-server"):
        assert option in out
        assert option in gui.COMMANDS_HELP


@pytest.mark.parametrize("bits", ["1024", "3073", "20000"])
def test_bad_key_size_is_refused(bits):
    with pytest.raises(SystemExit):
        gui.main(["--key-size", bits])


@pytest.fixture
def home(tmp_path, monkeypatch):
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    monkeypatch.setenv("DOCCRYPT_APP_DIR", str(tmp_path))
    monkeypatch.setenv("DOCCRYPT_BACKEND", backend.current())
    made = []

    def make(attacker: bool) -> gui.Home:
        app = gui.Home(root, attacker=attacker, key_size=2048, port=0)
        made.append(app)
        return app

    yield make
    for app in made:
        for window in list(app.windows):
            window.close()
        if app.relay is not None:
            app.relay.stop()
    made.clear()
    root.destroy()
    gc.collect()  # free Tk variables here, in the main thread, not later in another test


def test_windows_open_inside_the_app(home):
    app = home(attacker=True)
    app.open_many(["Alice", "Bob"], eve=True)
    app.root.update()
    assert [(w.name, w.role) for w in app.windows] == [
        ("Alice", "Uređaj"), ("Bob", "Uređaj"), ("Eve", "Napadač")]
    ports = [w.port for w in app.windows]
    assert all(ports) and len(set(ports)) == 3
    assert app.free_name("peer") == "Carol"
    assert app.free_name("eve") == "Eve 2"
    assert len(app.tree.get_children()) == 3

    app.windows[1].close()  # closing a window removes it from the list
    app.root.update()
    assert [w.name for w in app.windows] == ["Alice", "Eve"]
    assert app.free_name("peer") == "Bob"


def test_without_attacker_eve_is_not_offered(home):
    app = home(attacker=False)
    assert str(app.eve_radio.cget("state")) == "disabled"
    assert str(app.quick_eve.cget("state")) == "disabled"
    app.open_many(["Alice", "Bob"], eve=True)  # eve=True is ignored without attacker mode
    app.root.update()
    assert [w.role for w in app.windows] == ["Uređaj", "Uređaj"]


def test_backend_is_one_setting_for_all_windows(home):
    app = home(attacker=False)
    app.open_many(["Alice", "Bob"])
    app.windows[0].backend_var.set("python")
    app.windows[0].change_backend()
    assert backend.current() == "python"
    assert app.backend_var.get() == "python"
    assert app.windows[1].backend_var.get() == "python"


def test_new_windows_use_the_chosen_base_folder(home, tmp_path):
    app = home(attacker=True)
    app.base_dir = tmp_path / "izbor"
    app.open_many(["Alice"], eve=True)
    alice, eve = app.windows
    assert alice.peer.received_dir == tmp_path / "izbor" / "Alice" / "primljeno"
    assert eve.interceptor.stolen_dir == tmp_path / "izbor" / "Eve" / "ukradeno"
    folders = [app.tree.item(i, "values")[3] for i in app.tree.get_children()]
    assert folders == [str(alice.folder), str(eve.folder)]


def pump(app, condition, timeout=30.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        app.root.update()
        time.sleep(0.02)


def test_windows_connect_through_a_relay_started_in_the_app(home):
    app = home(attacker=False)
    app.open_many(["Alice", "Bob"])
    alice, bob = app.windows
    assert [alice.connection_tabs.tab(i, "text") for i in range(2)] == [
        "Lokalna mreža", "Preko servera (relej)"]
    app.toggle_relay()
    assert app.relay is not None
    address = f"{gui.local_address()}:{app.relay.port}"
    assert app.relay_address() == address == alice.relay_entry.get() == bob.relay_entry.get()

    pump(app, lambda: alice.peer.private_key and bob.peer.private_key)
    alice.new_room()
    room = alice.room_entry.get()
    bob.room_entry.insert(0, room.upper())  # codes are read out loud: case does not matter
    alice.connect_relay()
    pump(app, lambda: alice.peer.relay_waiting)
    bob.connect_relay()
    pump(app, lambda: alice.peer.session and bob.peer.session
         and "soba" in str(bob.peer_label.cget("text")))
    assert room in str(alice.relay_status.cget("text"))
    app.toggle_relay()  # stopping the server ends the connection
    assert app.relay is None
    pump(app, lambda: alice.peer.session is None and bob.peer.session is None)
