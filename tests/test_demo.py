"""Smoke test: the terminal demo completes and rejects every attack."""

from __future__ import annotations

import re

import pytest

from doccrypt.demo import main


def _run(workdir, *extra):
    return main(["--size", "4KiB", "--key-size", "2048", "--workdir", str(workdir), *extra])


def test_demo_runs_successfully(tmp_path, capsys):
    code = _run(tmp_path, "--no-report")
    out = capsys.readouterr().out
    assert code == 0
    assert "svi napadi odbijeni" in out
    assert "PRIHVAĆEN" not in out
    assert (tmp_path / "bob" / "primljeno.bin").exists()
    assert not (tmp_path / "eve" / "izlaz.bin").exists()
    assert not (tmp_path / "results").exists()


@pytest.mark.parametrize("compare", [True, False])
def test_demo_steps_are_numbered_without_gaps(tmp_path, capsys, compare):
    _run(tmp_path, "--no-report", *(() if compare else ("--no-compare",)))
    out = capsys.readouterr().out
    numbers = [int(m) for m in re.findall(r"▸ (\d+)\. ", out)]
    assert numbers == list(range(1, len(numbers) + 1))
    assert len(numbers) == (6 if compare else 5)


def test_each_run_writes_new_report(tmp_path):
    assert _run(tmp_path) == 0
    assert _run(tmp_path) == 0

    reports = sorted((tmp_path / "results").glob("rezultat-*.txt"))
    assert len(reports) == 2
    text = reports[0].read_text("utf-8")
    assert "4.0 KiB (4096 B)" in text
    assert "AES-256-GCM" in text
    assert "RSA-OAEP-SHA256 (RSA-2048)" in text
    assert "RSA-PSS-SHA256 (RSA-2048)" in text
    assert "Enkripcija" in text and "Dekripcija" in text
    assert text.count("[ODBIJEN]") == 9
    assert "svi napadi odbijeni" in text


def test_demo_compares_with_library(tmp_path, capsys):
    pytest.importorskip("cryptography")
    assert _run(tmp_path) == 0
    out = capsys.readouterr().out
    assert "Biblioteka dešifruje i provjerava paket naše implementacije" in out
    assert "Biblioteka" in out and "Ubrzanje vs. osnovna" in out
    assert "Osnovna" in out and "Bitsliced" in out
    text = next((tmp_path / "results").glob("rezultat-*.txt")).read_text("utf-8")
    assert "Biblioteka dešifruje i provjerava naš paket: DA" in text
    assert "Enkripcija" in text and " ms " in text


def test_demo_runs_with_each_backend(tmp_path):
    from doccrypt.crypto.primitives import backend

    for name in backend.available():
        assert _run(tmp_path / name, "--backend", name, "--no-compare", "--no-report") == 0
