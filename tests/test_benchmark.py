"""Benchmark runner, reports and the ``doccrypt-benchmark`` command."""

from __future__ import annotations

import csv

import pytest

from doccrypt.benchmark import (
    KEYGEN_PHASE,
    REFERENCE,
    TOTAL_PHASES,
    WORKFLOW_PHASES,
    BenchmarkResult,
    PhaseTiming,
    benchmark_document,
    measure_phase,
    run_benchmark,
)
from doccrypt.benchmark import cli, reference
from doccrypt.benchmark.runner import iterations_for
from doccrypt.crypto.primitives import backend
from doccrypt.reports import (
    phase_stats,
    plot_benchmark_results,
    plot_hybrid_totals,
    summary_text,
    write_benchmark_summary,
)
from doccrypt.reports.summary import CSV_HEADER, format_seconds, format_size

ALL_PHASES = (*WORKFLOW_PHASES, *TOTAL_PHASES)


def _result(size: int, implementation: str = "c", samples=(0.001, 0.002, 0.003)) -> BenchmarkResult:
    timings = tuple(PhaseTiming(p, tuple(samples)) for p in ALL_PHASES)
    return BenchmarkResult(size, len(samples), timings, implementation, 2048)


# --- measure_phase ---------------------------------------------------------

def test_measure_phase_returns_last_result_and_one_sample_per_iteration():
    calls = []
    result, timing = measure_phase("x", lambda: calls.append(1) or len(calls), iterations=4)
    assert result == 4
    assert timing.phase == "x"
    assert len(timing.samples_seconds) == 4
    assert all(s >= 0 for s in timing.samples_seconds)


@pytest.mark.parametrize("bad", [0, -1, 1.5, True, "3"])
def test_measure_phase_rejects_non_positive_iterations(bad):
    with pytest.raises(ValueError):
        measure_phase("x", lambda: None, iterations=bad)


def test_measure_phase_propagates_errors():
    def boom():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        measure_phase("x", boom, iterations=2)


# --- benchmark_document ----------------------------------------------------

@pytest.mark.parametrize("name", backend.available())
def test_benchmark_document_records_every_phase(name, sender_keys, recipient_keys):
    document = b"benchmark " * 300
    with backend.use(name):
        result = benchmark_document(document, recipient_keys[1], recipient_keys[0],
                                    sender_keys[0], sender_keys[1], iterations=2)
    assert result.input_size_bytes == len(document)
    assert result.implementation == name
    assert result.key_size == 2048
    assert [t.phase for t in result.phase_timings] == list(ALL_PHASES)
    assert all(len(t.samples_seconds) == 2 for t in result.phase_timings)


def test_benchmark_document_without_totals(sender_keys, recipient_keys):
    result = benchmark_document(b"abc", recipient_keys[1], recipient_keys[0],
                                sender_keys[0], sender_keys[1], iterations=1,
                                include_totals=False)
    assert [t.phase for t in result.phase_timings] == list(WORKFLOW_PHASES)


def test_benchmark_document_rejects_bad_iterations(sender_keys, recipient_keys):
    with pytest.raises(ValueError):
        benchmark_document(b"abc", recipient_keys[1], recipient_keys[0],
                           sender_keys[0], sender_keys[1], iterations=0)


@pytest.mark.skipif(not reference.available(), reason="cryptography is not installed")
def test_reference_records_the_same_phases(sender_keys, recipient_keys):
    result = reference.benchmark_document(b"x" * 5000, recipient_keys[0], sender_keys[0],
                                          iterations=2)
    assert result.implementation == REFERENCE
    assert [t.phase for t in result.phase_timings] == list(ALL_PHASES)


def test_iterations_for_slow_original_version():
    assert iterations_for("python", 2 * 1024 * 1024, 5) == 1
    assert iterations_for("python", 1024 * 1024, 5) == 5
    assert iterations_for("c", 2 * 1024 * 1024, 5) == 5


# --- run_benchmark ---------------------------------------------------------

def test_run_benchmark_covers_sizes_implementations_and_keygen():
    seen = []
    results = run_benchmark([0, 3000], implementations=["bitsliced"], key_size=2048,
                            iterations=1, include_keygen=True, progress=seen.append)
    assert seen == results
    keygen = [r for r in results if r.timing(KEYGEN_PHASE) is not None]
    docs = [r for r in results if r.timing(KEYGEN_PHASE) is None]
    expected = ["bitsliced"] + ([REFERENCE] if reference.available() else [])
    assert [r.implementation for r in keygen] == expected
    assert sorted({r.input_size_bytes for r in docs}) == [0, 3000]
    assert [r.implementation for r in docs if r.input_size_bytes == 3000] == expected


def test_run_benchmark_skips_python_above_limit():
    results = run_benchmark([100, 5000], implementations=["python"], key_size=2048,
                            iterations=1, include_reference=False, max_python_size=1000)
    assert [r.input_size_bytes for r in results] == [100]


@pytest.mark.parametrize("kwargs", [
    {"sizes": []},
    {"sizes": [-1]},
    {"sizes": [10], "implementations": ["nope"]},
    {"sizes": [10], "iterations": 0},
])
def test_run_benchmark_rejects_bad_arguments(kwargs):
    with pytest.raises(ValueError):
        run_benchmark(**kwargs)


# --- statistics and summary ------------------------------------------------

def test_phase_stats():
    stats = phase_stats([4.0, 1.0, 3.0, 2.0, 5.0])
    assert (stats.count, stats.median, stats.minimum, stats.maximum) == (5, 3.0, 1.0, 5.0)
    assert stats.p10 == pytest.approx(1.4)
    assert stats.p90 == pytest.approx(4.6)
    assert stats.mean == 3.0
    assert phase_stats([2.0]).p10 == phase_stats([2.0]).p90 == 2.0
    with pytest.raises(ValueError):
        phase_stats([])


@pytest.mark.parametrize("seconds, text", [
    (0.0000042, "4,2 µs"), (0.00037, "0,37 ms"), (0.012, "12,0 ms"), (1.294, "1,29 s")])
def test_format_seconds(seconds, text):
    assert format_seconds(seconds) == text


def test_format_size():
    assert [format_size(s) for s in (1024, 10 * 1024**2, 1024**3, 1000, 251_290_000)] == [
        "1 KiB", "10 MiB", "1 GiB", "1000 B", "251,29 MB"]


def test_summary_csv_keeps_every_sample(tmp_path):
    results = [_result(1024), _result(1024, "python", (0.5,))]
    path = write_benchmark_summary(results, tmp_path / "samples.csv")
    rows = list(csv.reader(path.open(encoding="utf-8")))
    assert tuple(rows[0]) == CSV_HEADER
    assert len(rows) - 1 == len(ALL_PHASES) * (3 + 1)
    assert rows[1][:4] == ["c", "2048", "1024", "sign"]
    assert float(rows[1][5]) == 0.001


def test_summary_text_has_medians_and_ranges(tmp_path):
    results = [_result(1024), _result(1024, REFERENCE), _result(2048)]
    path = write_benchmark_summary(results, tmp_path / "summary.txt", header=["NASLOV"])
    text = path.read_text(encoding="utf-8")
    assert text.startswith("NASLOV")
    assert "Dokument 1 KiB" in text and "Dokument 2 KiB" in text
    assert "medijana" in text and "p10–p90" in text
    assert "Hibridna enkripcija" in text and "2,00 ms" in text
    assert "Biblioteka (OpenSSL)" in text


def test_summary_requires_results(tmp_path):
    with pytest.raises(ValueError):
        write_benchmark_summary([], tmp_path / "x.txt")


def test_summary_never_contains_document_bytes(sender_keys, recipient_keys):
    secret = b"TAJNI-SADRZAJ-" * 50
    result = benchmark_document(secret, recipient_keys[1], recipient_keys[0],
                                sender_keys[0], sender_keys[1], iterations=1)
    assert "TAJNI" not in summary_text([result])


# --- plots -----------------------------------------------------------------

def test_plots_write_png_and_pdf(tmp_path):
    results = [_result(s, n) for s in (1024, 1024**2) for n in ("bitsliced", "c", REFERENCE)]
    for plot, name in ((plot_benchmark_results, "phases.png"), (plot_hybrid_totals, "hybrid.png")):
        path = plot(results, tmp_path / name)
        assert path.read_bytes().startswith(b"\x89PNG")
        assert path.with_suffix(".pdf").read_bytes().startswith(b"%PDF")


def test_plots_reject_results_without_sizes(tmp_path):
    keygen_only = [BenchmarkResult(0, 1, (PhaseTiming(KEYGEN_PHASE, (1.0,)),), "c", 2048)]
    for plot in (plot_benchmark_results, plot_hybrid_totals):
        with pytest.raises(ValueError):
            plot(keygen_only, tmp_path / "x.png")
        with pytest.raises(ValueError):
            plot([], tmp_path / "x.png")


# --- command line ----------------------------------------------------------

def test_cli_writes_csv_summary_and_plots(tmp_path, capsys):
    cli.main(["--sizes", "1KiB,4KiB", "--backends", "bitsliced", "--key-size", "2048",
              "--repeat", "1", "--workdir", str(tmp_path)])
    folders = list((tmp_path / "benchmark").iterdir())
    assert len(folders) == 1
    names = {p.name for p in folders[0].iterdir()}
    assert {"samples.csv", "summary.txt", "hybrid.png", "hybrid.pdf",
            "phases.png", "phases.pdf"} <= names
    out = capsys.readouterr().out
    assert "Rezultati sačuvani u:" in out and "hibrid enk / dek" in out


def test_cli_no_plot_and_unknown_backend(tmp_path):
    cli.main(["--sizes", "1KiB", "--backends", "bitsliced", "--key-size", "2048",
              "--repeat", "1", "--no-plot", "--no-reference", "--workdir", str(tmp_path)])
    folder = next((tmp_path / "benchmark").iterdir())
    assert not any(p.suffix == ".png" for p in folder.iterdir())
    with pytest.raises(SystemExit):
        cli.main(["--backends", "nope", "--workdir", str(tmp_path)])
    with pytest.raises(SystemExit):
        cli.main(["--repeat", "0", "--workdir", str(tmp_path)])


def test_sizes_accept_gibibytes():
    from doccrypt.demo import parse_size

    assert parse_size("1GiB") == parse_size("1024MiB") == 1024**3
    assert cli._parse_sizes("1KiB, 2MiB,1000") == [1024, 2 * 1024**2, 1000]


def test_literature_comparison_plot(tmp_path):
    from doccrypt.reports import AHIALEY_2025, plot_literature_comparison
    from doccrypt.reports.literature import has_literature_sizes

    results = [_result(size, "c", (0.5, 0.6, 0.7)) for size in AHIALEY_2025]
    assert has_literature_sizes(results)
    path = plot_literature_comparison(results, tmp_path / "literature.png")
    assert path.read_bytes().startswith(b"\x89PNG")
    others = [_result(1024)]
    assert not has_literature_sizes(others)
    with pytest.raises(ValueError):
        plot_literature_comparison(others, tmp_path / "x.png")


def test_murad_and_sinha_comparison_plots(tmp_path):
    from doccrypt.reports import (
        AHIALEY_2025,
        plot_murad_comparison,
        plot_sinha_comparison,
    )
    from doccrypt.reports.literature import has_murad_size, has_sinha_setup

    large = [_result(size, "c", (0.6,)) for size in AHIALEY_2025]
    sinha = [_result(1024, "c", (0.002,))]  # _result uses RSA-2048
    assert has_sinha_setup(sinha) and not has_sinha_setup(large)
    assert has_murad_size(large) and not has_murad_size(sinha)
    for plot, data, name in ((plot_murad_comparison, large, "m.png"),
                             (plot_sinha_comparison, sinha, "s.png")):
        assert plot(data, tmp_path / name).read_bytes().startswith(b"\x89PNG")
    with pytest.raises(ValueError):
        plot_sinha_comparison(large, tmp_path / "x.png")
    with pytest.raises(ValueError):
        plot_murad_comparison(sinha, tmp_path / "x.png")
