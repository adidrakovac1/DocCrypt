"""Shared process pool for parallel work (AES-GCM chunks, prime search).

Only the standard library's :mod:`concurrent.futures` is used. If processes
cannot be started (restricted sandbox, interactive interpreter on platforms
that spawn workers...), :func:`run_parallel` returns ``None`` once and parallel
work stays disabled, so callers fall back to a single process.

``DOCCRYPT_WORKERS=1`` disables parallelism; another number caps the workers.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from typing import Any

_executor: ProcessPoolExecutor | None = None
_disabled = False


def max_workers() -> int:
    """Upper bound on worker processes (CPU count or ``DOCCRYPT_WORKERS``)."""
    env = os.environ.get("DOCCRYPT_WORKERS")
    if env is not None:
        return max(1, int(env))
    return os.cpu_count() or 1


def is_available() -> bool:
    return not _disabled and max_workers() > 1


def _get_executor() -> ProcessPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ProcessPoolExecutor(max_workers=os.cpu_count() or 1)
    return _executor


def _disable() -> None:
    global _executor, _disabled
    _disabled = True
    if _executor is not None:
        _executor.shutdown(wait=False, cancel_futures=True)
        _executor = None


def run_parallel(func: Callable[..., Any], *iterables: Iterable[Any]) -> list[Any] | None:
    """``list(map(func, *iterables))`` in worker processes, or ``None``."""
    if _disabled:
        return None
    try:
        return list(_get_executor().map(func, *iterables))
    except (OSError, BrokenProcessPool, NotImplementedError, RuntimeError):
        _disable()
        return None
