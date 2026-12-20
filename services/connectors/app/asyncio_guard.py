"""Throttle repeated asyncio callback failures in the connectors service.

Python 3.13 on Windows can fire ``_SelectorSocketTransport._write_send`` in a
tight loop after a socket buffer drains. Every iteration raises
``AssertionError: Data should not be empty``, which fills the logs at full
speed and burns CPU. The normal fix is to run on the Proactor loop (see
``app.scripts.dev``), but this guard protects the service when it is started in
selector-loop mode anyway (for example ``uvicorn --reload``).

On the first matching assertion the guard removes the stuck writer and closes
its transport so the callback stops firing. If that cleanup fails, or the
failure repeats, log lines are rate-limited with an exponential cooldown
(30s, 60s, ... up to 300s) and suppressed count summaries.
"""

from __future__ import annotations

import asyncio
import logging
import time
import weakref
from collections.abc import Callable
from typing import Any

logger = logging.getLogger("aisoc.connectors.asyncio_guard")

_INITIAL_COOLDOWN_SECONDS = 30.0
_MAX_COOLDOWN_SECONDS = 300.0
_SELECTOR_WRITE_CALLBACKS = frozenset({"_write_send", "_write_sendmsg"})


def _is_empty_write_assertion(context: dict[str, Any]) -> bool:
    exc = context.get("exception")
    if not isinstance(exc, AssertionError) or "Data should not be empty" not in str(exc):
        return False
    handle = context.get("handle")
    callback = getattr(handle, "_callback", None)
    return getattr(callback, "__name__", "") in _SELECTOR_WRITE_CALLBACKS


def _transport_from_context(context: dict[str, Any]) -> Any:
    handle = context.get("handle")
    callback = getattr(handle, "_callback", None)
    return getattr(callback, "__self__", None)


def _detach_transport(loop: asyncio.AbstractEventLoop, transport: Any) -> bool:
    """Best-effort cleanup of the selector transport that owns the bad callback."""
    if transport is None:
        return False
    try:
        sock_fd = getattr(transport, "_sock_fd", None)
        remove_writer = getattr(loop, "_remove_writer", None)
        if sock_fd is not None and callable(remove_writer):
            remove_writer(sock_fd)
        abort = getattr(transport, "abort", None)
        close = getattr(transport, "close", None)
        if callable(abort):
            abort()
        elif callable(close):
            close()
    except Exception:  # pragma: no cover - defensive, internals vary by Python build
        return False
    return True


class CallbackErrorGuard:
    """Loop exception handler that throttles the known selector-write flood."""

    def __init__(
        self,
        *,
        cooldown_seconds: float = _INITIAL_COOLDOWN_SECONDS,
        max_cooldown_seconds: float = _MAX_COOLDOWN_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cooldown_seconds = cooldown_seconds
        self._max_cooldown_seconds = max_cooldown_seconds
        self._clock = clock
        self._previous_handler: Callable[[asyncio.AbstractEventLoop, dict[str, Any]], Any] | None = None
        self._current_cooldown = cooldown_seconds
        self._next_log_at = 0.0
        self._last_log_at: float | None = None
        self._suppressed = 0
        self._detached: weakref.WeakSet[Any] = weakref.WeakSet()

    def install(self, loop: asyncio.AbstractEventLoop) -> None:
        self._previous_handler = loop.get_exception_handler()
        loop.set_exception_handler(self.handle)

    def handle(self, loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        if not _is_empty_write_assertion(context):
            if self._previous_handler is not None:
                self._previous_handler(loop, context)
            else:
                loop.default_exception_handler(context)
            return

        transport = _transport_from_context(context)
        if transport is not None and transport in self._detached:
            detached = True
        else:
            detached = _detach_transport(loop, transport)
            if detached and transport is not None:
                self._detached.add(transport)
        now = self._clock()
        if now < self._next_log_at:
            self._suppressed += 1
            return

        if self._last_log_at is not None and now - self._last_log_at > self._max_cooldown_seconds:
            self._current_cooldown = self._cooldown_seconds

        suppressed = self._suppressed
        self._suppressed = 0
        wait = self._current_cooldown
        self._last_log_at = now
        self._next_log_at = now + wait
        self._current_cooldown = min(self._current_cooldown * 2, self._max_cooldown_seconds)
        logger.warning(
            "connectors.asyncio.callback_guard "
            "error='selector write assertion (empty buffer)' detached=%s "
            "suppressed=%d next_log_in=%.0fs",
            detached,
            suppressed,
            wait,
        )


def install_loop_exception_guard(loop: asyncio.AbstractEventLoop | None = None) -> CallbackErrorGuard:
    """Install the guard on the running loop (or the given loop)."""
    target = loop if loop is not None else asyncio.get_running_loop()
    guard = CallbackErrorGuard()
    guard.install(target)
    return guard
