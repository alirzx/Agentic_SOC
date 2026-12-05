"""Stop claiming work on SIGTERM, wake idle waits, and drain the current lease."""
import asyncio
from contextlib import contextmanager
import signal


@contextmanager
def worker_shutdown():
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    signals = (signal.SIGTERM, signal.SIGINT)
    installed = []
    try:
        for sig in signals:
            try:
                loop.add_signal_handler(sig, stop.set)
                installed.append(sig)
            except NotImplementedError:
                break
        yield stop
    finally:
        for sig in installed:
            loop.remove_signal_handler(sig)


async def sleep_or_stop(stop, seconds):
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except TimeoutError:
        pass
