"""
kuangmark11.state - auto-persist the Operation graph to disk.

Debounced: calls to ``mark_dirty()`` schedule a write after a short delay so
rapid-fire changes (scan discovering 20 hosts) collapse into one I/O.
"""
from __future__ import annotations

import json
import os
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .entities import Operation

_DEBOUNCE_SECS = 2.0


class StateManager:
    """Saves and loads the Operation graph to a JSON file."""

    def __init__(self, path: str, operation: Operation, log=None):
        self.path = path
        self.op = operation
        self.log = log
        self._timer: threading.Timer | None = None
        self._lock = threading.Lock()

    def save(self) -> None:
        """Write immediately."""
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w") as f:
                f.write(self.op.to_json())
            os.replace(tmp, self.path)
        except OSError as e:
            if self.log:
                self.log.warning(f"state: save failed: {e}")

    def load(self) -> Operation | None:
        """Load from disk if the file exists; returns the hydrated Operation."""
        if not os.path.exists(self.path):
            return None
        from .entity import Entity
        try:
            with open(self.path) as f:
                return Entity.hydrate(json.load(f))
        except (OSError, json.JSONDecodeError, ValueError) as e:
            if self.log:
                self.log.warning(f"state: load failed: {e}")
            return None

    def mark_dirty(self) -> None:
        """Schedule a debounced save."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(_DEBOUNCE_SECS, self.save)
            self._timer.daemon = True
            self._timer.start()

    def flush(self) -> None:
        """Cancel any pending timer and save now."""
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
        self.save()
