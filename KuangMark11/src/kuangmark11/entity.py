"""
kuangmark11.entity - the object model core.

Borrows the "Wintermute" pattern: a metaclass keeps a registry of every entity
type so any object graph can be **dehydrated** to plain dict/JSON and **hydrated**
back with the correct classes. This is what lets the whole Operation be saved to
kuangmark11 state and reloaded across restarts, or shipped to a teammate.

Design goals:
- No third-party deps (stdlib only) so the base package stays tiny.
- Deterministic (de)serialization: round-trip must be lossless.
- Children are entities too, so the tree hydrates recursively.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

_REGISTRY: dict[str, type[Entity]] = {}


class EntityMeta(type):
    """Registers every Entity subclass by name so hydrate() can find it."""

    def __new__(mcls, name, bases, ns):
        cls = super().__new__(mcls, name, bases, ns)
        # don't register the abstract base itself
        if bases:
            _REGISTRY[name] = cls
        return cls


def registry() -> dict[str, type[Entity]]:
    return dict(_REGISTRY)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Entity(metaclass=EntityMeta):
    """Base for every domain object (Operation, Device, Service, ...).

    Subclasses declare their scalar fields in ``FIELDS`` and their child-entity
    collections in ``CHILDREN`` (attr name -> child class name). Everything else
    is handled here.
    """

    FIELDS: tuple[str, ...] = ("id", "name", "created", "updated", "tags", "notes")
    CHILDREN: dict[str, str] = {}   # attr_name -> child class name

    def __init__(self, name: str = "", **kw: Any):
        self.id: str = kw.get("id") or uuid.uuid4().hex[:12]
        self.name: str = name
        self.created: str = kw.get("created") or _now()
        self.updated: str = kw.get("updated") or self.created
        self.tags: list[str] = list(kw.get("tags") or [])
        self.notes: str = kw.get("notes", "")
        # child collections default to empty lists
        for attr in self.CHILDREN:
            setattr(self, attr, list(kw.get(attr) or []))

    # ---- lifecycle helpers -------------------------------------------------
    def touch(self) -> None:
        self.updated = _now()

    def add(self, child: Entity) -> Entity:
        """Append a child into the correct collection based on its type."""
        for attr, cls_name in self.CHILDREN.items():
            if type(child).__name__ == cls_name:
                getattr(self, attr).append(child)
                self.touch()
                return child
        raise TypeError(f"{type(self).__name__} has no slot for {type(child).__name__}")

    def walk(self):
        """Yield self and every descendant entity, depth-first."""
        yield self
        for attr in self.CHILDREN:
            for child in getattr(self, attr):
                yield from child.walk()

    # ---- dehydrate / hydrate ----------------------------------------------
    def dehydrate(self) -> dict:
        """Serialize to a plain dict (JSON-safe), tagged with the class name."""
        out: dict[str, Any] = {"__type__": type(self).__name__}
        for f in self.FIELDS:
            out[f] = getattr(self, f)
        for attr in self.CHILDREN:
            out[attr] = [c.dehydrate() for c in getattr(self, attr)]
        return out

    @staticmethod
    def hydrate(data: dict) -> Entity:
        """Rebuild an entity (and its whole subtree) from a dehydrated dict."""
        cls_name = data.get("__type__")
        cls = _REGISTRY.get(cls_name)
        if cls is None:
            raise ValueError(f"unknown entity type: {cls_name!r}")
        kw = {f: data.get(f) for f in cls.FIELDS if f in data}
        obj = cls(**kw)
        for attr in cls.CHILDREN:
            setattr(obj, attr, [Entity.hydrate(d) for d in data.get(attr, [])])
        return obj

    # ---- json convenience --------------------------------------------------
    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.dehydrate(), indent=indent, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> Entity:
        return Entity.hydrate(json.loads(text))

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name!r} id={self.id}>"
