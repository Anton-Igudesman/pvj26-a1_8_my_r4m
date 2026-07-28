"""
kuangmark11.entities - the concrete object model for a PvJ operation.

Hierarchy:
    Operation
      ├── analysts: [Analyst]         (personnel on the team)
      └── networks: [Network]
            └── devices: [Device]
                  └── services: [Service]
                        └── vulns: [Vulnerability]

Every class is an Entity, so the whole graph hydrates/dehydrates for free.
"""
from __future__ import annotations

from .entity import Entity


class Vulnerability(Entity):
    FIELDS = Entity.FIELDS + ("severity", "cve", "status", "evidence")

    def __init__(self, name="", severity="info", cve="", status="open",
                 evidence="", **kw):
        super().__init__(name, **kw)
        self.severity = severity      # info|low|medium|high|critical
        self.cve = cve
        self.status = status          # open|mitigated|accepted
        self.evidence = evidence


class Service(Entity):
    FIELDS = Entity.FIELDS + ("port", "proto", "product", "version", "scored")
    CHILDREN = {"vulns": "Vulnerability"}

    def __init__(self, name="", port=0, proto="tcp", product="", version="",
                 scored=False, **kw):
        super().__init__(name, **kw)
        self.port = int(port)
        self.proto = proto
        self.product = product
        self.version = version
        self.scored = bool(scored)    # is the scorebot grading this service?


class Credential(Entity):
    """Stored credential for a device — password, key, or both."""
    FIELDS = Entity.FIELDS + ("username", "password", "key_file", "source", "valid")

    def __init__(self, name="", username="root", password="", key_file="",
                 source="manual", valid=True, **kw):
        super().__init__(name or f"{username}@{source}", **kw)
        self.username = username
        self.password = password
        self.key_file = key_file
        self.source = source          # manual|hydra|config|initial
        self.valid = bool(valid)


class Device(Entity):
    FIELDS = Entity.FIELDS + ("ip", "hostname", "os", "state", "last_seen",
                              "owner", "hardened")
    CHILDREN = {"services": "Service", "credentials": "Credential"}

    def __init__(self, name="", ip="", hostname="", os="unknown",
                 state="online", last_seen="", owner="", hardened=False, **kw):
        super().__init__(name or ip, **kw)
        self.ip = ip
        self.hostname = hostname
        self.os = os                  # linux|windows|bsd|unknown
        self.state = state            # online|offline|unreachable
        self.last_seen = last_seen
        self.owner = owner            # which analyst is responsible
        self.hardened = bool(hardened)

    def service(self, port: int, proto: str = "tcp") -> Service | None:
        for s in self.services:  # type: ignore[attr-defined]
            if s.port == int(port) and s.proto == proto:
                return s
        return None

    def best_credential(self, user: str = "root") -> Credential | None:
        """Return the best valid credential for a user, preferring key-based."""
        creds = [c for c in self.credentials  # type: ignore[attr-defined]
                 if c.valid and c.username == user]
        keyed = [c for c in creds if c.key_file]
        return keyed[0] if keyed else (creds[0] if creds else None)

    def add_credential(self, username: str, password: str = "", key_file: str = "",
                       source: str = "manual") -> Credential:
        """Add or update a credential. Deduplicates by username+source."""
        for c in self.credentials:  # type: ignore[attr-defined]
            if c.username == username and c.source == source:
                if password:
                    c.password = password
                if key_file:
                    c.key_file = key_file
                c.valid = True
                c.touch()
                return c
        cred = Credential(username=username, password=password,
                          key_file=key_file, source=source)
        self.add(cred)
        return cred


class Network(Entity):
    FIELDS = Entity.FIELDS + ("cidr", "vlan")
    CHILDREN = {"devices": "Device"}

    def __init__(self, name="", cidr="", vlan="", **kw):
        super().__init__(name or cidr, **kw)
        self.cidr = cidr
        self.vlan = vlan

    def device_by_ip(self, ip: str) -> Device | None:
        for d in self.devices:  # type: ignore[attr-defined]
            if d.ip == ip:
                return d
        return None


class Analyst(Entity):
    FIELDS = Entity.FIELDS + ("handle", "role", "domain", "contact")

    def __init__(self, name="", handle="", role="analyst", domain="linux",
                 contact="", **kw):
        super().__init__(name or handle, **kw)
        self.handle = handle
        self.role = role              # captain|analyst
        self.domain = domain          # linux|windows|pfsense|dns|...
        self.contact = contact


class RunLog(Entity):
    """Records that a cartridge ran against a target — defensive audit trail."""
    FIELDS = Entity.FIELDS + ("cartridge", "target", "started", "finished",
                              "status", "summary")

    def __init__(self, name="", cartridge="", target="", started="",
                 finished="", status="ok", summary="", **kw):
        super().__init__(name or f"{cartridge}@{target}", **kw)
        self.cartridge = cartridge
        self.target = target
        self.started = started
        self.finished = finished
        self.status = status
        self.summary = summary


class Operation(Entity):
    FIELDS = Entity.FIELDS + ("event", "team")
    CHILDREN = {"analysts": "Analyst", "networks": "Network", "run_log": "RunLog"}

    def __init__(self, name="", event="Pros vs Joes", team="", **kw):
        super().__init__(name or event, **kw)
        self.event = event
        self.team = team

    # convenience accessors used across cartridges/reports
    def all_devices(self):
        for net in self.networks:  # type: ignore[attr-defined]
            yield from net.devices

    def find_device(self, ip: str) -> Device | None:
        for net in self.networks:  # type: ignore[attr-defined]
            d = net.device_by_ip(ip)
            if d:
                return d
        return None

    def ensure_network(self, cidr: str) -> Network:
        for net in self.networks:  # type: ignore[attr-defined]
            if net.cidr == cidr:
                return net
        return self.add(Network(cidr=cidr))
