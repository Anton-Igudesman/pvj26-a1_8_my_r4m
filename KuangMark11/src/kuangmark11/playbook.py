"""
kuangmark11.playbook - named, ordered sequences of cartridge runs.

Maps the reference repo's operational playbooks (pregame -> first-15 -> triage ->
tokens -> monitor) onto our cartridges. A Playbook is just an ordered list of
(cartridge, kwargs) steps the manager runs in order. Defensive orchestration
only — the steps are our defensive cartridges.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Step:
    cartridge: str
    kwargs: dict = field(default_factory=dict)
    per_target: bool = False   # if True, run once per online device (uses target=ip)


@dataclass
class Playbook:
    name: str
    description: str
    steps: list[Step]


# Built-in defensive playbooks.
PLAYBOOKS: dict[str, Playbook] = {
    "pregame": Playbook(
        "pregame", "verify the toolkit is staged and ready",
        [Step("stagectf")]),
    "discover": Playbook(
        "discover", "start perpetual discovery of our ranges",
        [Step("scan")]),
    "first_contact": Playbook(
        "first_contact",
        "for a newly-owned box: preserve evidence, then harden (no firewall)",
        [Step("triage", per_target=True),
         Step("linuxharden", per_target=True),
         Step("deception", {"count": 3}, per_target=True)]),
    "defend": Playbook(
        "defend", "full defensive posture: discover + continuous monitoring",
        [Step("scan"), Step("monitor")]),
}


def list_playbooks() -> list[tuple[str, str]]:
    return [(p.name, p.description) for p in PLAYBOOKS.values()]


def run_playbook(manager, name: str, targets=None, log=None) -> list[dict]:
    """Run a playbook via a CartridgeManager. `targets` (list of ips) is used for
    per_target steps; if None, uses online devices from the operation."""
    if name not in PLAYBOOKS:
        raise KeyError(f"no such playbook: {name}")
    pb = PLAYBOOKS[name]
    op = manager.ctx.operation
    if targets is None:
        targets = [d.ip for d in op.all_devices() if d.state == "online"]
    results = []
    for step in pb.steps:
        if step.per_target:
            for ip in targets:
                if log:
                    log.info(f"playbook[{name}] {step.cartridge} -> {ip}")
                results.append({"step": step.cartridge, "target": ip,
                                "result": manager.run(step.cartridge, target=ip, **step.kwargs)})
        else:
            if log:
                log.info(f"playbook[{name}] {step.cartridge}")
            results.append({"step": step.cartridge,
                            "result": manager.run(step.cartridge, **step.kwargs)})
    return results
