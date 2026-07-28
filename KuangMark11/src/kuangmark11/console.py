"""
kuangmark11.console - interactive console + CLI entry point.

Commands:
  help                       show commands
  status                     cartridge + operation status
  cartridges                 list available cartridges
  load <name>                load a cartridge
  run <name> [k=v ...]       run/start a cartridge (e.g. run linuxharden target=10.0.0.5)
  stop <name>                stop a long-running cartridge
  unload <name>              unload a cartridge
  report [md|html] [path]    write a status report
  save [path] / load-state [path]   dehydrate/hydrate the Operation
  watch [interval]            live-refresh status table (Ctrl-C to stop)
  ask <question>             query the local LLM (soft-RAG grounded)
  creds [list|add|remove]    manage stored credentials per device
  quit
"""
from __future__ import annotations

import logging
import shlex
import sys
import time

from .cartridge import CartridgeManager, Context
from .config import Config
from .entities import Operation
from .entity import Entity
from .state import StateManager

COMMANDS = [
    "help", "status", "cartridges", "load", "run", "stop", "unload",
    "report", "save", "load-state", "watch", "ask", "playbooks", "playbook",
    "creds", "quit", "exit",
]


def _logger():
    lg = logging.getLogger("kuangmark11")
    if not lg.handlers:
        lg.setLevel(logging.INFO)
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S"))
        lg.addHandler(h)
    return lg


def build_context(conf_path="kuangmark11.conf") -> Context:
    cfg = Config.load(conf_path)
    log = _logger()
    op = Operation(name=cfg.get("operation", "name", "PvJ"),
                   event=cfg.get("operation", "event", "Pros vs Joes"),
                   team=cfg.get("operation", "team", ""))
    op.ensure_network(cfg.get("network", "team_subnet", "10.0.0.0/24"))
    from .backend import LLM, RAG, Reporter
    ctx = Context(config=cfg, operation=op, log=log, report=Reporter(op))
    sm = StateManager(ctx.state_path, op, log)
    restored = sm.load()
    if restored is not None:
        ctx.operation = restored
        ctx.report.op = restored
        sm.op = restored
        log.info(f"state: restored from {ctx.state_path}")
    ctx.extras["state_manager"] = sm
    if cfg.getbool("llm", "enabled", True):
        ctx.llm = LLM(cfg.get("llm", "ollama_url"), cfg.get("llm", "gen_model"))
        ctx.rag = RAG(cfg.get("llm", "rag_index_dir", "./index"),
                      cfg.get("llm", "ollama_url"))
    return ctx


class Console:
    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.mgr = CartridgeManager(ctx)
        self.ctx.extras["manager"] = self.mgr      # so scan hooks can fire cartridges
        self.ctx.extras.setdefault("ask", self._ask)
        self.mgr.discover()

    def _ask(self, prompt, default=True):
        try:
            a = input(f"{prompt} [{'Y/n' if default else 'y/N'}] ").strip().lower()
        except EOFError:
            return default
        return default if not a else a.startswith("y")

    @staticmethod
    def _kv(args: list[str]) -> dict:
        out = {}
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                out[k] = v
        return out

    def dispatch(self, line: str) -> bool:
        parts = shlex.split(line)
        if not parts:
            return True
        cmd, args = parts[0], parts[1:]
        try:
            if cmd in ("quit", "exit"):
                self._shutdown(); return False
            getattr(self, f"cmd_{cmd.replace('-', '_')}", self.cmd_unknown)(args)
        except Exception as e:
            self.ctx.log.error(f"{cmd}: {e}")
        return True

    # ---- commands ----------------------------------------------------------
    def cmd_help(self, args):
        print(__doc__)

    def cmd_cartridges(self, args):
        for name in self.mgr.available():
            cls = self.mgr._classes[name]
            print(f"  {name:14} {cls.DESCRIPTION}")

    def cmd_status(self, args):
        for s in self.mgr.status():
            print(f"  {s['name']:14} loaded={s['loaded']} running={s['running']}")
        print("  ---")
        print("  " + str(self.ctx.report.summary()))

    def cmd_load(self, args):
        self.mgr.load(args[0]); print(f"loaded {args[0]}")

    def cmd_run(self, args):
        name, kw = args[0], self._kv(args[1:])
        result = self.mgr.run(name, **kw)
        if isinstance(result, dict):
            for k, v in result.items():
                print(f"  {k}: {v}")
        elif result is not None:
            print(result)

    def cmd_stop(self, args):
        self.mgr.stop(args[0]); print(f"stopped {args[0]}")

    def cmd_unload(self, args):
        self.mgr.unload(args[0]); print(f"unloaded {args[0]}")

    def cmd_report(self, args):
        fmt = args[0] if args else "md"
        path = args[1] if len(args) > 1 else f"km11-report.{'html' if fmt=='html' else 'md'}"
        self.ctx.report.write(path, fmt); print(f"wrote {path}")

    def cmd_save(self, args):
        path = args[0] if args else self.ctx.state_path
        open(path, "w").write(self.ctx.operation.to_json()); print(f"saved {path}")

    def cmd_load_state(self, args):
        path = args[0] if args else self.ctx.state_path
        self.ctx.operation = Entity.from_json(open(path).read())
        self.ctx.report.op = self.ctx.operation
        print(f"loaded {path}")

    def cmd_ask(self, args):
        q = " ".join(args)
        if not self.ctx.llm:
            print("LLM disabled in config"); return
        ctxdoc = self.ctx.rag.retrieve(q) if self.ctx.rag else ""
        print("\n" + self.ctx.llm.chat(q, context=ctxdoc) + "\n")

    def cmd_playbooks(self, args):
        from .playbook import list_playbooks
        for name, desc in list_playbooks():
            print(f"  {name:14} {desc}")

    def cmd_playbook(self, args):
        from .playbook import run_playbook
        if not args:
            print("usage: playbook <name> [ip ...]"); return
        name, targets = args[0], (args[1:] or None)
        run_playbook(self.mgr, name, targets=targets, log=self.ctx.log)
        print(f"ran playbook {name}")

    def cmd_watch(self, args):
        """Live-refresh status table until Ctrl-C."""
        interval = int(args[0]) if args else 5
        try:
            while True:
                lines = []
                lines.append(f"{'IP':16} {'OS':8} {'state':8} {'hardened':8} "
                             f"{'owner':12} {'services':30}")
                lines.append("-" * 86)
                for d in self.ctx.operation.all_devices():
                    svc = ", ".join(f"{x.port}/{x.proto}{'*' if x.scored else ''}"
                                    for x in d.services) or "-"
                    lines.append(f"{d.ip:16} {d.os:8} {d.state:8} "
                                 f"{'yes' if d.hardened else 'no':8} "
                                 f"{(d.owner or '-'):12} {svc:30}")
                s = self.ctx.report.summary()
                lines.append("-" * 86)
                lines.append(f"{s['online']}/{s['devices']} online  "
                             f"{s['hardened']} hardened  "
                             f"{s['scored_services']} scored  "
                             f"{s['open_vulns']} open vulns")
                print("\033[2J\033[H" + "\n".join(lines), flush=True)
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\nwatch stopped")

    def cmd_creds(self, args):
        """Manage stored credentials: creds list | creds add <ip> <user> <pass> | creds remove <ip> <user>"""
        if not args:
            args = ["list"]
        sub = args[0]
        if sub == "list":
            cfg = self.ctx.config
            init_user = cfg.get("access", "initial_user")
            init_pw = cfg.get("access", "initial_password")
            init_kf = cfg.get("access", "initial_key_file")
            if init_pw or init_kf:
                pw_d = init_pw[:3] + "***" if init_pw else "-"
                print(f"  {'(default)':16} {init_user:12} pw={pw_d:12} "
                      f"key={init_kf or '-':20} src={'config':8} "
                      f"(used when no per-device cred exists)")
            for dev in self.ctx.operation.all_devices():
                for c in dev.credentials:
                    pw_display = c.password[:3] + "***" if c.password else "-"
                    kf_display = c.key_file or "-"
                    print(f"  {dev.ip:16} {c.username:12} pw={pw_display:12} "
                          f"key={kf_display:20} src={c.source:8} "
                          f"{'valid' if c.valid else 'INVALID'}")
            return
        if sub == "default":
            if len(args) < 3:
                print("usage: creds default <user> <password> [key_file]"); return
            user, password = args[1], args[2]
            key_file = args[3] if len(args) > 3 else ""
            self.ctx.config._cp.set("access", "initial_user", user)
            self.ctx.config._cp.set("access", "initial_password", password)
            if key_file:
                self.ctx.config._cp.set("access", "initial_key_file", key_file)
            print(f"  set default credentials: {user} / {'***' if password else '-'}")
            return
        if sub == "add":
            if len(args) < 4:
                print("usage: creds add <ip> <user> <password> [key_file] [source]"); return
            ip, user, password = args[1], args[2], args[3]
            key_file = args[4] if len(args) > 4 else ""
            source = args[5] if len(args) > 5 else "manual"
            dev = self.ctx.operation.find_device(ip)
            if not dev:
                from .entities import Device
                net = next(iter(self.ctx.operation.networks))
                dev = Device(ip=ip, os="unknown")
                net.add(dev)
                print(f"  created device {ip}")
            dev.add_credential(username=user, password=password,
                               key_file=key_file, source=source)
            print(f"  stored credential {user}@{ip} (source={source})")
            return
        if sub == "remove":
            if len(args) < 3:
                print("usage: creds remove <ip> <user>"); return
            ip, user = args[1], args[2]
            dev = self.ctx.operation.find_device(ip)
            if not dev:
                print(f"  device {ip} not found"); return
            before = len(dev.credentials)
            dev.credentials[:] = [c for c in dev.credentials
                                  if c.username != user]
            removed = before - len(dev.credentials)
            print(f"  removed {removed} credential(s) for {user}@{ip}")
            return
        print("usage: creds [list|default|add|remove]")

    def cmd_unknown(self, args):
        print("unknown command; type 'help'")

    def _shutdown(self):
        for s in self.mgr.status():
            if s["running"]:
                self.mgr.stop(s["name"])
        sm = self.ctx.extras.get("state_manager")
        if sm:
            sm.flush()

    def _setup_readline(self) -> None:
        """Configure readline tab-completion for commands and cartridge names."""
        try:
            import readline
        except ImportError:
            return

        cart_cmds = {"load", "run", "stop", "unload"}

        def completer(text: str, state: int) -> str | None:
            line = readline.get_line_buffer().lstrip()
            parts = line.split()
            if len(parts) <= 1 and not line.endswith(" "):
                matches = [c + " " for c in COMMANDS if c.startswith(text)]
            elif parts and parts[0] in cart_cmds:
                names = self.mgr.available()
                matches = [n + " " for n in names if n.startswith(text)]
            else:
                matches = []
            return matches[state] if state < len(matches) else None

        readline.set_completer(completer)
        readline.parse_and_bind("tab: complete")
        readline.set_completer_delims(" ")

    def loop(self):
        self._setup_readline()
        print("KuangMark11 console — type 'help'. Ctrl-D to quit.")
        while True:
            try:
                line = input("km11> ")
            except (EOFError, KeyboardInterrupt):
                print(); self._shutdown(); break
            if not self.dispatch(line):
                break


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="kuangmark11")
    ap.add_argument("--conf", default="kuangmark11.conf")
    ap.add_argument("-c", "--command", help="run one command and exit")
    args = ap.parse_args(argv)
    con = Console(build_context(args.conf))
    if args.command:
        con.dispatch(args.command)
    else:
        con.loop()


if __name__ == "__main__":
    main()
