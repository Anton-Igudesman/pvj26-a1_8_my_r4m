"""Shared SSH helper with privilege escalation for all cartridges.

Lazily imports paramiko so the module never fails at import time.
After connecting, detects whether the session is root or needs sudo,
and transparently wraps commands accordingly.
"""
from __future__ import annotations

import time


class SSHError(Exception):
    pass


class RemoteSession:
    """Wraps a paramiko SSHClient with transparent sudo escalation."""

    def __init__(self, cli, password=None, log=None):
        self._cli = cli
        self._password = password
        self._log = log
        self._is_root = False
        self._sudo_ok = False
        self._sudo_needs_pw = False
        self._detect_privilege()

    def _detect_privilege(self):
        """Check if we're root; if not, probe whether sudo works."""
        rc, uid, _ = self._raw("id -u")
        if rc == 0 and uid.strip() == "0":
            self._is_root = True
            if self._log:
                self._log.info("ssh: connected as root")
            return

        if self._log:
            self._log.info("ssh: not root, checking sudo...")

        rc, _out, _ = self._raw("sudo -n true 2>&1")
        if rc == 0:
            self._sudo_ok = True
            self._sudo_needs_pw = False
            if self._log:
                self._log.info("ssh: passwordless sudo available")
            return

        if self._password:
            rc, _out, _ = self._raw_sudo_pw("true")
            if rc == 0:
                self._sudo_ok = True
                self._sudo_needs_pw = True
                if self._log:
                    self._log.info("ssh: sudo with password available")
                return

        if self._log:
            self._log.warning("ssh: no root access and sudo not available")

    @property
    def is_elevated(self) -> bool:
        return self._is_root or self._sudo_ok

    def _raw(self, cmd, timeout=300):
        """Run a command without sudo wrapping."""
        _in, out, err = self._cli.exec_command(cmd, timeout=timeout)
        rc = out.channel.recv_exit_status()
        return rc, out.read().decode("utf-8", "ignore"), err.read().decode("utf-8", "ignore")

    def _raw_sudo_pw(self, cmd, timeout=300):
        """Run a command via sudo -S, piping the password to stdin."""
        full = f"sudo -S sh -c {_shell_quote(cmd)}"
        stdin, out, err = self._cli.exec_command(full, timeout=timeout)
        stdin.write(self._password + "\n")
        stdin.flush()
        stdin.channel.shutdown_write()
        rc = out.channel.recv_exit_status()
        stdout_text = out.read().decode("utf-8", "ignore")
        stderr_text = err.read().decode("utf-8", "ignore")
        stderr_clean = "\n".join(
            l for l in stderr_text.splitlines()
            if "[sudo]" not in l and "password for" not in l.lower()
        )
        return rc, stdout_text, stderr_clean

    def run(self, cmd, timeout=300):
        """Run a command, escalating to root via sudo if needed."""
        if self._is_root:
            return self._raw(cmd, timeout)
        if self._sudo_ok and self._sudo_needs_pw:
            return self._raw_sudo_pw(cmd, timeout)
        if self._sudo_ok:
            return self._raw(f"sudo sh -c {_shell_quote(cmd)}", timeout)
        return self._raw(cmd, timeout)

    def run_text(self, cmd, timeout=120) -> str:
        """Run a command and return just stdout (for monitor/triage)."""
        _rc, out, _err = self.run(cmd, timeout)
        return out

    def open_sftp(self):
        return self._cli.open_sftp()

    def close(self):
        self._cli.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _needs_nc_proxy(exc) -> bool:
    """Detect macOS/Linux EHOSTUNREACH that nc can bypass."""
    if getattr(exc, 'errno', None) in (65, 113):
        return True
    # paramiko.NoValidConnectionsError stores per-address errors
    if hasattr(exc, 'errors'):
        return any(getattr(e, 'errno', None) in (65, 113)
                   for e in exc.errors.values())
    return False


def connect(host, user="root", password=None, key_file=None,
            log=None, timeout=15) -> RemoteSession:
    """Connect to a host and return a RemoteSession with sudo detection."""
    try:
        import paramiko
    except ImportError:
        raise SSHError("SSH needs paramiko: pip install 'kuangmark11[ssh]'")
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs = dict(hostname=host, username=user, password=password,
                  key_filename=key_file, timeout=timeout,
                  allow_agent=False, look_for_keys=bool(key_file))
    try:
        cli.connect(**kwargs)
    except Exception as e:
        if _needs_nc_proxy(e):
            if log:
                log.info(f"ssh: Python socket blocked (errno {getattr(e, 'errno', '?')}), "
                         f"falling back to nc proxy for {host}")
            sock = paramiko.ProxyCommand(f"nc -w {int(timeout)} {host} 22")
            cli.connect(sock=sock, **kwargs)
        else:
            raise
    return RemoteSession(cli, password=password, log=log)


def _is_auth_error(exc) -> bool:
    """True for authentication failures that won't resolve on retry."""
    name = type(exc).__name__
    if name in ("AuthenticationException", "BadHostKeyException"):
        return True
    msg = str(exc).lower()
    return "authentication" in msg or "no valid" in msg or "permission denied" in msg


def connect_with_retry(host, user="root", password=None, key_file=None,
                       log=None, retries=3, backoff=5) -> RemoteSession:
    """Connect with exponential backoff for flaky CTF networks."""
    for attempt in range(retries):
        try:
            return connect(host, user, password, key_file, log=log)
        except Exception as e:
            if _is_auth_error(e):
                raise SSHError(f"auth failed for {user}@{host}: {e}")
            if attempt == retries - 1:
                raise
            wait = backoff * (2 ** attempt)
            if log:
                log.info(f"ssh: connect to {host} failed ({e}), "
                         f"retry in {wait}s ({attempt + 1}/{retries})")
            time.sleep(wait)


def _shell_quote(s: str) -> str:
    """Single-quote a string for sh -c, escaping existing single quotes."""
    return "'" + s.replace("'", "'\"'\"'") + "'"
