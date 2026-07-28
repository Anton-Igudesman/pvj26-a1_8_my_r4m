"""
bluectl.ssh - SSH executor built on paramiko (pre-install it: pip install paramiko).

Handles the horrid-network reality with connect retries and timeouts. Password
and key auth. Uploads files/dirs, runs commands with captured output, reboots and
waits for the box to come back. Ticket-derived values are validated in core before
they ever reach here; commands run are OUR constants, never interpolated text.
"""
from __future__ import annotations
import io, os, socket, time, tarfile, tempfile

def _paramiko():
    try:
        import paramiko; return paramiko
    except ImportError:
        raise SystemExit("paramiko not installed. Run: pip install paramiko")

class SSHResult:
    def __init__(self, rc, out, err): self.rc, self.out, self.err = rc, out, err
    def ok(self): return self.rc == 0
    def __repr__(self): return f"<rc={self.rc} out={self.out[:80]!r}>"

class SSHTarget:
    def __init__(self, host, user, password=None, key_file=None, port=22,
                 timeout=15, log=None):
        self.host, self.user, self.password = host, user, password
        self.key_file, self.port, self.timeout = key_file, port, timeout
        self.log = log; self.cli = None

    def connect(self, retries=6, delay=5):
        p = _paramiko()
        self.cli = p.SSHClient()
        self.cli.set_missing_host_key_policy(p.AutoAddPolicy())  # CTF: keys churn
        last = None
        for i in range(retries):
            try:
                self.cli.connect(self.host, port=self.port, username=self.user,
                                 password=self.password, key_filename=self.key_file,
                                 timeout=self.timeout, banner_timeout=self.timeout,
                                 auth_timeout=self.timeout, allow_agent=False,
                                 look_for_keys=bool(self.key_file))
                if self.log: self.log.info(f"ssh connected {self.user}@{self.host}")
                return self
            except Exception as e:
                last = e
                if self.log: self.log.info(f"ssh retry {i+1}/{retries} to {self.host}: {e}")
                time.sleep(delay)
        raise ConnectionError(f"cannot ssh to {self.host}: {last}")

    def run(self, cmd, timeout=120, sudo=False) -> SSHResult:
        if sudo and self.user != "root":
            cmd = f"sudo -n bash -lc {shell_quote(cmd)}"
        stdin, stdout, stderr = self.cli.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode(errors="ignore")
        err = stderr.read().decode(errors="ignore")
        rc = stdout.channel.recv_exit_status()
        return SSHResult(rc, out, err)

    def put(self, local, remote):
        sftp = self.cli.open_sftp()
        try: sftp.put(local, remote)
        finally: sftp.close()

    def put_text(self, text, remote, mode=0o600):
        sftp = self.cli.open_sftp()
        try:
            with sftp.file(remote, "w") as f: f.write(text)
            sftp.chmod(remote, mode)
        finally: sftp.close()

    def upload_toolkit(self, tarball_path, remote_dir="/opt/ctf"):
        """Ship the whole blue-team toolkit tarball and unpack it on the box."""
        self.put(tarball_path, "/tmp/ctf-toolkit.tgz")
        r = self.run(f"mkdir -p {remote_dir} && tar xzf /tmp/ctf-toolkit.tgz "
                     f"-C {remote_dir} --strip-components=1 && "
                     f"find {remote_dir} -name '*.sh' -exec chmod +x {{}} +", timeout=120)
        return r

    def reboot(self):
        # best-effort; connection will drop
        try: self.run("nohup sh -c 'sleep 1; systemctl reboot || reboot' >/dev/null 2>&1 &", timeout=10)
        except Exception: pass
        self.close()

    def close(self):
        try:
            if self.cli: self.cli.close()
        except Exception: pass
        self.cli = None

    def wait_for_ssh(self, retries=60, delay=5):
        """After a reboot, wait until sshd answers and we can auth again."""
        for i in range(retries):
            try:
                self.connect(retries=1, delay=0); return True
            except Exception:
                time.sleep(delay)
        return False

def wait_for_port(host, port=22, timeout=300):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), timeout=5):
                return True
        except OSError:
            time.sleep(3)
    return False

def shell_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"
