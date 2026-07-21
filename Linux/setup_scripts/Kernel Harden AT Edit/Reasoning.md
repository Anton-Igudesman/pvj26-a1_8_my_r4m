
## 1. Added Anti-Exploitation & Crash Recovery Settings

| Configuration Option | Change | Why We Made It |
| --- | --- | --- |
| **`CONFIG_PROC_MEM_NO_FORCE=y`** | **Added** | Blocks attackers (or malware) from modifying process memory using `ptrace` via `/proc/self/mem`, cutting off a common process-injection vector. |
| **`CONFIG_SLAB_BUCKETS=y`** | **Added** | Segregates heap allocations by size and type, making modern kernel heap/slab Use-After-Free (UAF) exploits significantly harder to execute. |
| **`CONFIG_SECURITY_DMESG_RESTRICT=y`** | **Added** | Prevents unprivileged local users from reading kernel logs via `dmesg`, plugging kernel memory pointer leaks used to bypass KASLR. |
| **`CONFIG_PANIC_ON_OOPS=y`** | **Added** | Forces the kernel to crash immediately if a kernel module or driver triggers an oops/fault, preventing multi-stage kernel exploits from retrying in a corrupted state. |
| **`CONFIG_PANIC_TIMEOUT=10`** | **Changed** *(from `-1`)* | Prevents an indefinite machine lockup during a kernel panic. Setting a 10-second timer forces an automatic reboot so your host comes back online and reconnects to your Wazuh manager instead of staying dead. |
| **`CONFIG_SPECULATION_MITIGATIONS=y`** <br> `CONFIG_PAGE_TABLE_ISOLATION=y` | **Added** | Hardcodes CPU speculation bug defenses (like Meltdown/Spectre KPTI isolation) directly into the kernel image at build time. |

---

## 2. Updated Core Subsystems for Wazuh Agent Compatibility

Your original fragment disabled several tracing and audit mechanisms. To ensure the Wazuh agent can collect endpoint telemetry without needing eBPF, we explicitly enabled these standard Linux kernel APIs:

| Configuration Option | Setting | Why Wazuh Needs It |
| --- | --- | --- |
| **`CONFIG_AUDIT=y`**<br> `CONFIG_AUDITSYSCALL=y`<br> `CONFIG_AUDIT_WATCH=y`<br> `CONFIG_AUDIT_TREE=y` | **Enabled** | Wazuh relies directly on the kernel's `auditd` subsystem to track `execve` calls, user logins, process creation, and system events. |
| **`CONFIG_INOTIFY_USER=y`**<br>`CONFIG_FANOTIFY=y`<br> `CONFIG_FANOTIFY_ACCESS_PERM=y` | **Enabled** | Required for Wazuh's `syscheck` engine (File Integrity Monitoring / FIM) to catch real-time file creation, modifications, or deletions instantly without polling disk drives. |
| **`CONFIG_NETFILTER=y`**<br> `CONFIG_NETFILTER_XT_MATCH_STATE=y` | **Enabled** | Enables stateful packet matching so Wazuh and active-response scripts can inspect network connections and apply local firewall blocks. |

---

## 3. Fixed LSM Initialization Sequence

| Configuration Option | Change | Why We Fixed It |
| --- | --- | --- |
| **`CONFIG_LSM="..."`** | Removed `lockdown` from string <br>*(Set to `"yama,integrity,apparmor,bpf"`)* | In Linux 6.x kernels, setting `CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y` initializes Lockdown before standard LSMs load. Keeping `lockdown` inside the comma-separated `CONFIG_LSM` list causes an initialization conflict that can prevent AppArmor or early boot security policies from applying cleanly. |

---

## Summary Impact

* **Attack Surface:** Cut down drastically by keeping `DEVMEM`, `KPROBES`, `FTRACE`, and forced module signing active.
* **Monitoring:** Fully functional for Wazuh agents, `auditd`, and real-time FIM.
* **Stability:** Self-recovers in 10 seconds on panics rather than hanging indefinitely.