"""
windowsharden - STUB. Owned by the Windows crew.

KuangMark11's author runs Linux; Windows hardening (SMBv1 off, NTLMv2/Kerberos,
LAPS, Credential Guard, PowerShell script-block logging, disable Print Spooler,
Microsoft security baseline GPOs) is applied by the Windows teammates with their
own tooling. This stub exists so the scan hook can target 'windows' devices and
so the console lists it; fill in via WinRM/PowerShell remoting if desired.
"""
from __future__ import annotations

from ..cartridge import Cartridge


class WindowsHarden(Cartridge):
    NAME = "windowsharden"
    DESCRIPTION = "STUB — Windows hardening handled by the Windows crew"

    def run(self, target=None, **kwargs) -> dict:
        self.ctx.log.info(f"windowsharden: {target} flagged for the Windows crew "
                          "(not automated in KuangMark11)")
        return {"host": target, "handled": False, "note": "delegated to Windows crew"}
