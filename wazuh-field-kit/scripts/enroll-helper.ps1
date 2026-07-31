<#
.SYNOPSIS
    Offline Wazuh Agent Enrollment Helper for Windows
.DESCRIPTION
    Installs the Wazuh agent from a local MSI package and points it to the specified Manager IP.
.EXAMPLE
    .\enroll-helper.ps1 -ManagerIP "10.0.0.5"
.EXAMPLE
    .\enroll-helper.ps1 -ManagerIP "10.0.0.5" -AgentName "DC01-WinServer"
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false, Position = 0)]
    [string]$ManagerIP,

    [Parameter(Mandatory = $false, Position = 1)]
    [string]$AgentName,

    [Parameter(Mandatory = $false)]
    [string]$RegistrationPassword
)

# 1. Require Administrator Privileges
$currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "[-] This script must be run as Administrator!"
    exit 1
}

# 2. Resolve Kit Base Directory
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$KitRootDir = Resolve-Path "$ScriptDir\.."
$AgentDir   = "$KitRootDir\agents\windows"

# 3. Prompt for Manager IP if omitted
if ([string]::IsNullOrWhiteSpace($ManagerIP)) {
    $ManagerIP = Read-Host "Enter Wazuh Manager IP"
    if ([string]::IsNullOrWhiteSpace($ManagerIP)) {
        Write-Error "[-] Manager IP is required."
        exit 1
    }
}

Write-Host "[*] Target Manager IP : $ManagerIP" -ForegroundColor Cyan

# 4. Locate Local MSI Installer
$MsiPath = Get-ChildItem -Path $AgentDir -Filter "*.msi" -ErrorAction SilentlyContinue | Select-Object -First 1

if (-not $MsiPath) {
    Write-Error "[-] No .msi installer found in $AgentDir!"
    exit 1
}

Write-Host "[+] Found installer  : $($MsiPath.Name)" -ForegroundColor Green

# 5. Build MSI Arguments
$MsiArgs = @(
    "/i", "`"$($MsiPath.FullName)`"",
    "/q",  # Quiet (unattended) mode
    "ADDRESS=`"$ManagerIP`""
)

if (-not [string]::IsNullOrWhiteSpace($AgentName)) {
    Write-Host "[*] Setting Agent Name: $AgentName" -ForegroundColor Cyan
    $MsiArgs += "AGENT_NAME=`"$AgentName`""
}

if (-not [string]::IsNullOrWhiteSpace($RegistrationPassword)) {
    Write-Host "[*] Setting Reg Auth Key" -ForegroundColor Cyan
    $MsiArgs += "PASSWORD=`"$RegistrationPassword`""
}

# 6. Execute MSI Install
Write-Host "[*] Executing unattended MSI installation..." -ForegroundColor Yellow
$Process = Start-Process -FilePath "msiexec.exe" -ArgumentList $MsiArgs -Wait -PassThru

if ($Process.ExitCode -eq 0 -or $Process.ExitCode -eq 3010) {
    Write-Host "[+] Wazuh Agent successfully installed!" -ForegroundColor Green
} else {
    Write-Error "[-] Installation failed with MSI Exit Code: $($Process.ExitCode)"
    exit $Process.ExitCode
}

# 7. Start & Verify Service
Write-Host "[*] Starting Wazuh Service..." -ForegroundColor Yellow
try {
    Start-Service -Name "Wazuh" -ErrorAction Stop
    Set-Service -Name "Wazuh" -StartupType Automatic
    
    $Service = Get-Service -Name "Wazuh"
    if ($Service.Status -eq 'Running') {
        Write-Host "[+] Wazuh Agent Service is RUNNING!" -ForegroundColor Green
    } else {
        Write-Warning "[!] Service state is currently: $($Service.Status)"
    }
} catch {
    Write-Error "[-] Failed to start Wazuh service: $_"
    exit 1
}

Write-Host "[+] Enrollment complete. Check Manager console for connection status." -ForegroundColor Green