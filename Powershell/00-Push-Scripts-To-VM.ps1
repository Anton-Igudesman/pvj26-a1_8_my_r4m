<#
.SYNOPSIS
    Copies the lab/CTF PowerShell scripts from the Hyper-V HOST into a guest VM
    using PowerShell Direct (Copy-VMFile) - no network or Enhanced Session needed.

.DESCRIPTION
    Run this ON THE HYPER-V HOST (elevated). It enables the Guest Service
    Interface on the VM, then copies every *.ps1 in -SourceFolder into
    -DestFolder inside the guest. Works even when the guest is in Basic Session
    mode and RDP/Enhanced Session is blocked by GPO.

.EXAMPLE
    .\00-Push-Scripts-To-VM.ps1 -VMName LAB-DC01
    .\00-Push-Scripts-To-VM.ps1 -VMName LAB-DC01 -SourceFolder C:\Users\DeathBot\Downloads -DestFolder C:\Scripts
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $VMName,
    [string] $SourceFolder = "C:\Users\DeathBot\Downloads",
    [string] $DestFolder   = "C:\Scripts"
)

$ErrorActionPreference = "Stop"

if (-not (Get-VM -Name $VMName -ErrorAction SilentlyContinue)) {
    throw "VM '$VMName' not found on this host."
}

# Guest Service Interface must be on for Copy-VMFile to work.
Enable-VMIntegrationService -VMName $VMName -Name "Guest Service Interface" -ErrorAction SilentlyContinue

$files = Get-ChildItem -Path $SourceFolder -Filter *.ps1 -File
if (-not $files) { throw "No .ps1 files found in $SourceFolder" }

Write-Host "Pushing $($files.Count) script(s) into $VMName : $DestFolder" -ForegroundColor Cyan
foreach ($f in $files) {
    try {
        Copy-VMFile -Name $VMName -FileSource Host -CreateFullPath `
            -SourcePath $f.FullName `
            -DestinationPath (Join-Path $DestFolder $f.Name) -Force
        Write-Host "  copied: $($f.Name)" -ForegroundColor Green
    } catch {
        Write-Host "  FAILED: $($f.Name) - $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "Done. Inside the guest, the scripts are in $DestFolder." -ForegroundColor Cyan
Write-Host "If any copy failed with 'not supported', ensure Integration Services /" -ForegroundColor DarkGray
Write-Host "the Hyper-V Guest Service is running in the guest, then re-run." -ForegroundColor DarkGray
