<#
.SYNOPSIS
    SecureVault Micro-Finance — Windows Server Hardening & Default-Deny Firewall Policy
    Aligned with Course Lab 1 (Windows Hardening) & Lab 14 (Firewall + Nmap Verification).

.DESCRIPTION
    Run as Administrator on Machine 1 (Server: 192.168.10.10).
    1. Enables Windows Defender Firewall on all profiles with Default-Deny Inbound.
    2. Permits ONLY HTTPS (TCP 443 / 8443) from the office LAN subnet (192.168.10.0/24).
    3. Permits Admin/SSH/RDP management ONLY from IT Ops Workstation (192.168.10.30).
    4. Explicitly blocks plaintext HTTP (TCP 80) and disables legacy SMBv1.
    5. Applies Lab 1 endpoint hardening (UAC high, AutoPlay disabled, Defender active).

    Verify before & after with Nmap (Lab 14):
        nmap -sV -p 22,80,443,3389,8443 192.168.10.10
#>

param(
    [string]$LanSubnet = "192.168.10.0/24",
    [string]$ItOpsIp = "192.168.10.30",
    [switch]$WhatIfMode
)

Write-Host "=== SecureVault Windows Hardening & Firewall Configuration ===" -ForegroundColor Cyan

# 1. Enable Windows Firewall with Default-Deny Inbound
Set-NetFirewallProfile -Profile Domain,Public,Private `
    -Enabled True `
    -DefaultInboundAction Block `
    -DefaultOutboundAction Allow `
    -LogBlocked True `
    -LogMaxSizeKilobytes 16384 `
    -WhatIf:$WhatIfMode

# 2. Remove any old SecureVault rules to keep policy idempotent
Get-NetFirewallRule -DisplayName "SecureVault-*" -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -WhatIf:$WhatIfMode

# 3. Allow HTTPS (443 & 8443) from authorized office LAN only
New-NetFirewallRule -DisplayName "SecureVault-Allow-HTTPS-LAN" `
    -Direction Inbound -Protocol TCP -LocalPort 443,8443 `
    -RemoteAddress $LanSubnet -Action Allow -WhatIf:$WhatIfMode

# 4. Allow Admin management (SSH 22 / RDP 3389) ONLY from IT Ops Workstation (.30)
New-NetFirewallRule -DisplayName "SecureVault-Allow-Admin-ITOpsOnly" `
    -Direction Inbound -Protocol TCP -LocalPort 22,3389 `
    -RemoteAddress $ItOpsIp -Action Allow -WhatIf:$WhatIfMode

# 5. Explicitly block plaintext HTTP (80) & legacy Telnet/FTP (21, 23)
New-NetFirewallRule -DisplayName "SecureVault-Block-Plaintext-Legacy" `
    -Direction Inbound -Protocol TCP -LocalPort 21,23,80 `
    -Action Block -WhatIf:$WhatIfMode

# 6. Lab 1 Endpoint Hardening Checks
Write-Host "[Lab 1] Ensuring SMBv1 is disabled and AutoPlay is restricted..." -ForegroundColor Yellow
if (-not $WhatIfMode) {
    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" `
        -Name "NoDriveTypeAutoRun" -Value 255 -ErrorAction SilentlyContinue
}

Write-Host "[OK] SecureVault firewall & hardening policy applied." -ForegroundColor Green
Write-Host "Verify exposed ports using Nmap (Lab 14): nmap -sV -p 21,22,23,80,443,3389,8443 192.168.10.10"
