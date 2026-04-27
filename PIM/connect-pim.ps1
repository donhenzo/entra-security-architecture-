# connect-pim.ps1
# Phase 3: Privileged Identity Management
# PURPOSE:
#   Connects to Microsoft Graph with all PIM-required scopes, then reads
#   config/pim-config.json and loads every entry as global variables.
#   Dot-source this script once per PowerShell session before running
#   any other Phase 3 script.
#
# USAGE:
#   . ./connect-pim.ps1       ← the leading dot is required
#
# WHY DOT-SOURCE?
#   A normal script runs in its own scope — variables disappear when it ends.
#   Dot-sourcing runs the script IN your current session scope, so all
#   $global: variables remain available to every script you run after it.
#
# WHAT GETS LOADED:
#   $global:PimConfig                    — full config object (all sections)
#   $global:Role_<key>                   — role template ID for each role
#   $global:User_<key>                   — object ID for each user
#   $global:UserUpn_<key>                — UPN for each user
#   $global:Policy_<roleKey>             — activation policy object per role


Import-Module Microsoft.Graph.Authentication
Import-Module Microsoft.Graph.Identity.Governance
Import-Module Microsoft.Graph.Identity.DirectoryManagement
Import-Module Microsoft.Graph.Users

# Connect to Graph 
Write-Host "`n[INFO] Connecting to Microsoft Graph with PIM scopes..." -ForegroundColor Cyan

Connect-MgGraph -Scopes `
    "RoleManagement.ReadWrite.Directory", `
    "RoleManagementPolicy.ReadWrite.Directory", `
    "RoleEligibilitySchedule.ReadWrite.Directory", `
    "Directory.Read.All"

$context = Get-MgContext
Write-Host "[SUCCESS] Connected" -ForegroundColor Green
Write-Host "          Tenant  : $($context.TenantId)" -ForegroundColor DarkGray
Write-Host "          Account : $($context.Account)" -ForegroundColor DarkGray

# Load Config a
$configPath = Join-Path $PSScriptRoot "config/pim-config.json"

if (-not (Test-Path $configPath)) {
    Write-Host "`n[ERROR] config/pim-config.json not found." -ForegroundColor Red
    Write-Host "        Run ./setup-config.ps1 first to generate it." -ForegroundColor Red
    return
}

Write-Host "`n[INFO] Loading config: $configPath" -ForegroundColor Cyan
$config = Get-Content $configPath -Raw | ConvertFrom-Json

# Load Role IDs 
# Each role in the JSON becomes $global:Role_<key>
# Example: roles.globalAdministrator → $global:Role_globalAdministrator

Write-Host "`n[INFO] Loading role IDs..." -ForegroundColor White

foreach ($prop in $config.roles.PSObject.Properties) {
    $varName = "Role_$($prop.Name)"
    Set-Variable -Name $varName -Value $prop.Value -Scope Global
    Write-Host "  `$global:$varName" -ForegroundColor DarkGray
}

# Load User IDs and UPNs 
# Each user in the JSON becomes two variables:
#   $global:User_<key>    = Object ID (used in API calls)
#   $global:UserUpn_<key> = UPN (used in log output and verification)

Write-Host "`n[INFO] Loading user IDs..." -ForegroundColor White

foreach ($prop in $config.users.PSObject.Properties) {
    $idVarName  = "User_$($prop.Name)"
    $upnVarName = "UserUpn_$($prop.Name)"
    Set-Variable -Name $idVarName  -Value $prop.Value.objectId -Scope Global
    Set-Variable -Name $upnVarName -Value $prop.Value.upn      -Scope Global
    Write-Host "  `$global:$idVarName  |  `$global:$upnVarName" -ForegroundColor DarkGray
}

# Load Activation Policies 
# Each role policy in the JSON becomes $global:Policy_<roleKey>
# Example: policies.globalAdministrator → $global:Policy_globalAdministrator

Write-Host "`n[INFO] Loading activation policies..." -ForegroundColor White

foreach ($prop in $config.policies.PSObject.Properties) {
    $varName = "Policy_$($prop.Name)"
    Set-Variable -Name $varName -Value $prop.Value -Scope Global
    Write-Host "  `$global:$varName" -ForegroundColor DarkGray
}

# Expose Full Config Object
$global:PimConfig = $config

# Summary
Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "[SUCCESS] Config loaded successfully." -ForegroundColor Green
Write-Host "`n  Roles    : $(@($config.roles.PSObject.Properties).Count) loaded" -ForegroundColor White
Write-Host "  Users    : $(@($config.users.PSObject.Properties).Count) loaded" -ForegroundColor White
Write-Host "  Policies : $(@($config.policies.PSObject.Properties).Count) loaded" -ForegroundColor White
Write-Host "  Config generated : $($config.tenant.generatedAt)" -ForegroundColor DarkGray
Write-Host "`n[READY] Run Phase 3 scripts in any order.`n" -ForegroundColor Green 