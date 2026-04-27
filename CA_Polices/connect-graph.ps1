# connect-graph.ps1
# Purpose : Establish an authenticated Microsoft Graph session with the
#           exact permission scopes required for all five CA policy scripts.
#           Run this ONCE per PowerShell session before executing any other
#           script in this folder.


# WHY THESE SCOPES?
# Policy.ReadWrite.ConditionalAccess — create / update / delete CA policies
# Application.Read.All               — look up enterprise app Object IDs
# Directory.Read.All                 — read tenant org info and role data
# Policy.Read.All                    — read existing named locations + policies


Connect-Entra -Scopes @(
    "Policy.ReadWrite.ConditionalAccess",
    "Policy.Read.All",
    "Application.Read.All",
    "Directory.Read.All"
) -NoWelcome

Write-Host "`n[*] Connecting to Microsoft Graph..." -ForegroundColor Cyan
Write-Host "[*] You may be prompted to sign in with your Global Administrator account.`n"

Connect-Entra -Scopes $RequiredScopes -NoWelcome


# Verify the connection landed on the correct tenant
$Org = Get-MgOrganization
Write-Host "`n[+] Connected successfully." -ForegroundColor Green
Write-Host "    Tenant : $($Org.DisplayName)"
Write-Host "    ID     : $($Org.Id)`n"

# Set global variables for tenant and app Object IDs used across multiple scripts.
$Global:TenantId = "72223013-0232-4d12-9a35-28ea984212fd"

# Enterprise app Object IDs — used by Policy 5 (sensitive app targeting)
$Global:SalesforceObjectId = "5b980a26-2510-439d-bbb8-a2571b8c0bf0"
$Global:GitHubObjectId     = "66d04947-2a50-4976-8e29-232d9005bbfd"

Write-Host "[+] Global variables set:"
Write-Host "    `$Global:TenantId          = $Global:TenantId"
Write-Host "    `$Global:SalesforceObjectId = $Global:SalesforceObjectId"
Write-Host "    `$Global:GitHubObjectId     = $Global:GitHubObjectId`n"
Write-Host "[*] Ready. Run scripts 01 through 05 in any order.`n" -ForegroundColor Cyan