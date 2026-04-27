# ca-block-legacy-auth.ps1
# Policy : Block all legacy authentication protocols
# Mode   : Report-only (switch to Enabled after confirming no legacy clients)



# WHY THIS POLICY EXISTS
# Legacy auth protocols (MAPI, SMTP AUTH, POP3, IMAP, older Office clients)
# cannot perform MFA. An attacker who steals a password can authenticate
# directly via these protocols and completely bypass Policy 01.
#
#
# Check Report-only insights carefully before enabling. Any device still
# using basic auth (e.g. an old printer scanning to email via SMTP AUTH)
# will break. Migrate those clients first.

# Policy : Block all legacy authentication protocols
# Mode   : Report-only

$PolicyName = "CA002 - Block Legacy Authentication"
Write-Host "`n[*] Creating policy: $PolicyName" -ForegroundColor Cyan

$PolicyBody = @{
    displayName   = $PolicyName
    state         = "enabledForReportingButNotEnforcing"
    conditions    = @{
        users = @{
            includeUsers = @("All")
        }
        applications = @{
            includeApplications = @("All")
        }
        clientAppTypes = @("exchangeActiveSync", "other")
    }
    grantControls = @{
        operator        = "OR"
        builtInControls = @("block")
    }
}

try {
    $Policy = New-MgIdentityConditionalAccessPolicy -BodyParameter $PolicyBody
    Write-Host "[+] Policy created successfully." -ForegroundColor Green
    Write-Host "    Name  : $($Policy.DisplayName)"
    Write-Host "    ID    : $($Policy.Id)"
    Write-Host "    State : $($Policy.State)`n"
}
catch {
    Write-Host "[!] Error creating policy: $_" -ForegroundColor Red
}