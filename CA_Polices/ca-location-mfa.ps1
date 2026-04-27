# ca-location-mfa.ps1
# Policy : Require MFA when signing in from outside the corporate network
# Mode   : Report-only (switch to Enabled after confirming named location)



# WHY THIS POLICY EXISTS
# This policy enforces MFA selectively for external sign-ins, which:
# - Adds friction only where risk is elevated (outside trusted network)
# - Leaves internal users uninterrupted during normal office hours
# - Catches travelling employees, remote workers, and potential attackers
#   with the same control — they all must prove identity via MFA
#
# The named location 'Corporate-Network' represents the trusted IP range.
# In this lab it is a /32 CIDR (single home public IP). In production this
# would be the organisation's egress IP range from the firewall or SD-WAN.



# Policy : Require MFA outside corporate network
# Mode   : Report-only

$CorpNetworkIP = "102.89.32.229/32"    # corrected — removed stray % character

Write-Host "`n[*] Creating named location: Corporate-Network" -ForegroundColor Cyan
Write-Host "    IP range: $CorpNetworkIP"

$LocationParams = @{
    "@odata.type" = "#microsoft.graph.ipNamedLocation"
    displayName   = "Corporate-Network"
    isTrusted     = $true
    ipRanges      = @(
        @{
            "@odata.type" = "#microsoft.graph.iPv4CidrRange"
            cidrAddress   = $CorpNetworkIP
        }
    )
}

try {
    $NamedLocation = New-MgIdentityConditionalAccessNamedLocation -BodyParameter $LocationParams
    Write-Host "[+] Named location created." -ForegroundColor Green
    Write-Host "    Name : $($NamedLocation.DisplayName)"
    Write-Host "    ID   : $($NamedLocation.Id)`n"
    $LocationId = $NamedLocation.Id
}
catch {
    Write-Host "[!] Error creating named location: $_" -ForegroundColor Red
    Write-Host "    Halting — cannot create policy without a valid named location.`n"
    return
}

$PolicyName = "CA004 - Location-Based MFA (Outside Corporate Network)"
Write-Host "[*] Creating policy: $PolicyName" -ForegroundColor Cyan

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
        locations = @{
            includeLocations = @("All")
            excludeLocations = @($LocationId)
        }
    }
    grantControls = @{
        operator        = "OR"
        builtInControls = @("mfa")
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