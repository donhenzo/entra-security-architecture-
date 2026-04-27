# 05-ca-sensitive-apps.ps1
# Contoso Retail Group — Entra ID Lab
# Policy : Require MFA + compliant device for Salesforce and GitHub
# Mode   : Report-only (switch to Enabled after device compliance is confirmed)


# WHY: Salesforce (customer/financial data) and GitHub (source code) are
# high-sensitivity apps, requiring stronger controls than baseline MFA.
#
# REQUIRE: MFA AND compliant device (Intune-enrolled, meets compliance).
# Ensures stolen MFA alone cannot grant access from unmanaged devices.
#
# Uses enterprise app (service principal) Object IDs from Phase 1 SAML setup.
#
# NOTE: If no compliant devices exist, enabling this will block all access. 
# So Microsoft Intune must be set up and at least one device enrolled and compliant before switching to Enabled. 
# Test in Report-only and verify compliance in CA insights before enforcing.


# Policy : Require MFA + compliant device for Salesforce and GitHub
# Mode   : Report-only

$SalesforceId = if ($Global:SalesforceObjectId) { $Global:SalesforceObjectId } else { "5b980a26-2510-439d-bbb8-a2571b8c0bf0" }
$GitHubId     = if ($Global:GitHubObjectId)     { $Global:GitHubObjectId }     else { "66d04947-2a50-4976-8e29-232d9005bbfd" }

$PolicyName = "CA005 - Sensitive App Protection (Salesforce + GitHub)"
Write-Host "`n[*] Creating policy: $PolicyName" -ForegroundColor Cyan
Write-Host "    Targeting Salesforce : $SalesforceId"
Write-Host "    Targeting GitHub     : $GitHubId`n"

$PolicyBody = @{
    displayName   = $PolicyName
    state         = "enabledForReportingButNotEnforcing"
    conditions    = @{
        users = @{
            includeUsers = @("All")
        }
        applications = @{
            includeApplications = @($SalesforceId, $GitHubId)
        }
    }
    grantControls = @{
        operator        = "AND"
        builtInControls = @("mfa", "compliantDevice")
    }
}

try {
    $Policy = New-MgIdentityConditionalAccessPolicy -BodyParameter $PolicyBody
    Write-Host "[+] Policy created successfully." -ForegroundColor Green
    Write-Host "    Name  : $($Policy.DisplayName)"
    Write-Host "    ID    : $($Policy.Id)"
    Write-Host "    State : $($Policy.State)`n"
    Write-Host "[!] REMINDER: Verify Intune-compliant device exists before enabling." -ForegroundColor Yellow
}
catch {
    Write-Host "[!] Error creating policy: $_" -ForegroundColor Red
}