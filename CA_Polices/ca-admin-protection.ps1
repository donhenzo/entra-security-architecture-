# ca-admin-protection.ps1
# Policy : Require MFA + enforce sign-in frequency for privileged roles
# Mode   : Report-only (switch to Enabled after testing admin sign-in flow)



# WHY THIS POLICY EXISTS
# Admin accounts are the highest-value targets in any Entra ID tenant.
# A compromised Global Admin can create backdoor accounts, disable MFA,
# exfiltrate data, or destroy the entire directory.
#
# Two controls are layered here beyond the baseline Policy 01:
#
# 1. MFA is enforced specifically for admin roles — this is the most critical control to prevent account takeover. 
#       By targeting directory roles rather than individual accounts, 
#       any new admin is automatically protected without needing a policy update.  
#
# 2. Sign-in frequency of 4 hours — helps mitigate risk of session hijacking and stolen refresh tokens,
#       while balancing usability for admins who may need to perform multiple tasks in a day.

# Roles targeted are the most powerful in the tenant.
# Policy : Require MFA + sign-in frequency for privileged roles
# Mode   : Report-only

$PolicyName = "CA003 - Admin MFA and Session Protection"
Write-Host "`n[*] Creating policy: $PolicyName" -ForegroundColor Cyan

$AdminRoles = @(
    "62e90394-69f5-4237-9190-012177145e10",  # Global Administrator
    "194ae4cb-b126-40b2-bd5b-6091b380977d",  # Security Administrator
    "729827e3-9c14-49f7-bb1b-9608f156bbb8",  # Helpdesk Administrator
    "966707d0-3269-4727-9be2-8c3a10f19b9d",  # Password Administrator
    "b0f54661-2d74-4c50-afa3-1ec803f12efe"   # Billing Administrator
)

$PolicyBody = @{
    displayName      = $PolicyName
    state            = "enabledForReportingButNotEnforcing"
    conditions       = @{
        users = @{
            includeRoles = $AdminRoles
        }
        applications = @{
            includeApplications = @("All")
        }
    }
    grantControls    = @{
        operator        = "OR"
        builtInControls = @("mfa")
    }
    sessionControls  = @{
        signInFrequency = @{
            value               = 4
            type                = "hours"
            isEnabled           = $true
            authenticationType  = "primaryAndSecondaryAuthentication"
            frequencyInterval   = "timeBased"
        }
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