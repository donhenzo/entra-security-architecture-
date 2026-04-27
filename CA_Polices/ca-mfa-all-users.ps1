# 01-ca-mfa-all-users.ps1
# Policy : Require MFA for all users on all cloud apps
# Mode   : Report-only (switch to Enabled after reviewing insights)
#
# WHY THIS POLICY EXISTS:
# Foundational baseline — stolen password alone is not enough for compromise.
# Covers all cloud apps implicitly including Salesforce, GitHub, Internal Portal.
# Report-only first — observe impact before enforcing.
#
# Requires: Microsoft.Entra module installed (Install-Module Microsoft.Entra)
# -----------------------------------------------------------------------------

Import-Module Microsoft.Entra

Connect-Entra -Scopes "Policy.ReadWrite.ConditionalAccess","Policy.Read.All" -NoWelcome

# --- Conditions (hashtable — no MSGraph model classes) ---
$Conditions = @{
    Applications = @{
        IncludeApplications = @("All")
    }
    Users = @{
        IncludeUsers = @("All")
    }
    ClientAppTypes = @("all")
}

# --- Grant Controls (hashtable — Operator not _Operator) ---
$GrantControls = @{
    _Operator        = "OR"
    BuiltInControls = @("mfa")
}

# --- Create Policy ---
New-EntraConditionalAccessPolicy `
    -DisplayName "CA001 - Require MFA for All Users" `
    -State "enabledForReportingButNotEnforcing" `
    -Conditions $Conditions `
    -GrantControls $GrantControls

Write-Host "Policy CA001 created in Report-only mode." -ForegroundColor Green