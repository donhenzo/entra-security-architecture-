# 01-ca-mfa-all-users.ps1
# Policy : Require MFA for all users on all cloud apps
# Mode   : Report-only
# Approach: Invoke-MgGraphRequest — bypasses broken SDK cmdlets entirely

Import-Module Microsoft.Graph.Authentication

Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess","Policy.Read.All" -NoWelcome

$policy = @{
    displayName   = "CA001 - Require MFA for All Users"
    state         = "enabledForReportingButNotEnforcing"
    conditions    = @{
        clientAppTypes = @("all")
        applications   = @{
            includeApplications = @("All")
        }
        users          = @{
            includeUsers = @("All")
        }
    }
    grantControls = @{
        operator        = "OR"
        builtInControls = @("mfa")
    }
}

$result = Invoke-MgGraphRequest `
    -Method POST `
    -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies" `
    -Body ($policy | ConvertTo-Json -Depth 10) `
    -ContentType "application/json"

Write-Host "Policy created successfully." -ForegroundColor Green
Write-Host "Policy ID : $($result.id)"
Write-Host "State     : $($result.state)"