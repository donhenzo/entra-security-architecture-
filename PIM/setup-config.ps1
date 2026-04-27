# setup-config.ps1
# Phase 3: Privileged Identity Management
# PURPOSE:
#   Queries the live tenant and auto-generates config/pim-config.json.
#   This is the ONLY file you ever edit to add roles, users, or assignments.
#   All other Phase 3 scripts read from the generated JSON — they never
#   need to change regardless of how many users or roles you add.
#
# RUN THIS:
#   - Once before starting Phase 3 scripts for the first time
#   - Any time you add a new user, role, or assignment mapping
#
# TO ADD A NEW USER:
#   1. Add their UPN to $usersToResolve
#   2. Add their assignment mapping to $roleAssignments
#   3. Re-run this script
#   4. Done — no other file needs editing
#
# TO ADD A NEW ROLE:
#   1. Add the role displayName to $rolesToResolve
#   2. Re-run this script
#   3. Reference the role key in $roleAssignments
#
# OUTPUT:
#   config/pim-config.json

Import-Module Microsoft.Graph.Authentication
Import-Module Microsoft.Graph.Identity.Governance
Import-Module Microsoft.Graph.Identity.DirectoryManagement
Import-Module Microsoft.Graph.Users

Write-Host "`n[SETUP] Connecting to Microsoft Graph..." -ForegroundColor Cyan

Connect-MgGraph -Scopes `
    "RoleManagement.ReadWrite.Directory", `
    "RoleManagementPolicy.ReadWrite.Directory", `
    "RoleEligibilitySchedule.ReadWrite.Directory", `
    "Directory.Read.All"

$context = Get-MgContext
Write-Host "[SUCCESS] Connected — Tenant: $($context.TenantId)" -ForegroundColor Green


# EDIT THIS SECTION ONLY 
# ROLES 
# Key   = camelCase variable name used across all scripts
# Value = exact displayName as it appears in the Entra portal
# Standard Entra built-in roles have consistent names across all tenants.

$rolesToResolve = [ordered]@{
    globalAdministrator   = "Global Administrator"
    userAdministrator     = "User Administrator"
    securityAdministrator = "Security Administrator"
}

# USERS 
# Key   = camelCase variable name used across all scripts
# Value = exact userPrincipalName (UPN) as it appears in Entra
#
# WHY UPN AND NOT DISPLAY NAME?
#   Display names are not unique — two users can share the same name.
#   UPNs are guaranteed unique and tied to the authentication identity.
#   This makes the config reliable for production-grade automation.

$usersToResolve = [ordered]@{
    securityManager = "james.wright@josephonyenakuchigmail.onmicrosoft.com"
    financeManager  = "EmekaO@josephonyenakuchigmail.onmicrosoft.com"
    hrManager       = "HeedaA@josephonyenakuchigmail.onmicrosoft.com"
    henry           = "HenryOE@josephonyenakuchigmail.onmicrosoft.com"
}

# ROLE ASSIGNMENT MAPPINGS 
# Defines WHO gets eligible for WHICH roles.
# Key   = user key from $usersToResolve above
# Value = array of role keys from $rolesToResolve above
#
# A user can have multiple roles:   userKey = @("role1", "role2")
# A user can have a single role:    userKey = @("role1")
#
# THIS IS THE ONLY PLACE TO CHANGE WHEN ADDING OR REMOVING ASSIGNMENTS.
# The 02-pim-eligible-assignments.ps1 script reads this and auto-creates
# every assignment — no manual script editing required at all.

$roleAssignments = [ordered]@{
    securityManager = @("securityAdministrator")
    financeManager  = @("userAdministrator")
    hrManager       = @("userAdministrator")
    henry           = @("globalAdministrator")
}

# ACTIVATION POLICY SETTINGS
# Defines how each ROLE can be activated — MFA, approval, duration.
# Key   = role key from $rolesToResolve above
# These settings apply to ALL users eligible for that role.
#
# approvalRequired  : true = a designated approver must approve each activation
# approverId        : user key from $usersToResolve (only used if approvalRequired = true)
# maxDuration       : ISO 8601 duration — PT2H = 2 hours, PT4H = 4 hours, PT8H = 8 hours
# requireMfa        : true = Azure MFA must be completed at activation time
# requireJustification : true = user must provide a reason text when activating

$activationPolicies = [ordered]@{
    globalAdministrator = [ordered]@{
        maxDuration          = "PT2H"
        requireMfa           = $true
        requireJustification = $true
        approvalRequired     = $true
        approverId           = "henry"
    }
    securityAdministrator = [ordered]@{
        maxDuration          = "PT4H"
        requireMfa           = $true
        requireJustification = $true
        approvalRequired     = $true
        approverId           = "henry"  # this is gotten resolved  from usersToResolve → approverObjectId in the JSON, 
                                        # but we include the user key here for clarity and maintainability
   }
    userAdministrator = [ordered]@{
        maxDuration          = "PT4H"
        requireMfa           = $true
        requireJustification = $true
        approvalRequired     = $false
        approverId           = $null
    }
}


# DO NOT EDIT BELOW THIS LINE
# Everything below is the engine that reads your config above and generates
# the JSON. No changes needed here regardless of what you add above.
# Resolve Roles
Write-Host "`n[INFO] Resolving role template IDs from Entra..." -ForegroundColor Cyan

$resolvedRoles = [ordered]@{}

foreach ($key in $rolesToResolve.Keys) {
    $displayName = $rolesToResolve[$key]
    $role = Get-MgRoleManagementDirectoryRoleDefinition `
        -Filter "displayName eq '$displayName'" `
        -ErrorAction SilentlyContinue

    if ($role) {
        $resolvedRoles[$key] = $role.Id
        Write-Host "  [OK] $displayName" -ForegroundColor Green
        Write-Host "       → $($role.Id)" -ForegroundColor DarkGray
    } else {
        Write-Host "  [WARN] Could not resolve role: $displayName" -ForegroundColor Yellow
        Write-Host "         Check the displayName matches exactly in your Entra portal." -ForegroundColor Yellow
        $resolvedRoles[$key] = $null
    }
}

# Resolve Users
Write-Host "`n[INFO] Resolving user Object IDs from Entra..." -ForegroundColor Cyan

$resolvedUsers = [ordered]@{}

foreach ($key in $usersToResolve.Keys) {
    $upn = $usersToResolve[$key]
    $user = Get-MgUser `
        -Filter "userPrincipalName eq '$upn'" `
        -ErrorAction SilentlyContinue

    if ($user) {
        $resolvedUsers[$key] = [ordered]@{
            objectId     = $user.Id
            upn          = $user.UserPrincipalName
            displayName  = $user.DisplayName
        }
        Write-Host "  [OK] $($user.DisplayName) ($upn)" -ForegroundColor Green
        Write-Host "       → $($user.Id)" -ForegroundColor DarkGray
    } else {
        Write-Host "  [WARN] Could not resolve user: $upn" -ForegroundColor Yellow
        Write-Host "         Verify this UPN exists in your tenant." -ForegroundColor Yellow
        $resolvedUsers[$key] = [ordered]@{
            objectId    = $null
            upn         = $upn
            displayName = $null
        }
    }
}

# Resolve Approver IDs in Activation Policies
# Replace approverId user keys with actual Object IDs before writing to JSON
Write-Host "`n[INFO] Resolving approver IDs in activation policies..." -ForegroundColor Cyan

$resolvedPolicies = [ordered]@{}

foreach ($roleKey in $activationPolicies.Keys) {
    $policy = $activationPolicies[$roleKey]
    $resolvedPolicy = [ordered]@{
        maxDuration          = $policy.maxDuration
        requireMfa           = $policy.requireMfa
        requireJustification = $policy.requireJustification
        approvalRequired     = $policy.approvalRequired
        approverObjectId     = $null
        approverUpn          = $null
    }

    if ($policy.approvalRequired -and $policy.approverId) {
        $approverKey = $policy.approverId
        if ($resolvedUsers[$approverKey] -and $resolvedUsers[$approverKey].objectId) {
            $resolvedPolicy.approverObjectId = $resolvedUsers[$approverKey].objectId
            $resolvedPolicy.approverUpn      = $resolvedUsers[$approverKey].upn
            Write-Host "  [OK] $roleKey approver → $($resolvedUsers[$approverKey].displayName)" -ForegroundColor Green
        } else {
            Write-Host "  [WARN] Approver '$approverKey' not resolved for role '$roleKey'." -ForegroundColor Yellow
        }
    } else {
        Write-Host "  [OK] $roleKey → no approval required" -ForegroundColor DarkGray
    }

    $resolvedPolicies[$roleKey] = $resolvedPolicy
}

# Write JSON Config
Write-Host "`n[INFO] Writing config/pim-config.json..." -ForegroundColor Cyan

$config = [ordered]@{
    tenant      = [ordered]@{
        tenantId    = $context.TenantId
        generatedAt = (Get-Date).ToUniversalTime().ToString("o")
        generatedBy = $context.Account
    }
    roles       = $resolvedRoles
    users       = $resolvedUsers
    assignments = $roleAssignments
    policies    = $resolvedPolicies
}

$configDir  = Join-Path $PSScriptRoot "config"
$configPath = Join-Path $configDir "pim-config.json"

if (-not (Test-Path $configDir)) {
    New-Item -ItemType Directory -Path $configDir | Out-Null
    Write-Host "  [CREATED] config/ directory" -ForegroundColor Green
}

$config | ConvertTo-Json -Depth 6 | Set-Content -Path $configPath -Encoding UTF8

Write-Host "[SUCCESS] Config written to: $configPath" -ForegroundColor Green

# Preview Config Output
Write-Host "`n[PREVIEW] pim-config.json:" -ForegroundColor Cyan
Get-Content $configPath | Write-Host -ForegroundColor White

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "[READY] Setup complete." -ForegroundColor Green
Write-Host "`n  Roles resolved    : $($resolvedRoles.Count)" -ForegroundColor White
Write-Host "  Users resolved    : $($resolvedUsers.Count)" -ForegroundColor White
Write-Host "  Assignments       : $($roleAssignments.Count) users mapped" -ForegroundColor White
Write-Host "  Policies          : $($resolvedPolicies.Count) roles configured" -ForegroundColor White
Write-Host "`n  Next: Run . ./connect-pim.ps1`n" -ForegroundColor Yellow