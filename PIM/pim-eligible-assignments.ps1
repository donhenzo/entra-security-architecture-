# pim-eligible-assignments.ps1
# PURPOSE:
#   Auto-creates all eligible role assignments by reading the assignment
#   mappings from config/pim-config.json. This script contains zero
#   hardcoded users or roles — it is a pure execution engine.
#
# USAGE:
#   Normal run  — creates assignments live in the tenant:
#     ./02-pim-eligible-assignments.ps1
#
#   Dry run     — shows exactly what WOULD be created without making changes:
#     ./02-pim-eligible-assignments.ps1 -WhatIf
#
#   Always run WhatIf first to verify your config is correct before
#   making live changes. This is standard practice for production automation.
#
# TO ADD A NEW ASSIGNMENT:
#   1. Open setup-config.ps1
#   2. Add the user to $usersToResolve (if not already there)
#   3. Add the mapping to $roleAssignments
#   4. Re-run 00-setup-config.ps1 to regenerate the JSON
#   5. Run this script (WhatIf first, then live)
#
#   THIS SCRIPT ITSELF NEVER NEEDS TO BE EDITED.
#
# PRE-REQUISITE: Dot-source 01-connect-pim.ps1 first in this session.
#   . ./connect-pim.ps1


param(
    [switch]$WhatIf  # If present, shows planned assignments without creating them
)

# Mode Banner 
if ($WhatIf) {
    Write-Host "`n[Phase 3] PIM Eligible Assignments — DRY RUN (WhatIf)" -ForegroundColor Magenta
    Write-Host "============================================================" -ForegroundColor Magenta
    Write-Host "  No changes will be made to the tenant." -ForegroundColor Magenta
    Write-Host "  Remove -WhatIf to execute for real.`n" -ForegroundColor Magenta
} else {
    Write-Host "`n[Phase 3] Creating PIM Eligible Role Assignments..." -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}


# GUARDS — Validate config is fully loaded before doing anything

# Guard 1: Config object must exist
if (-not $global:PimConfig) {
    Write-Host "[ERROR] PIM config not loaded." -ForegroundColor Red
    Write-Host "        Run: . ./connect-pim.ps1" -ForegroundColor Red
    exit 1
}

# Guard 2: Assignments section must exist
if (-not $global:PimConfig.assignments) {
    Write-Host "[ERROR] No assignment mappings found in config." -ForegroundColor Red
    Write-Host "        Re-run setup-config.ps1 to regenerate the config." -ForegroundColor Red
    exit 1
}

# Guard 3: Roles section must exist and have entries
# Prevents cryptic errors if the JSON roles section was accidentally cleared
if (-not $global:PimConfig.roles -or
    $global:PimConfig.roles.PSObject.Properties.Count -eq 0) {
    Write-Host "[ERROR] No roles found in config." -ForegroundColor Red
    Write-Host "        Re-run setup-config.ps1 to resolve role IDs." -ForegroundColor Red
    exit 1
}

# Guard 4: Users section must exist and have entries
# Prevents cryptic errors if the JSON users section was accidentally cleared
if (-not $global:PimConfig.users -or
    $global:PimConfig.users.PSObject.Properties.Count -eq 0) {
    Write-Host "[ERROR] No users found in config." -ForegroundColor Red
    Write-Host "        Re-run setup-config.ps1 to resolve user IDs." -ForegroundColor Red
    exit 1
}

# Guard 5: Warn if any user has a null Object ID (resolution failed at setup)
$unresolvedUsers = $global:PimConfig.users.PSObject.Properties |
    Where-Object { -not $_.Value.objectId }

if ($unresolvedUsers) {
    Write-Host "`n[WARN] The following users have unresolved Object IDs:" -ForegroundColor Yellow
    foreach ($u in $unresolvedUsers) {
        Write-Host "       $($u.Name) — $($u.Value.upn)" -ForegroundColor Yellow
    }
    Write-Host "       Re-run 00-setup-config.ps1 and verify these UPNs exist in your tenant." -ForegroundColor Yellow
    Write-Host "       Assignments for these users will be skipped.`n" -ForegroundColor Yellow
}



# HELPER FUNCTION — Creates a single eligible assignment for a user and role, with error handling
function New-PimEligibleAssignment {
    param(
        [string]$UserDisplayName,
        [string]$UserUpn,
        [string]$PrincipalId,
        [string]$RoleDefinitionId,
        [string]$RoleName,
        [bool]$DryRun
    )

    Write-Host "`n  User : $UserDisplayName" -ForegroundColor White
    Write-Host "         $UserUpn" -ForegroundColor DarkGray
    Write-Host "  Role : $RoleName" -ForegroundColor Cyan
    Write-Host "  Type : Eligible — Permanent — Tenant scope" -ForegroundColor DarkGray

    # Dry Run: show plan only, make no API calls 
    if ($DryRun) {
        Write-Host "  [WHATIF] Would create eligible assignment — no change made." -ForegroundColor Magenta
        return "whatif"
    }

    # Live Run: create the assignment
    $params = @{
        Action           = "AdminAssign"
        PrincipalId      = $PrincipalId
        RoleDefinitionId = $RoleDefinitionId
        DirectoryScopeId = "/"
        Justification    = "PIM eligible assignment — Contoso Retail Group lab configuration"
        ScheduleInfo     = @{
            StartDateTime = (Get-Date).ToUniversalTime().ToString("o")
            Expiration    = @{
                Type = "NoExpiration"
            }
        }
    }

    try {
        # Suppress the automatic error display to prevent double-reporting
        $result = New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest `
            -BodyParameter $params `
            -ErrorAction Stop  # Force terminating error on any failure
        
        Write-Host "  [SUCCESS] Eligible assignment created." -ForegroundColor Green
        Write-Host "  Request ID : $($result.Id)" -ForegroundColor DarkGray
        Write-Host "  Status     : $($result.Status)" -ForegroundColor DarkGray
        return "success"
    }
    catch {
        # Parse the actual error from the exception
        $errorMessage = $_.Exception.Message
        $errorCode = $null
        
        # Extract ErrorCode from the Graph API error response if present
        if ($errorMessage -match "ErrorCode:\s*(\w+)") {
            $errorCode = $matches[1]
        }
        
        # Check for "already exists" condition
        if ($errorCode -eq "RoleAssignmentExists" -or 
            $errorMessage -match "already exists" -or 
            $errorMessage -match "Conflict") {
            
            Write-Host "  [SKIP] Assignment already exists in tenant." -ForegroundColor Yellow
            return "skipped"
        }
        else {
            # Genuine error — show details
            Write-Host "  [ERROR] Failed to create assignment." -ForegroundColor Red
            Write-Host "  Details: $errorMessage" -ForegroundColor Red
            return "error"
        }
    }
}


# PROCESS ASSIGNMENTS FROM CONFIG
$totalCount   = 0
$successCount = 0
$skipCount    = 0
$whatIfCount  = 0
$errorCount   = 0

foreach ($userKey in $global:PimConfig.assignments.PSObject.Properties.Name) {

    # Retrieve user entry from config
    $userEntry = $global:PimConfig.users.$userKey

    if (-not $userEntry -or -not $userEntry.objectId) {
        Write-Host "`n  [SKIP] '$userKey' has no resolved Object ID — skipping all their assignments." -ForegroundColor Yellow
        continue
    }

    # Get the array of role keys assigned to this user
    $roleKeys = $global:PimConfig.assignments.$userKey

    foreach ($roleKey in $roleKeys) {
        $totalCount++

        # Get role definition ID from config
        $roleDefinitionId = $global:PimConfig.roles.$roleKey

        if (-not $roleDefinitionId) {
            Write-Host "`n  [WARN] Role '$roleKey' not found in config roles section. Skipping." -ForegroundColor Yellow
            $errorCount++
            continue
        }

        # displays tenant display name for log output
        $roleDisplayName = switch ($roleKey) {
            "globalAdministrator"   { "Global Administrator" }
            "userAdministrator"     { "User Administrator" }
            "securityAdministrator" { "Security Administrator" }
            default                 { $roleKey }
        }

        $outcome = New-PimEligibleAssignment `
            -UserDisplayName  $userEntry.displayName `
            -UserUpn          $userEntry.upn `
            -PrincipalId      $userEntry.objectId `
            -RoleDefinitionId $roleDefinitionId `
            -RoleName         $roleDisplayName `
            -DryRun           $WhatIf.IsPresent

        switch ($outcome) {
            "success" { $successCount++ }
            "skipped" { $skipCount++ }
            "whatif"  { $whatIfCount++ }
            "error"   { $errorCount++ }
        }
    }
}


# SUMMARY
Write-Host "`n============================================================" -ForegroundColor $(if ($WhatIf) { "Magenta" } else { "Cyan" })

if ($WhatIf) {
    Write-Host "[WHATIF COMPLETE] Dry run finished — no changes were made." -ForegroundColor Magenta
    Write-Host "`n  Assignments that WOULD be created : $whatIfCount" -ForegroundColor Magenta
    Write-Host "  Errors (config issues)            : $errorCount" -ForegroundColor $(if ($errorCount -gt 0) { "Red" } else { "DarkGray" })
    Write-Host "`n  To execute for real, run:" -ForegroundColor Yellow
    Write-Host "  ./pim-eligible-assignments.ps1`n" -ForegroundColor White
} else {
    Write-Host "[COMPLETE] Assignment processing finished." -ForegroundColor Green
    Write-Host "`n  Total processed  : $totalCount" -ForegroundColor White
    Write-Host "  Created          : $successCount" -ForegroundColor Green
    Write-Host "  Already existed  : $skipCount" -ForegroundColor Yellow
    Write-Host "  Errors           : $errorCount" -ForegroundColor $(if ($errorCount -gt 0) { "Red" } else { "DarkGray" })
    Write-Host "`nVerify in Entra portal:" -ForegroundColor Yellow
    Write-Host "  PIM > Entra roles > [Role name] > Eligible assignments`n" -ForegroundColor White
}