# 04-pim-verify.ps1
# Phase 3: Privileged Identity Management
# PURPOSE:
#   Fully automatic verification — reads live state from the tenant and
#   compares it against pim-config.json. Produces a pass/fail report
#   for every assignment and policy setting that was configured.
# OUTPUTS:
#   Console      — colour-coded PASS/FAIL/WARN for each check
#   CSV report   — reports/pim-verification-YYYYMMDD-HHmmss.csv (open in Excel)
#   JSON report  — reports/pim-verification-YYYYMMDD-HHmmss.json (CI/CD artifact)
#   Screenshot inventory — dynamically generated from config (no hardcoding)
#
# USAGE:
#   Normal     : ./04-pim-verify.ps1
#   Strict mode: ./04-pim-verify.ps1 -Strict
#     Strict treats warnings as failures — use for CI/CD pipeline gates.
#
# PRE-REQUISITE: Dot-source connect-pim.ps1 first in this session.
#   . ./connect-pim.ps1

param(
    [switch]$Strict  # Treat warnings as failures — use for zero-tolerance pipelines
)

# GUARDS — Validate config is fully loaded before doing anything

# Guard 1: Config object must be loaded
if (-not $global:PimConfig) {
    Write-Host "`n[ERROR] PIM config not loaded." -ForegroundColor Red
    Write-Host "        Run: . ./connect-pim.ps1`n" -ForegroundColor Red
    Write-Host "[INFO] Alternatively, run in discovery mode:" -ForegroundColor Yellow
    Write-Host "       Connect-MgGraph -Scopes 'RoleManagement.ReadWrite.Directory'" -ForegroundColor White
    Write-Host "       Get-MgRoleManagementDirectoryRoleEligibilitySchedule | Format-Table" -ForegroundColor White
    Write-Host "       Get-MgRoleManagementDirectoryRoleAssignment | Format-Table`n" -ForegroundColor White
    exit 1
}

# Guard 2: Config file must exist on disk
$configPath = Join-Path $PSScriptRoot "config/pim-config.json"
if (-not (Test-Path $configPath)) {
    Write-Host "`n[ERROR] config/pim-config.json not found on disk." -ForegroundColor Red
    Write-Host "        Run setup-config.ps1 to generate it, then re-run:" -ForegroundColor Red
    Write-Host "        . ./connect-pim.ps1`n" -ForegroundColor Red
    exit 1
}

# Guard 3: All required config sections must be present
$missingSection = $false
if (-not $global:PimConfig.assignments -or $global:PimConfig.assignments.PSObject.Properties.Count -eq 0) {
    Write-Host "`n[ERROR] Config is missing the assignments section." -ForegroundColor Red; $missingSection = $true
}
if (-not $global:PimConfig.policies -or $global:PimConfig.policies.PSObject.Properties.Count -eq 0) {
    Write-Host "`n[ERROR] Config is missing the policies section." -ForegroundColor Red; $missingSection = $true
}
if (-not $global:PimConfig.roles -or $global:PimConfig.roles.PSObject.Properties.Count -eq 0) {
    Write-Host "`n[ERROR] Config is missing the roles section." -ForegroundColor Red; $missingSection = $true
}
if (-not $global:PimConfig.users -or $global:PimConfig.users.PSObject.Properties.Count -eq 0) {
    Write-Host "`n[ERROR] Config is missing the users section." -ForegroundColor Red; $missingSection = $true
}
if ($missingSection) {
    Write-Host "`n        Re-run 00-setup-config.ps1 to regenerate a complete config." -ForegroundColor Red
    Write-Host "        Then dot-source: . ./connect-pim.ps1`n" -ForegroundColor Red
    exit 1
}

# Guard 4: Warn on unresolved user Object IDs (non-blocking)
$unresolvedUsers = $global:PimConfig.users.PSObject.Properties | Where-Object { -not $_.Value.objectId }
if ($unresolvedUsers) {
    Write-Host "`n[WARN] The following users have unresolved Object IDs in config:" -ForegroundColor Yellow
    foreach ($u in $unresolvedUsers) { Write-Host "       $($u.Name) — $($u.Value.upn)" -ForegroundColor Yellow }
    Write-Host "       Re-run setup-config.ps1 and confirm these UPNs exist in your tenant.`n" -ForegroundColor Yellow
}


# COUNTERS AND CSV COLLECTOR

$totalChecks = 0
$passCount   = 0
$failCount   = 0
$warnCount   = 0

# Every check adds a row here — exported to CSV at the end for Excel audit
$csvRows = [System.Collections.Generic.List[object]]::new()

function Add-CsvRow {
    param([string]$Section, [string]$Result, [string]$Category,
          [string]$User, [string]$Role, [string]$Detail)
    $script:csvRows.Add([PSCustomObject]@{
        Timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        Section   = $Section
        Result    = $Result
        Category  = $Category
        User      = $User
        Role      = $Role
        Detail    = $Detail
    })
}

function Write-Pass {
    param($msg, $section = "", $category = "", $user = "", $role = "")
    Write-Host "    [PASS] $msg" -ForegroundColor Green
    $script:passCount++; $script:totalChecks++
    Add-CsvRow -Section $section -Result "PASS" -Category $category -User $user -Role $role -Detail $msg
}
function Write-Fail {
    param($msg, $section = "", $category = "", $user = "", $role = "")
    Write-Host "    [FAIL] $msg" -ForegroundColor Red
    $script:failCount++; $script:totalChecks++
    Add-CsvRow -Section $section -Result "FAIL" -Category $category -User $user -Role $role -Detail $msg
}
function Write-Warn {
    param($msg, $section = "", $category = "", $user = "", $role = "")
    Write-Host "    [WARN] $msg" -ForegroundColor Yellow
    $script:warnCount++; $script:totalChecks++
    Add-CsvRow -Section $section -Result "WARN" -Category $category -User $user -Role $role -Detail $msg
}
function Write-Info { param($msg) Write-Host "    [INFO] $msg" -ForegroundColor DarkGray }


# REPORT Genrator — Reads live tenant state and compares against config, producing a detailed report

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "  Phase 3 — PIM Verification Report" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Tenant      : $($global:PimConfig.tenant.tenantId)" -ForegroundColor DarkGray
Write-Host "  Config date : $($global:PimConfig.tenant.generatedAt)" -ForegroundColor DarkGray
Write-Host "  Generated by: $($global:PimConfig.tenant.generatedBy)" -ForegroundColor DarkGray
Write-Host "  Report time : $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')) UTC" -ForegroundColor DarkGray
Write-Host "  Strict mode : $($Strict.IsPresent)" -ForegroundColor DarkGray


# SECTION 1 — ELIGIBLE ASSIGNMENT VERIFICATION
# For every user→role mapping in config, confirm assignment exists in tenant

Write-Host "`n------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  [1] Eligible Assignment Verification" -ForegroundColor Yellow
Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray

# Pull all live assignments once — reuse across all user/role checks
$liveAssignments = Get-MgRoleManagementDirectoryRoleEligibilitySchedule -ErrorAction SilentlyContinue

if (-not $liveAssignments) {
    Write-Host "`n    [ERROR] Could not retrieve assignments from tenant." -ForegroundColor Red
} else {
    Write-Info "Found $($liveAssignments.Count) eligible assignment(s) in tenant."
}

foreach ($userKey in $global:PimConfig.assignments.PSObject.Properties.Name) {

    $userEntry = $global:PimConfig.users.$userKey
    $roleKeys  = $global:PimConfig.assignments.$userKey

    if (-not $userEntry -or -not $userEntry.objectId) {
        Write-Warn "$userKey — no Object ID in config, cannot verify." `
            -section "Assignments" -category "Assignment" -user $userKey
        continue
    }

    Write-Host "`n    User: $($userEntry.displayName) ($($userEntry.upn))" -ForegroundColor White

    foreach ($roleKey in $roleKeys) {

        $roleId = $global:PimConfig.roles.$roleKey
        if (-not $roleId) {
            Write-Fail "Role '$roleKey' not found in config roles section." `
                -section "Assignments" -category "Assignment" -user $userEntry.displayName -role $roleKey
            continue
        }

        $roleName = switch ($roleKey) {
            "globalAdministrator"   { "Global Administrator" }
            "userAdministrator"     { "User Administrator" }
            "securityAdministrator" { "Security Administrator" }
            default                 { $roleKey }
        }

        $match = $liveAssignments | Where-Object {
            $_.PrincipalId -eq $userEntry.objectId -and $_.RoleDefinitionId -eq $roleId
        }

        if ($match) {
            $expiry = if ($match.ScheduleInfo.Expiration.Type -eq "NoExpiration") {
                "Permanent"
            } else { "Expires: $($match.ScheduleInfo.Expiration.EndDateTime)" }

            if ($match.Status -eq "Provisioned") {
                Write-Pass "$roleName — Status: $($match.Status) | $expiry" `
                    -section "Assignments" -category "Assignment" `
                    -user $userEntry.displayName -role $roleName
            } else {
                Write-Warn "$roleName — Status: $($match.Status) (expected: Provisioned) | $expiry" `
                    -section "Assignments" -category "Assignment" `
                    -user $userEntry.displayName -role $roleName
            }
        } else {
            Write-Fail "$roleName — Assignment NOT FOUND in tenant." `
                -section "Assignments" -category "Assignment" `
                -user $userEntry.displayName -role $roleName
        }
    }
}


# SECTION 2 — ACTIVATION POLICY VERIFICATION
# For every role in config policies, read back live policy rules and compare

Write-Host "`n------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  [2] Activation Policy Verification" -ForegroundColor Yellow
Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray

foreach ($roleKey in $global:PimConfig.policies.PSObject.Properties.Name) {

    $expectedPolicy = $global:PimConfig.policies.$roleKey
    $roleId         = $global:PimConfig.roles.$roleKey

    if (-not $roleId) {
        Write-Warn "Role '$roleKey' not found in config roles section. Skipping." `
            -section "Policies" -category "Policy" -role $roleKey
        continue
    }

    $roleName = switch ($roleKey) {
        "globalAdministrator"   { "Global Administrator" }
        "userAdministrator"     { "User Administrator" }
        "securityAdministrator" { "Security Administrator" }
        default                 { $roleKey }
    }

    Write-Host "`n    Role: $roleName" -ForegroundColor Cyan

    $policyAssignment = Get-MgPolicyRoleManagementPolicyAssignment `
        -Filter "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$roleId'" `
        -ErrorAction SilentlyContinue

    if (-not $policyAssignment) {
        Write-Fail "No PIM policy found for $roleName." `
            -section "Policies" -category "Policy" -role $roleName
        continue
    }

    $rules = Get-MgPolicyRoleManagementPolicyRule `
        -UnifiedRoleManagementPolicyId $policyAssignment.PolicyId `
        -ErrorAction SilentlyContinue

    if (-not $rules) {
        Write-Fail "Could not retrieve policy rules for $roleName." `
            -section "Policies" -category "Policy" -role $roleName
        continue
    }

    foreach ($rule in $rules) {
        switch ($rule.Id) {

            "Expiration_EndUser_Assignment" {
                $actual   = $rule.AdditionalProperties["maximumDuration"]
                $expected = $expectedPolicy.maxDuration

                if ($actual -eq $expected) {
                    Write-Pass "Max duration: $actual (matches config)" `
                        -section "Policies" -category "Duration" -role $roleName
                } else {
                    Write-Fail "Max duration: got '$actual', expected '$expected'" `
                        -section "Policies" -category "Duration" -role $roleName
                }

                if ($rule.AdditionalProperties["isExpirationRequired"] -eq $true) {
                    Write-Pass "Expiration enforced: true" `
                        -section "Policies" -category "Duration" -role $roleName
                } else {
                    Write-Fail "Expiration enforced: false (should be true)" `
                        -section "Policies" -category "Duration" -role $roleName
                }
            }

            "Enablement_EndUser_Assignment" {
                $enabledRules = $rule.AdditionalProperties["enabledRules"]

                if ($expectedPolicy.requireMfa) {
                    if ($enabledRules -contains "MultiFactorAuthentication") {
                        Write-Pass "MFA required: true" `
                            -section "Policies" -category "MFA" -role $roleName
                    } else {
                        Write-Fail "MFA required: NOT SET (expected: true)" `
                            -section "Policies" -category "MFA" -role $roleName
                    }
                }

                if ($expectedPolicy.requireJustification) {
                    if ($enabledRules -contains "Justification") {
                        Write-Pass "Justification required: true" `
                            -section "Policies" -category "Justification" -role $roleName
                    } else {
                        Write-Fail "Justification required: NOT SET (expected: true)" `
                            -section "Policies" -category "Justification" -role $roleName
                    }
                }
            }

            "Approval_EndUser_Assignment" {
                $setting        = $rule.AdditionalProperties["setting"]
                $actualApproval = $setting["isApprovalRequired"]

                if ($actualApproval -eq $expectedPolicy.approvalRequired) {
                    Write-Pass "Approval required: $actualApproval (matches config)" `
                        -section "Policies" -category "Approval" -role $roleName
                } else {
                    Write-Fail "Approval required: got '$actualApproval', expected '$($expectedPolicy.approvalRequired)'" `
                        -section "Policies" -category "Approval" -role $roleName
                }

                if ($actualApproval -eq $true) {
                    try {
                        $approvers      = $setting["approvalStages"][0]["primaryApprovers"]
                        $liveApproverId = $approvers[0]["userId"]

                        if ($liveApproverId -eq $expectedPolicy.approverObjectId) {
                            $approverUser = Get-MgUser -UserId $liveApproverId -ErrorAction SilentlyContinue
                            $approverName = if ($approverUser) {
                                "$($approverUser.DisplayName) ($($approverUser.UserPrincipalName))"
                            } else { $liveApproverId }
                            Write-Pass "Approver: $approverName (matches config)" `
                                -section "Policies" -category "Approver" -role $roleName -user $approverName
                        } else {
                            Write-Fail "Approver mismatch — got '$liveApproverId', expected '$($expectedPolicy.approverObjectId)'" `
                                -section "Policies" -category "Approver" -role $roleName
                        }
                    }
                    catch {
                        Write-Warn "Could not read approver details: $_" `
                            -section "Policies" -category "Approver" -role $roleName
                    }
                }
            }
        }
    }
}


# SECTION 3 — PERMANENT ACTIVE GLOBAL ADMIN AUDIT

Write-Host "`n------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  [3] Permanent Active Global Admin Audit" -ForegroundColor Yellow
Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "    Expected: break-glass and Henry accounts only." -ForegroundColor DarkGray
Write-Host "    Any other account here is a potential security concern.`n" -ForegroundColor DarkGray

$globalAdminId     = $global:PimConfig.roles.globalAdministrator
$activeAssignments = Get-MgRoleManagementDirectoryRoleAssignment `
    -Filter "roleDefinitionId eq '$globalAdminId'" -ErrorAction SilentlyContinue

$knownPimUserIds = $global:PimConfig.users.PSObject.Properties | ForEach-Object { $_.Value.objectId }

foreach ($active in $activeAssignments) {
    $user     = Get-MgUser -UserId $active.PrincipalId -ErrorAction SilentlyContinue
    $userName = if ($user) { "$($user.DisplayName) ($($user.UserPrincipalName))" } else { $active.PrincipalId }

    Write-Host "    $userName" -ForegroundColor White
    Write-Host "    Status: PERMANENT ACTIVE (outside PIM)" -ForegroundColor Yellow

    Add-CsvRow -Section "ActiveAdmins" -Result "INFO" -Category "ActiveAdmin" `
        -User $userName -Role "Global Administrator" -Detail "Permanent active — outside PIM"

    if ($knownPimUserIds -contains $active.PrincipalId) {
        Write-Warn "This account also has a PIM eligible assignment — redundant configuration." `
            -section "ActiveAdmins" -category "ActiveAdmin" -user $userName -role "Global Administrator"
    }
    Write-Host ""
}

# FINAL SUMMARY

$effectiveFailCount = if ($Strict) { $failCount + $warnCount } else { $failCount }

$resultLabel = if ($effectiveFailCount -eq 0 -and $warnCount -eq 0) { "PASS" }
               elseif ($effectiveFailCount -eq 0)                   { "PASS_WITH_WARNINGS" }
               else                                                  { "FAIL" }

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Verification Summary" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Total checks : $totalChecks" -ForegroundColor White
Write-Host "  Passed       : $passCount"   -ForegroundColor Green
Write-Host "  Failed       : $failCount"   -ForegroundColor $(if ($failCount -gt 0) { "Red" } else { "DarkGray" })
Write-Host "  Warnings     : $warnCount"   -ForegroundColor $(if ($warnCount -gt 0) { "Yellow" } else { "DarkGray" })
if ($Strict) { Write-Host "  Strict mode  : ON — warnings treated as failures" -ForegroundColor Magenta }
Write-Host ""

if ($effectiveFailCount -eq 0 -and $warnCount -eq 0) {
    Write-Host "  RESULT: ALL CHECKS PASSED" -ForegroundColor Green
    Write-Host "  PIM configuration matches config exactly." -ForegroundColor Green
    Write-Host ""
    Write-Host "  Next steps:" -ForegroundColor Yellow
    Write-Host "  1. Take Phase 3 screenshots (see inventory below)" -ForegroundColor White
    Write-Host "  2. Proceed to live activation testing" -ForegroundColor White
} elseif ($effectiveFailCount -eq 0) {
    Write-Host "  RESULT: PASSED WITH WARNINGS" -ForegroundColor Yellow
    Write-Host "  Review warnings above before taking screenshots." -ForegroundColor Yellow
} else {
    Write-Host "  RESULT: CHECKS FAILED" -ForegroundColor Red
    if ($Strict -and $warnCount -gt 0) {
        Write-Host "  $warnCount warning(s) treated as failure(s) in Strict mode." -ForegroundColor Red
    }
    Write-Host "  Fix failed items above, then re-run:" -ForegroundColor Red
    Write-Host "    ./pim-activation-settings.ps1   (for policy failures)" -ForegroundColor White
    Write-Host "    ./pim-eligible-assignments.ps1  (for assignment failures)" -ForegroundColor White
}

# Screenshot inventory (auto-generated from config) — ensures coverage of all configured roles and policies, no hardcoding
Write-Host ""
Write-Host "  Screenshot inventory (auto-generated from config):" -ForegroundColor Yellow

$screenshotList = @()
foreach ($roleEntry in $global:PimConfig.roles.PSObject.Properties) {
    $slug = $roleEntry.Name.ToLower()
    $screenshotList += "  - pim-$slug-eligible-assignments"
    $screenshotList += "  - pim-$slug-settings"
}
$screenshotList += "  - pim-all-roles-overview"
foreach ($roleKey in $global:PimConfig.policies.PSObject.Properties.Name) {
    if ($global:PimConfig.policies.$roleKey.approvalRequired -eq $true) {
        $screenshotList += "  - pim-$($roleKey.ToLower())-approval-pending  (after activation test)"
    }
}
foreach ($line in $screenshotList) { Write-Host $line -ForegroundColor White }

Write-Host ""
Write-Host "============================================================`n" -ForegroundColor Cyan


# EXPORT — CSV (Excel-ready audit file) + JSON (CI/CD artifact)

$timestamp  = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$reportsDir = Join-Path $PSScriptRoot "reports"

if (-not (Test-Path $reportsDir)) { New-Item -ItemType Directory -Path $reportsDir | Out-Null }

# CSV export
# Each check is one row: Timestamp, Section, Result, Category, User, Role, Detail
# Open directly in Excel for filtering and compliance documentation.

$csvPath = Join-Path $reportsDir "pim-verification-$timestamp.csv"
$csvRows | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

Write-Host "  CSV report  : $csvPath" -ForegroundColor Green
Write-Host "  (Open in Excel — filter by Result column to isolate FAIL/WARN rows)`n" -ForegroundColor DarkGray

# JSON export 
# Machine-readable summary for CI/CD pipeline artifact collection.

$jsonReport = [ordered]@{
    reportGeneratedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    tenant            = $global:PimConfig.tenant.tenantId
    configGeneratedAt = $global:PimConfig.tenant.generatedAt
    strictMode        = $Strict.IsPresent
    summary           = [ordered]@{
        totalChecks = $totalChecks
        passed      = $passCount
        failed      = $failCount
        warnings    = $warnCount
        result      = $resultLabel
    }
}

$jsonPath = Join-Path $reportsDir "pim-verification-$timestamp.json"
$jsonReport | ConvertTo-Json -Depth 4 | Out-File -FilePath $jsonPath -Encoding UTF8

Write-Host "  JSON report : $jsonPath`n" -ForegroundColor DarkGray


# EXIT CODE — CI/CD integration
# exit 0 = pass, exit 1 = fail (pipeline gate)

if ($effectiveFailCount -gt 0) { exit 1 } else { exit 0 }