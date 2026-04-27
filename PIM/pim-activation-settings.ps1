# pim-activation-settings.ps1
# Phase 3: Privileged Identity Management
# PURPOSE:
#   Applies activation policy settings to all PIM-managed roles by reading
#   the policies section of config/pim-config.json. This script contains
#   zero hardcoded roles, durations, or approver IDs — it is a pure
#   execution engine driven entirely by the config.
#
# WHAT ACTIVATION SETTINGS CONTROL:
#   Each Entra role has exactly one PIM policy. That policy has rules
#   that define what an eligible user must do to activate the role:
#
#   Expiration_EndUser_Assignment  → maximum session duration (e.g. PT2H, PT4H)
#   Enablement_EndUser_Assignment  → MFA and/or justification requirement
#   Approval_EndUser_Assignment    → whether a human approver is required
#
# TO CHANGE A SETTING (e.g. change Global Admin from 2hr to 4hr):
#   1. Open setup-config.ps1
#   2. Edit the value in $activationPolicies for that role
#   3. Re-run 00-setup-config.ps1
#   4. Run THIS script — the updated setting is applied automatically
#
#   THIS SCRIPT ITSELF NEVER NEEDS TO BE EDITED.
#
# PRE-REQUISITE: Dot-source connect-pim.ps1 first in this session.
#   . ./connect-pim.ps1

Write-Host "`n[Phase 3] Applying PIM Role Activation Settings..." -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# Guards — Validate config is fully loaded before doing anything
if (-not $global:PimConfig) {
    Write-Host "[ERROR] PIM config not loaded." -ForegroundColor Red
    Write-Host "        Run: . ./connect-pim.ps1" -ForegroundColor Red
    exit 1
}

if (-not $global:PimConfig.policies) {
    Write-Host "[ERROR] No policy settings found in config." -ForegroundColor Red
    Write-Host "        Re-run ./setup-config.ps1 to regenerate the config." -ForegroundColor Red
    exit 1
}

# Helper: Get Policy ID for a Role 
function Get-RolePolicyId {
    param([string]$RoleDefinitionId)

    $assignment = Get-MgPolicyRoleManagementPolicyAssignment `
        -Filter "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$RoleDefinitionId'" `
        -ErrorAction SilentlyContinue

    if (-not $assignment) {
        throw "No PIM policy found for role definition ID: $RoleDefinitionId"
    }
    return $assignment.PolicyId
}

# Helper: Apply Full Activation Policy to a Role
function Set-PimActivationPolicy {
    param(
        [string]$RoleKey,          # Config key (e.g. "globalAdministrator")
        [string]$RoleName,         # Display name for log output
        [string]$RoleDefinitionId, # Template ID from config
        [object]$Policy            # Policy object from config
    )

    Write-Host "`n  Role: $RoleName" -ForegroundColor Cyan
    Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
    Write-Host "  Max Duration     : $($Policy.maxDuration)" -ForegroundColor White
    Write-Host "  MFA Required     : $($Policy.requireMfa)" -ForegroundColor White
    Write-Host "  Justification    : $($Policy.requireJustification)" -ForegroundColor White
    Write-Host "  Approval Required: $($Policy.approvalRequired)" -ForegroundColor White
    if ($Policy.approvalRequired) {
        Write-Host "  Approver UPN     : $($Policy.approverUpn)" -ForegroundColor White
    }

    try {
        $policyId = Get-RolePolicyId -RoleDefinitionId $RoleDefinitionId
        Write-Host "  Policy ID        : $policyId" -ForegroundColor DarkGray
    }
    catch {
        Write-Host "  [ERROR] Could not retrieve policy ID: $_" -ForegroundColor Red
        return
    }

    # Rule 1: Maximum Activation Duration 
    # Controls the maximum window for a single activation session.
    # IsExpirationRequired = true enforces the cap — users cannot request longer.
    # MaximumDuration is ISO 8601: PT2H = 2 hours, PT4H = 4 hours, PT8H = 8 hours.

    $durationRule = @{
        "@odata.type"        = "#microsoft.graph.unifiedRoleManagementPolicyExpirationRule"
        Id                   = "Expiration_EndUser_Assignment"
        IsExpirationRequired = $true
        MaximumDuration      = $Policy.maxDuration
    }

    try {
        Update-MgPolicyRoleManagementPolicyRule `
            -UnifiedRoleManagementPolicyId     $policyId `
            -UnifiedRoleManagementPolicyRuleId "Expiration_EndUser_Assignment" `
            -BodyParameter $durationRule
        Write-Host "  [OK] Duration rule applied." -ForegroundColor Green
    }
    catch {
        Write-Host "  [ERROR] Duration rule failed: $_" -ForegroundColor Red
    }

    # Rule 2: MFA and Justification 
    # Enablement_EndUser_Assignment defines additional gates at activation time.
    # EnabledRules array can contain:
    #   "MultiFactorAuthentication" = user must complete MFA before activating
    #   "Justification"             = user must provide a reason — creates audit trail
    # Both are recommended for all roles at any privilege level.

    $enabledRules = @()
    if ($Policy.requireMfa)           { $enabledRules += "MultiFactorAuthentication" }
    if ($Policy.requireJustification) { $enabledRules += "Justification" }

    $enablementRule = @{
        "@odata.type" = "#microsoft.graph.unifiedRoleManagementPolicyEnablementRule"
        Id            = "Enablement_EndUser_Assignment"
        EnabledRules  = $enabledRules
    }

    try {
        Update-MgPolicyRoleManagementPolicyRule `
            -UnifiedRoleManagementPolicyId     $policyId `
            -UnifiedRoleManagementPolicyRuleId "Enablement_EndUser_Assignment" `
            -BodyParameter $enablementRule
        Write-Host "  [OK] Enablement rule applied ($($enabledRules -join ', '))." -ForegroundColor Green
    }
    catch {
        Write-Host "  [ERROR] Enablement rule failed: $_" -ForegroundColor Red
    }

    # Rule 3: Approval Setting 
    # Approval_EndUser_Assignment controls whether a human must approve each
    # activation request. When enabled, the request enters Pending Approval
    # state and the designated approver receives an email notification.
    # The approver has 1 day to respond before the request expires.
    #
    # IMPORTANT SCHEMA NOTE:
    # The Graph API requires a complete ApprovalStages array in ALL cases —
    # even when approval is disabled. Sending just IsApprovalRequired = $false
    # without stages returns InvalidPolicyRule (400). Both branches below
    # include a full stage structure to satisfy the API schema.


if ($Policy.approvalRequired -and $Policy.approverObjectId) {
    # Approval ON
    $approvalRule = @{
        "@odata.type" = "#microsoft.graph.unifiedRoleManagementPolicyApprovalRule"
        Id            = "Approval_EndUser_Assignment"
        Setting       = @{
            IsApprovalRequired               = $true
            IsApprovalRequiredForExtension   = $false
            IsRequestorJustificationRequired = $true
            ApprovalMode                     = "SingleStage"
            ApprovalStages                   = @(
                @{
                    ApprovalStageTimeOutInDays      = 1
                    IsApproverJustificationRequired = $true
                    EscalationTimeInMinutes         = 0
                    IsEscalationEnabled             = $false
                    PrimaryApprovers                = @(
                        @{
                            "@odata.type" = "#microsoft.graph.singleUser"
                            UserId        = $Policy.approverObjectId
                            Description   = $Policy.approverUpn  
                        }
                    )
                    EscalationApprovers             = @()
                }
            )
        }
    }
} else {
    # Approval OFF
    $approvalRule = @{
        "@odata.type" = "#microsoft.graph.unifiedRoleManagementPolicyApprovalRule"
        Id            = "Approval_EndUser_Assignment"
        Setting       = @{
            IsApprovalRequired               = $false
            IsApprovalRequiredForExtension   = $false
            IsRequestorJustificationRequired = $false
            ApprovalMode                     = "NoApproval"
            ApprovalStages                   = @(
                @{
                    ApprovalStageTimeOutInDays      = 1
                    IsApproverJustificationRequired = $false
                    EscalationTimeInMinutes         = 0
                    IsEscalationEnabled             = $false
                    PrimaryApprovers                = @()
                    EscalationApprovers             = @()
                }
            )
        }
    }
}

try {
    Update-MgPolicyRoleManagementPolicyRule `
        -UnifiedRoleManagementPolicyId     $policyId `
        -UnifiedRoleManagementPolicyRuleId "Approval_EndUser_Assignment" `
        -BodyParameter $approvalRule
    Write-Host "  [OK] Approval rule applied." -ForegroundColor Green
}
catch {
    Write-Host "  [ERROR] Approval rule failed: $_" -ForegroundColor Red
    Write-Host "  Details: $($_.Exception.Message)" -ForegroundColor Red
}
}

# Process All Roles from Config 
# Iterate over every entry in the policies section of pim-config.json
# and apply all three rules for each role.

$processedCount = 0
$errorCount     = 0

foreach ($roleKey in $global:PimConfig.policies.PSObject.Properties.Name) {

    $policy = $global:PimConfig.policies.$roleKey

    # Retrieve the role definition ID from the roles section
    $roleDefinitionId = $global:PimConfig.roles.$roleKey
    if (-not $roleDefinitionId) {
        Write-Host "`n  [WARN] Role key '$roleKey' found in policies but not in roles section. Skipping." -ForegroundColor Yellow
        $errorCount++
        continue
    }

    # Resolve to tenant display name for log output
    $roleName = switch ($roleKey) {
        "globalAdministrator"   { "Global Administrator" }
        "userAdministrator"     { "User Administrator" }
        "securityAdministrator" { "Security Administrator" }
        default                 { $roleKey }
    }

    Set-PimActivationPolicy `
        -RoleKey          $roleKey `
        -RoleName         $roleName `
        -RoleDefinitionId $roleDefinitionId `
        -Policy           $policy

    $processedCount++
}

# Summary
Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "[COMPLETE] Activation settings applied to $processedCount role(s)." -ForegroundColor Green
if ($errorCount -gt 0) {
    Write-Host "[WARN] $errorCount role(s) had issues — review output above." -ForegroundColor Yellow
}
Write-Host "`nVerify in Entra portal:" -ForegroundColor Yellow
Write-Host "  PIM > Entra roles > [Role name] > Settings`n" -ForegroundColor White