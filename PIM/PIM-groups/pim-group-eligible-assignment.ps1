# pim-group-eligible-assignment.ps1
# Reads eligible members from eligible-members.json and assigns each one
# as an eligible member of Acc-ITops-PIM via PIM for Groups.
#
# To add or remove users: edit eligible-members.json only. Never edit this script.

$groupId     = "<Acc-ITops-PIM Object ID>"
$jsonPath    = "$PSScriptRoot\eligible-members.json"
$members     = Get-Content $jsonPath | ConvertFrom-Json

foreach ($member in $members) {
    Write-Host "Assigning eligible membership: $($member.displayName)"

    $params = @{
        accessId      = $member.accessId
        principalId   = $member.userId
        groupId       = $groupId
        action        = "adminAssign"
        scheduleInfo  = @{
            startDateTime = (Get-Date).ToUniversalTime().ToString("o")
            expiration    = @{
                type      = "noExpiration"
            }
        }
        justification = $member.justification
    }

    New-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequest `
        -BodyParameter $params

    Write-Host "Done: $($member.displayName)" -ForegroundColor Green
}