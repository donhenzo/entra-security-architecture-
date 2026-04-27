# Phase 3 — Privileged Identity Management

## Overview

Phase 3 implements Just-In-Time (JIT) privileged access using Microsoft Entra Privileged Identity Management (PIM). No administrator holds a privileged role permanently. Instead, roles are **eligible** — users must request activation, complete MFA, provide a justification, and in the case of Global Administrator and security admin, receive approval from a designated approver before the role becomes active.

This directly maps to the principle of **least privilege standing access** — one of the core pillars of Zero Trust identity security.

---

## Account Architecture

| Account | Role in PIM | Permanent Role |
|---|---|---|
| Global Admin (break-glass) | Excluded from PIM | Global Administrator — permanent |
| Henry Ezihe | Approver for Global Admin activations | Global Administrator — permanent |
| IT Manager | PIM subject — eligible for Global Admin | None |
| Security Manager | PIM subject — eligible for Security Admin | None |
| Finance Manager | PIM subject — eligible for User Admin | None |
| HR Manager | PIM subject — eligible for User Admin | None |

**Design rationale:** Henry and the break-glass account hold permanent Global Admin as operational necessities for a lab tenant. All other privileged access is time-bound and requires activation. Sales Manager was intentionally excluded from PIM — not every manager requires privileged access, and this demonstrates least-privilege thinking.

---

## Role Configuration

| Role | Eligible Users | Max Duration | MFA | Justification | Approval |
|---|---|---|---|---|---|
| Global Administrator | IT Manager | 2 hours | Required | Required | Required — Henry approves |
| Security Administrator | Security Manager | 4 hours | Required | Required | Required — Henry approves|
| User Administrator | Finance Manager, HR Manager | 4 hours | Required | Required | Not required |

**Why different durations:** Global Admin carries the highest blast radius in the tenant 2 hours enforces tight time-bounding. Security Admin and User Admin are lower-privilege operational roles where 4 hours allows enough time to complete legitimate tasks without excessive re-activation friction.

**Why approval only for Global Admin:** Approval workflows create operational overhead. Requiring approval for every role would frustrate legitimate users performing routine tasks. Approval is reserved for the role where a single misuse could compromise the entire tenant.

**Why approval for Security Administrator:** Security Administrator controls the tenant's security perimeter — Conditional Access, PIM policies, security alerts, and authentication settings. A compromised Security Admin can disable MFA, weaken access controls, or suppress breach detection. In compliance-heavy environments (SOC 2, ISO 27001, PCI-DSS), this role is treated as Tier 0 equivalent. Requiring approval ensures security configuration changes are peer-reviewed, tied to documented change requests, and cannot be executed unilaterally creating a four-eyes control that prevents insider threats and limits blast radius from credential compromise.
---

## Script Architecture

The Phase 3 automation follows a strict config-driven pattern, scripts are engines, not configuration. All role IDs, user IDs, assignment mappings, and policy settings live in a single JSON file. Scripts read from it and never need editing when the tenant changes.

```
phase3-pim/
  config/
    pim-config.json              ← single source of truth — edit this only
  reports/                       ← auto-created — verification reports land here
  setup-config.ps1            ← generates pim-config.json from live tenant
  connect-pim.ps1             ← connects + loads config into session variables
  pim-eligible-assignments.ps1 ← creates eligible assignments from config
  pim-activation-settings.ps1  ← applies activation policies from config
  pim-verify.ps1              ← reads live tenant, compares to config, exports CSV + JSON
```

### To add a new user or role in future

1. Open `setup-config.ps1`
2. Add the user UPN to `$usersToResolve`
3. Add the assignment mapping to `$roleAssignments`
4. Add the policy settings to `$activationPolicies` (if a new role)
5. Re-run `setup-config.ps1`
6. Run `pim-eligible-assignments.ps1 -WhatIf` to preview
7. Run `pim-eligible-assignments.ps1` to apply
8. Run `pim-activation-settings.ps1` if policy settings changed
9. Run `pim-verify.ps1` to confirm

No other file changes needed.

---

## Execution Order

```powershell
# One-time setup — generates config/pim-config.json
./setup-config.ps1

# Every session
. ./connect-pim.ps1                      # dot-source — note the leading dot

# Dry run first — see what will be created without making changes
./pim-eligible-assignments.ps1 -WhatIf

# Apply assignments
./pim-eligible-assignments.ps1

# Apply activation policy settings
./pim-activation-settings.ps1

# Verify everything — produces CSV and JSON reports
./pim-verify.ps1

# Strict mode — treats warnings as failures (use for CI/CD gates)
./pim-verify.ps1 -Strict
```

---

## Known Issues and Decisions

### Approval rule schema requirement
The Graph API's `Update-MgPolicyRoleManagementPolicyRule` requires a complete `ApprovalStages` array in all cases including when `IsApprovalRequired = false`. Sending a minimal body without stages returns `InvalidPolicyRule (400)`. Both the approval-enabled and approval-disabled branches in script 03 include a full stage structure to satisfy this schema constraint. Discovered: Testing approval-disabled configuration for User Administrator role. Workaround: Include a stage object with empty `PrimaryApprovers` array when approval is disabled.

### RoleAssignmentExists catch pattern
The Graph SDK wraps error details inside the exception message as a raw HTTP response block rather than exposing a structured error object. The catch block in script 02 matches on `ErrorCode: RoleAssignmentExists`, `already exists`, and `Conflict` to reliably detect duplicate assignment attempts across SDK versions. Without this: Re-running the script reports spurious failures even though assignments succeed idempotently. Implementation: Regex extraction of `ErrorCode` from exception message text + fallback string matching for older SDK versions.

### IT Manager — portal vs script
The IT Manager → Global Administrator eligible assignment was created manually via the Entra portal as the Phase 3 hands-on validation exercise before scripting began. This is intentional and documented. The portal assignment and the scripted assignments are functionally equivalent — both create eligible assignments with identical parameters.

### Escalation disabled
`IsEscalationEnabled = false` on all approval stages. Escalation requires a second backup approver. With a single designated approver (Henry) in a lab tenant, enabling escalation would cause it to fail. In a production deployment, escalation would be enabled with a Security Team distribution list as the backup approver, and `EscalationTimeInMinutes` set to 60.

### EscalationApprovers and EscalationTimeInMinutes
Both fields must be present in the approval stage body even when `IsEscalationEnabled = false`. Omitting either field causes a schema validation error (`InvalidPolicyRule 400`) from the Graph API. Both are included with zero/empty values in all stage objects to satisfy this requirement. Root cause: The Graph API's JSON schema validation runs before conditional logic checks whether escalation is enabled. The validator sees missing required fields and rejects the request before the runtime evaluates that those fields would be ignored anyway.

---

## Verification

Script `pim-verify.ps1` reads every eligible assignment and policy rule live from the tenant and compares against `pim-config.json`. It produces:

- **Console output** — colour-coded PASS/FAIL/WARN per check
- **CSV report** in `reports/` — open in Excel, filter Result column by FAIL/WARN for instant audit view
- **JSON report** in `reports/` — machine-readable summary for CI/CD pipeline artifact collection
- **Screenshot inventory** — auto-generated from config, lists every portal screenshot to take

---



## Screenshot Inventory

Take all screenshots in the Entra portal under PIM > Entra roles.
|
| `pim-globaladmin-approval-pending` | After IT Manager requests activation | Activation in Pending Approval state |
| `pim-useradmin-active` | After Finance/HR Manager activates | Active assignment visible with expiry time |
| `pim-verify-report` | Terminal output of `04-pim-verify.ps1` | Automated verification passed |

---

## Lessons Learned

### Graph API error handling patterns
Microsoft Graph PowerShell SDK cmdlets throw terminating errors but also write to the error stream, causing duplicate error output. Using `-ErrorAction Stop` in try/catch blocks ensures predictable control flow. Error details are embedded in exception message text rather than structured properties — robust error handling requires regex extraction of error codes from raw HTTP response text.

### Config-driven vs. hardcoded automation
Fully externalizing role IDs, user IDs, and policy settings into `pim-config.json` eliminates script edits when requirements change. The tradeoff: config validation becomes critical (scripts must verify all referenced IDs exist before execution). This pattern mirrors Terraform/Ansible architecture and demonstrates infrastructure-as-code principles.

### Idempotency by design
PIM assignment scripts must handle `RoleAssignmentExists` gracefully since re-running configuration scripts is expected behavior in production (GitOps, CI/CD, drift remediation). Treating "already exists" as success rather than failure enables safe repeated execution without state tracking.

### Schema validation vs. runtime logic
The Graph API validates request schema before evaluating conditional logic. Fields that are "optional when disabled" must still be present with null/empty values to pass schema validation. This is common in REST APIs that use JSON Schema validation middleware.