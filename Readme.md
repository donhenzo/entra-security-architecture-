# Accoland industries — Entra ID Identity Security Architecture

**Engineer:** Henry Ezihe | **Platform:** Microsoft Entra ID P2 | **April 2026**

---

## Business Problem

Accoland industires is a 100-person organisation operating across five departments — Engineering, Finance, HR, Sales, and IT Operations. Staff access a mix of third-party SaaS applications and internal tools daily. As the organisation scaled, three critical security gaps emerged:

**1. No centralised identity control.**: Each application managed its own passwords and authentication. There was no single point of visibility into who was signing in, from where, or whether the sign-in was legitimate. A credential breach in one application had no visibility from any other.

**2. No access policy enforcement.**: There was nothing preventing a user on an unmanaged personal device, or on a public network, from accessing Salesforce (containing customer financial data) or GitHub (containing source code) with just a password. Legacy authentication protocols — MAPI, SMTP AUTH, POP3, IMAP  were entirely unblocked, leaving a permanent bypass route around any MFA controls.

**3. No governance of privileged access.**: Administrative accounts were permanently assigned with standing Global Administrator rights. A single phished credential gave an attacker unrestricted, immediate control of the entire tenant with no time limit, no approval gate, and no audit trail.

This project implements a complete Zero Trust identity security architecture to address all three gaps, using Microsoft Entra ID P2 as the control plane.

---

## Architecture Overview

The implementation is structured in three sequential phases, each building on the last:

```
┌─────────────────────────────────────────────────────────────┐
│                   GOVERNANCE LAYER (Phase 3)                │
│         PIM · Identity Protection · Access Reviews          │
├─────────────────────────────────────────────────────────────┤
│                    ACCESS LAYER (Phase 2)                   │
│              Conditional Access · MFA · Named Locations     │
├─────────────────────────────────────────────────────────────┤
│                   IDENTITY LAYER (Phase 1)                  │
│            SSO · SAML 2.0 · OIDC · Group Assignment        │
└─────────────────────────────────────────────────────────────┘
```

No layer is sufficient on its own. Phase 1 establishes federated identity as the sole entry point. Phase 2 enforces access policy on every sign-in. Phase 3 governs the admin accounts that manage the entire stack. Together they form a defense-in-depth model where no single compromised credential produces a full tenant breach.

---

## Organisation

| Field | Detail |
|---|---|
| Company | Contoso Retail Group (fictional lab environment) |
| Employees | 250 users |
| Departments | Engineering, Finance, HR, Sales, IT Operations |
| Platform | Microsoft Entra ID P2 (30-day trial) |
| Tenant ID | `72223013-0232-4d12-9a35-28ea984212fd` |
| Licence | Microsoft Entra ID P2 |

---

## Phase 1 — SSO and Federated Identity

### Objective

Eliminate direct application passwords. Route all authentication through Entra ID, creating a single point of control and visibility for every sign-in across the organisation.

### Applications Integrated

| Application | Protocol | Assigned Groups | Notes |
|---|---|---|---|
| Salesforce | SAML 2.0 | ACC-Finance-AppUsers, ACC-Sales-AppUsers | Gallery app — claims mapped for email, displayName, department |
| GitHub Enterprise Cloud | SAML 2.0 | AC-Engineering-AppUsers | Scoped to Engineering org |
| Accoland Internal Portal | OIDC | ACC-ITOps-AppUsers | Custom App Registration — live OIDC token test completed |

### Protocol Selection Rationale

**SAML 2.0**: was selected for Salesforce and GitHub. Both vendors natively support SAML federation, and it is the established enterprise standard for third-party SaaS identity integration. SAML's assertion-based model provides strong federation without requiring the application to handle tokens directly.

**OIDC**: was selected for the Contoso Internal Portal. OIDC is the modern standard for first-party application authentication and supports fine-grained claims control, token introspection, and the delegated permission model needed for internal platform integrations.

### Group-Based Assignment Architecture

Application assignment groups (`ACC-*-AppUsers`) are decoupled from HR employment and department groups. This separation means a role change does not automatically alter app access — access changes require an explicit group membership update. This enforces least-privilege at the provisioning layer and prevents access drift as users change roles.

| Group | Assigned Application |
|---|---|
| ACC-Engineering-AppUsers | GitHub Enterprise Cloud |
| Acc-Finance-AppUsers | Salesforce |
| ACC-Sales-AppUsers | Salesforce |
| Acc-ITOps-AppUsers | Contoso Internal Portal |
| Acc-HR-AppUsers | Reserved for future application |

### Key Configurations

- **Claims mapping**: email, displayName, and department attributes mapped from Entra ID to Salesforce and GitHub. The department claim allows both applications to apply their own internal role logic based on Entra directory attributes.
- **ID token configuration (OIDC)** — email, family_name, given_name, and UPN claims configured on both ID token and Access token for the Internal Portal.
- **API permissions**: five delegated permissions registered for the Internal Portal; admin consent granted for all five.
- **Client secret**: 6-month expiry set. In production this would be governed by a rotation policy or replaced with a certificate credential for higher-assurance workloads.
- **Sensitive data handling**: all application IDs, tenant identifiers, and credential values are redacted from screenshots in accordance with responsible disclosure practices.

📁 **Scripts and evidence:** `/phase-1-sso/`

---

## Phase 2 — Conditional Access

### Objective

Enforce access policy on every authentication event. Ensure that identity alone is not sufficient for access — the context of each sign-in (location, device, client type, role) determines what additional controls apply.

### Policies Deployed

All policies were authored as PowerShell scripts using the `Microsoft.Graph` module and deployed in **Report-only mode first**, allowing the tenant to observe which users and sign-ins would be affected before enforcement is enabled.

| Policy | Who | Apps | Condition | Control |
|---|---|---|---|---|
| CA001 — MFA for All Users | All users | All cloud apps | Any | Require MFA |
| CA002 — Block Legacy Auth | All users | All cloud apps | Legacy auth clients (MAPI, SMTP, POP, IMAP) | Block access |
| CA003 — Admin Protection | Global Admin, User Admin, Security Admin | All cloud apps | Any | MFA + 4-hour sign-in frequency |
| CA004 — Location-Based MFA | All users | All cloud apps | Sign-in outside Corporate-Network | Require MFA |
| CA005 — Sensitive App Protection | All users | Salesforce + GitHub only | Any | MFA + compliant device (both required) |

### Policy Design Rationale

**CA001 (MFA baseline)** — Without MFA, a single stolen password is a full account compromise. Targeting all cloud apps means Salesforce, GitHub, and the Internal Portal are all covered implicitly — including any future applications added to the tenant.

**CA002 (Block legacy auth)** — Legacy authentication protocols do not support modern MFA challenges. An attacker with a valid credential can use MAPI or SMTP AUTH to bypass every MFA policy in the tenant. Blocking legacy auth closes this protocol downgrade path permanently. This is consistently identified by Microsoft as one of the highest-impact single controls available in Entra ID.

**CA003 (Admin protection)** — Administrative accounts are the highest-value targets in any tenant. A compromised Global Administrator can disable all security controls, exfiltrate all data, and create persistent backdoor access. The 4-hour sign-in frequency limits the blast radius window of any stolen admin session token.

**CA004 (Location-based MFA)** — Sign-ins from outside the trusted corporate IP range carry elevated risk. The named location `Corporate-Network` was created as a `/32` CIDR block. MFA is required for all sign-ins outside this range. In a production deployment this would be expanded to cover all office egress IPs.

**CA005 (Sensitive app protection)** — Salesforce and GitHub hold source code, financial data, and customer records — Accoland highest-sensitivity data assets. Requiring a compliant device in addition to MFA means a fully authenticated user on a personal or unmanaged device still cannot access these applications. This policy directly references the Phase 1 SAML integrations by Object ID, demonstrating end-to-end continuity across the architecture layers.

### Known Deployment Constraint

Programmatic CA policy creation via the Microsoft Graph API (both v1.0 and beta endpoints) returned error 1007 (`Incoming ConditionalAccessPolicy object is null or does not match schema`) despite valid JSON, correct scopes, and Security Defaults disabled.

After systematic troubleshooting (schema validation, scope confirmation, encoding, typed objects vs. hashtables vs. raw JSON), the root cause was assessed as a **tenant-level restriction on the trial tier** that blocks programmatic CA policy creation via API. Policies were deployed manually via the Entra portal. All PowerShell scripts are retained in the repository as the production automation artifact — representing the intended deployment approach for a fully licensed enterprise tenant.

📁 **Scripts and evidence:** `/phase-2-conditional-access/`

---

## Phase 3 — Privileged Access Governance

### Objective

Protect the admin accounts that manage the entire architecture. Replace permanent administrator assignments with just-in-time eligible access, require approval for the highest-privilege role, and enforce periodic re-validation of all privileged assignments.

### Privileged Identity Management (PIM)

PIM replaces standing admin rights with time-bounded, approval-gated activation workflows. An eligible user carries no admin privileges in their day-to-day sessions — privileges only exist during an explicitly activated, audited window.

**Why this matters:** Without PIM, a compromised Global Administrator gives an attacker immediate, unrestricted control of the entire tenant — they can disable CA policies, revoke SSO integrations, and exfiltrate directory data. With PIM, that same compromise gives the attacker nothing unless they can also trigger an activation, pass MFA, and (for Global Admin) control a second approver account.

| Role | Assignment Type | Activation Requirements | Max Duration |
|---|---|---|---|
| Global Administrator | Eligible | MFA + Approval required | 2 hours |
| User Administrator | Eligible | MFA required | 4 hours |
| Security Administrator | Eligible | MFA required | 4 hours |

**Approval workflow for Global Administrator** — Activation requires a second approver in addition to MFA. This means even a fully authenticated admin cannot unilaterally elevate to the highest tenant privilege. The blast radius of a credential compromise on the admin account is reduced to zero unless the attacker also controls the approver account simultaneously.

**Time-bounded activation** — Even a successful activation expires automatically after 2–4 hours. Stolen session tokens captured during an active window have a narrow exploitation window before the privilege disappears.

### Identity Protection Policies

Identity Protection evaluates every sign-in for risk signals — anonymous IP addresses, atypical travel, leaked credentials, malware-linked IPs — and applies controls proportionally.

| Policy | Condition | Control |
|---|---|---|
| User Risk Policy | User risk = High | Require password reset |
| Sign-in Risk Policy | Sign-in risk = Medium or above | Require MFA |

> **Note:** As of the current Entra portal, standalone Identity Protection policy blades have been migrated into Conditional Access. These are now authored as Conditional Access policies with risk-based conditions. The enforcement is functionally equivalent.

### Access Reviews

Privileged role assignments accumulate over time as staff change roles, join, or leave the organisation. Without a formal review process, the Global Administrator role can be occupied by accounts that no longer need it.

| Review | Target | Reviewer | Frequency | Non-response Action |
|---|---|---|---|---|
| Global Admin Quarterly Review | Global Administrator role | Security Team group | Quarterly | Remove access |

Silence is treated as approval to remove access, not approval to retain it. This is the correct default — the burden of proof is on continued need, not on the reviewer catching every stale assignment.

📁 **Scripts and evidence:** `/phase-3-governance/`

---



---

## Repository Structure

```
ENTRA-SECURITY/
├── README.md                        ← This file
├── architecture-diagram.png         ← Entra ID component diagram
│
├── phase-1-sso/
│   ├── notes.md                     ← Claims mapping rationale, protocol decisions
│   └── screenshots/                 ← 19 screenshots (sensitive values redacted)
│
├── phase-2-conditional-access/
│   ├── 00-connect-graph.ps1
│   ├── 01-ca-mfa-all-users.ps1
│   ├── 02-ca-block-legacy-auth.ps1
│   ├── 03-ca-admin-protection.ps1
│   ├── 04-ca-location-based-mfa.ps1
│   ├── 05-ca-sensitive-apps.ps1
│   └── screenshots/                 ← Report-only insights + enabled state
│
└── phase-3-governance/
    ├── 00-connect-pim.ps1
    ├── 01-pim-role-assignments.ps1
    ├── 02-pim-globaladmin-settings.ps1
    ├── 03-pim-useradmin-settings.ps1
    ├── 04-pim-secadmin-settings.ps1
    └── screenshots/                 ← PIM, Identity Protection, Access Reviews
```

---

## Technical Stack

| Component | Detail |
|---|---|
| Identity Platform | Microsoft Entra ID P2 |
| Automation | Microsoft Graph PowerShell SDK (`Microsoft.Graph` module) |
| Governance Automation | `Microsoft.Graph.Identity.Governance` module |
| Scripting Environment | macOS — PowerShell 7 |
| SSO Protocols | SAML 2.0 (Salesforce, GitHub), OIDC (Internal Portal) |
| Token Validation | oidcdebugger.com — live OIDC flow tested |

---

*Accoland indutries — Entra ID Identity Security Lab — April 2026*
