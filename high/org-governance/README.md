# high/org-governance

Root configuration that applies
[`modules/org-governance`](../../modules/org-governance) with the
High-track backup retention.

## What it deploys

Up to three AWS Organizations policies, each attached to every ID in
`target_ou_or_account_ids`:

- A workload-perimeter SCP: denies root usage, direct internet gateways,
  and local IAM users and access keys, and protects S3 Object Lock
  settings.
- An AI-services opt-out policy (not in GovCloud, see below).
- A backup policy with 1095 days (3 years) of retention, running in two regions
  chosen by partition (not in GovCloud, see below).

Read the notes in the
[module README](../../modules/org-governance/README.md) before attaching
it. In particular:

- The SCP breaks any workload that still uses IAM users or long-lived
  access keys.
- This stack does not expose the module's
  `authorized_security_admin_arns`, so no principal is exempt from the
  Object Lock protection.
- The backup policy writes to the vault `FedRAMPComplianceVault`, which
  must already exist in every target account and backup region. Apply
  [`high/account-baseline`](../account-baseline) there first.
- 1095 days is this track's starting value, not a FedRAMP figure. Set
  retention from your own contingency plan.

## Where to run it

From the **AWS Organizations management account**, once. The policy
types the stack creates must already be enabled in the organization.

## Inputs

| Variable | Default | Meaning |
|---|---|---|
| `target_ou_or_account_ids` | `[]` | OU or account IDs to attach the policies to. With the default the policies are created but attached to nothing, so set it. Start with a test OU. |
| `enable_ai_opt_out_policy` | `null` | Create the AI-services opt-out policy. `null` means on, except in GovCloud. |
| `enable_backup_policy` | `null` | Create the backup policy. `null` means on, except in GovCloud. |
| `use_fips_endpoint` | `true` | Send API calls to FIPS endpoints. |

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
with FIPS endpoints on 2026-12-06, with the `enable_*` inputs left at
`null`: the plan creates only the workload-perimeter SCP and its
attachment. Live results: see docs/LIVE-PROOF.md.

- GovCloud organizations have no AI-services opt-out or Backup policy
  type. With the two `enable_*` inputs left at `null`, the stack creates
  only the workload-perimeter SCP and its attachments there. Do not set
  them to `true` in GovCloud: apply fails.
- The GovCloud backup regions (`us-gov-west-1`, `us-gov-east-1`) are
  unused, because the backup policy cannot be created there.
- A GovCloud organization is separate from your commercial one, so run
  this from the GovCloud organization's management account.
- AWS Organizations allows at most 10 SCPs attached directly to one
  target. If the root is full, target an OU.

## Before you apply

- No backend is configured, so state is local until you add your own
  `backend` block. No region is set either: the provider takes it from
  `AWS_REGION` or your profile.
- Run `terraform plan` first and read it. Check the caller with
  `aws sts get-caller-identity` so you know which partition and account
  the plan is for.
