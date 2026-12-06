# org-governance

Three organization-level policies: a workload-perimeter SCP (deny root
usage, deny direct internet gateways, deny local IAM users, protect S3
Object Lock settings), an AI-services opt-out policy, and a centralized
AWS Backup policy. Deploy from the AWS Organizations management account.

## Usage

```hcl
module "org_governance" {
  source                    = "../../modules/org-governance"
  target_ou_or_account_ids  = ["ou-xxxx-xxxxxxxx"]
  backup_retention_days     = 365
  backup_regions            = ["us-east-1", "us-west-2"]
  copy_destination_region   = "" # set to copy every backup to another region
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| AC-2, AC-4, AU-9, CP-9, MP-2 | KSI-IAM-ELP, KSI-RPL-ABO |

## Notes

- **The target vault must exist first.** The backup policy writes to
  `backup_vault_name` (default `FedRAMPComplianceVault`) in every member
  account and every region in `backup_regions`. Create it with
  `modules/account-baseline` (`create_backup_vault = true`, the default),
  deployed per account and region. Otherwise backup jobs fail.
- `backup_regions` sets where the plan *runs*; it does not copy backups
  between regions. Set `copy_destination_region` for a cross-region copy (the
  destination vault must exist there too).
- FedRAMP assigns no CP-9 retention value: `backup_retention_days` comes from
  your own contingency plan. It must be at least 120 (cold storage at day 30
  plus AWS's 90-day cold-storage minimum).
- The centralized backup policy sets schedule and retention only — it
  does **not** enable AWS Backup Vault Lock (immutable/WORM backups).
  Vault Lock is a separate, deliberate step (it has an irreversible
  compliance mode) that this module doesn't take on your behalf; turn it on with
  `account-baseline`'s `backup_vault_lock_min_retention_days` and
  `protect_backup_vault_recovery_points` if your SSP requires immutable backups.
- The backup policy's `iam_role_arn` uses `$account` — a literal,
  un-braced AWS Backup Organizations Policy substitution placeholder that
  resolves per-account at evaluation time. That's intentional; it's not a
  broken Terraform interpolation.
- `DenyLocalIAMUsersAndAccessKeys` assumes you're provisioning human/app
  access through IAM Identity Center (SSO) instead. If any workload still
  depends on local IAM users or long-lived access keys, this SCP will
  break it — migrate first, or scope the deny down before attaching.
- `authorized_security_admin_arns` defaults to an empty list, meaning
  *no one* is exempt from the Object Lock protection statement by default.
  Populate it with your actual break-glass/security-admin role ARNs
  before attaching this in a real account, or legitimate retention
  management will be denied along with everything else. Wildcard ARNs
  work (the condition is `ArnNotLike`), so Identity Center roles such as
  `arn:<partition>:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_SecurityAdmin_*`
  can be listed.
- `DenyDirectInternetGateways` applies to every target, including the
  network/egress account if it is under one. Set
  `internet_gateway_exempt_principal_arns` to that account's network
  deployer role so it can build the central egress gateway; scope the ARN
  to the network account ID, not `*`.
- `iam_user_exempt_principal_arns` exempts principals (`ArnNotLike`, so
  wildcards work) from `DenyLocalIAMUsersAndAccessKeys`, for example the
  pipeline role that manages a break-glass user. Empty denies everyone.
- AWS Organizations allows at most 10 SCPs attached directly to one root,
  OU or account. Check the target has room before you add this SCP.

## Upgrading

- With a module-level `depends_on` on a resource that changes in the same
  plan, the partition data source is unknown at plan time, so the `null`
  defaults of `enable_ai_opt_out_policy` and `enable_backup_policy` cannot
  be resolved. Pass both explicitly in that case.

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
with FIPS endpoints on 2026-12-06, through `moderate/org-governance`,
`high/org-governance` and `examples/management-account-baseline` with
the `enable_*` inputs left at `null`. Live results: see
docs/LIVE-PROOF.md.

- GovCloud organizations have no AI services opt-out or Backup policy
  type. With `enable_ai_opt_out_policy` and `enable_backup_policy` left
  at `null` (the default), the module skips both policies in
  `aws-us-gov` and creates only the perimeter SCP and its attachments.
  In other partitions `null` still creates both. An explicit `true` or
  `false` always wins; `true` in GovCloud fails at apply.
- Every ARN comes from the partition, so the SCP renders
  `arn:aws-us-gov:` ARNs.
- Identity Center role ARNs carry a region path segment (in GovCloud,
  `sso.amazonaws.com/us-gov-west-1/`). Keep the `*` before
  `AWSReservedSSO_` in exemption patterns.
- Attach to an OU, not the root, if the root already has 10 SCPs.

```hcl
module "org_governance" {
  source                         = "../../modules/org-governance"
  target_ou_or_account_ids       = ["ou-xxxx-xxxxxxxx"]
  authorized_security_admin_arns = ["arn:aws-us-gov:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_SecurityAdmin_*"]
}
```

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| authorized_security_admin_arns | Principal ARNs allowed to manage S3 Object Lock settings. Wildcards are allowed (matched with ArnNotLike), e.g. arn:aws-us-gov:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_SecurityAdmin_*. | `list(string)` | `[]` | no |
| backup_regions | Regions where the centralized backup plan runs (this does NOT copy backups between regions; use copy_destination_region for that). Defaults assume a standard AWS commercial deployment (us-east-1, us-west-2) — if deploying in AWS GovCloud, override with GovCloud region names (e.g. us-gov-west-1, us-gov-east-1) instead, since the two partitions don't share regions. | `list(string)` | ```[ "us-east-1", "us-west-2" ]``` | no |
| backup_retention_days | Number of days to retain backups (and cross-region copies). FedRAMP assigns no CP-9 retention value: set this from your own contingency plan. AWS requires deletion at least 90 days after the day-30 cold-storage move. | `number` | `365` | no |
| backup_vault_name | Name of the AWS Backup vault the policy writes to. The vault must exist in every member account and every region in backup_regions before backups run: deploy modules/account-baseline (create_backup_vault = true, the default) per account and region, or create it another way. | `string` | `"FedRAMPComplianceVault"` | no |
| copy_destination_region | Optional region to copy every backup to (same vault name, same member account). Empty string disables cross-region copies. The destination vault must exist in that region in every member account. | `string` | `""` | no |
| enable_ai_opt_out_policy | Create and attach the AI services opt-out policy. null (the default) turns it on in every partition except aws-us-gov: AWS GovCloud organizations don't offer the AISERVICES_OPT_OUT_POLICY type. An explicit true or false always wins. Turning it off on an existing deployment deletes the policy. | `bool` | `null` | no |
| enable_backup_policy | Create and attach the centralized AWS Backup policy. null (the default) turns it on in every partition except aws-us-gov: AWS GovCloud organizations don't offer the BACKUP_POLICY type. Set false where backups are managed per account. An explicit true or false always wins. Turning it off on an existing deployment deletes the policy. | `bool` | `null` | no |
| iam_user_exempt_principal_arns | Principal ARNs exempt from the IAM user and access key deny, for example a pipeline role that must create a break-glass user. Wildcards are allowed (matched with ArnNotLike). Empty (the default) denies everyone in the target OUs and accounts. Each entry must be an IAM role or user ARN pattern with a role or user name, never a bare "*". | `list(string)` | `[]` | no |
| internet_gateway_exempt_principal_arns | Principal ARNs exempt from the internet gateway deny, so the network/egress account can build the central egress gateway. Wildcards are allowed (matched with ArnNotLike). Empty (the default) denies everyone in the target OUs and accounts. Scope each ARN to the network account: a wildcard account ID exempts that role name in every target account. | `list(string)` | `[]` | no |
| target_ou_or_account_ids | List of OUs or Account IDs to attach these policies to | `list(string)` | `[]` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| ai_opt_out_policy_id | ID of the AI Opt-Out Policy, or null when the policy is not created (enable_ai_opt_out_policy false, or null in aws-us-gov) |
| backup_policy_id | ID of the Centralized Backup Policy, or null when the policy is not created (enable_backup_policy false, or null in aws-us-gov) |
| workload_perimeter_policy_id | ID of the workload perimeter SCP |
<!-- END_TF_DOCS -->
