# account-baseline

Account-wide baseline hardening: S3 account public access block, EBS
default encryption with a customer-managed KMS key, an IAM
password policy with NIST SP 800-63B-4 defaults, the AWS Backup vault that
`org-governance`'s backup policy writes to, and optional adoption/lockdown of
the default VPC and its default security group. Deploy in every member
account, and once per region listed in the backup policy's `backup_regions`.

## Usage

```hcl
module "account_baseline" {
  source = "../../modules/account-baseline"

  minimum_password_length   = 15
  max_password_age          = 0  # NIST SP 800-63B-4: no periodic expiry
  password_reuse_prevention = 24
  manage_default_vpc        = true
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| AC-2, IA-5, MP-2, CM-7, SC-28 | KSI-IAM-APM, KSI-SVC-SIN |

## Notes

- **Default EBS key.** The account's default EBS encryption key is always a
  customer-managed key, never the AWS-managed `aws/ebs` key. With
  `kms_key_arn` unset the module creates a dedicated CMK (rotation on,
  `ebs_kms_key_deletion_window_in_days` default 30); pass `kms_key_arn` to
  use your own, plus `set_ebs_default_kms_key = true` if that key is created
  in the same plan. Default EBS encryption is per region, and so is the key:
  each regional deployment of this module gets its own.
- **Auto Scaling and the EBS key.** The Auto Scaling service-linked role has
  no KMS permissions of its own, so the key policy must grant it or every
  Auto Scaling launch (EKS managed node groups, ECS capacity providers)
  fails with `Client.InternalError`. KMS rejects a key policy that names a
  role that does not exist, and AWS creates this role only with the
  account's first Auto Scaling group, so the module looks the role up and
  adds the [AWS-documented statements](https://docs.aws.amazon.com/autoscaling/ec2/userguide/key-policy-requirements-EBS-encryption.html)
  when it finds it (`ebs_kms_key_grant_autoscaling`, default `true`). In a
  new account, create the role before applying
  (`aws iam create-service-linked-role --aws-service-name autoscaling.amazonaws.com`)
  or re-apply this module after the first Auto Scaling group exists;
  otherwise the first launches fail until you do. A key you bring through
  `kms_key_arn` needs the same statements in its own policy. Other callers
  (IAM roles, users) reach the key through their IAM policies, which the
  key policy's account-root statement enables.
- `manage_default_vpc` adopts the account's default VPC via
  `aws_default_vpc` specifically so this module can strip all rules from
  its default security group. If your account has already imported or
  otherwise manages the default VPC elsewhere, set this to `false` to
  avoid a resource conflict.
- This only sets the password policy for IAM *users*. SSO/Identity Center
  users authenticate through your IdP, so password/MFA enforcement for
  them lives there, not here — see `modules/iam-access-control` for the
  MFA-group side of that.
- **Backup vault.** `create_backup_vault` (default `true`) creates
  `backup_vault_name` (default `FedRAMPComplianceVault`), encrypted with a
  dedicated rotating CMK unless you pass `backup_vault_kms_key_arn`.
  `org-governance`'s backup policy targets this vault by name, so without it
  the org backup jobs fail. The vault is created in the provider's region
  only: deploy the module once per region in `backup_regions`, and in the
  `copy_destination_region` if you set one.
- **Backup immutability (opt-in).** Without these, anyone in the account with
  `backup:DeleteRecoveryPoint` can delete every recovery point, which is what
  ransomware operators do before they encrypt.
  `backup_vault_lock_min_retention_days` turns on AWS Backup Vault Lock.
  Leave `backup_vault_lock_changeable_for_days` null for governance mode
  (removable by principals allowed `backup:DeleteBackupVaultLockConfiguration`),
  or set it (minimum 3) for compliance mode: after that many days the lock can
  never be changed or removed, by anyone. Keep the minimum retention at or
  below `org-governance`'s `backup_retention_days`, or the org backup jobs fail.
  `protect_backup_vault_recovery_points` adds a vault access policy that
  denies deleting recovery points, shortening their lifecycle, deleting the
  vault and changing its policy or lock to every principal, root included,
  except `backup_vault_exempt_principal_arns`. The module requires at least
  one exempt ARN (list your Terraform role, and a break-glass role): with
  none, nobody could change, remove or destroy the policy again. AWS documents a vault
  policy denying `DeleteRecoveryPoint` as an example; confirm lifecycle expiry
  still removes recovery points in a test account before relying on it.
  The same switch adds a deny to the module-created backup CMK's key policy
  on `kms:DisableKey`, `kms:PutKeyPolicy` and `kms:ScheduleKeyDeletion` for
  every principal except `backup_vault_exempt_principal_arns`, so the
  recovery points cannot be made unreadable by killing the key. A key you
  supply in `backup_vault_kms_key_arn` needs the same deny in its own policy.
- **Password defaults follow NIST SP 800-63B-4**, which FedRAMP's IA-5
  guidance points to: a 15-character minimum (8 is allowed only when the
  password is always used with MFA), no composition rules, and no periodic
  expiry (800-63B-4 says verifiers "SHALL NOT impose other composition rules"
  and "SHALL NOT require subscribers to change passwords periodically").
  `require_uppercase_characters`/`require_lowercase_characters`/
  `require_numbers`/`require_symbols` and `max_password_age` remain
  available if your own policy still requires them. Checkov's CIS-style
  checks CKV_AWS_9/11/12/14/15 are skipped with that citation.
- IAM password policies can't check a blocklist of common or compromised
  passwords, so IA-5(1)(a)–(b) need an IdP that does (prefer Identity
  Center over IAM users).

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1` with
`use_fips_endpoint = true` on 2026-12-06: 12 resources, every ARN in the
`arn:aws-us-gov:` partition. No inputs differ.

- AWS Organizations backup policies are not available in GovCloud (see
  `org-governance`'s `enable_backup_policy`). The vault and
  `AWSBackupDefaultServiceRole` then get no backup jobs on their own. Add
  your own `aws_backup_plan` and `aws_backup_selection` that use
  `backup_vault_name` and the role, or set `create_backup_vault = false` and
  `create_backup_service_role = false`.
- For short test stacks, `backup_vault_kms_key_deletion_window_in_days` and
  `ebs_kms_key_deletion_window_in_days` can be set as low as 7.

Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| backup_vault_exempt_principal_arns | IAM role or user ARNs (wildcards allowed) that protect_backup_vault_recovery_points does not deny: your Terraform deployment role and a break-glass role. At least one is required when protect_backup_vault_recovery_points is true. | `list(string)` | `[]` | no |
| backup_vault_kms_key_arn | Optional existing CMK ARN for the backup vault. Empty creates a dedicated CMK with rotation enabled. | `string` | `""` | no |
| backup_vault_kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module-created backup vault CMK is deleted after it is destroyed. | `number` | `30` | no |
| backup_vault_lock_changeable_for_days | Vault Lock grace period in days (3 to 36500). Set it for compliance mode: once the grace period ends, the lock and its retention can never be changed or removed, even by the root user or AWS. Null is governance mode, which principals with backup:DeleteBackupVaultLockConfiguration can remove. | `number` | `null` | no |
| backup_vault_lock_max_retention_days | Optional Vault Lock maximum retention. Backup jobs whose retention is longer fail. Null sets no maximum. Ignored unless backup_vault_lock_min_retention_days is set. | `number` | `null` | no |
| backup_vault_lock_min_retention_days | Turn on AWS Backup Vault Lock for the vault: recovery points cannot be deleted before this many days, by anyone. Null (the default) leaves the vault unlocked. Must not exceed org-governance's backup_retention_days, or backup jobs into the vault fail. | `number` | `null` | no |
| backup_vault_name | Backup vault name; must match org-governance's backup_vault_name. | `string` | `"FedRAMPComplianceVault"` | no |
| create_backup_service_role | Create service-role/AWSBackupDefaultServiceRole, the role modules/org-governance's backup policy runs jobs as. AWS creates it only the first time someone opens the Backup console, so new accounts lack it and every scheduled job fails. The role is global: when you deploy this module in more than one region, set this true in exactly one of them. Set false if the role already exists in the account. | `bool` | `true` | no |
| create_backup_vault | Create the AWS Backup vault that modules/org-governance's backup policy targets. Deploy once per region listed in that policy's backup_regions. | `bool` | `true` | no |
| create_backup_vault_kms_key | Create the dedicated backup vault CMK. Leave null to decide from backup_vault_kms_key_arn; set false when that key is created in the same plan, where its ARN is not known yet. | `bool` | `null` | no |
| ebs_kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module-created EBS CMK is deleted after it is destroyed. | `number` | `30` | no |
| ebs_kms_key_grant_autoscaling | Grant the Auto Scaling service-linked role (AWSServiceRoleForAutoScaling) use of the module-created EBS CMK when that role exists in the account. Without the grant, Auto Scaling launches (EKS managed node groups, ECS capacity providers) fail with Client.InternalError. AWS creates the role with the account's first Auto Scaling group; in an account that does not have it yet, create it first or re-apply this module afterwards (see README). Needs iam:ListRoles. Ignored when you supply kms_key_arn. | `bool` | `true` | no |
| kms_key_arn | Existing CMK ARN to use as the default EBS encryption key. Empty creates a dedicated CMK with rotation enabled. A key you bring needs its own key policy statements for the Auto Scaling service-linked role (see README). | `string` | `""` | no |
| manage_default_vpc | Whether to adopt and restrict default VPC security groups. | `bool` | `true` | no |
| max_password_age | Days before a password must be changed; 0 disables expiry. NIST SP 800-63B-4 says verifiers SHALL NOT require periodic changes, so 0 is the default. Set a value only if your own policy requires rotation. | `number` | `0` | no |
| minimum_password_length | Minimum password length. NIST SP 800-63B-4: at least 15 for single-factor passwords; 8 only when always used with MFA. FedRAMP assigns no separate value. | `number` | `15` | no |
| password_reuse_prevention | Number of previous passwords remembered to prevent reuse (organization-defined; FedRAMP assigns no value). | `number` | `24` | no |
| protect_backup_vault_recovery_points | Attach a vault access policy that denies deleting recovery points, shortening their lifecycle, deleting the vault, and changing the vault's access policy or lock, to every principal except backup_vault_exempt_principal_arns. Off by default. The deny applies to the root user too, so it needs create_backup_vault = true and at least one entry in backup_vault_exempt_principal_arns: with none, nobody could change, remove or destroy the policy again. | `bool` | `false` | no |
| require_lowercase_characters | Opt-in composition rule. NIST SP 800-63B-4 says verifiers SHALL NOT impose composition rules. | `bool` | `false` | no |
| require_numbers | Opt-in composition rule. NIST SP 800-63B-4 says verifiers SHALL NOT impose composition rules. | `bool` | `false` | no |
| require_symbols | Opt-in composition rule. NIST SP 800-63B-4 says verifiers SHALL NOT impose composition rules. | `bool` | `false` | no |
| require_uppercase_characters | Opt-in composition rule. NIST SP 800-63B-4 says verifiers SHALL NOT impose composition rules. | `bool` | `false` | no |
| set_ebs_default_kms_key | Leave null to decide from kms_key_arn. Set true when kms_key_arn is a key created in the same plan, where its ARN is not known yet; the module then creates no key of its own. | `bool` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| backup_service_role_arn | ARN of AWSBackupDefaultServiceRole (null when create_backup_service_role = false) |
| backup_vault_arn | ARN of the AWS Backup vault (null when create_backup_vault = false) |
| ebs_encryption_enabled | Whether EBS default encryption is enabled |
| ebs_kms_key_arn | ARN of the CMK set as the default EBS encryption key (the module's own, or kms_key_arn) |
| iam_password_policy_expire_passwords | Indicates whether passwords expire according to the IAM password policy |
| s3_public_access_block_id | ID of the account-level S3 public access block |
<!-- END_TF_DOCS -->
