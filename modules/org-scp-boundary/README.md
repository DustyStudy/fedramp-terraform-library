# org-scp-boundary

A region-lock SCP that also denies disabling security/audit services
(CloudTrail, Config, GuardDuty, Security Hub, Access Analyzer, KMS key
deletion) or blinding them (Config recorder and delivery-channel changes,
GuardDuty suppression filters, trusted IP lists and export destinations,
Security Hub configuration, control and automation-rule changes, Access
Analyzer archive rules, and key-policy changes on KMS keys tagged
`fedramp:security = "true"`), denies
leaving the organization, and denies unencrypted transport to S3/SQS/
DynamoDB. Optionally (`require_imdsv2 = true`) it also denies launching
EC2 instances without IMDSv2 and denies switching an instance back to
IMDSv1. Deploy from the AWS Organizations management account.

## Usage

```hcl
module "org_scp_boundary" {
  source                    = "../../modules/org-scp-boundary"
  policy_name               = "fedramp-moderate-authorization-boundary"
  target_ou_or_account_ids  = ["ou-xxxx-xxxxxxxx"]
  exempt_principal_arns     = ["arn:<partition>:iam::*:role/terraform-deployer"]
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| AC-3, AC-4, AC-6, SC-7, SC-8 | KSI-CNA-RNT, KSI-CNA-ULN, KSI-IAM-ELP |

## Notes

- `require_imdsv2` is off by default because it breaks any launch
  template, AMI pipeline or tool that still sets `HttpTokens` to
  `optional`. Turn it on after Security Hub control EC2.8 (instances use
  IMDSv2) reports clean.
- The SCP is submitted as minified JSON and the plan fails if it exceeds
  the 10,240-character SCP limit. Each `exempt_principal_arns` entry is
  rendered four times, so prefer a few wildcard ARNs over many exact ones.
- `DenySecurityKeyPolicyChanges` denies `kms:PutKeyPolicy`, `kms:TagResource`
  and `kms:UntagResource` only on keys tagged `fedramp:security = "true"`
  (the CloudTrail and Config keys this library creates), so application
  teams keep managing their own key policies. Tag any other log key the
  same way. SCPs do not apply to the management account, so a CloudTrail
  key created there is not covered.
- `config:PutConfigurationRecorder` and `config:PutDeliveryChannel` are
  denied because they can narrow what Config records or send its history
  elsewhere without stopping the recorder. Your deployment role must be in
  `exempt_principal_arns` to create or change them.

- `DenyMfaRemovalWithoutMfa` denies `iam:DeactivateMFADevice` and
  `iam:DeleteVirtualMFADevice` unless the caller signed in with MFA
  (`BoolIfExists aws:MultiFactorAuthPresent = false`), so a stolen password
  or access key cannot strip the second factor. Enrolment actions are not
  denied, because first enrolment has no MFA. `iam:ResyncMFADevice` is not
  denied either: it needs two consecutive codes from the device, so it
  cannot remove a factor, and a user with a drifted device must be able to
  recover. Users in `modules/iam-access-control` have MFA when they manage
  their own devices, so self-service still works. Federated/SSO sessions
  are temporary credentials with `aws:MultiFactorAuthPresent = false`, so
  they are denied: put the role that resets users' MFA in
  `exempt_principal_arns`.

- The region lock (`DenyUnapprovedRegions`) explicitly excludes global
  services (`iam`, `organizations`, `route53`, `cloudfront`, `support`,
  `aws-portal`, `budgets`) via `not_actions` — without that exclusion list
  a region-lock SCP will lock you out of managing IAM and Organizations
  entirely, since those APIs don't run "in" a region the way EC2 or S3 do.
- `approved_regions` left unset follows the provider's partition:
  `us-gov-west-1` and `us-gov-east-1` in GovCloud, `us-east-1` and
  `us-west-2` elsewhere. A list that is empty or names the other
  partition's regions fails the plan, because that region lock would deny
  every regional action in the targeted accounts.
- Attaching the SCP with an empty `exempt_principal_arns` produces a plan
  warning (a `check` block, so it does not stop the apply): nobody in the
  targeted accounts, your pipeline included, can then set the S3 account
  public access block, change GuardDuty or Config, or delete a KMS key.
- See `../../high/org-scp-boundary` for the same SCP with a High-track
  policy name — the boundary logic itself doesn't change between
  Moderate and High, only the naming.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints (`use_fips_endpoint = true`) on 2026-12-06.
- With `approved_regions` unset, the region lock allows `us-gov-west-1`
  and `us-gov-east-1`. ARNs in the SCP use `arn:aws-us-gov:`.
- Write `exempt_principal_arns` with `arn:aws-us-gov:`, for example
  `arn:aws-us-gov:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AccountAdmin_*`.
- The 10,240-character SCP limit is the same. The GovCloud organization's
  service quota reports 10240.
- Not applied in GovCloud. Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| approved_regions | Regions the SCP allows. null (the default) picks them from the partition the provider runs in: us-gov-west-1 and us-gov-east-1 in GovCloud, us-east-1 and us-west-2 elsewhere. A list must be non-empty and belong to that partition (only us-gov-* regions in GovCloud, none of them outside it), or the plan fails: a region lock naming another partition's regions denies every regional action in the targets. | `list(string)` | `null` | no |
| exempt_principal_arns | IAM role ARNs (wildcards allowed, e.g. an Identity Center permission set role "arn:<partition>:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_SecurityAdmin_*") that the security-service, account-baseline and MFA-removal denies do not apply to. Without one, nobody in a member account, including your deployment pipeline, can create the S3 account public access block, enable GuardDuty features or delete a KMS key once the SCP is attached. Roles that reset users' MFA devices must be listed here: federated/SSO sessions never satisfy the MFA condition. Each ARN is rendered four times in the SCP, which is capped at 10,240 characters. | `list(string)` | `[]` | no |
| policy_name | Name of the SCP | `string` | `"fedramp-authorization-boundary-scp"` | no |
| require_imdsv2 | Add statements that deny launching an EC2 instance without IMDSv2 (HttpTokens = required) and deny switching an instance back to IMDSv1. Off by default: turning it on breaks any launch template, AMI pipeline or tool that still sets HttpTokens to optional. | `bool` | `false` | no |
| target_ou_or_account_ids | List of Organizational Units or Account IDs to attach this SCP | `list(string)` | `[]` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| policy_arn | ARN of the created SCP |
| policy_id | ID of the created SCP |
<!-- END_TF_DOCS -->
