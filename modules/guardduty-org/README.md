# guardduty-org

Enables Amazon GuardDuty with organization auto-enrollment for new
accounts. Deploy from the GuardDuty delegated administrator account.

## Usage

```hcl
module "guardduty_org" {
  source = "../../modules/guardduty-org"
}
```

With the designation in the same root (management account provider for
the designation, delegated administrator provider for the module):

```hcl
resource "aws_guardduty_organization_admin_account" "security" {
  admin_account_id = var.security_account_id

  depends_on = [module.guardduty_org.detector_id]
}

module "guardduty_org" {
  source    = "../../modules/guardduty-org"
  providers = { aws = aws.security }

  delegated_admin_account_id = aws_guardduty_organization_admin_account.security.id
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| SI-4, IR-4, RA-5 | KSI-CNA-EIS, KSI-INR-RPI |

## Notes

- **Native resource, unlike CloudFormation.** GuardDuty organization
  auto-enrollment is a real Terraform resource
  (`aws_guardduty_organization_configuration`) — the CloudFormation version
  of this library needed a Lambda-backed custom resource for the same
  thing, since no equivalent CFN resource type exists.
- Three protections are enabled: S3 data events, EKS audit logs and EBS
  malware protection, each as an `aws_guardduty_detector_feature` with a
  matching `aws_guardduty_organization_configuration_feature` that turns
  it on for member accounts. `additional_features` adds RDS login events
  and Lambda network logs by default; Runtime Monitoring is not offered.
- `protection_features` picks which of the three paid protections are on.
  Dropping one only removes it from state, and GuardDuty turns some on by
  itself for a new detector, so list protections you want off in
  `disabled_features`: they are set `DISABLED` on the detector and `NONE`
  for members. A low-cost org sets `protection_features` and
  `additional_features` to `[]` and lists all six in `disabled_features`.
- `disabled_features` changes this detector and auto-enable for members.
  It does not turn protections off in member accounts that already have
  them: update those members' detectors (GuardDuty console or
  `UpdateMemberDetectors`), and turn off legacy EKS Runtime Monitoring
  separately where it was deployed.
- `enable_findings_notifications = false` drops the EventBridge rule, SNS
  topic and its CMK; findings are still in GuardDuty and Security Hub.
- Which members get the protections follows
  `auto_enable_organization_members` (`NEW`, `ALL` or `NONE`). Earlier
  releases always used `NEW`, so `ALL` gave existing members a detector
  with no protections. Set `auto_enable_organization_features = "NEW"` to
  keep that.
- The organization configuration only works in the delegated
  administrator account, after the management account has created
  `aws_guardduty_organization_admin_account`. Designating an account also
  creates a detector in it, which makes this module's
  `aws_guardduty_detector` fail as already existing, so create the
  detector first and designate second: have the designation `depends_on`
  this module's `detector_id` output and pass its `id` back in as
  `delegated_admin_account_id` (see Usage).
  `examples/management-account-baseline` does exactly that. If the
  account was designated before this module ran, import its detector
  instead:
  `terraform import module.guardduty_org.aws_guardduty_detector.this <detector-id>`.
  A module-level `depends_on` on the designation still plans, but only
  works when the account has no detector yet.
- Upgrading from a release that used the `datasources` block adds six
  feature resources to the plan. The protections are already on, so
  nothing changes in the account.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06. With the defaults the plan had 17
  resources, all five protections `ENABLED`, and every ARN in the
  `aws-us-gov` partition.
- No input changes are needed. ARNs come from `data.aws_partition`, and
  `events.amazonaws.com` is the same service principal in GovCloud.
- The AWS GovCloud GuardDuty page and the GuardDuty region page list no
  protection plan as unavailable in GovCloud, and the GovCloud page
  documents Runtime Monitoring setup there. So no feature is guarded off
  by default. Feature names were not yet checked against a live GovCloud
  detector. The GovCloud page does list differences, none of
  which change this module's inputs: some EKS and IAM finding types,
  entity lists and member invitation emails are missing, and Malware
  Protection skips Marketplace instances. See
  [GuardDuty in AWS GovCloud (US)](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/govcloud-guardduty.html).
- GuardDuty, EventBridge and SNS have no `-fips` hostnames in
  `us-gov-west-1`. With `use_fips_endpoint = true` the SDK uses their
  standard GovCloud endpoints; KMS uses `kms-fips`.
- Run it in the GuardDuty delegated administrator account, not the
  management account, after the management account has created
  `aws_guardduty_organization_admin_account`.
- The live GovCloud proof (2026-12-06) hit the bootstrap order above:
  the designation created a detector, so the proof needed a targeted
  apply of `module.guardduty_org.aws_guardduty_detector.this` before the
  designation. The `delegated_admin_account_id` ordering in Usage avoids
  that.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| additional_features | GuardDuty protections to turn on besides S3, EKS audit logs and EBS malware scanning: RDS_LOGIN_EVENTS (anomalous Aurora/RDS logins) and LAMBDA_NETWORK_LOGS (Lambda network activity). Each adds GuardDuty charges. To leave them off, set [] before the first apply: removing a feature later only drops it from Terraform state, it does not turn the protection off (do that in GuardDuty). A few commercial regions lack some protections (RDS Protection isn't in ap-east-2, for example); see the GuardDuty regions page and drop those features there. Runtime Monitoring is not offered here because it also needs its security agent managed. | `set(string)` | ```[ "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS" ]``` | no |
| auto_enable | Deprecated: AWS provider v6 removed the auto_enable argument. Use auto_enable_organization_members instead. Kept so existing callers still plan; false must be paired with auto_enable_organization_members = "NONE". | `bool` | `true` | no |
| auto_enable_organization_features | Which member accounts get each protection (S3, EKS audit logs, EBS malware scanning and additional_features): ALL, NEW or NONE. null (the default) follows auto_enable_organization_members. Before this variable existed the module always used NEW, so with members set to ALL existing accounts got a detector but no protections; set "NEW" to keep that. | `string` | `null` | no |
| auto_enable_organization_members | GuardDuty auto-enablement for member accounts: NEW (accounts that join later; matches the old auto_enable = true behavior), ALL (existing members too), or NONE. | `string` | `"NEW"` | no |
| delegated_admin_account_id | Account ID of the GuardDuty delegated administrator. Pass aws_guardduty_organization_admin_account.<name>.id when the same root designates it: the organization configuration then waits for the designation, and the plan fails if this module's provider is not that account. The detector is still created first, which the designation needs to not collide with (designating an account creates a detector in it). null skips both. | `string` | `null` | no |
| disabled_features | GuardDuty protections to turn off explicitly: status DISABLED on this detector and auto-enable NONE for member accounts. GuardDuty turns some protections on by itself for a new detector, so a low-cost org lists every paid protection it does not want here, for example all of S3_DATA_EVENTS, EKS_AUDIT_LOGS, EBS_MALWARE_PROTECTION, RDS_LOGIN_EVENTS, LAMBDA_NETWORK_LOGS and RUNTIME_MONITORING (with protection_features and additional_features set to []). Must not overlap the enabled features. Drop any feature the region rejects. | `set(string)` | `[]` | no |
| enable_findings_notifications | Create the Medium+ findings path: an EventBridge rule, an SNS topic and the customer-managed KMS key that encrypts it (the key bills monthly). Set false when findings are read in GuardDuty or Security Hub only. Turning it off on an existing deployment deletes them; the key goes into its deletion window. | `bool` | `true` | no |
| finding_publishing_frequency | How often GuardDuty publishes findings to CloudWatch Events. | `string` | `"FIFTEEN_MINUTES"` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| protection_features | Paid GuardDuty protections to turn on, for this account and (per auto_enable_organization_features) member accounts: S3_DATA_EVENTS (S3 Protection), EKS_AUDIT_LOGS (EKS audit log monitoring) and EBS_MALWARE_PROTECTION (EBS malware scanning). The default turns all three on, as before. Removing one later only drops it from Terraform state; to turn it off, list it in disabled_features. | `set(string)` | ```[ "S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION" ]``` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| detector_id | GuardDuty detector ID |
| findings_topic_arn | SNS topic receiving Medium+ severity findings — subscribe your incident response team or SOAR pipeline (see moderate/incident-response/ for IR automation modules). null when enable_findings_notifications is false. |
<!-- END_TF_DOCS -->
