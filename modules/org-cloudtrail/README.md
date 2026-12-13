# org-cloudtrail

Organization-wide CloudTrail with log file validation, KMS encryption, and
CloudWatch Logs integration. Deploy from the AWS Organizations management
account or a delegated administrator account for CloudTrail.

## Usage

```hcl
module "org_cloudtrail" {
  source          = "../../modules/org-cloudtrail"
  organization_id = "o-xxxxxxxxxx"
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| AU-2, AU-3, AU-6, AU-9, AU-11, AU-12, SC-28 | KSI-MLA-OSM, KSI-MLA-LET |

## Notes

- The access-log bucket is a deliberate dead end — it stores server access
  logs *for* the trail bucket and does not log itself (see the `checkov:skip`
  comment in `main.tf` for why).
- `var.log_retention_days` governs the CloudWatch Logs side; `var.s3_log_retention_days`
  governs the long-term S3 archive. Moderate/High retention expectations
  differ — see `../../high/example-tfvars/` for an illustrative override.
- **Bring your own bucket and key.** Set `existing_bucket_name` (and
  `s3_key_prefix`) to deliver to a central log-archive bucket, and
  `existing_kms_key_arn` to use its CMK. The module then creates no bucket,
  bucket policy or key, so that bucket's policy and that key's policy must
  already allow this trail (pin `aws:SourceArn` to the trail ARN), deny
  non-TLS access, and keep versioning, access logging and lifecycle rules.
- The CloudTrail-to-CloudWatch Logs role trusts `cloudtrail.amazonaws.com`
  only for this trail (`aws:SourceAccount` and `aws:SourceArn`), like the
  bucket and topic policies.
- The trail bucket, access-log bucket, KMS key and alert topic are tagged
  `fedramp:security = "true"`. `iam-access-control`'s developer boundary
  locks tagged topics, and `org-scp-boundary` locks key-policy changes on
  tagged keys. The bucket policy itself does not deny deletes or lifecycle
  changes; pass the bucket ARNs to `iam-access-control`'s
  `protected_bucket_arns`, or keep the buckets in a log archive account.
- `enable_cloudwatch_logs = false` and `enable_sns_notifications = false`
  drop the billed CloudWatch Logs copy and the SNS topic. The trail itself
  and log file validation stay on. S3 data events stay on unless
  `log_s3_data_events = false`.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06: 20 resources. Every ARN used
  `arn:aws-us-gov:`, and CloudWatch Logs used its regional principal
  `logs.us-gov-west-1.amazonaws.com`.
- No input changes are needed. ARNs come from `data.aws_partition`.
- The organization must have CloudTrail trusted access enabled
  (`cloudtrail.amazonaws.com` among the enabled service principals).
- The all-S3 data event selector renders as `arn:aws-us-gov:s3`. AWS
  documents no partial-ARN form for GovCloud, and CloudTrail checks it
  only when the trail is created, so a plan cannot prove it.
- Cost: if the organization already has an org trail, this one bills a
  second, paid copy of management events. S3 data events are on by
  default (`log_s3_data_events = true`) and also bill. For a central log
  archive, see "Bring your own bucket and key" above.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| organization_id | AWS Organizations ID (e.g. o-xxxxxxxxxx). No longer used: the trail's KMS key policy is pinned to the trail ARN instead. Kept so existing callers do not break; will be removed in the next major version. | `string` | n/a | yes |
| enable_cloudwatch_logs | Also deliver the trail to a CloudWatch Logs group, with the IAM role CloudTrail uses for it. This bills log ingestion and storage: set false in a low-cost org that reviews logs from S3 only. Turning it off on an existing deployment deletes the log group. moderate/logging-monitoring needs this group. | `bool` | `true` | no |
| enable_sns_notifications | Create the SNS topic CloudTrail notifies on each log file delivery. Set false when nothing subscribes to it. | `bool` | `true` | no |
| existing_bucket_name | Name of an existing S3 bucket (for example a central log-archive bucket in another account) to deliver the trail to. The module then creates no trail bucket and no access log bucket. That bucket's policy must already let cloudtrail.amazonaws.com run s3:GetBucketAcl and s3:PutObject for this trail (pin aws:SourceArn) and deny non-TLS requests, and the bucket must keep its own versioning, access logging and lifecycle rules. null (the default) creates the buckets. Set it on a new deployment. On an existing one, switching makes Terraform delete what the module created before, and a KMS key pending deletion can no longer decrypt the logs it protected: first take the old resources out of this module's state (a removed block with destroy = false) and manage or migrate them elsewhere. | `string` | `null` | no |
| existing_kms_key_arn | ARN of an existing customer-managed KMS key (key/..., not an alias) to encrypt the trail, and the CloudWatch log group and SNS topic when those are on. The module then creates no key. Its key policy must let cloudtrail.amazonaws.com use it for this trail (aws:SourceArn), and the regional CloudWatch Logs service when enable_cloudwatch_logs is true. null (the default) creates a rotating CMK. Set it on a new deployment. On an existing one, switching makes Terraform delete what the module created before, and a KMS key pending deletion can no longer decrypt the logs it protected: first take the old resources out of this module's state (a removed block with destroy = false) and manage or migrate them elsewhere. | `string` | `null` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| log_retention_days | CloudWatch Logs retention. Moderate baseline typically expects >= 90 days readily available plus 1 year total; High baseline commonly expects 3+ years total retention — confirm against your SSP. Must be a value CloudWatch Logs accepts; 0 keeps logs forever. | `number` | `365` | no |
| log_s3_data_events | Record S3 object-level (data) events for every bucket in the organization (AU-2, AU-12). This can cost a lot in busy accounts; set false to log management events only and add targeted data events in a separate trail. | `bool` | `true` | no |
| object_lock_mode | GOVERNANCE lets principals with s3:BypassGovernanceRetention remove a lock; COMPLIANCE lets no one, including root, until retention ends. | `string` | `"GOVERNANCE"` | no |
| object_lock_retention_days | Turn on S3 Object Lock for the trail bucket with this default retention, so no one can delete or overwrite a log file before it ends (AU-9). Null (the default) leaves Object Lock off. Must not exceed s3_log_retention_days. Object Lock can't be turned off once enabled. | `number` | `null` | no |
| s3_key_prefix | Prefix CloudTrail writes under in the bucket, for example "cloudtrail" in a shared log-archive bucket. null (the default) writes at the bucket root. | `string` | `null` | no |
| s3_log_retention_days | S3 lifecycle retention in days for the long-term log archive (default ~7 years). Must be more than 365: logs move to Glacier at day 365 and S3 rejects an expiration that is not later. Adjust to your organization's records retention schedule. | `number` | `2555` | no |
| trail_name | Name for the organization trail. | `string` | `"org-security-trail"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| access_log_bucket_name | S3 bucket storing server access logs for the CloudTrail log bucket, or null when existing_bucket_name is set |
| kms_key_arn | KMS key used to encrypt trail logs (existing_kms_key_arn when set) |
| log_bucket_name | S3 bucket storing CloudTrail logs (existing_bucket_name when set) |
| log_group_name | CloudWatch Logs group for real-time trail analysis, or null when enable_cloudwatch_logs is false |
| sns_topic_arn | SNS topic CloudTrail notifies on log delivery, or null when enable_sns_notifications is false |
| trail_arn | ARN of the organization CloudTrail |
<!-- END_TF_DOCS -->
