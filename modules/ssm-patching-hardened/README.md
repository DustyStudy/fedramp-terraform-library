# ssm-patching-hardened

An automated SSM patch baseline for Amazon Linux 2023 (critical/important
patches auto-approved after 7 days), a weekly maintenance window that
runs `AWS-RunPatchBaseline`, and a KMS-encrypted S3 bucket for patch
execution output.

## Usage

```hcl
module "ssm_patching_hardened" {
  source                    = "../../modules/ssm-patching-hardened"
  environment               = "prod"
  maintenance_window_cron   = "cron(0 2 ? * SUN *)"
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| SI-2, AU-12 | KSI-SVC-EIS |

## Notes

- Targets instances by tag: `PatchGroup = FedRAMPCompliance`. Tag your
  EC2 instances accordingly — this module doesn't create or discover
  instances itself.
- **Attach `patch_log_writer_policy_arn` to your instance profile role.**
  SSM Agent uploads patch output with the managed node's own credentials,
  not the maintenance-window role's. Without this policy the patch still
  runs, but its output never reaches the bucket and nothing reports the
  missing upload.
- The maintenance-window role can be assumed only by Systems Manager acting
  for this account (`aws:SourceAccount` and `aws:SourceArn`).
- Patch baseline currently covers `AMAZON_LINUX_2023` only. Add additional
  `aws_ssm_patch_baseline` resources (and corresponding maintenance-window
  tasks) for other operating systems in your fleet.
- Server access logging on the patch-log bucket is always on. With
  `access_log_bucket` unset the module creates its own access-log bucket
  (SSE-S3, versioned, TLS only, logs expire after 365 days); set it to send
  the logs to a bucket you already have.
- The patch task runs on 50% of targets at a time and stops after 10% of
  them fail (`max_concurrency`, `max_errors`).
- **Teardown.** Both buckets are versioned with `force_destroy = false`, so
  a destroy fails with `BucketNotEmpty` until every object version and
  delete marker is removed. Empty both buckets, the patch-log bucket and its
  access-log bucket, after the last access-log delivery (logs can arrive
  hours late). See docs/LIVE-PROOF.md. The CMK stays pending deletion for 30
  days.

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1` with
`use_fips_endpoint = true` on 2026-12-06: 22 resources, every ARN in the
`arn:aws-us-gov:` partition. No inputs differ. Read-only calls in
`us-gov-west-1` found the AWS-owned objects the module uses:
`AWS-RunPatchBaseline` (Active) and the
`AmazonSSMMaintenanceWindowRole` managed policy.

Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| access_log_bucket | Name of an existing S3 bucket to receive server access logs for the patch-log bucket (AU-2). Null (the default) makes the module create its own access-log bucket. S3 requires the destination to be in the same account and region, to allow logging.s3.amazonaws.com to write, to use SSE-S3 (not SSE-KMS), and to have no Object Lock default retention or Requester Pays. A central logging-account bucket can't be used directly; replicate from a local one instead. | `string` | `null` | no |
| environment | Environment identifier | `string` | `"fedramp"` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| maintenance_window_cron | Cron expression for maintenance window (Default: Sunday at 02:00 AM UTC) | `string` | `"cron(0 2 ? * SUN *)"` | no |
| max_concurrency | How many targets the patch task runs on at once, as a count ("10") or a percentage ("50%"). Lower it if the nodes patched together are each other's redundancy. | `string` | `"50%"` | no |
| max_errors | How many targets may fail before the patch task stops sending the command to more, as a count ("1") or a percentage ("10%"). With "0" one unhealthy node stops patching for every node not yet started. | `string` | `"10%"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| maintenance_window_id | SSM Maintenance Window ID |
| patch_baseline_id | SSM Patch Baseline ID |
| patch_log_writer_policy_arn | IAM policy to attach to the instance profile role of every patched node, so SSM Agent can write patch output to the encrypted bucket |
| patch_logs_bucket_arn | S3 Bucket storing patch execution logs |
<!-- END_TF_DOCS -->
