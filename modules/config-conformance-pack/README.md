# config-conformance-pack

Enables AWS Config with a continuous recorder and a KMS-encrypted delivery
channel, and optionally deploys a conformance pack such as AWS's
Operational Best Practices for FedRAMP Moderate sample.

## Usage

```hcl
module "config_conformance_pack" {
  source = "../../modules/config-conformance-pack"

  # Optional: a reviewed copy of the AWS sample pack, uploaded to your own bucket.
  # https://github.com/awslabs/aws-config-rules/tree/master/aws-config-conformance-packs
  conformance_pack_template_s3_uri = "s3://my-templates/Operational-Best-Practices-for-FedRAMP-Moderate.yaml"
}
```

Inline templates (`conformance_pack_template_body`) are limited to 51,200
bytes. The FedRAMP Moderate sample was 50,642 bytes in September 2026, so
`file(...)` works today with little headroom; S3 avoids the limit. AWS
does not host the samples in a public S3 bucket, so upload your own copy. With neither variable set, the module
enables Config recording without a conformance pack.

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| CM-2, CM-6, CM-8, CA-7, RA-5 | KSI-SVC-ACM, KSI-MLA-EVC |

## Notes

- `aws_config_configuration_recorder` only creates the recorder. It has to
  be switched on with `aws_config_configuration_recorder_status`, which
  this module includes. Forgetting that step is a common cause of "Config
  shows configured but isn't recording anything."
- AWS allows one recorder per account and region. Don't deploy this module
  where Control Tower or another tool already manages the recorder.
- When deploying to several regions, set `include_global_resource_types =
  true` in one region only, or IAM resources get recorded in each.
- AWS updates the sample conformance packs independently of this repo. Pin
  the copy you reviewed rather than pulling the latest at apply time.
- **Bring your own bucket and key.** `existing_bucket_name`,
  `s3_key_prefix` and `existing_kms_key_arn` deliver to a central
  log-archive bucket. The module then creates no bucket, bucket policy or
  key, so that bucket's policy and key's policy must allow this account's
  Config delivery.
- `recording_frequency = "DAILY"` and `excluded_resource_types` (for
  example `AWS::Config::ResourceCompliance`, `AWS::EC2::NetworkInterface`)
  cut configuration item charges. With exclusions the recorder uses the
  exclusion strategy, which records global IAM types in every region:
  exclude them in all but one region.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06 (hashicorp/aws 6.75.0): 20 to add.
  Every ARN was in the `aws-us-gov` partition, and the default bucket was
  `aws-config-<account>-us-gov-west-1`.
- No input changes are needed. ARNs come from `data.aws_partition`.
  `AWS_ConfigRole` exists under `arn:aws-us-gov:iam::aws:policy/service-role/`.
- The conformance pack is a custom pack: AWS deploys the template exactly
  as written. Only managed packs drop rules a region does not support. If
  you start from the commercial FedRAMP Moderate sample, check each rule's
  `SourceIdentifier` against AWS Config rule availability in your GovCloud
  region and remove the missing ones first. This list was not checked
  here. Put `template_s3_uri` in a bucket in the same GovCloud partition.
- Not GovCloud-specific: if an SCP such as the aws-org-guardrails
  scp-baseline `ProtectAuditLogging` statement denies
  `config:PutConfigurationRecorder`, `PutDeliveryChannel` and the matching
  deletes, create and delete this module's recorder and delivery channel
  as a principal that SCP exempts.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| config_bucket_name | Name for the S3 bucket storing AWS Config snapshots and history. Leave blank to use aws-config-<account>-<region>. | `string` | `""` | no |
| conformance_pack_name | Name of the conformance pack, when one is deployed. | `string` | `"fedramp-moderate-pack"` | no |
| conformance_pack_template_body | YAML body of the conformance pack to deploy (at most 51,200 bytes). For larger templates use conformance_pack_template_s3_uri. Leave both null to enable Config without a conformance pack. | `string` | `null` | no |
| conformance_pack_template_s3_uri | S3 URI (s3://bucket/key) of the conformance pack template, for example a reviewed copy of Operational-Best-Practices-for-FedRAMP-Moderate.yaml from https://github.com/awslabs/aws-config-rules/tree/master/aws-config-conformance-packs. | `string` | `null` | no |
| excluded_resource_types | Resource types the recorder skips, for example high-churn types such as AWS::Config::ResourceCompliance and AWS::EC2::NetworkInterface. Empty (the default) records every supported type. With exclusions, include_global_resource_types is ignored and global types (IAM) are recorded in every region unless excluded too: list them in all but one region. | `list(string)` | `[]` | no |
| existing_bucket_name | Name of an existing S3 bucket (for example a central log-archive bucket in another account) for Config delivery. The module then creates no Config bucket and no access log bucket. That bucket's policy must let config.amazonaws.com (or this account's recorder role) run s3:GetBucketAcl, s3:ListBucket and s3:PutObject under [s3_key_prefix/]AWSLogs/<account>/Config/ and deny non-TLS requests. null (the default) creates the buckets. Don't set config_bucket_name with it. Set it on a new deployment. On an existing one, switching makes Terraform delete what the module created before, and a KMS key pending deletion can no longer decrypt the logs it protected: first take the old resources out of this module's state (a removed block with destroy = false) and manage or migrate them elsewhere. | `string` | `null` | no |
| existing_kms_key_arn | ARN of an existing customer-managed KMS key (key/..., not an alias) for Config delivery. The module then creates no key. Its key policy must let config.amazonaws.com (or this account's recorder role) use it for kms:GenerateDataKey and kms:Decrypt. null (the default) creates a rotating CMK. Set it on a new deployment. On an existing one, switching makes Terraform delete what the module created before, and a KMS key pending deletion can no longer decrypt the logs it protected: first take the old resources out of this module's state (a removed block with destroy = false) and manage or migrate them elsewhere. | `string` | `null` | no |
| include_global_resource_types | Record global resources such as IAM users and roles. When deploying to several regions, set true in one region only, or each region records duplicates. | `bool` | `true` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| recording_frequency | How often the recorder records changes: CONTINUOUS (every change) or DAILY (one configuration item per changed resource per day; cheaper for low-change accounts). null (the default) leaves the recording mode as it is, which is CONTINUOUS for a new recorder. | `string` | `null` | no |
| retention_days | Days to keep Config history and snapshots in S3 (and the bucket's access logs) before they expire. High baseline commonly expects 3+ years: confirm against your SSP. Must be more than 90, when objects move to Standard-IA. | `number` | `365` | no |
| s3_key_prefix | Prefix Config writes under in the bucket, for example "config" in a shared log-archive bucket. null (the default) writes at the bucket root. | `string` | `null` | no |
| snapshot_delivery_frequency | How often Config delivers configuration snapshots to S3. | `string` | `"TwentyFour_Hours"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| config_bucket_name | S3 bucket storing AWS Config history and snapshots (existing_bucket_name when set) |
| config_recorder_name | Name of the AWS Config configuration recorder |
| config_recorder_role_arn | IAM role the Config recorder uses |
| conformance_pack_name | Name of the deployed conformance pack, or null when none is deployed |
| kms_key_arn | KMS key encrypting Config delivery (existing_kms_key_arn when set) |
<!-- END_TF_DOCS -->
