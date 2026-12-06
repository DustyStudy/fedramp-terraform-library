# logging-monitoring

CloudWatch Logs metric filters and alarms for the 14 detections in the CIS
AWS Foundations Benchmark (mirrored as AWS Security Hub CSPM controls
CloudWatch.1 through CloudWatch.14). Those 14 filter patterns are copied
verbatim from AWS's Security Hub CSPM documentation — the corresponding
checks fail if the exact prescribed pattern isn't used, so none of these
are paraphrased. On top of the CIS 14 the module adds two MFA-change alarms
(IAM and IAM Identity Center) and an optional unexpected-secret-read alarm.

## Usage

```hcl
module "logging_monitoring" {
  source                    = "../../modules/logging-monitoring"
  cloudtrail_log_group_name = module.org_cloudtrail.log_group_name
}
```

**Where to deploy.** The metric filters attach to an existing CloudWatch
Logs group, and a filter only sees log groups in its own account and
region. Deploy this module in the account and region that hold the
trail's log group. For an organization trail that is the management
account, in the trail's home region. Before you deploy, the trail must
deliver to CloudWatch Logs: use `modules/org-cloudtrail` with
`enable_cloudwatch_logs = true` (the default), or turn on CloudWatch Logs
delivery on your existing trail. A plan does not check that the log group
exists; a missing group fails when the first metric filter is created.
Deployed in a member account, the module sees only that account's own
trail, if it has one.

## Control mapping

| Alarm | Rev5 Controls | 20x KSI |
|---|---|---|
| Root account usage | AC-6(5), AU-6 | KSI-IAM-SUS, KSI-MLA-RVL |
| Unauthorized API calls | AU-6, SI-4 | KSI-MLA-RVL |
| Console sign-in without MFA | IA-2(1), AU-6 | KSI-IAM-APM |
| IAM policy changes | AC-6, AU-6 | KSI-IAM-JIT |
| CloudTrail config changes | AU-12, AU-6 | KSI-MLA-LET |
| Console auth failures | AU-6, SI-4 | KSI-IAM-SUS |
| CMK disable/scheduled deletion | SC-12, SC-28 | KSI-SVC-ASM |
| S3 bucket policy changes | AC-3, AU-6 | KSI-SVC-ACM |
| Config configuration changes | CM-6, AU-6 | KSI-SVC-ACM |
| Security group changes | CM-6, SC-7 | KSI-CNA-ULN |
| NACL changes | CM-6, SC-7 | KSI-CNA-ULN |
| Network gateway changes | SC-7, AU-6 | KSI-CNA-RNT |
| Route table changes | SC-7, AU-6 | KSI-CNA-ULN |
| VPC changes | SC-7, CM-6 | KSI-CNA-RNT |
| MFA device changes (not CIS) | IA-2(1), IA-5, AU-6 | KSI-IAM-MFA |
| Identity Center MFA and passkey changes (not CIS) | IA-2(1), IA-5, AU-6 | KSI-IAM-MFA |
| Unexpected secret reads (not CIS; needs `expected_secret_readers`) | AC-6, AU-6, SI-4 | KSI-MLA-RVL |

The last three alarms go beyond the CIS 14. The secret-read alarm exists only
when `expected_secret_readers` is non-empty (alerting on every read is too
noisy); it covers Secrets Manager `GetSecretValue` and SSM `GetParameter`,
`GetParameters`, `GetParametersByPath` and `GetParameterHistory`. List roles
as `arn:<partition>:sts::<account>:assumed-role/<RoleName>/*` (IAM role ARNs
are rejected because they never match a session), and keep the list short:
the generated pattern must fit the 1024-character filter limit, checked at
plan. The Identity Center alarm matches any non-read event from the
`sso-directory` and `identitystore` sources whose name contains `Mfa` or
`WebAuthn`: AWS documents those sources for MFA device management but lists no
event names, so confirm the match against your own CloudTrail the first time a
user registers a device.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06: 37 resources (17 filters with 17
  alarms, plus the KMS key, SNS topic and topic policy). Every ARN used
  `arn:aws-us-gov:`.
- No input changes are needed. ARNs come from `data.aws_partition`, and
  `cloudwatch.amazonaws.com` is the same service principal in GovCloud.
- The plan calls only STS, so it does not prove the Logs, CloudWatch, SNS
  or KMS endpoints. Alarm delivery in GovCloud is not yet proven.
- The same placement rule applies: deploy in the management account in
  the trail's home region, after the org trail delivers to CloudWatch
  Logs there.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| cloudtrail_log_group_name | Name of the CloudWatch Logs log group receiving CloudTrail management events (the log_group_name output of modules/org-cloudtrail). | `string` | n/a | yes |
| expected_secret_readers | CloudTrail principal ARNs (userIdentity.arn) that normally read secrets and parameters, e.g. "arn:<partition>:sts::<account>:assumed-role/app-role/*". Each entry may contain one "*" wildcard. For a role, use that assumed-role session form, not the IAM role ARN, which never appears in userIdentity.arn. When non-empty, the module alarms on secretsmanager GetSecretValue and ssm GetParameter, GetParameters, GetParametersByPath and GetParameterHistory by any other principal. The generated filter pattern must fit CloudWatch Logs' 1024-character limit, so prefer wildcards over long lists. Default empty creates no secret-read filter or alarm, because alerting on every read is too noisy. | `list(string)` | `[]` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| cis_alarms_topic_arn | SNS topic receiving all CIS/Security Hub CloudWatch alarms plus the MFA and secret-read alarms — subscribe your on-call, ticketing, or SOAR integration here. |
<!-- END_TF_DOCS -->
