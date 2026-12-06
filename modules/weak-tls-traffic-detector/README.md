# weak-tls-traffic-detector

Grades the TLS that clients actually negotiated, using CloudTrail and
load balancer logs, and imports weak or legacy connections into Security
Hub as findings. **Detective only**: it never changes a listener, a
security policy or a client. **Off by default**: see
[Turning it on](#turning-it-on).

## The risk this targets

NSA Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward
Post-Quantum* (December 2026), action 6: for systems that cannot be
upgraded yet, isolate them and deploy live traffic detection tuned to
identify weak, legacy cryptography still in use, then use the results
to drive and verify remediation.

A listener's security policy says what a client *may* negotiate. Only
the logs say what it *did*. A post-quantum policy still accepts classical
clients, so a load balancer can pass every static check while most of
its traffic uses X25519 or P-256 key exchange.

## What the logs can see

Post-quantum and classical TLS differ in the key exchange group, so only
logs that record the group can confirm post-quantum use. From the AWS
documentation as of 2026-12-05:

| Source | TLS version | Cipher | Key exchange group | Read by this module |
|---|---|---|---|---|
| CloudTrail `tlsDetails` | `tlsVersion` | `cipherSuite` | `keyExchange` | Yes, always |
| ALB connection logs | `tls_protocol` | `tls_cipher` | `tls_keyexchange` (field 13) | Yes, with `elb_log_bucket` |
| NLB access logs (TLS listeners) | `tls_protocol_version` | `tls_cipher` | `tls_keyexchange` | Yes, with `elb_log_bucket` |
| ALB access logs | `ssl_protocol` | `ssl_cipher` | No | No: enable connection logs instead |
| CloudFront standard and connection logs | `ssl-protocol` / `tlsProtocol` | `ssl-cipher` / `tlsCipher` | No | No (CloudFront is not in GovCloud) |
| API Gateway access logs | `$context.tlsVersion` | `$context.cipherSuite` | No | No |
| S3 server access logs | Yes | Yes | No (CloudTrail has it for S3) | No |
| VPC flow logs | No | No | No | No: they cannot see TLS |

CloudTrail fills in `tlsDetails` only for calls made to AWS APIs by a
client. It is absent when an AWS service calls on your behalf.
`keyExchange` is documented for S3 and KMS. For other services, records
without it are graded as "not recorded" (below).

## Grades

When a log records the key exchange group, the group decides:

| Grade | Meaning | Imported as |
|---|---|---|
| PASS | ML-KEM key exchange (hybrid `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, or pure ML-KEM-1024) | Not imported |
| WARN | CNSA 1.0 classical: `secp384r1`/`secp521r1` with an AEAD suite, or TLS 1.3/1.2 where the log did not record the group | Severity LOW, compliance WARNING |
| FAIL | TLS below 1.2; `x25519`, `secp256r1` or weaker groups (even on TLS 1.3); finite-field DHE; RSA key exchange; CBC or SHA-1 suites | Severity HIGH, compliance FAILED |

A PASS with a hybrid group, or with ML-KEM-768, is commercial
post-quantum, not CNSA 2.0, which needs pure ML-KEM-1024 (the ALB CNSA2
interop policies). A WARN also notes a suite that is not AES-256 with
SHA-384. The same group names are in the shared PQC allow list used by
the Prowler and Wiz static checks.

## How it works

An EventBridge rule (default: daily) invokes the Lambda, which looks back
`query_window_hours` (default 25, so daily windows overlap by an hour):

1. **CloudTrail.** One Logs Insights query over the CloudTrail log group
   groups records with `tlsDetails` by principal (the role for assumed-role
   sessions), TLS version, cipher and key exchange, with the last session,
   user agent and service. Rows with an
   ML-KEM group are left out of the query to keep it small.
2. **ELB logs**, only with `elb_log_bucket`: the Lambda lists
   `<prefix>/AWSLogs/<account>/elasticloadbalancing/<region>/yyyy/mm/dd/`
   for the days in the window, reads ALB connection logs (`conn_log_*`)
   and NLB access logs (`*_net.*`) delivered in the window, and groups
   connections by load balancer, version, cipher and group, keeping up
   to five sample client IPs.

Each group is graded. Every WARN and FAIL becomes one ASFF finding in the
account's default Security Hub product. The finding ID is a hash of the
source, the principal or load balancer, version, cipher and group, so the
next run updates the same finding rather than adding another. Remediation
shows up as findings that stop being updated (see [Notes](#notes)).

A run fails, and the failure alarms notify the SNS topic, when a query
does not complete, the CloudTrail query returns the Logs Insights maximum
of 10,000 rows, the window holds more than `max_elb_log_objects` log
objects, or Security Hub rejects a finding. A detective control that
swallows the error reports a false "nothing found".

## Using Terraform

```hcl
module "weak_tls_traffic_detector" {
  source = "../../modules/weak-tls-traffic-detector"

  cloudtrail_log_group_name = module.org_cloudtrail.log_group_name
  elb_log_bucket            = "org-elb-logs" # optional
  elb_log_prefixes          = ["alb-conn", "nlb"]
  notification_email        = "you@example.com"

  enabled = false # the default; see "Turning it on"
}
```

Deploy it in each account and region whose load balancers you want to
read, or once next to the CloudTrail log group for CloudTrail only.

The CloudTrail source needs a trail that delivers to CloudWatch Logs, in
the same account and region as the module. With
[`org-cloudtrail`](../org-cloudtrail/) set `enable_cloudwatch_logs = true`
(CloudWatch Logs ingestion costs extra). An organization trail's log group
exists only in the account that owns the trail, so deploy there for
org-wide CloudTrail coverage. A member-account deploy sees CloudTrail only
if that account has its own trail with a log group. Without a log group
the query fails on every run and the error alarms fire; only the ELB
source can work.

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1` with
`use_fips_endpoint = true` on 2026-12-06: 14 resources, every ARN in the
`arn:aws-us-gov:` partition. No inputs differ. CloudFront is not in
GovCloud, so only the CloudTrail and ELB sources apply. In the test org the
organization trail has no CloudWatch Logs delivery and the dev account has
no log groups (checked read-only), so the CloudTrail source would fail
there until `enable_cloudwatch_logs = true`.
The module has not been deployed in GovCloud.

Live results: see docs/LIVE-PROOF.md.

## Turning it on

With `enabled = false` everything is created but the EventBridge rule is
`DISABLED`: nothing is read and nothing is imported.

1. **Enable Security Hub** in the account and region
   ([`security-hub-org`](../security-hub-org/)). Without it every import
   fails.
2. **Turn on the logs that record the group.** ALB: set the
   `connection_logs.s3.enabled` attribute (access logs are not enough).
   NLB: enable access logs on TLS listeners. ALB logs need an SSE-S3
   bucket. If NLB logs use a KMS key, the Lambda role also needs
   `kms:Decrypt` on it, which this module does not grant.
3. **Confirm the fields.** Run one Logs Insights query over the
   CloudTrail log group for `ispresent(tlsDetails.keyExchange)`, and open
   one ALB connection log. The exact spelling of group names in ELB logs
   is not documented: the module compares names lower-case and treats
   any name containing `mlkem` as post-quantum. An unknown name is
   reported as WARN "not recognized", not dropped. The run result shows
   `elb_objects_read` (0 means a wrong prefix or logging is off) and
   `elb_lines_unparsed`.
4. **Invoke it by hand** once and read the findings in Security Hub.
5. Set `enabled = true` and apply.

## Cost

- Logs Insights charges per GB of log data scanned: one query a day over
  a 25-hour window of the CloudTrail log group.
- S3 GET and LIST requests for the ELB log objects in the window, and
  Lambda run time to decompress them.
- Security Hub charges per finding ingested. Findings are grouped, so
  their number follows the distinct weak clients, not the connections.
- One KMS key while the module exists, on or off.

## Deployment and rollback

- **Breaking-change risk: none for existing workloads.** The module only
  reads logs and imports findings. It changes no existing resource and
  blocks nothing.
- **Rollback:** set `enabled = false`, or remove the module block and
  apply. The KMS key is then scheduled for deletion after 30 days. Its
  findings stay in Security Hub until they age out.

## Lambda permissions

| Action | Resource | Why |
|---|---|---|
| `logs:StartQuery`, `logs:GetQueryResults` | The CloudTrail log group only | Both ARN forms, with and without the trailing `:*` |
| `logs:StopQuery` | `*` | Stops its own query when the run nears its timeout; StopQuery has no resource to scope to |
| `securityhub:BatchImportFindings` | This account's `product/<account>/default` | Findings |
| `s3:ListBucket` | `elb_log_bucket`, with an `s3:prefix` condition on this account's and region's ELB folders | Only with `elb_log_bucket` |
| `s3:GetObject` | The same folders | Only with `elb_log_bucket` |
| `logs:CreateLogStream`, `logs:PutLogEvents` | Its own log group | Terraform creates the group |
| `sqs:SendMessage` | The module's dead-letter queue | Failed runs |
| `kms:Decrypt`, `kms:GenerateDataKey*` | The module's CMK | Encrypted queue and environment variables |
| `xray:PutTraceSegments`, `xray:PutTelemetryRecords` | `*` | Active tracing; X-Ray has no resource to scope to |

The alarm topic, the dead-letter queue, the Lambda's log group and its
environment variables are encrypted with the module's own
customer-managed key (rotation on, 30-day deletion window). The module
creates no S3 bucket.

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| SC-8, SC-13, SI-4, CA-7 (relies on AU-2, AU-12) | KSI-SVC-SIN, KSI-MLA-RVL |

Monitors the cryptography protecting data in transit (SC-8, SC-13) as
part of continuous monitoring (SI-4, CA-7). It relies on the trail and
load balancer logs being generated rather than providing them.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| cloudtrail_log_group_name | Name of the CloudWatch Logs log group receiving CloudTrail management events (the log_group_name output of modules/org-cloudtrail). It must be in the account and region this module is deployed in. | `string` | n/a | yes |
| code_signing_config_arn | Optional ARN of an existing aws_lambda_code_signing_config to enforce on this function. Leave null to skip. | `string` | `null` | no |
| elb_log_bucket | Optional S3 bucket receiving ALB connection logs and/or NLB access logs for load balancers in this account and region. Leave empty to read CloudTrail only. ALB access logs are not read: they do not record the key exchange group. The Lambda gets read-only access to the AWSLogs/<account>/elasticloadbalancing/<region>/ folders under each elb_log_prefixes entry, nothing else in the bucket. | `string` | `""` | no |
| elb_log_prefixes | Prefixes set on the load balancers' connection_logs / access_logs attributes, in front of AWSLogs/. [""] means the logs are at the bucket root. List every prefix in use when ALB connection logs and NLB access logs go to different prefixes. | `list(string)` | ```[ "" ]``` | no |
| enabled | Run the detector on its schedule. Default false: everything is created but the EventBridge rule is DISABLED, so nothing is queried and nothing is imported. Security Hub must be enabled in the account and region before turning it on, or every run fails. | `bool` | `false` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| max_elb_log_objects | Fail the run rather than read more ELB log objects than this in one window (each load balancer node writes one every 5 minutes). Past a few thousand objects a day, query the logs with Athena instead. | `number` | `5000` | no |
| name_prefix | Prefix used for naming all resources created by this module. | `string` | `"weak-tls-traffic-detector"` | no |
| notification_email | Optional email address to subscribe to the failure-alarm SNS topic. Findings go to Security Hub, not email. Leave empty to skip. | `string` | `""` | no |
| query_window_hours | How far back each run looks. The default 25 hours overlaps a daily schedule by an hour, covering CloudTrail and ELB delivery delays. Findings have stable IDs, so the overlap updates findings instead of duplicating them. A longer window scans more log data per run. | `number` | `25` | no |
| reserved_concurrent_executions | Concurrency reserved for the Lambda. Set -1 to reserve none: accounts at the 10-execution quota floor (new and sandbox accounts) reject any reservation. 0 is rejected because it throttles every run. | `number` | `2` | no |
| schedule_expression | EventBridge schedule expression controlling how often the detector runs. Keep the interval shorter than query_window_hours so consecutive windows overlap. | `string` | `"rate(1 day)"` | no |
| use_fips_endpoint | Make the Lambda's AWS SDK calls through FIPS 140 validated endpoints (sets AWS_USE_FIPS_ENDPOINT). Default true, matching the provider setting in this library's root configurations. FIPS endpoints for CloudWatch Logs and Security Hub exist only in US commercial regions and GovCloud, so set it false elsewhere. | `bool` | `true` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| lambda_function_arn | ARN of the detector Lambda function. |
| sns_topic_arn | ARN of the SNS topic the failure alarms notify. Findings go to Security Hub. |
<!-- END_TF_DOCS -->

## Notes

- Tested with plan-only `terraform test` runs and with unit tests that
  grade fixture log lines for each grade. The Logs Insights query and the
  ELB parsing have not been run against live logs from this repository;
  step 3 above is where you confirm them.
- Findings for traffic that stops are not resolved by the module, and
  each run re-imports `CreatedAt` as the run time. They stop being updated (`UpdatedAt`, `LastObservedAt`), and Security Hub
  deletes findings not updated for 90 days. Filter on `UpdatedAt` to see
  current traffic.
- ELB logs are read in the Lambda, one object at a time. Load balancers
  that log several thousand objects a day need an Athena query over the
  same folders instead; `max_elb_log_objects` stops a run before it
  reads only part of a window.
- Only load balancers in the module's own account and region are read,
  matching the `AWSLogs/<account>/elasticloadbalancing/<region>/` folder.
