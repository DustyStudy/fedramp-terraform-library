# Live proof

Sixteen of the library's 24 modules at the time (25 now) have been deployed to a real AWS
Organization and checked with real API calls: thirteen on 2026-10-04 and
2026-10-05, two more on
[2026-10-10](#later-run-patching-flow-logs-and-access-control), and
`eks-hardened` on [2026-11-10](#later-run-eks-and-config). A
[later run](#later-run-data-plane) used four of them: it pushed an image,
sent requests through the web ACL and connected to the database. On
[2026-12-06](#later-run-aws-govcloud) all 25 modules were deployed to a
test AWS GovCloud (US) organization, and on
[2026-12-24](#later-run-aws-govcloud-gaps-closed) again, with all 145 checks
passing. This page records the
setup, the results, what the run changed in the library, and what it did
not cover. Account IDs are replaced with `111122223333`.

For the plan-time checks that run on every pull request, see
[PROOF.md](PROOF.md).

## Setup

- **Organization:** four active accounts with service control policies
  attached at the root (region restriction, no IAM users, protected
  security services, IMDSv2 required), from
  [aws-org-guardrails](https://github.com/DustyStudy/aws-org-guardrails).
- **Member stack:** [`proof/member`](../proof/member/main.tf), applied to a
  sandbox member account in `us-east-1` as its Identity Center
  administrator, with the provider's `use_fips_endpoint = true`. It calls
  eleven modules with their defaults, sized down only where a default costs
  real money (`db.t3.micro`, 20 GB).
- **Management stack:** [`proof/management`](../proof/management/main.tf),
  applied to the management account in the Identity Center home region. It
  calls the two auditors that need organization-level access.
- **Fixtures:** a role that trusts an OIDC provider with no audience or
  subject condition, a role that trusts another account with no
  `sts:ExternalId`, and a private PostgreSQL instance with a static master
  password, no IAM authentication and TLS optional. None of them grants
  access to anything.
- **Probe:** [`proof/member/probe.py`](../proof/member/probe.py). It reads
  each resource back from AWS, then writes one synthetic CloudTrail event,
  imports one synthetic Security Hub finding, invokes both auditor Lambdas
  and waits for each module's SNS topic to deliver to a capture queue. Its
  raw output is in [`proof/member-run.json`](proof/member-run.json).
- **Versions:** Terraform 1.16.4, AWS provider 6.65.0.

## Results

Terraform created 120 of the 121 planned resources in the member account.
The probe passed 16 of 17 checks.

| Module | Check | Result |
|---|---|---|
| `account-baseline` | Password policy follows NIST SP 800-63B-4 (15 characters, 24 remembered, no expiry) | pass |
| `account-baseline` | EBS encryption is on by default | pass |
| `account-baseline` | S3 account-level public access block is fully on | **not applied** (see below) |
| `account-baseline`, `network-perimeter-vpc` | Default security groups have no rules | pass |
| `account-baseline` | Backup vault uses a rotating customer managed key | pass |
| `network-perimeter-vpc` | Flow log is active, captures all traffic, delivers successfully, and its log group is KMS-encrypted | pass |
| `fips-vpc-endpoints` | All interface endpoints are available, including `kms-fips`, `ec2-fips` and `sts-fips` | pass |
| `ecr-hardened` | Repository is immutable, scans on push and uses a rotating customer managed key | pass |
| `ecs-fargate-hardened` | Cluster logs ECS Exec sessions with KMS and has Container Insights on | pass |
| `waf-hardened` | Web ACL has its four rules and logs with the `authorization` header redacted | pass |
| `rds-postgres-hardened` | Instance is encrypted with a rotating customer managed key, Multi-AZ, private, `rds.force_ssl = 1`, IAM-authenticated, delete-protected, 35-day backups, RDS-managed master secret | pass |
| `logging-monitoring` | A root-usage event in the log group raises `cis-root-account-usage`, and the KMS-encrypted topic delivers the alarm | pass |
| `incident-notifications` | A HIGH Security Hub finding is routed to the KMS-encrypted incident topic | pass |
| `trust-policy-auditor` | The deployed Lambda reports two HIGH findings on the OIDC fixture role | pass |
| `trust-policy-auditor` | Findings are published to the auditor's KMS-encrypted topic | pass |
| `rds-access-auditor` | The deployed Lambda reports `master-credentials`, `transport` and `iam-auth` on the weak fixture, and nothing on the `rds-postgres-hardened` instance | pass |
| `rds-access-auditor` | Findings are published to the auditor's KMS-encrypted topic | pass |

In the management account:

| Module | Check | Result |
|---|---|---|
| `identity-center-access-auditor` | The deployed Lambda audited the organization's real Identity Center instance in 1.7 s and returned one over-privileged permission set and three direct user assignments | pass |
| `stale-account-detector` 2.0 | Deployed on 2026-10-05 with a one-day window. In 3.2 s it read IAM in 2 accounts, listed the 2 accounts that had no member role as errors, and ran both Identity Center checks against real event history. It reported 1 unused console password and 3 unused roles, each of which matched the account's real state, and no unused Identity Center access: all 3 assignments had been used that day. [Result](proof/stale-access-run.json) | pass |

### FIPS endpoints

The member stack's provider ran with `use_fips_endpoint = true`, and all
120 resources were created through it, across EC2, IAM, KMS, Backup,
CloudWatch, CloudWatch Logs, EventBridge, SNS, SQS, Lambda, ECR, ECS,
WAFv2, RDS and Secrets Manager. Both auditor Lambdas ran with
`AWS_USE_FIPS_ENDPOINT=true`.

### Independent scan

[Prowler](https://github.com/prowler-cloud/prowler) 5.43.0 scanned the
sandbox account while the stack was up. On the stack's named resources it
returned 160 results: 134 passed and 26 failed. Nine of the failures are on
the weak fixtures, which exist to fail. The others are listed under
[Follow-ups](#follow-ups).

## What the run changed

Each of these came from the live run and is fixed in the same change that
adds this page.

| Found | Change |
|---|---|
| The management account's Lambda quota in that region is 10 concurrent executions, the floor for new accounts, and AWS rejects any reserved concurrency at the floor | The four auditor modules take `reserved_concurrent_executions`. Defaults are unchanged; `-1` reserves none. |
| The Identity Center FIPS hostnames the SDK builds in the commercial partition, `sso-fips.<region>.amazonaws.com` and `identitystore-fips.<region>.amazonaws.com`, do not resolve ([details](USING-THE-LIBRARY.md#fips-endpoints)) | The Identity Center auditor's `sso-admin` and `identitystore` clients stopped following `AWS_USE_FIPS_ENDPOINT`. Its other clients still did. After v5.1.0 they follow it again, through AWS's `.api.aws` FIPS hostnames. |
| PostgreSQL 15 and later already default `rds.force_ssl` to 1, so RDS reports the parameter as `pending-reboot` and every later plan showed the parameter group as changed | `rds-postgres-hardened` sets `apply_method = "pending-reboot"` on that parameter. The next plan was empty. |

## Later run: service-role trust conditions

On 2026-10-06 the service-role trust policies gained `aws:SourceAccount`
and `aws:SourceArn` conditions. Three modules from the member stack were
applied again to the same sandbox account, with `-target`, to check that
each service can still assume its role. Terraform created all 30 planned
resources.

| Role | Condition read back from IAM | Check | Result |
|---|---|---|---|
| `trust-policy-auditor` Lambda execution role | `aws:SourceAccount` | Invoked the function | Status 200, one account scanned, no errors |
| `network-perimeter-vpc` flow logs role | `aws:SourceAccount`, `aws:SourceArn` like `vpc-flow-log/*` | Flow log status, then log streams | `ACTIVE`, delivery `SUCCESS`, streams written for two network interfaces |
| `rds-postgres-hardened` Enhanced Monitoring role | `aws:SourceAccount`, `aws:SourceArn` of the DB instance | Monitoring stream in `RDSOSMetrics` | Streams for the primary and the standby, both receiving events |

The other three auditor modules use the same Lambda trust statement and
were not deployed in this run. `rds-access-auditor` was invoked under it
in the [data-plane run](#later-run-data-plane).

## Later run: data plane

On 2026-10-07 the member stack was applied again with two additions, so
that the modules could be used and not only read back: a REST API with a
mock method attached to the web ACL, and a function inside the VPC that
connects to the hardened database
([`proof/member/dataplane.tf`](../proof/member/dataplane.tf)).
[`dataplane_probe.py`](../proof/member/dataplane_probe.py) ran 13 checks
and all 13 passed. Its raw output is in
[`proof/dataplane-run.json`](proof/dataplane-run.json).

| Module | Check | Result |
|---|---|---|
| `ecr-hardened` | An image was pushed under the tag `v1` | pass |
| `ecr-hardened` | A second, different image under `v1` was rejected with `ImageTagAlreadyExistsException` | pass |
| `ecr-hardened` | The push started a scan | pass (see below) |
| `waf-hardened` | A plain request through the web ACL returned 200 | pass |
| `waf-hardened` | A cross-site scripting query string returned 403 (common rule set) | pass |
| `waf-hardened` | A Log4j lookup in a header returned 403 (known bad inputs) | pass |
| `waf-hardened` | The log recorded allowed and blocked requests, with the `authorization` value written as `REDACTED` and the bearer value sent absent from the log | pass |
| `rds-postgres-hardened` | A connection without TLS was refused: `no pg_hba.conf entry ... no encryption` | pass |
| `rds-postgres-hardened` | A TLS connection verified against the RDS certificate bundle was accepted, on TLS 1.3 with `TLS_AES_256_GCM_SHA384` | pass |
| `rds-postgres-hardened` | A database user in `rds_iam` signed in with an IAM token | pass |
| `rds-postgres-hardened` | The same user was refused with a password | pass |
| `rds-postgres-hardened` | The same token was refused without TLS | pass |
| `rds-access-auditor` | All five queries of `audit_postgres_roles.sql` ran on RDS PostgreSQL 16.3, which until now had run only against a PostgreSQL container in CI | pass |

The image was built and pushed with the ECR API, without Docker, and holds
one text file. The scan that the push started therefore ended as `FAILED`
with `UnsupportedImageError`: there is no operating system in it to scan.
That shows scan-on-push fires; it does not show findings on a real image.

The modules needed no changes. Two things about probing them are worth
knowing:

- A PostgreSQL driver may fall back to TLS on its own. `pg8000` treats
  `ssl_context=None` as "use TLS if the server offers it", so the first
  attempt at a connection without TLS succeeded, over TLS. The probe
  passes `False`, which sends no TLS request at all.
- `SHOW rds.force_ssl` is not available inside the engine. The setting is
  read from the parameter group, and its effect from the refused
  connection.

`probe.py` was run again on the same deployment: 16 of 17 checks passed,
the exception being the account-level S3 public access block described
under [What the run could not do](#what-the-run-could-not-do). That run
invoked the `rds-access-auditor` function under the `aws:SourceAccount`
trust condition added on 2026-10-06, with the same three findings on the
weak fixture and none on the hardened instance.

## Later run: patching, flow logs and access control

On 2026-10-10 three small stacks covered two modules that had not been
deployed, one Moderate stack, and one statement of `org-cloudtrail`:

- [`proof/patching`](../proof/patching/main.tf), in the sandbox member
  account: `ssm-patching-hardened` with one Amazon Linux 2023 instance in
  the patch group, in private subnets that reach AWS only through
  `fips-vpc-endpoints`, and `moderate/network-boundary/vpc-flow-logs` on
  the same VPC. The patch window was set to open every 15 minutes.
- [`proof/cloudtrail-key`](../proof/cloudtrail-key/main.tf), in the same
  account, applied with `-target`: the `org-cloudtrail` key and the trail's
  log group, without a trail.
- [`proof/access-control`](../proof/access-control/main.tf), in the
  management account: `iam-access-control`, and a role whose permissions
  boundary is the module's developer boundary. In the run its identity
  policy was `ReadOnlyAccess`; the stack now allows only the three calls
  the probe makes.

[`controls_probe.py`](../proof/controls_probe.py) ran 12 checks. On the
final run all 12 passed. Raw output:
[`patching-run-3.json`](proof/patching-run-3.json),
[`cloudtrail-key-run.json`](proof/cloudtrail-key-run.json) and
[`access-control-run.json`](proof/access-control-run.json).

| Module | Check | Result |
|---|---|---|
| `ssm-patching-hardened` | The instance registered as a managed node through the VPC endpoints | pass |
| `ssm-patching-hardened` | The `FedRAMPCompliance` patch group resolves to the module's baseline | pass |
| `ssm-patching-hardened` | `AWS-RunPatchBaseline` scanned the node under the module's baseline: 139 installed, 0 missing | pass |
| `ssm-patching-hardened` | Run Command output reached the bucket, encrypted with its customer managed key | pass |
| `ssm-patching-hardened` | The maintenance-window role trust carries `aws:SourceAccount` and `aws:SourceArn` | pass |
| `ssm-patching-hardened` | A window opened during the run and its patch task finished `SUCCESS` under that role | pass |
| `vpc-flow-logs` | The log-delivery grant on the key carries `aws:SourceAccount` and `aws:SourceArn` | pass |
| `vpc-flow-logs` | Flow log status `ACTIVE`, delivery `SUCCESS`, records in the bucket encrypted with its customer managed key | pass |
| `org-cloudtrail` | CloudWatch Logs created the trail log group under the trail key, and one event was written and read back | pass |
| `iam-access-control` | Both analyzers are `ACTIVE`: one `ACCOUNT`, one `ACCOUNT_UNUSED_ACCESS` | pass |
| `iam-access-control` | The role under the developer boundary read a bucket its account owns | pass |
| `iam-access-control` | The same role was refused `ec2:DescribeVpcs` and `iam:ListRoles`, which its identity policy allows | pass |

### What this run changed

Each of these came from the run and is fixed in the same change that adds
this section. The patching stack was probed three times:
[run 1](proof/patching-run-1.json) with no extra policy on the instance,
[run 2](proof/patching-run-2.json) with the new one, and run 3 after the
key policy was trimmed. The error texts quoted here come from the
Terraform apply output and from the maintenance-window task invocation's
status details; the probe output records only that the check failed.

| Found | Change |
|---|---|
| With a 17-character VPC ID, the flow-log access-log bucket name is 70 characters; S3 allows 63 | `vpc-flow-logs` uses a shorter name when the long one does not fit. Names that already fit are unchanged. |
| Run 1: the patch scan reported `Success`, but its output never reached the bucket. SSM Agent uploads output with the managed node's instance profile, which had no access to the bucket or its key | `ssm-patching-hardened` outputs `patch_log_writer_policy_arn`, a policy to attach to instance profile roles. The key policy no longer grants the maintenance-window role, which never writes there. |
| Run 1: the window opened and its task failed: "The provided role does not contain the iam:PassRole permission, which is required when providing a role as a task parameter." The window role was also passed as Run Command's notification role | The task no longer sets `service_role_arn` in `run_command_parameters`. No notification is configured, so nothing used it. |
| On a first apply, registering the task was refused with an `iam:PassRole` error two seconds after IAM created the role. The same apply succeeded minutes later | The task is ordered after the bucket's lifecycle configuration, which takes about a minute. |
| IAM rejected the developer boundary: "Resource vendor must be fully qualified and cannot contain regexes." Its allow statement used `arn:aws:*:*:<account>:*` | The boundary lists one ARN per service. |

The source conditions added in this change held up: Systems Manager
assumed the maintenance-window role and ran the task, and log delivery
used the flow-log key.

### What this run did not cover

- **The CloudTrail role for CloudWatch Logs.** Its trust has no source
  condition, and testing one needs an organization trail. Only the key
  and the log group were created.
- **Installing a patch.** The node had nothing missing, so the window's
  `Install` task succeeded without installing anything.
- **Patch output over 5 MiB.** S3 uploads it in parts, which also needs
  `kms:Decrypt`. The writer policy grants it; the run's output was small.
- **Actions with no resource to name.** `s3:ListAllMyBuckets` and similar
  list calls were not tried under the developer boundary.
- **`iam-access-control` in a member account.** The organization's SCP
  denies `access-analyzer:DeleteAnalyzer` there, so the stack ran in the
  management account, where it could be destroyed.

## Later run: EKS and Config

On 2026-11-10, [`proof/eks-config`](../proof/eks-config/main.tf) was
applied to the sandbox member account in `us-east-1` with the provider's
`use_fips_endpoint = true`, as its Identity Center administrator. It calls
`network-perimeter-vpc`, `eks-hardened` with its defaults (no node group)
and `config-conformance-pack` with a one-rule pack. The plan was 39 to add.

| Module | Check | Result |
|---|---|---|
| `eks-hardened` | Cluster is `ACTIVE` on Kubernetes 1.35, the module default; EKS lists 1.35 in standard support until 2027-03-26 | pass |
| `eks-hardened` | API endpoint is private only: public access off, no public CIDRs, and the endpoint name resolves to a VPC address (`10.100.20.21`) that does not answer from the internet | pass |
| `eks-hardened` | All five control-plane log types are on, and the log group has a stream for each component, so the control plane is writing | pass |
| `eks-hardened` | Secrets are envelope-encrypted with the module CMK, which has rotation on | pass |
| `eks-hardened` | The control-plane log group keeps logs 365 days and is encrypted with the same CMK | pass |
| `config-conformance-pack` | Recorder created | **blocked**: the organization's SCP denies `config:PutConfigurationRecorder` to the deploying role |

The cluster creation took 13 minutes. The stack was destroyed the same
day: 35 resources, with the three CMKs left in their 30-day deletion
window.

### What this run did not cover

- **`config-conformance-pack` is still not deployed.** Its buckets, key and
  role were created, then the recorder was denied by the
  [aws-org-guardrails](https://github.com/DustyStudy/aws-org-guardrails)
  SCP that protects audit logging. Deploying it needs a principal on that
  SCP's exempt list.
- **No workloads ran on the cluster.** It has no nodes, and its
  authentication mode is the provider default, `CONFIG_MAP`.

## Later run: v4.1.0 detectors and backup immutability

On 2026-11-24, after v4.1.0 was released,
[`proof/release-4.1.0`](../proof/release-4.1.0/README.md) was applied to the
sandbox member account in `us-east-1`. It checks three behaviours of 4.1.0
code that plan-time tests cannot reach.

| Check | Result |
|---|---|
| `secret-access-burst-detector` runs against a real CloudTrail log group with `logs:GetQueryResults` scoped to that log group, not `*` | PASS: invocations return status 200 with no `FunctionError` |
| The denied-call query, including `filter denied >= N` after `stats`, is accepted by Logs Insights | PASS |
| A role with 8 denied calls (`AccessDenied`, `AccessDeniedException`, `UnauthorizedOperation`) and one `GetSecretValue` is reported | PASS: the finding named `assumed-role/ftl410-burst-actor/ftl410-probe` with 8 denied calls and the read; both the scheduled run and a manual run found it |
| The `account-baseline` vault deny policy refuses a non-exempt role that IAM allows | PASS: `DeleteRecoveryPoint`, `UpdateRecoveryPointLifecycle` and `DeleteBackupVault` each failed with "explicit deny in a resource-based policy" |
| AWS Backup still expires a recovery point under the deny policy and governance-mode Vault Lock | PASS: the recovery point from 2026-11-24 21:43 UTC (1-day lifecycle) was deleted by AWS Backup itself. CloudTrail has a `BackupDeleted` service event at 2026-11-25 21:57:44 UTC invoked by `backup.amazonaws.com`. On 2026-11-29 12:30 UTC the vault held 0 recovery points, was still locked with a 1-day minimum, and still carried the deny policy |

Things the run showed about deploying, not about the modules:

- A trail misses events in its first minutes. The first burst ran about a
  minute after `StartLogging`, before the first delivery at 21:43:38 UTC,
  and was never in the log group. A rerun twenty minutes later was found.
- The Identity Center role's ARN includes its home region
  (`.../sso.amazonaws.com/us-east-2/AWSReservedSSO_...`). An exempt pattern
  written without that segment would not match it, and with
  `protect_backup_vault_recovery_points` that would leave nobody able to
  change the vault policy. The stack adds the caller's exact role ARN.
- An organization SCP that protects CloudTrail also blocks deleting a test
  trail, and a second SCP stops anyone in the account from granting an
  exempt role that permission. Put a test trail's teardown in the
  guardrails pipeline's hands before creating one, or reuse an existing
  trail's log group.
  This run removed it by exempting the one sandbox admin role in
  `ProtectAuditLogging` for 11 seconds and restoring the SCP
  byte for byte, with the owner's approval.
- On 2026-11-29 the teardown met the organization's own SCP, which denied
  `backup:DeleteBackupVaultLockConfiguration` to the sandbox admin. The vault
  policy exempts that admin but the SCP does not, so neither control's
  exemption is enough alone. The owner detached the SCP to finish the
  teardown. Agree who can remove a protected vault before creating one.
- With `use_fips_endpoint = true` the provider also sends the SSO credential
  request to `portal.sso-fips.<region>`, which does not exist, so these two
  stacks set it to `false`. The modules' own Lambdas still default to FIPS.

## Later run: AWS GovCloud

On 2026-12-06 all 25 modules were deployed to a test AWS GovCloud (US)
organization in `us-gov-west-1` (partition `aws-us-gov`): a management
account, a security account (the GuardDuty and Security Hub delegated
administrator) and a dev member account. Terraform 1.16.6, AWS provider
6.75.0, `use_fips_endpoint = true` on every provider. The stacks are in
[`proof/govcloud/`](../proof/govcloud/), one folder each with its own
probe and README.

Before the deploy, a `terraform plan` of every module and both `examples/`
roots in that organization found the GovCloud breakages listed under
"Fixed" in the [changelog](../CHANGELOG.md). The live run found three more,
each a change shown on every plan or an apply that failed:

- `org-cloudtrail` passed the SNS topic ARN in `sns_topic_name`; AWS
  stores the name, so every plan showed a change.
- `network-perimeter-vpc` DNS Firewall domains had no trailing dot; AWS
  adds one, so every plan showed a change.
- `guardduty-org`: designating the delegated administrator turns GuardDuty
  on in that account, so the module's own detector then failed to create.
  The new `delegated_admin_account_id` input orders it detector,
  designation, organization configuration. Codex found this in review; the
  run confirmed it by destroying GuardDuty and recreating it in one apply.

The run had two rounds. Round 1 applied the fixed modules. Round 2
applied the final branch over round 1's state, as an upgrade would: the
new KMS deletion-window input, the opt-out of the unused-access analyzer
(its `moved` block moved the analyzer, then removed it) and the two plan
fixes above. After round 2 a plan of every stack with
`-detailed-exitcode` returned 0 (no changes).

| Stack | Account | Modules | Round 2 result |
|---|---|---|---|
| [`member-baseline`](../proof/govcloud/member-baseline/README.md) | dev | `account-baseline`, `iam-access-control`, `incident-notifications`, `ecr-hardened`, `ecs-fargate-hardened`, `waf-hardened`, `ssm-patching-hardened`, `config-conformance-pack` | 40/40 |
| [`member-network`](../proof/govcloud/member-network/README.md) | dev | `network-perimeter-vpc`, `fips-vpc-endpoints`, `eks-hardened`, `rds-postgres-hardened` | 27/27 |
| [`member-auditors`](../proof/govcloud/member-auditors/README.md) | dev | `rds-access-auditor`, `trust-policy-auditor`, `secret-access-burst-detector` | 15/17 |
| [`management`](../proof/govcloud/management/README.md) | management, security, dev | `org-cloudtrail`, `logging-monitoring`, `org-governance`, `org-scp-boundary`, `guardduty-org`, `security-hub-org`, `iam-password-policy`, `identity-center-access-auditor`, `stale-account-detector`, `weak-tls-traffic-detector` | 30/32 |

What the probes showed, in GovCloud:

- **Encryption.** Every key the modules create is customer managed with
  rotation on, and each log group, topic, bucket, repository, cluster
  secret and database uses its module's key, except the CloudTrail
  access-log bucket, which uses SSE-S3 (`AES256`).
- **Network.** The VPC has no internet gateway, NAT or default route. From
  an application subnet a test Lambda reached the database on 5432 and
  negotiated TLS 1.3 (`TLS_AES_256_GCM_SHA384`); a plain startup was
  refused by the server ("no encryption", `rds.force_ssl`); port 22 to the
  database timed out. The flow log recorded the ACCEPT on 5432 and the
  REJECT on 22. The `-fips` interface endpoints are available with private DNS
  on and list their `-fips` names, and the EKS API hostname resolves only
  to private addresses.
- **Guardrails.** In the dev account a non-exempt role was denied
  `ec2:CreateInternetGateway` by `org-governance` and
  `config:DeleteConfigRule` by `org-scp-boundary`; the exempt admin role
  was not. No AI opt-out or Backup policy was created; GovCloud
  organizations have neither.
- **Alerts and findings.** A synthetic root-usage event written to the
  trail's log group raised the CIS root-usage alarm, and its KMS-encrypted
  topic delivered it. A GuardDuty sample finding, a
  CloudTrail log-file notification, the incident and root-usage topics,
  and reports from `identity-center-access-auditor`,
  `trust-policy-auditor` and `secret-access-burst-detector` all reached a
  subscriber. The burst detector named the actor and the secret after 10
  denied calls and 3 secret reads.
- **Config.** The recorder ran in DAILY mode and the conformance pack's
  three rules were COMPLIANT against `account-baseline`'s settings.
- **Weak TLS.** `weak-tls-traffic-detector` graded real GovCloud CloudTrail
  traffic (round 1: 5 FAIL and 6 WARN) and imported them into Security Hub.

The four misses, none a module defect (all closed on
[2026-12-24](#later-run-aws-govcloud-gaps-closed)):

- **Security Hub NIST SP 800-53 standard `INCOMPLETE`.** The reason given
  is `NO_AVAILABLE_CONFIGURATION_RECORDER`: AWS Config is off in the
  security account. The hub, the delegated administrator and the LOCAL
  configuration are right.
- **Stale-account report not published.** There were no stale identities,
  so the detector had nothing to send. Its Lambda read IAM in both
  accounts, through the member role in dev.
- **Cross-account trust not reported** by `trust-policy-auditor` in the dev
  account. As in the commercial run, a member account cannot list the
  organization's accounts. The OIDC fixture was reported.
- **No RDS auditor report.** The hardened database gave it nothing to
  report, so it sent nothing; the Lambda ran without errors.

Things the run showed about deploying in GovCloud:

- GuardDuty's foundational sources (CloudTrail, DNS logs, flow logs) can't
  be turned off; `protection_features` only picks the paid protections.
- The Security Hub NIST standard needs an AWS Config recorder in the
  same account.
- IAM rejects an OIDC provider whose issuer does not resolve, so the
  trust-policy fixture uses the proof EKS cluster's issuer.
- With SSO and FIPS, the provider looks for a `portal.sso-fips` endpoint;
  the run used a `credential_process` profile that exports the credentials.
- The organization's `cost_guard` SCP denied resources the run needed. With
  the owner's approval it was detached from the Workloads OU at
  2026-12-06 20:33:53 UTC and reattached by the teardown script at
  23:07:14 UTC. A readback of every root and OU attachment afterwards
  matched the layout before the run, and all four proof stacks' state was
  empty.

## Later run: AWS GovCloud gaps closed

On 2026-12-24 all 25 modules were deployed again to the same test
organization (`us-gov-west-1`, Terraform 1.16.6, AWS provider 6.75.0, FIPS
endpoints on every provider) to close what the
[2026-12-06 run](#later-run-aws-govcloud) left open. A fifth stack,
`member-dataplane`, sends real traffic, an image, a task and a server
through the controls. **All 145 checks passed**, after two module bugs
were fixed during the run. A plan of every stack afterwards showed no
changes.

| Stack | Account | Result |
|---|---|---|
| [`management`](../proof/govcloud/management/README.md) | management, security, dev | 39/39 |
| [`member-baseline`](../proof/govcloud/member-baseline/README.md) | dev | 42/42 |
| [`member-network`](../proof/govcloud/member-network/README.md) | dev | 27/27 |
| [`member-auditors`](../proof/govcloud/member-auditors/README.md) | dev | 20/20 |
| [`member-dataplane`](../proof/govcloud/member-dataplane/README.md) | dev | 17/17 |

The four misses of 2026-12-06:

- **Security Hub's NIST SP 800-53 standard** is `READY` with an AWS Config
  recorder in the security account, and its control findings carry PASSED
  or FAILED.
- **Stale-account report.** The detector had findings this time and its
  report reached the subscriber.
- **Cross-account trust.** `trust-policy-auditor` in the management account
  flagged a role that trusts an account outside the organization, with no
  `sts:ExternalId`, as HIGH, and delivered the report. In the dev account,
  which cannot list the organization's accounts, the report says that
  check was not done.
- **RDS auditor report.** The auditor flagged a deliberately weak database
  for IAM authentication, its static password and optional TLS, reported
  nothing on the hardened one, and its report reached the subscriber.

New in this run:

- **Web ACL.** Through a load balancer, cross-site scripting, a Log4j
  lookup, SQL injection and PowerShell injection were each blocked by the
  expected rule group, and a flood by the rate rule. `Authorization` and
  `Cookie` values were redacted in the log.
- **Containers.** ECR scanned a pushed operating-system image and refused a
  different image under the same tag. A Fargate task ran that image in a
  subnet with no internet path, and an ECS Exec session was recorded in the
  encrypted log group.
- **Weak TLS.** The detector read real ALB connection logs and NLB access
  logs with no unparsed lines, and imported the P-256 handshakes into
  Security Hub as HIGH. One of the detector's HIGH findings reached the
  incident topic's subscriber.
- **Patching.** The maintenance window installed 132 packages on a node
  that was months behind, with none failed or missing, and wrote the
  output to the encrypted bucket.
- **Denials.** The developer boundary, the backup vault policy and the
  boundary SCP's rule for tagged KMS keys each denied a real call, and the
  exempt admin role was let through.

What the run changed, both in `fips-vpc-endpoints` and both only visible in
a VPC with no internet path:

- **ECR.** Fargate could not pull its image. It calls
  `ecr-fips.<region>.amazonaws.com`, as AWS SDKs in FIPS mode do, and the
  `ecr-fips.api` endpoint's private DNS does not answer that name. The
  module now adds a private hosted zone for it.
- **KMS.** ECS Exec sessions timed out, because the agent in the task calls
  the plain KMS hostname and the module created only `kms-fips`. The
  GovCloud defaults now include `kms`.

Other failures were in the proof code, not the modules: the task
definition was created before IAM had propagated its role, and one probe
check misread the standard's ARN.

What this run did not show:

- **The WAF IP reputation rule.** It fires only for addresses on AWS's
  list, so it cannot be triggered on demand.
- **The four Windows CVE rules.** They were read back as set to block. No
  exploit for them was sent.
- **`us-gov-east-1`.** Nothing was deployed there.
- **Two stricter checks.** Review after the run made the patching and
  incident-delivery checks in `member-dataplane` stricter. The recorded
  results meet the new conditions as far as they show them, but the new
  checks have not been run live.
- **The ECS Exec fix in the commercial partition.** The commercial defaults
  still have no plain `kms` endpoint; the module README says how to add it.

No SCP that existed before the run was changed. The stacks were destroyed
the same day: every state is empty, a read-only sweep of the three accounts
found no resource from the run except KMS keys in their 7-day deletion
window, and the SCP layout matched the one before it.

## What the run could not do

- **S3 account-level public access block.** The organization's own SCP
  denies `s3:PutAccountPublicAccessBlock` to everyone in a member account
  except the exempt roles, so `account-baseline` could not create it as the
  account administrator. Where an SCP protects that setting, apply
  `account-baseline` with an exempt role, or set the block for the whole
  organization with an S3 policy in AWS Organizations.
- **`stale-account-detector` 1.x.** AWS rejected its event data store:
  "CloudTrail Lake is no longer accepting new customers." The module was
  redesigned as 2.0, which reads IAM last-used data and CloudTrail event
  history, and deployed on 2026-10-05 (see Results).
- **Cross-account trust in a single account.** `trust-policy-auditor`
  compares trusted accounts with the organization's account list. Deployed
  in a member account it cannot read that list, so it reported nothing for
  the cross-account fixture and said so in its notification: "Organization
  accounts could not be listed, so trust in accounts outside the
  organization was not checked." Deploy it in the management account or a
  delegated administrator for that check.
- **Terraform with SSO credentials and FIPS.** With
  `use_fips_endpoint = true`, the provider looks for the Identity Center
  portal at `portal.sso-fips.<region>`, which does not exist in the
  commercial partition. Export the credentials first:
  `eval "$(aws configure export-credentials --profile <profile> --format env)"`.
- **Instance class.** `db.t4g.micro` cannot be ordered for PostgreSQL 16.3,
  the version the module pins. The run used `db.t3.micro`.

## Not covered

Except where noted, this section is about the commercial runs; the
[GovCloud runs](#later-run-aws-govcloud-gaps-closed) deployed all 25 modules
and list what they did not show.

- **Seven modules were not deployed:** `config-conformance-pack` (AWS
  Config is off in this organization by choice, and the
  [2026-11-10 attempt](#later-run-eks-and-config) was denied by its SCP),
  `iam-password-policy` (the same policy is applied by `account-baseline`),
  and the organization-level `guardduty-org`, `security-hub-org`,
  `org-cloudtrail`, `org-governance` and `org-scp-boundary`, which would
  have replaced settings the organization already manages elsewhere. Of
  `org-cloudtrail`, only the key and the log group were created.
- **The stale-account detector's window.** It ran with one day of
  inactivity, so its findings show that the checks work, not which access
  is really unused. The member role existed in one account only.
- **The rest of the data plane.** No ECS task was run, the web ACL's rate
  limit and IP reputation rules were not triggered, and no image with an
  operating system was scanned. The database, the repository and the two
  managed rule groups are covered by the [later run](#later-run-data-plane).
- **The Moderate and High roots** under `moderate/`, `high/` and
  `examples/` were not applied as a whole.

## Follow-ups

From the Prowler scan of the deployed modules:

- Give the interface endpoints in `fips-vpc-endpoints` an endpoint policy
  limited to the organization.
- Move `rds-postgres-hardened` off PostgreSQL 16.3, which RDS enrolls in
  Extended Support, and make the engine version a variable.
- Create the RDS PostgreSQL log group in the module so it is KMS-encrypted.
- Add network ACLs to `network-perimeter-vpc`; the VPC currently uses the
  default allow-all ACL.

One finding is a false positive: "secret in Lambda code" matched a line of
the RDS auditor that describes a username and password finding.

## Reproduce it

```bash
# Member account
cd proof/member
cp terraform.tfvars.example terraform.tfvars   # set external_account_id
eval "$(aws configure export-credentials --profile <member-profile> --format env)"
export AWS_REGION=us-east-1
terraform init && terraform plan -out=proof.tfplan && terraform apply proof.tfplan
terraform output -json probe > probe-inputs.json
python probe.py probe-inputs.json > member-run.json

# Data plane (build the function package before the plan)
./dataplane/build.sh
terraform output -json dataplane > dataplane-inputs.json
python dataplane_probe.py dataplane-inputs.json > dataplane-run.json

# Management account, Identity Center home region
cd ../management
terraform init && terraform apply -var region=<home-region>
aws lambda invoke --function-name ftlproof-idc-auditor-audit-identity-center out.json

# Patching and flow logs (member account)
cd ../patching
terraform init && terraform plan -out=proof.tfplan && terraform apply proof.tfplan
terraform output -json probe > probe-inputs.json
python ../controls_probe.py probe-inputs.json > patching-run.json
python ../controls_probe.py probe-inputs.json --empty-buckets   # before destroy

# Trail key and log group only (member account)
cd ../cloudtrail-key
terraform init && terraform apply -target=module.org_cloudtrail.aws_cloudwatch_log_group.trail
echo '{"region":"us-east-1","cloudtrail_log_group":"ftlproof-trail-logs"}' > probe-inputs.json
python ../controls_probe.py probe-inputs.json

# Access control (an account where analyzers can be deleted)
cd ../access-control
terraform init && terraform plan -out=proof.tfplan && terraform apply proof.tfplan
terraform output -json probe > probe-inputs.json
python ../controls_probe.py probe-inputs.json
```

Teardown needs three steps Terraform cannot do alone:

```bash
# 1. Deletion protection is on, by design.
aws rds modify-db-instance --db-instance-identifier ftlproof-hardened \
  --no-deletion-protection --apply-immediately
# 2. Where an SCP denies ec2:DisableEbsEncryptionByDefault, leave the
#    setting on and drop it from state.
terraform state rm module.account_baseline.aws_ebs_encryption_by_default.this
terraform destroy
# 3. The module takes a final snapshot. Delete it when you are done.
aws rds delete-db-snapshot --db-snapshot-identifier ftlproof-hardened-final-snapshot
```

The stack costs a few cents an hour, mostly the two database instances and
the interface endpoints. KMS keys stay in pending deletion for 30 days.
