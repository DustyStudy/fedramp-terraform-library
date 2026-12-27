# Changelog

All notable changes to this repo are documented here. Format loosely
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Significant infrastructure changes to a live FedRAMP-certified system
fall under FedRAMP's Significant Change Notification (SCN) rules
— see `docs/CONTINUOUS-MONITORING.md`. Keeping this changelog current is
good practice regardless of whether you're tracking against a live
authorization, since it mirrors the change-documentation discipline
FedRAMP expects.

## [Unreleased]

### Changed

- `README.md` is now a short product page. The module table, tracks,
  repository layout and FIPS endpoint notes moved to `docs/MODULES.md` and
  `docs/USING-THE-LIBRARY.md`, the full disclaimer to
  `docs/COVERAGE-GAPS.md`, and the CI notes to `CONTRIBUTING.md`.
- The docs no longer say every service resolves to a FIPS endpoint. In
  commercial regions `identity-center-access-auditor` and
  `stale-account-detector` call Identity Center on its standard endpoints;
  `docs/USING-THE-LIBRARY.md` says why. No code change.

### Fixed

- `identity-center-access-auditor` and `stale-account-detector` now call
  Identity Center on FIPS endpoints in commercial regions when
  `use_fips_endpoint` is true (the default). They used the standard endpoints
  before, whatever the input said, because the `amazonaws.com` FIPS names the
  SDK builds do not exist. They now use AWS's `sso-fips.<region>.api.aws` and
  `identitystore-fips.<region>.api.aws`, so an egress filter must allow those
  names. GovCloud is unchanged. The next plan updates both functions' code.
  **Outside the US and Canada**, AWS has no FIPS endpoint for Identity Center:
  set `use_fips_endpoint = false` on both modules there, or their Identity
  Center calls now fail instead of using the standard endpoint.

## [5.1.0] - 2026-12-24

Fixes container image pulls and ECS Exec behind `fips-vpc-endpoints` in
GovCloud, tightens the SCP, the developer boundary and the log-key
protections, and adds an opt-in Windows rule group to `waf-hardened`. All 25
modules passed a second live run in a GovCloud test organization
(`docs/LIVE-PROOF.md`).

### Upgrade notes
No input that 5.0.1 accepted is rejected, but these change resources with
default inputs. Review the plan.

- `fips-vpc-endpoints` in GovCloud adds a `kms` interface endpoint (billed
  per AZ per hour), a private hosted zone and one record. Anywhere else, the
  zone is added if you list both `ecr-fips.api` and `ecr-fips.dkr`. The
  deployment role needs Route 53 permissions. The apply can fail if the VPC
  already has a `kms` endpoint with private DNS or a zone for
  `ecr-fips.<region>.amazonaws.com`; the module README covers both.
- `org-scp-boundary` denies more actions. Before applying, add the
  deployment role to `exempt_principal_arns` if it manages AWS Config,
  GuardDuty, Security Hub, Access Analyzer or the library's log keys. Each
  exempt ARN now renders four times, so a long list can pass the
  10,240-character limit and fail at plan.
- `iam-access-control`: developers under the boundary can no longer call
  `sns:Unsubscribe` or `sns:SetSubscriptionAttributes` on any topic.
- `account-baseline`: with `protect_backup_vault_recovery_points = true`,
  only `backup_vault_exempt_principal_arns` can disable, delete or change the
  policy of the backup key.
- Alert topics, log buckets and log keys gain a `fedramp:security` tag, and
  the `org-cloudtrail` role trust is updated in place.

### Fixed
- `fips-vpc-endpoints`: with both `ecr-fips` endpoints, a private hosted zone sends
  `ecr-fips.<region>.amazonaws.com` to the endpoint. AWS SDKs in FIPS mode
  and Fargate in GovCloud call that name, the endpoint's private DNS does
  not answer it, and in a VPC with no internet path image pulls failed.
  Turn it off with `create_ecr_fips_private_zone = false` if the VPC already
  has a zone for the name. The deployment role needs Route 53 permissions.
- `fips-vpc-endpoints`: the GovCloud defaults include the plain `kms`
  endpoint. ECS Exec sessions timed out without it. If the VPC already has a
  `kms` endpoint with private DNS, remove it or set
  `standard_endpoint_services` before applying.

### Security
- `iam-access-control`: the developer boundary denies deleting,
  subscribing to, reconfiguring or retagging SNS topics tagged
  `fedramp:security = "true"`, and denies `sns:Unsubscribe` and
  `sns:SetSubscriptionAttributes` everywhere. New `protected_bucket_arns`
  (default empty) denies object writes, deletes and lifecycle, versioning, logging,
  replication, encryption, ownership and object-lock changes on the listed
  log buckets. The library's alert topics, CloudTrail and Config buckets and
  log keys are now tagged `fedramp:security = "true"`.
- `org-scp-boundary`: `DenyDisablingSecurityServices` also denies Config
  recorder and delivery-channel changes, GuardDuty filters, IP sets and
  publishing-destination deletion, Security Hub configuration, control and
  automation-rule changes, and Access Analyzer deletion and archive rules.
  New `DenySecurityKeyPolicyChanges` denies key-policy and tag changes on
  KMS keys tagged `fedramp:security = "true"`. Each exempt ARN now renders
  four times in the SCP. Add your deployment role to
  `exempt_principal_arns` before applying if it manages these settings.
- `org-cloudtrail`: the CloudTrail-to-CloudWatch Logs role trust is pinned
  to this trail with `aws:SourceAccount` and `aws:SourceArn`.
- `account-baseline`: with `protect_backup_vault_recovery_points = true`,
  the module-created backup CMK denies `kms:DisableKey`, `kms:PutKeyPolicy`
  and `kms:ScheduleKeyDeletion` to everyone except
  `backup_vault_exempt_principal_arns`.
- The db-client proof function (`proof/member/dataplane`) installs its
  dependencies from a hash-pinned `requirements.txt` with
  `pip --require-hashes`, compiled from `requirements.in` with uv, and
  Dependabot keeps it current. `pg8000` is bumped to 1.31.8 (1.31.5 and
  later fix CVE-2025-61385) and `python-dateutil` is capped in
  `requirements.in`.
- The db-client proof function keeps `python-dateutil` below 3 to match the
  botocore bundled in the Lambda python3.12 runtime (a packaged 4.x
  shadowed the runtime copy), and Dependabot now ignores `python-dateutil`
  3 and later in `/proof/member/dataplane`.

### Added
- GovCloud live proof of 2026-12-24: all 25 modules, 145 of 145 checks. New
  `proof/govcloud/member-dataplane` stack for real web, container, TLS and
  patching traffic; the four older stacks cover the gaps listed on
  2026-12-06. See `docs/LIVE-PROOF.md`.
- `scripts/check.sh` runs the fast checks that define done (`terraform fmt`,
  the terraform-docs README tables with `--output-check`, ruff and pytest),
  quiet on success. The required `Terraform Format & TFLint`,
  `Module README tables (terraform-docs)` and
  `Lambda unit tests (pytest, ruff)` jobs now call `check.sh fmt`,
  `check.sh docs` and `check.sh lambda`; TFLint, `Terraform Module Tests`,
  the SQL role audit and the scanners stay CI-only.
- A Claude Code Stop hook (`.claude/hooks/on-stop.sh`) runs
  `scripts/check.sh` in cloud sessions and sends failures back to Claude,
  giving up after 3 tries. `.claude/settings.json` denies Claude's Edit
  tool on the hook, the settings and `scripts/check.sh`; that is a
  guardrail only (a shell command can still write them), and the required
  CI jobs are the gate.
- `REVIEW.md` for Claude Code Review, and `.github/CODEOWNERS` now lists
  `modules/`, the Lambda code, `route_findings.py`, `proof/`, the release
  workflow, `.claude/`, `scripts/check.sh` and the dependency manifests.
- OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`), which runs
  weekly and on pushes to `main`, and a Scorecard badge in the README.
  Results are published to the public Scorecard API, not to code scanning.
- `waf-hardened`: opt-in `enable_windows_rule_set` (default off) adds the
  AWS managed Windows rule group `AWSManagedRulesWindowsRuleSet` (200 WCU)
  for web ACLs in front of IIS and ASP.NET hosts, after AWS Security
  Bulletin 2026-212-AWS (CVE-2026-142748, CVE-2026-145705,
  CVE-2026-105519). `windows_rule_set_version` pins the version (2.8 or
  later has rules for all three CVEs). AWS ships those CVE rules as
  count, so `windows_rule_set_block_rules` switches named rules to block;
  `rule_action_overrides` accepts the new group for count overrides. With
  default inputs nothing changes on upgrade. A WAF rule is a stopgap:
  patching the hosts is still the fix (SI-2). It deployed in
  `us-gov-west-1`; the CVE rules were not seen firing. See the module
  README.

## [5.0.1] - 2026-12-07

Patch for `secret-access-burst-detector` (finding R8 of the 5.0.0 release
review).

### Upgrade notes
- The detector's Lambda role gains `logs:StopQuery`; the role policy is
  updated in place. No inputs or other resources change.

### Fixed

- `secret-access-burst-detector`: the Logs Insights poll now stops the query before the Lambda times out instead of leaving it running (the role gets `logs:StopQuery`). Same fix as `weak-tls-traffic-detector` in 5.0.0.

## [5.0.0] - 2026-12-06

Makes every module work in AWS GovCloud (US), proven by a live run of all
25 modules in a GovCloud test organization (`docs/LIVE-PROOF.md`), adds the
`weak-tls-traffic-detector` module and opt-out and bring-your-own inputs
for low-cost organizations, and adds a KMS deletion-window input to 19
modules. Major version because `fips-vpc-endpoints` now rejects inputs it
used to accept; with default inputs no other module changes resources on
upgrade.

### Upgrade notes
- **Breaking, `fips-vpc-endpoints`:** a service name without `-fips` in
  `fips_endpoint_services` is now rejected at plan. Move it to
  `standard_endpoint_services` and move its endpoint in state with the
  `terraform state mv` shown in the module README, or Terraform replaces
  the endpoint. The module now looks up each endpoint service at plan, so
  the planning role needs `ec2:DescribeVpcEndpointServices`, and a service
  name the region does not offer fails at plan instead of at apply.
- `guardduty-org`: if you designate the delegated administrator yourself,
  pass its account ID as `delegated_admin_account_id` so the module creates
  its detector first. Designating first turns GuardDuty on in that account
  and the module's detector then fails to create.
- `org-governance` in `aws-us-gov`: the AI opt-out and Backup policies are
  now off by default there (GovCloud organizations have neither policy
  type). Elsewhere the defaults are unchanged.
- `iam-access-control`: the unused-access analyzer is now
  `unused_access[0]`; a `moved` block keeps the existing analyzer. Setting
  `enable_unused_access_analyzer = false` deletes it.
- `org-cloudtrail` and `network-perimeter-vpc`: plans that showed a change
  on every run (the trail's SNS topic, DNS Firewall domains) now show none;
  nothing changes in AWS.
- **Stricter input validation:** inputs these checks now reject fail at
  plan; fix the value before upgrading.
  - `waf-hardened`: `scope` must be `REGIONAL` or `CLOUDFRONT`, and
    `CLOUDFRONT` is rejected in `aws-us-gov`.
  - `moderate/network-boundary/vpc-flow-logs`: `vpc_id` must be a VPC ID,
    and the generated bucket names must fit S3's 63 characters.
  - `account-baseline`: `ebs_kms_key_deletion_window_in_days` must be a
    whole number.
- Bring-your-own bucket and key inputs: set them on new deployments only.
  On an existing one Terraform deletes the bucket and key the module
  created; move them out of state first (`removed` with
  `destroy = false`).

### Fixed (AWS GovCloud, found by a plan of every module and a live run in a GovCloud test organization on 2026-12-06)
- `fips-vpc-endpoints`: the default FIPS list named `ec2-fips` and
  `sts-fips`, which do not exist in `us-gov-west-1`, so apply failed there,
  and it missed `secretsmanager-fips`, `ecr-fips.api` and `ecr-fips.dkr`,
  which do. Both lists now default to `null` and are chosen by partition;
  commercial gets the same names as before. A `data
  "aws_vpc_endpoint_service"` lookup makes an unknown name fail at plan, so
  plan roles need `ec2:DescribeVpcEndpointServices`. **Breaking:** a name
  without `-fips` in `fips_endpoint_services` is now rejected; move it to
  `standard_endpoint_services` with the `terraform state mv` shown in the
  README.
- `org-governance` (and the `moderate/`, `high/` org-governance roots and
  `examples/management-account-baseline`): `enable_ai_opt_out_policy` and
  `enable_backup_policy` now default to `null`, which is off in
  `aws-us-gov` (GovCloud organizations have neither policy type) and on
  elsewhere. Explicit `true`/`false` still wins.
- `guardduty-org`: designating the delegated administrator turns GuardDuty
  on in that account, so a caller that designated first (as the
  management example did) failed creating the module's detector. New
  `delegated_admin_account_id` input orders detector, then designation,
  then organization configuration; the example uses it. Found by Codex
  review and confirmed live.
- `org-cloudtrail`: the trail got the SNS topic ARN in `sns_topic_name`;
  AWS stores the name, so every plan showed a change. Now passes the name.
- `network-perimeter-vpc`: DNS Firewall domains now get the trailing dot
  AWS stores, ending a change shown on every plan.
- `waf-hardened`: `scope = "CLOUDFRONT"` is rejected in `aws-us-gov`
  (GovCloud has no CloudFront).
- `org-scp-boundary`: the policy size check allowed 5,120 characters; the
  SCP limit is 10,240.
- `examples/member-account-baseline`: availability zones defaulted to
  `us-east-1a`/`us-east-1b`; they now follow the region.
- `account-baseline`: KMS deletion windows must be whole days.
- `data.aws_region.current.name` (deprecated in AWS provider 6) replaced
  with `.region` in every module and root.

### Added
- `kms_key_deletion_window_in_days` (whole number, 7-30, default 30) in the
  19 modules that hardcoded a 30-day window for their KMS keys, and
  `account-baseline` `backup_vault_kms_key_deletion_window_in_days` for the
  backup vault key.
- `iam-access-control`: `enable_unused_access_analyzer` (default `true`).
  The unused-access analyzer is billed per IAM role and user each month; a
  `moved` block keeps an existing analyzer in place on upgrade.
- An `aws-us-gov` run in every test suite that had none, and a "GovCloud"
  section in each module README.
- `proof/govcloud/`: live-proof stacks and probes for the GovCloud run
  (see `docs/LIVE-PROOF.md`).
- `weak-tls-traffic-detector`: new module, off by default. For NSA CSA
  PP-26-4956 action 6 (live traffic detection of weak, legacy
  cryptography). A daily Lambda grades the TLS version, cipher and key
  exchange group recorded in CloudTrail `tlsDetails` and, optionally, in
  ALB connection logs and NLB access logs. WARN and FAIL connections are
  imported into Security Hub as ASFF findings with stable IDs. ML-KEM
  key exchange passes. CNSA 1.0 classical groups (P-384, P-521) and logs
  without a recorded group are WARN. TLS below 1.2, P-256 or X25519
  (even on TLS 1.3), finite-field DHE, RSA key exchange and CBC or SHA-1
  suites are FAIL.
- Opt-out and bring-your-own inputs so a low-cost AWS GovCloud
  organization can use the org modules instead of plain resources. Every
  default keeps today's behavior, and resources that became optional keep
  their state on upgrade (Terraform moves `x` to `x[0]` itself; checked
  with a plan over state from 4.2.1).
  - `org-governance`: `enable_ai_opt_out_policy` and `enable_backup_policy`
    (GovCloud organizations offer neither policy type), and
    `iam_user_exempt_principal_arns` for the IAM user and access key deny.
  - `org-cloudtrail`: `existing_bucket_name`, `s3_key_prefix` and
    `existing_kms_key_arn` deliver to a central log-archive bucket and key
    instead of creating them; `enable_cloudwatch_logs` and
    `enable_sns_notifications` make the log group (and its role) and the
    SNS topic optional. New `sns_topic_arn` output. S3 data events were
    already optional (`log_s3_data_events`).
  - `guardduty-org`: `protection_features` picks the paid protections (S3,
    EKS audit logs, EBS malware); `disabled_features` turns protections off
    explicitly (detector `DISABLED`, members `NONE`);
    `enable_findings_notifications` makes the EventBridge rule, SNS topic
    and CMK optional.
  - `security-hub-org`: `enable_default_standards` (false with
    `enable_nist_800_53` subscribes NIST SP 800-53 Rev5 only; set it before
    the first apply, since changing it replaces the hub) and
    `organization_configuration_type` (`LOCAL` or `CENTRAL`; `CENTRAL`
    turns member auto-enable off).
  - `config-conformance-pack`: `existing_bucket_name`, `s3_key_prefix` and
    `existing_kms_key_arn` for central delivery, `recording_frequency`
    (`DAILY`; null by default, which leaves an existing recorder's mode
    alone) and `excluded_resource_types`. New `kms_key_arn` output.
  - Set the bring-your-own bucket and key inputs on new deployments. On an
    existing one, Terraform deletes the bucket and key the module created,
    and a key pending deletion can't decrypt old logs: move them out of
    state first (`removed` with `destroy = false`).

### Changed
- Outputs of resources that are now optional return null when the
  resource is off: `org-governance` `ai_opt_out_policy_id` and
  `backup_policy_id`, `org-cloudtrail` `access_log_bucket_name` and
  `log_group_name`, `guardduty-org` `findings_topic_arn`, and
  `iam-access-control` `unused_access_analyzer_arn`.

## [4.2.1] - 2026-12-02

Fixes a duplicate-issue bug in `trust-policy-auditor`'s
`route_findings.py`, found by a live check against the GitHub API. No
Terraform changes; nothing changes on upgrade for modules.

### Fixed
- `trust-policy-auditor` `route_findings.py`: a replay straight after a run
  no longer files a duplicate issue. GitHub's issue list, unfiltered too,
  left out a new issue for 7 to 9 seconds in a live check on 2026-12-02, so
  4.2.0 could open a second issue for the same finding within that window.
  The router now also fetches, by number, the issues created after the
  newest one listed (skipping deleted and transferred numbers), which
  GitHub returns at once. The same live check confirmed the 4.2.0 fixes
  against the real API: reopen with its comment, "not planned" left closed,
  `401` stops the run, and a renamed repository's `301` is refused.

## [4.2.0] - 2026-12-01

Routes trust-policy findings to their owners as GitHub issues, removes a
false positive for workflow-pinned pull-request subjects, and narrows the
`iam-access-control` developer boundary, plus fixes from a release-gate
review of everything merged since 4.1.0 (#97 to #114). Only the boundary
change takes effect on upgrade; `route_findings.py` is new and opt-in.

### Upgrade notes
- **Narrows a permission:** the `iam-access-control` developer permission
  boundary now allows `logs:GetQueryResults` only on `/aws/lambda/*` log
  groups. Principals under the boundary that read Logs Insights results for
  other log groups are denied after you apply.

### Added
- `trust-policy-auditor`: `scripts/route_findings.py` turns the Lambda's
  response into one GitHub issue per finding in the repository that owns the
  resource (`--owners` glob map, `--default-repo` fallback). Before this,
  findings went only to one SNS summary with no owner and no state. Each
  finding's fingerprint is kept on the first line of the issue body; an open
  issue is left alone, a closed one is reopened, and a replay of the same
  response creates nothing. It lists every issue in the owner repository and
  checks the label itself, because both search and the list endpoint's
  `labels` filter lag behind new issues. It never closes an issue and makes
  no AWS calls, so the module stays detective only. Tested against a fake
  GitHub. Issue creation with the label has also run against the real API,
  in a live run against a private repository. Running it live found two bugs,
  both fixed here: JSON bodies were sent without a `Content-Type` and refused,
  and the label-filtered listing missed an issue created a second earlier,
  so an immediate replay filed a duplicate. With both fixes, two immediate
  replays against the real API created nothing. Reopening and commenting have
  not run against the real API. `docs/FINDING-TO-FIX.md` is the runbook for
  taking one finding (a GitHub OIDC deploy role that any workflow file on
  `main` can assume) to a verified fix. It records what ran live (the audit,
  the routing, the apply, the check in AWS and a signed evidence run) and
  what is still not shown (an independent second approval). A pull-request
  CI run later proved the plan role's pull-request path.
  A ruleset on the owner repository's `main`, added after the fix merged,
  then refused an unapproved merge, allowed one approved by the owner's
  second account, refused it again once that approval was dismissed, and
  dropped a fresh approval when a new commit was pushed.
  A second workflow file on `main` was then refused both roles by AWS.
  A pull request that edited `ci.yml` showed what the plan role gives it:
  reads such as the billing state and the account list, but no writes,
  decryption or signing.
  The owner repository then moved its plan and apply onto `main` only,
  in a GitHub environment, with the secrets there. A pull request that
  edited `ci.yml` then got no secret, neither role, and no environment
  job.
  A solo change-and-rollback rehearsal then added and removed one tag
  through that workflow, with a direct read from AWS after each step and
  a final plan of `No changes` (section 8). A first choice of resource
  was stopped before apply because its plan held a second change.

### Fixed
- `trust-policy-auditor` `route_findings.py`, found in the v4.2.0 release
  review: an issue closed as "not planned" is left closed instead of being
  reopened on every run, so a risk can be accepted; a repository that fails
  (archived, Issues off, out of the token's reach) no longer stops the
  findings of every other repository, and the run still exits 1; redirects
  are refused, because urllib forwarded the token to any redirect target,
  including other hosts and plain http; an issue GitHub creates without the
  label, and an issue listing that is not a list of issues, are reported as
  failures instead of causing a duplicate next run or a traceback. Also
  from that review: the comment is posted before the reopen, so a failed
  reopen is completed by the next run; a rejected token (`401`) stops the
  run; a listing entry with malformed labels is skipped.
- `trust-policy-auditor`: a GitHub `sub` whose only wildcard is the pull
  request number of a pinned workflow
  (`...:pull_request:job_workflow_ref:OWNER/REPO/PATH@refs/pull/*/merge`) is no
  longer reported as MEDIUM "matches any branch, environment or pull request".
  GitHub writes `job_workflow_ref`, so behind that literal prefix the `*` can
  only vary the number. Any other wildcard in the subject is reported as
  before: a `?`, a second `*`, no `/merge` after it, a wildcard in the context
  or workflow path, or a workflow in another repository.
- `iam-access-control`: the developer permission boundary scopes
  `logs:GetQueryResults` to `/aws/lambda/*` log groups instead of `*` (the old
  comment wrongly said it has no resource type). `logs:DescribeLogGroups` and
  `logs:StopQuery` stay on `*` because AWS defines no resource type for them.
  This narrows what principals under the boundary can do: reading the results
  of queries on non-Lambda log groups is now denied.

## [4.1.0] - 2026-11-24

New detections and opt-in backup immutability, plus fixes from a
release-gate review of everything merged since 4.0.0 (#91 to #95). Two
additions take effect on upgrade: the `org-scp-boundary` MFA statement, for
every account the SCP is attached to, and the two `logging-monitoring` MFA-change
alarms (new metric filters and alarms on the existing topic). Everything else
is opt-in.

### Upgrade notes
- **Changes who is denied:** `org-scp-boundary` now denies
  `iam:DeactivateMFADevice` and `iam:DeleteVirtualMFADevice` to any session
  without MFA. Identity Center and other federated sessions carry
  `aws:MultiFactorAuthPresent = false`, so helpdesk or automation roles that
  reset users' MFA must be in `exempt_principal_arns` before you apply.
- **In-place SCP update:** the SCP is now submitted as minified JSON. The
  provider treats it as the same policy, but the new statement updates it in
  place once.

### Added
- `account-baseline`: opt-in backup immutability for the vault the org backup
  policy writes to. `backup_vault_lock_min_retention_days` turns on AWS Backup
  Vault Lock (governance mode, or compliance mode when
  `backup_vault_lock_changeable_for_days` is set; compliance mode cannot be
  undone after the grace period). `protect_backup_vault_recovery_points` adds a
  vault access policy denying recovery-point deletion, lifecycle shortening,
  vault deletion and policy or lock changes to every principal except
  `backup_vault_exempt_principal_arns`, which must name at least one IAM
  principal (otherwise nobody, root included, could ever change or remove the
  policy). Responds to ransomware operators
  targeting backups first (Amazon Threat Intelligence, 2026-02-20, FortiGate
  campaign that went after Veeam servers); before this the docs called the
  backup policy WORM, but nothing stopped deletes. Off by default.
- `secret-access-burst-detector`: new module. A scheduled Lambda queries the
  CloudTrail log group with Logs Insights and reports any principal that had
  `denied_call_threshold` (default 20) denied API calls and also read a secret
  or parameter (Secrets Manager `GetSecretValue`, SSM `GetParameter`,
  `GetParameters`, `GetParametersByPath`, `GetParameterHistory`) within
  `query_window_minutes` (default 60, run every 15 minutes, so a burst and a
  read up to about 40 minutes apart are reliably correlated; a finding can be
  reported up to four times). This is the pattern in the AntiFox-linked
  intrusions reported 2026-11-10, where one read succeeded among hundreds of
  denied calls; the existing `logging-monitoring` alarms do not correlate per
  principal. Detective only, and off by default (`enabled = false` leaves the
  schedule disabled): enable it per account after tuning, since automation that
  is routinely denied causes noise and query cost grows with log volume.
- `logging-monitoring`: `cis-mfa-device-changes` alarm on IAM MFA device
  create, enable, deactivate, delete and resync. New optional
  `expected_secret_readers` input: when non-empty, `cis-unexpected-secret-reads`
  alarms on Secrets Manager `GetSecretValue` and SSM `GetParameter`,
  `GetParameters`, `GetParametersByPath` and `GetParameterHistory` by any
  other principal. Entries use the assumed-role session form
  (`arn:<partition>:sts::<account>:assumed-role/<RoleName>/*`); IAM role ARNs
  never match a session and are rejected, and a pattern over CloudWatch's
  1,024-character limit fails at plan. The root `moderate/logging-monitoring`
  passes it through.
  `cis-identity-center-mfa-changes` alarms on non-read `sso-directory` and
  `identitystore` events whose name contains `Mfa` or `WebAuthn` (the event names
  are not documented, so the match is by pattern).
- `org-scp-boundary`: `DenyMfaRemovalWithoutMfa` statement denies deactivating
  or deleting an MFA device without MFA. Exempt principals in
  `exempt_principal_arns` skip it; roles that reset users' MFA must be listed.
  `ResyncMFADevice` stays allowed: it needs two codes from the device, and
  users with a drifted device need it to recover.

### Fixed
- `logging-monitoring`: the Identity Center MFA alarm could never fire. Its
  filter compared the JSON boolean `readOnly` with `=false`, which matches
  nothing; it now uses `IS FALSE` (checked with CloudWatch `TestMetricFilter`).
  Caught before release.
- `org-scp-boundary`: the SCP is submitted minified, with a plan-time check
  against the 5,120-character limit. The indented JSON with the new statement
  went over the limit with four Identity Center exempt ARNs in GovCloud and
  `require_imdsv2`, failing the apply; about eight now fit.
- `account-baseline`: Vault Lock retention and grace-period inputs are
  checked against the AWS limits (36,500 days), and turning on the vault
  policy without `create_backup_vault` now fails at plan instead of doing
  nothing.
- `secret-access-burst-detector`: `logs:GetQueryResults` is scoped to the
  CloudTrail log group instead of `*` (AWS lists `log-group` as its resource
  type), and a denied-call result at the Logs Insights row limit now fails
  the run instead of silently dropping suspects.
- Docs: module counts (24), catalog descriptions, the NIST matrix CP-9, CP-10
  and IA-2 rows, the customer responsibility matrix and the control mapping
  now reflect the 4.1.0 controls.

## [4.0.0] - 2026-11-17

Fixes from a production-readiness review of every module, root stack and
workflow (#75 to #86).

### Upgrade notes
Read these before you move a deployment from 3.x. Each is detailed below.
- **Version floor:** every module and root stack now requires Terraform
  `>= 1.12` and AWS provider `>= 6.0, < 7.0`. AWS provider 5.x and
  Terraform 1.5 to 1.11 are no longer supported.
- **Can fail the first apply:** `rds-postgres-hardened` now creates the
  instance's `postgresql` and `upgrade` log groups. Import the ones RDS
  already created, or the apply fails with
  `ResourceAlreadyExistsException`; the module README has the `import`
  blocks.
- **Can fail the first apply:** `account-baseline` grants the Auto
  Scaling service-linked role use of the default EBS key only when that
  role exists. In an account without `AWSServiceRoleForAutoScaling`,
  create it first or re-apply after the first Auto Scaling group exists.
  The deploying role now needs `iam:ListRoles`.
- **Changes encryption:** `account-baseline` always sets a customer
  managed key as the default EBS key. Callers that passed no
  `kms_key_arn` (the Moderate root, the member example) get a new key;
  existing volumes keep theirs, and roles that create volumes need KMS
  permissions on the new key. `high/account-baseline` moves its key into
  the module with a `moved` block: expect a move and an in-place update,
  not a replacement.
- **Can block traffic:** `network-perimeter-vpc` moves its subnets from
  the VPC's main route table to new per-tier tables and adds a database
  network ACL that admits only the application CIDRs on `database_port`
  (default 5432). Pass `application_route_table_ids` to
  `fips-vpc-endpoints` in the same apply, re-add any hand-made routes,
  and set `database_port` or `enable_database_nacl = false` as needed.
- **Changes the cluster:** `eks-hardened` defaults `kubernetes_version`
  to `1.36`, `support_type` to `STANDARD` and `authentication_mode` to
  `API`. Set `authentication_mode = "API_AND_CONFIG_MAP"` first if you use
  the `aws-auth` ConfigMap: `API` ignores it and the mode cannot be moved
  back. Pin the version to upgrade on your own schedule, and set
  `support_type = "EXTENDED"` for a cluster already in extended support.
- **Changes who can act:** principals under the `iam-access-control`
  developer boundary can no longer change bucket policies, bucket ACLs or
  public access blocks, add Lambda permissions, or call
  `sqs:SetQueueAttributes` / `sns:SetTopicAttributes`. Removing a
  permissions boundary is denied unconditionally.
- **Adds charges:** with `auto_enable_organization_members = "ALL"`,
  `guardduty-org` now turns the protections on for existing members too.
  Set `auto_enable_organization_features = "NEW"` to keep the old
  behaviour.
- **Changes paging:** `incident-notifications` no longer pages for
  GuardDuty findings that arrive through Security Hub. If GuardDuty events
  from aggregated regions or accounts do not reach the same event bus, or
  `guardduty_severity_threshold` is above 7, set
  `exclude_guardduty_from_securityhub = false`.
- **New resources and findings:** the four auditor modules now manage
  their SNS topic's policy (a policy you attach yourself will be
  overwritten) and report more. `ssm-patching-hardened` creates an
  access-log bucket when `access_log_bucket` is unset.
- **Stricter inputs:** `org-cloudtrail` rejects `s3_log_retention_days`
  of 365 or less and log retention values CloudWatch does not accept;
  `org-scp-boundary` rejects empty or cross-partition `approved_regions`;
  the auditors reject `reserved_concurrent_executions = 0`.
- **Examples:** `examples/management-account-baseline` now needs
  `exempt_principal_arns` and `security_account_id`. If you applied the
  old example, remove its GuardDuty and Security Hub resources from the
  management account's state before re-applying.

### Added
- `eks-hardened`: `access_config` (`authentication_mode`, default `API`;
  `bootstrap_cluster_creator_admin_permissions`) and
  `cluster_admin_principal_arns`, which creates an access entry with
  `AmazonEKSClusterAdminPolicy` per ARN. Before, only the principal that
  created the cluster could administer it. New `support_type` (default
  `STANDARD`); EKS's own default of `EXTENDED` moved old clusters onto
  extended-support billing. (#82)
- `network-perimeter-vpc`: a route table per tier with outputs
  `public_route_table_id`, `application_route_table_ids` and
  `database_route_table_id`; opt-in `enable_internet_gateway` and
  `nat_gateway_mode` (`none`, `single`, `per_az`); a database-tier network
  ACL (`database_port`, `enable_database_nacl`). The database tier never
  gets a route to the internet. (#79)
- `waf-hardened`: `rule_action_overrides` sets named rules inside a
  managed rule group to count, for example `SizeRestrictions_BODY` for
  request bodies over 8 KB. (#84)
- `org-governance`: `internet_gateway_exempt_principal_arns` exempts the
  network account's deployer from the internet gateway SCP. (#85)
- `config-conformance-pack`: `retention_days` (default 365) for the Config
  bucket and its access-log bucket. (#85)
- `security-hub-org`: optional `delegated_admin_account_id`, which waits
  for the designation and fails the plan outside the delegated
  administrator account. (#83)
- `guardduty-org`: `auto_enable_organization_features`. (#83)
- `iam-access-control`: `developer_role_path` (default `/developer/`) and
  `allow_password_change_without_mfa` (default `false`). (#81)
- `ssm-patching-hardened`: `max_concurrency` and `max_errors`
  variables. (#84)
- `incident-notifications`: `exclude_guardduty_from_securityhub` (default
  `true`). (#84)
- The four auditor modules (`trust-policy-auditor`, `rds-access-auditor`,
  `identity-center-access-auditor`, `stale-account-detector`): CloudWatch
  alarms on Lambda `Errors` and on the dead-letter queue notify the
  module's SNS topic, and failed runs are no longer retried twice. (#78,
  #80)
- `account-baseline`: `ebs_kms_key_deletion_window_in_days`,
  `ebs_kms_key_grant_autoscaling` and the `ebs_kms_key_arn` output. (#77)
- Release workflow (`.github/workflows/release.yml`): a `vX.Y.Z` tag push
  publishes the release with a source tarball, `SHA256SUMS`, an SPDX SBOM
  and a build provenance attestation. `SECURITY.md` explains how to
  verify a release. (#76)
- `.github/CODEOWNERS`; READMEs for the `moderate/` and `high/`
  `account-baseline`, `org-governance` and `org-scp-boundary` roots; and
  `proof/README.md`, which marks `proof/` as live-test fixtures that are
  not for production. (#76)
- CI runs the module tests at both ends of the supported range (Terraform
  1.12.0 with AWS provider 6.0.0, and the latest of each), and tflint now
  loads the AWS ruleset. Root stacks under `examples/`, `moderate/` and
  `high/` commit a four-platform `.terraform.lock.hcl`. (#86)

### Changed
- **Breaking:** one version range everywhere: Terraform `>= 1.12`, AWS
  provider `>= 6.0, < 7.0`. It replaces a mix of 5.0, 5.21 and 6.0 floors
  and four different ceilings, two of which held roots on provider
  5.x. (#86)
- `account-baseline`: creates a rotating customer managed key for default
  EBS encryption when `kms_key_arn` is empty and always sets it; the
  Moderate root and the member example used the AWS-managed `aws/ebs` key
  before. `set_ebs_default_kms_key = true` with no ARN is rejected. (#77)
- `eks-hardened`: `kubernetes_version` defaults to `1.36` (was `1.35`,
  which leaves standard support on 2027-03-27). (#82)
- `network-perimeter-vpc`: `availability_zones` defaults to the region's
  available zones. The old `us-east-1a`/`us-east-1b` default failed in
  GovCloud and every other region. A subnet CIDR list longer than the
  zone list now fails the plan with a clear message. (#79)
- `org-scp-boundary`: `approved_regions` defaults to the provider's
  partition (`us-gov-west-1`/`us-gov-east-1` in GovCloud). A `check`
  warns when the SCP is attached with no `exempt_principal_arns`; it
  fails a caller's `terraform test` run unless expected. (#83)
- `guardduty-org`: organization feature auto-enable follows
  `auto_enable_organization_members`; it was fixed at `NEW`. (#83)
- `ssm-patching-hardened`: server access logging on the patch-log bucket
  is always on; with `access_log_bucket` unset the module creates
  `<environment>-fedramp-ssm-patch-access-logs-<account>`. `max_errors`
  defaults to `10%` (was `0`, which stopped patching for half the fleet
  after one unhealthy node). (#84)
- `iam-access-control`: the developer boundary denies resource-policy and
  public-access changes, and denies removing a permissions boundary
  unconditionally. (#81)
- `examples/management-account-baseline`: designates the security account
  as GuardDuty and Security Hub delegated administrator and runs both
  modules there through an `aws.security` provider alias. (#83)
- Trust-policy and RDS auditor reports: the section "Accounts not
  scanned" is renamed "Not scanned", because it now also lists
  regions. (#80)

### Fixed
- `account-baseline`: the default EBS key's policy grants the Auto Scaling
  service-linked role use of the key. Without it every Auto Scaling
  launch (EKS managed node groups, ECS capacity providers) failed with
  `Client.InternalError`. (#77)
- `rds-postgres-hardened`: `engine_version` is a variable (default `"16"`,
  major version only) instead of a hardcoded `"16.3"`. With automatic
  minor upgrades on, the old pin made every plan propose a downgrade that
  failed on apply. (#75)
- `rds-postgres-hardened`: the `postgresql` and `upgrade` log groups are
  created by the module, encrypted with its key and kept for
  `log_retention_days` (default 365). RDS created them unencrypted with no
  retention. (#75)
- `trust-policy-auditor`, `rds-access-auditor`: a large organization no
  longer times out with no report. The Lambda stops two minutes before
  its deadline (timeout raised to 900 seconds) and lists unscanned
  accounts as "ran out of time". A network error in one account, or any
  error in one region, is recorded and the remaining findings are
  kept. (#80)
- `trust-policy-auditor`: an `sts:ExternalId` condition that admits any
  caller (`StringLike "*"`, negated, `Null`, `...IfExists`) no longer
  suppresses the HIGH cross-account finding. (#80)
- `identity-center-access-auditor`: evaluates every attached AWS-managed
  policy's default version (`IAMFullAccess`, `PowerUserAccess` and
  others), not only `AdministratorAccess`, and treats an `Allow` with
  `NotResource` as `Resource "*"`. The Lambda role gains `iam:GetPolicy`
  and `iam:GetPolicyVersion` on AWS-managed policies. (#78)
- `identity-center-access-auditor`: timeout raised from 180 to 900
  seconds, with adaptive retries and cached lookups; a run that nears the
  timeout publishes a report marked `INCOMPLETE` instead of none. (#78)
- `stale-account-detector`: running out of time while listing Identity
  Center assignments no longer loses the IAM findings. (#78)
- The four auditor modules: `reserved_concurrent_executions = 0` is
  rejected (it throttled every run). Use `-1` or at least `1`. (#78, #80)
- `org-governance`: the Object Lock SCP exemption uses `ArnNotLike`, so
  wildcard ARNs (Identity Center roles) in
  `authorized_security_admin_arns` are exempt. (#85)
- `org-cloudtrail`: `s3_log_retention_days = 365` failed mid-apply; it
  must now be greater than the 365-day Glacier transition. The trail key
  policy no longer requires `aws:SourceOrgID`, which AWS does not document
  for trails; `organization_id` is now unused and will be removed in the
  next major version. (#85)
- `config-conformance-pack`: the Config service grant on the key uses
  `ArnLike`; `StringEquals` compared the trailing `:*` literally and never
  matched. (#85)
- `iam-access-control`: the developer boundary allows `iam:PassRole` to
  Lambda for roles under `developer_role_path`, CloudWatch Logs on
  `/aws/lambda/*`, and KMS use through DynamoDB, Lambda, S3, SNS and SQS.
  Before, a bounded developer could not create a Lambda with an execution
  role or read SSE-KMS data. The require-MFA policy exempts
  `iam:GetMFADevice`. (#81)
- `incident-notifications`: the Security Hub rule no longer routes
  archived findings, or GuardDuty findings the GuardDuty rule already
  routed. (#84)
- `kms-cmk-baseline`: roles in `key_user_role_arns` can create grants for
  AWS services, so they can launch encrypted EBS volumes and RDS
  instances. (#84)
- `examples/`: the member example no longer fails with AccessDenied after
  the management example attaches the boundary SCP. (#83)
- `SECURITY.md` said there were no tagged releases; it now states the
  supported release line. `README.md` described a permission-boundary
  `NotAction` grant that no longer exists. (#76)
- `high/org-governance` and `moderate/org-governance` now carry the same
  version range as every other root; they were left on the old ceiling.
- `proof/member` and `proof/patching` pass
  `application_route_table_ids` to `fips-vpc-endpoints`; the main route
  table no longer serves the perimeter subnets.

## [3.0.0] - 2026-11-13

### Upgrade notes
Read these before you move a deployment from 2.x. Each is detailed below.
- **Can fail the first apply:** `account-baseline` now creates
  `service-role/AWSBackupDefaultServiceRole`. Set
  `create_backup_service_role = false` where the role already exists, and
  in every region but one when you deploy the module per region.
- **Can block traffic:** `waf-hardened` adds the SQL injection rule group,
  on by default. Test it against your traffic, or set
  `enable_sqli_rule_set = false`.
- **Adds charges:** `guardduty-org` turns on RDS Protection and Lambda
  Protection. Set `additional_features = []` *before* upgrading to keep the
  old set; removing them afterwards leaves them on.
- **Changes the cluster:** `eks-hardened` defaults `kubernetes_version` to
  `1.35`; a cluster that relied on the old `1.30` default gets a
  control-plane upgrade. Pin the version to upgrade on your own schedule.
- **Changes who can act:** `org-governance` now lets only
  `authorized_security_admin_arns` create Object Lock buckets.
  `org-scp-boundary` takes `exempt_principal_arns`; without it, member
  accounts still can't create the S3 account public access block or
  enable GuardDuty features once the SCP is attached.
- **New findings and permissions:** `trust-policy-auditor` reports new
  outside-trust, non-GitHub OIDC and Lambda alias/version findings, and
  its audit role needs `iam:GetRole`, `lambda:ListAliases` and
  `lambda:ListVersionsByFunction`. A member role built from
  `member_role_policy_json` gets them on the next apply.
  `rds-access-auditor` reports TLS settings that are waiting on a reboot.

### Added
- `security-hub-org`: subscribes the delegated admin account to the NIST
  SP 800-53 Rev5 standard (`enable_nist_800_53`, default on). Member
  accounts still get the default standards; pushing NIST to them needs
  Security Hub central configuration. New opt-in
  `enable_finding_aggregator` collects findings from all regions; set it
  in exactly one region.
- `org-cloudtrail`: opt-in S3 Object Lock on the trail bucket
  (`object_lock_retention_days`, `object_lock_mode`, default off) for
  write-once logs (AU-9). It works on the existing bucket, but can't be
  turned off once on. New `log_s3_data_events` (default on, as before)
  lets you drop the org-wide S3 data-event selector, which can be costly.
- `waf-hardened`: adds `AWSManagedRulesSQLiRuleSet` (SI-10), 200 WCU.
  **Upgrade note:** it is on by default (`enable_sqli_rule_set`) and
  blocks requests that look like SQL injection; test it against your
  traffic first, or set it false.
- `guardduty-org`: turns on `RDS_LOGIN_EVENTS` and `LAMBDA_NETWORK_LOGS`
  in this account and for new members (`additional_features`). **Upgrade
  note:** each adds GuardDuty charges. To keep the old set, set
  `additional_features = []` before upgrading; removing them after apply
  only drops them from state and leaves the protections on.
- `ssm-patching-hardened`: new `access_log_bucket` turns on server access
  logging for the patch-log bucket. The code comments claimed this was
  already configured; it wasn't. The destination must be an SSE-S3 bucket
  in the same account and region (S3's requirement).
- `network-perimeter-vpc`: opt-in Route 53 Resolver DNS Firewall
  (`enable_dns_firewall`, default off) that answers NXDOMAIN for
  `dns_firewall_blocked_domains`, after attackers used GSocket to keep
  access to Linux web servers once the entry flaw was patched (The Hacker
  News, 2026). The default list is GSocket's relay network and download
  hosts. It does not stop a GSocket implant pointed at an IP address or a
  self-hosted relay.
- `trust-policy-auditor`: three findings for roles that trust an account
  outside the organization, after an attacker used Qubole's AWS account
  to assume customer roles that had the right External ID (Wiz, 2026).
  MEDIUM when the trust has no `aws:SourceIp` or `aws:SourceVpce`
  condition that narrows the network, LOW when it names the whole account
  instead of one role, and MEDIUM (`unused-outside-trust`) when the role
  hasn't been used in `unused_role_days` (new input, default 90). These
  apply to `trusted_account_ids` too, so existing deployments that list a
  vendor will see new findings. The Lambda and member roles need
  `iam:GetRole`; a member role built from `member_role_policy_json` gets
  it on the next apply.
- Live proof of `ssm-patching-hardened`, `iam-access-control`,
  `moderate/network-boundary/vpc-flow-logs` and the `org-cloudtrail` key
  statement (`proof/patching`, `proof/cloudtrail-key`,
  `proof/access-control`, `proof/controls_probe.py`). 12 of 12 checks
  passed on the final run (`docs/LIVE-PROOF.md`).
- `ssm-patching-hardened`: `patch_log_writer_policy_arn`, a policy for
  the instance profile role of each patched node. SSM Agent writes patch
  output with the node's credentials.
- `terraform test` suites for `ssm-patching-hardened`,
  `iam-access-control` and `vpc-flow-logs`.
- `terraform test` suites for the last 10 modules without one:
  `ecr-hardened`, `ecs-fargate-hardened`, `eks-hardened`,
  `fips-vpc-endpoints`, `incident-notifications`, `logging-monitoring`,
  `network-perimeter-vpc`, `org-governance`, `rds-postgres-hardened` and
  `waf-hardened`. All 23 modules now have one.
- `proof/eks-config`: a live proof stack for `eks-hardened` and
  `config-conformance-pack` (not yet applied).

### Changed
- `org-governance`: with no `authorized_security_admin_arns` (the
  default), the Object Lock statement is now an unconditional deny. It used
  to render an empty `aws:PrincipalArn` condition, which AWS may not
  evaluate as "no exemptions".
- `waf-hardened`: request sampling is off on every rule and the web ACL.
  Sampled requests keep full headers, so the logging config's
  `Authorization` and `Cookie` redaction did not cover them.
- `eks-hardened`: `kubernetes_version` defaults to `1.35`. The old default,
  `1.30`, is past the end of EKS support. Callers that relied on the
  default get a control-plane upgrade on their next apply.
- `ssm-patching-hardened`: the maintenance-window role trust carries
  `aws:SourceAccount` and `aws:SourceArn`. The patch task no longer passes
  that role to Run Command as a notification role, which made every task
  fail. The key policy no longer grants the window role.
- `iam-access-control`: the developer permissions boundary lists one ARN
  per service. IAM rejects a wildcard in an ARN's service field.
- `vpc-flow-logs`: the log-delivery grant on the key carries
  `aws:SourceAccount` and `aws:SourceArn`. The access-log bucket name is
  shortened when the long one would pass S3's 63 characters, as it does
  with a 17-character VPC ID. The provider range now allows 6.x.

### Fixed
- `network-perimeter-vpc`: the flow-log role's `logs:DescribeLogGroups`
  is now granted on `"*"`. The action has no resource-level permissions,
  so scoping it to the log group made the grant do nothing.
- `docs/control-mapping.md`: the ECR row said image push/pull needs KMS
  grants; it doesn't (ECR manages its own). Only whoever creates or
  deletes the repository needs KMS grant permissions.
- `README.md`, `docs/PROOF.md`: test counts brought up to date.
- `trust-policy-auditor`: an OIDC trust for a provider other than GitHub
  (EKS, GitLab and others) whose `sub` condition doesn't restrict the
  caller (`"*"`, or only negated or `Null` conditions) is now HIGH; it was
  reported clean. A `sub` with a policy variable is MEDIUM, to review by
  hand.
- `trust-policy-auditor`: resource policies on Lambda aliases and
  published versions are now audited, not just the unqualified function.
  The audit role needs `lambda:ListAliases` and
  `lambda:ListVersionsByFunction` (added to `member_role_policy_json`;
  add them by hand to an audit role you manage yourself).
- `rds-access-auditor`: a TLS parameter that is set but `pending-reboot`
  on the instance or any cluster member is now MEDIUM `transport`, since
  clients may still connect without TLS. Security group rules for UDP or
  ICMP on the database port no longer count as internet exposure.
- `trust-policy-auditor`: the workflow-pin LOW finding now advises adding
  `job_workflow_ref` to the repository's OIDC subject template and matching
  it in `sub`. IAM evaluates only `amr`, `aud`, `email`, `oaud` and `sub`
  for GitHub, so the separate `job_workflow_ref` condition 2.1.0 suggested
  never matches and makes the role impossible to assume. A trust that has
  one is no longer treated as pinned, and the finding says it blocks the
  role.
- `org-scp-boundary`: new `exempt_principal_arns` (`ArnNotLike` on
  `aws:PrincipalArn`) for the security-service and account-baseline denies.
  Without it nobody in a member account could create the S3 account public
  access block (`account-baseline`), enable GuardDuty features in the
  delegated admin account, or delete a KMS key. Exempt principals are
  still held to the approved regions. Also wired into `moderate/` and
  `high/org-scp-boundary`.
- `org-scp-boundary`: the region lock now exempts more global services
  (`sts`, `ce`, `health`, `shield`, `globalaccelerator`, billing, and a
  few global S3 and EC2 read actions; not `wafv2`, which has regional
  resources). They answer from us-east-1, so
  they broke whenever `approved_regions` left that region out.
- `account-baseline`: creates `service-role/AWSBackupDefaultServiceRole`,
  the role `org-governance`'s backup policy runs jobs as. AWS creates it
  only when someone first opens the Backup console, so jobs failed in new
  accounts. **Upgrade note:** set `create_backup_service_role = false` if
  the role already exists in the account, and in every region but one
  when you deploy the module per region.
- `org-governance`: the Object Lock deny now covers
  `s3:PutBucketObjectLockConfiguration`, so a bucket's default retention
  can't be shortened. Only `authorized_security_admin_arns` can now create
  Object Lock buckets.
- `org-cloudtrail`, `config-conformance-pack`,
  `moderate/network-boundary/vpc-flow-logs`: log buckets are versioned, so
  expiration only added a delete marker and logs were kept forever. Each
  lifecycle rule now also expires noncurrent versions 30 days after they
  stop being current, which leaves a window to recover a log deleted early.

## [2.1.0] - 2026-10-10

### Added
- `trust-policy-auditor`: a GitHub OIDC trust that is otherwise clean but
  has no `job_workflow_ref` condition is reported as LOW. A `sub` pinned
  to a branch matches every workflow file on it. Trusts pinned to a
  deployment environment are not reported. Expect one new LOW finding per
  branch-pinned GitHub role on the first run after upgrading.
- `account-baseline`: `set_ebs_default_kms_key`, so a caller that creates
  the EBS key in the same plan can set it as the default key. The High
  baseline uses it and has a plan-only test.
- `ssm-patching-hardened`: the `FedRAMPCompliance` patch group is
  registered to the module's patch baseline.
- CI runs `terraform validate` on every module and root.
- `account-baseline`: `create_backup_vault_kms_key`, so a caller that
  creates the backup vault key in the same plan can say so.

### Changed
- `trust-policy-auditor`: a scoping condition on `Principal: "*"` or a
  service principal counts only when it restricts the caller. Negated
  and `Null`-only conditions, unguarded `...IfExists` and `ForAllValues`
  operators, and values that match everyone are reported.
- `trust-policy-auditor`, `rds-access-auditor`: a run that could not list
  the organization's accounts always sends a report. An account outside
  any organization treats every other account as outside.
- `identity-center-access-auditor`: an inline policy that cannot be read
  fails the invocation, and one that cannot be parsed is reported.
- All three auditors cut a report to the SNS size limit and fail the
  invocation when the publish fails. Accounts that were not scanned are
  listed above the findings, so a cut report keeps them.
- `org-cloudtrail`: the CloudWatch Logs statement on the trail key uses
  the log-group encryption context, as the auditor modules do.
- `iam-access-control`: the unused-access analyzer is created with the
  `*_UNUSED_ACCESS` type, and the developer permissions boundary scopes
  S3 with `s3:ResourceAccount`.
- `org-governance`: the backup selection uses the default role's
  `service-role/` path.
- `ecr-hardened`: one lifecycle rule per tag prefix (`v`, `prod`,
  `release`), 30 images kept for each.
- `moderate/` and `high/` `org-scp-boundary` and `org-governance` pick
  GovCloud regions in the `aws-us-gov` partition.
- `rds-access-auditor` and `trust-policy-auditor` read the Organizations
  account `State` field, falling back to `Status`.
- The four auditor modules require AWS provider 6.0 or later, which their
  use of `aws_region.region` already needed.
- Every CMK sets `deletion_window_in_days` and every S3 lifecycle rule
  has a `filter`.
- `guardduty-org`: the three protections are set with
  `aws_guardduty_detector_feature` and
  `aws_guardduty_organization_configuration_feature` in place of the
  deprecated `datasources` block. Upgrading adds six resources to the
  plan and changes nothing in the account. The module requires AWS
  provider 5.21 or later.
- `ecr-hardened` README: pushing and pulling need no KMS permissions;
  the repository creator needs `kms:CreateGrant`, `kms:RetireGrant` and
  `kms:DescribeKey`.

## [2.0.2] - 2026-10-06

### Added
- Live data-plane proof (`proof/member/dataplane.tf`,
  `dataplane_probe.py`): an image pushed to `ecr-hardened` and a second
  one refused under the same tag, requests allowed and blocked by
  `waf-hardened` with the authorization header redacted in its log, and
  `rds-postgres-hardened` refusing connections without TLS and accepting
  IAM tokens. `audit_postgres_roles.sql` ran on RDS for the first time.
  13 of 13 checks passed and no module changed (`docs/LIVE-PROOF.md`).

## [2.0.1] - 2026-10-06

### Security
- Service-role trust policies now carry confused-deputy conditions, so the
  service can assume the role only for a resource in the deploying account:
  - `network-perimeter-vpc` (VPC Flow Logs role): `aws:SourceAccount` and
    `aws:SourceArn` for flow logs in this account and region.
  - `rds-postgres-hardened` (Enhanced Monitoring role): `aws:SourceAccount`
    and `aws:SourceArn` for this DB instance.
  - `trust-policy-auditor`, `rds-access-auditor`,
    `identity-center-access-auditor` and `stale-account-detector` (Lambda
    execution roles): `aws:SourceAccount`.

  Applied to a real account on 2026-10-06: the auditor Lambda ran, flow
  logs were delivered and Enhanced Monitoring published, each through its
  conditioned role. See `docs/LIVE-PROOF.md`. The other three auditor
  roles use the same Lambda trust and were not deployed in that run.

## [2.0.0] - 2026-10-05

### Fixed
- The four auditor modules take `reserved_concurrent_executions` (defaults
  unchanged; `-1` reserves none). Accounts at the 10-execution Lambda
  quota floor reject any reservation, which made the modules undeployable
  there.
- `identity-center-access-auditor`: the `sso-admin` and `identitystore`
  clients no longer follow `AWS_USE_FIPS_ENDPOINT`. IAM Identity Center
  has no FIPS endpoints in the commercial partition, so the Lambda could
  not reach it with the module's default settings.
- `rds-postgres-hardened`: `rds.force_ssl` sets
  `apply_method = "pending-reboot"`, which ends a parameter group diff
  that appeared on every plan.

### Changed
- **Breaking:** `stale-account-detector` no longer uses CloudTrail Lake,
  which AWS has closed to new customers. It now reports unused IAM
  passwords and access keys, unused roles (pipeline roles separately),
  Identity Center users with no sign-in, Identity Center access nobody
  uses, and idle AWS accounts, from IAM last-used data and CloudTrail
  event history. `activity_lookback_days` becomes `inactivity_days`
  (1 to 90); the event data store variables and output are removed;
  `member_role_name`, `ignored_role_names`, `lambda_role_arn` and
  `member_role_policy_json` are new. See the module README for the
  upgrade steps.
- CI: Gitleaks, Checkov, Trivy and zizmor now run from the shared
  `DustyStudy/DustyStudy` security-scan workflow (`security-scan.yml`)
  instead of copies in `ci.yml`. This drops `gitleaks-action`, which fails
  on PRs that bring in another repo's root commit. Trivy now scans
  dependencies as well as Terraform. `ci.yml` jobs get timeouts and a
  concurrency group.
- `iam-access-control`, `logging-monitoring` and `incident-notifications`
  move from `moderate/` into `modules/`. Their `moderate/` roots stay and
  now call the module, with `moved` blocks so existing state carries over
  without replacement. Roots that sourced the `moderate/` paths as modules
  (as `examples/` did) inherited a separate `provider "aws"` block, so a
  region, `assume_role` or `default_tags` set by the caller did not apply
  to them; source `modules/<name>` instead.

### Removed
- `docs/POAM-TEMPLATE.md`: CR26 replaced the provider POA&M with VDR/VER
  reporting, and the file said so itself.
- `docs/FEDRAMP-20X-CHEAT-SHEET.md`: general FedRAMP news rather than
  documentation of this library. Its repo-specific notes (Rev5 tracks,
  no OSCAL output) moved to `fedramp-20x/README.md`.

### Added
- Live proof: `proof/member` and `proof/management` deploy twelve modules
  to a real organization, and `proof/member/probe.py` checks them with
  real API calls. Results and limits are in `docs/LIVE-PROOF.md`. The
  provider allowlist gains `hashicorp/random` for the proof fixture.
- `stale-account-detector` README notes that CloudTrail Lake is closed to
  new customers.
- Provider supply-chain guard: `tests/python/test_provider_sources.py`
  fails CI when any `required_providers` source is not on an allowlist
  (`hashicorp/aws`, `hashicorp/archive`), catching typosquats such as
  the `kreuzwenker/docker` provider from the 2026-09 Graphalgo Terraform
  Registry campaign
  ([Aikido](https://www.aikido.dev/blog/graphalgo-terraform-go-modules)).
  `CONTRIBUTING.md` and `docs/control-mapping.md` now cover adding a
  provider and pinning providers in consumer roots with a committed lock
  file and `terraform init -lockfile=readonly` (SR-3, SR-11, CM-14, SI-7).

## [1.2.0] - 2026-09-30

### Added
- `identity-center-access-auditor`: flags permission sets whose inline
  policy allows a named privilege escalation action on a wildcard
  resource, such as `iam:PutRolePolicy`, `iam:AttachRolePolicy`,
  `iam:DeleteRolePermissionsBoundary`, `iam:PassRole` or
  `sso:CreateAccountAssignment`. Action patterns like `iam:Put*` are
  matched. Before this, only `AdministratorAccess` and `service:*`
  wildcards were caught. The list can be replaced with the new
  `escalation_actions` variable.
- `trust-policy-auditor`: daily detective audit of who can reach in from
  outside the account. It reports OIDC trust without a pinned `sub` or
  `aud` (graded for GitHub's subject formats, including immutable IDs),
  `"*"` and cross-account trust without `sts:ExternalId`, open Lambda
  function policies and public function URLs, and RAM shares outside the
  organization. Single account by default; `member_role_name` makes it
  organization-wide (AC-3, AC-6, AC-21, IA-5, SC-7).
- `rds-access-auditor`: daily detective audit of RDS and Aurora access.
  It reports publicly accessible databases (CRITICAL when a security
  group admits the internet on the database port), master passwords not
  managed in Secrets Manager, IAM database authentication off, TLS not
  enforced in the parameter group, and IAM policies granting
  `rds-db:connect` as any database user or as the master user. Ships
  `sql/audit_postgres_roles.sql`, a read-only review of PostgreSQL role
  grants, tested in CI against PostgreSQL 16 (AC-3, AC-6, IA-2, IA-5,
  SC-7, SC-8).

### Changed
- CI: every workflow is audited by zizmor, every Linux job starts with
  harden-runner in audit mode, and Dependabot waits 7 days before
  proposing an update.

## [1.1.0] - 2026-09-29

### Added
- `stale-account-detector`: weekly CloudTrail Lake query that reports
  organization accounts with no activity in N days (AC-2(3), CM-8).
- `identity-center-access-auditor`: daily detective audit of IAM
  Identity Center permission sets and assignments (AC-6(7)).
- Both modules came from aws-cloud-security-toolbox. Here they gain a
  `use_fips_endpoint` input (default `true`), plan-time `terraform test`
  suites, and pytest suites for their Lambdas (`tests/python/`).
- `org-scp-boundary`: `require_imdsv2` (default `false`) denies launching
  EC2 instances without IMDSv2 and denies switching back to IMDSv1.
- CI: a `Lambda unit tests (pytest, ruff)` job.

### Changed
- License changed from Apache 2.0 to MIT, matching the other repos.
  Releases up to and including 1.0.0 remain available under Apache 2.0.
- `fedramp-20x/`: removed the ten empty `ksi-*/` placeholder folders. The
  directory is a map from KSI clusters to modules and says so.
- `org-scp-boundary` also denies `config:DeleteDeliveryChannel` and
  `securityhub:DisableImportFindingsForProduct`. Both stop findings or
  configuration history from reaching the security account.

### Documentation
- `docs/PROOF.md`: what the tests, validation and scans verify, the
  numbers from the last run, how to reproduce them, and the gaps.
- README: module and test counts brought up to date.

### Fixed
- `stale-account-detector`: with `exempt_tag_key` set and
  `exempt_tag_value` left empty, only tags with an empty value exempted
  an account. The tag key alone now exempts, as documented.

## [1.0.0] - 2026-09-29

### Fixed
- **`config-conformance-pack` now actually enables AWS Config.** An
  earlier refactor removed the configuration recorder, its IAM role, the
  delivery channel, the recorder status and the Config service grants on
  the bucket, and passed the template file name to `template_body`. The
  module planned cleanly but could not work on apply. All of that is
  restored, and the delivery channel now encrypts with the module's CMK.
  A blank `config_bucket_name` again defaults to
  `aws-config-<account>-<region>`.

### Breaking
- `config-conformance-pack`: `conformance_pack_template` (a file name) is
  replaced by `conformance_pack_template_s3_uri` or
  `conformance_pack_template_body`. With neither set, Config is enabled
  without a conformance pack. The pack resource moved from
  `aws_config_conformance_pack.fedramp_moderate` to
  `aws_config_conformance_pack.this[0]`.

### Added
- `terraform test` suites for `org-cloudtrail`, `config-conformance-pack`,
  `guardduty-org`, `security-hub-org`, `iam-password-policy`,
  `account-baseline` and `org-scp-boundary`, run in CI on every PR. They
  plan against the real AWS provider with dummy credentials, so they need
  no AWS account.
- Architecture diagram in the README.

### Changed
- `org-cloudtrail` and `config-conformance-pack` build bucket ARNs from
  bucket names, so their bucket policies render in full at plan time.

### Security
- Documented Trivy suppressions for intentional designs, so the
  Security tab has no unexplained open alerts: the adopted-and-locked
  default VPC in `account-baseline` (`AVD-AWS-0101`, `AVD-AWS-0178`)
  and the `s3:*` ceiling in the developer permissions boundary
  (`AVD-AWS-0345`). Each suppression carries its rationale inline.

### Changed
- **FIPS endpoints everywhere.** Every root configuration (`moderate/`, `high/`,
  `examples/`) now sets `use_fips_endpoint = var.use_fips_endpoint` (default
  `true`), not only `high/`. Coverage was checked against the AWS SDK's endpoint
  rules and DNS in us-east-1, us-west-2, us-gov-west-1 and us-gov-east-1 for
  every service the modules call. A debug-logged plan confirmed the provider
  calls `sts-fips.us-east-1.amazonaws.com`. New README section on FIPS
  endpoints, including what to set when calling the modules from your own
  root.
- `trail_name` and `config_bucket_name` now reject dots, because S3 FIPS
  endpoints are virtual-hosted and don't support dotted bucket names.


### Fixed (FedRAMP accuracy audit, 2026-09-26)
- **IA-5 password policy now follows NIST SP 800-63B-4**, which FedRAMP's IA-5
  guidance points to. `iam-password-policy` and `account-baseline` default to a
  15-character minimum, no composition rules, and no periodic expiry;
  800-63B-4 says verifiers "SHALL NOT impose other composition rules" and "SHALL
  NOT require subscribers to change passwords periodically". Composition rules
  and `max_password_age` are opt-in variables. Removed variable descriptions
  claiming "FedRAMP requires >= 14 / <= 60 or 90 days / >= 24" (FedRAMP assigns
  none of those). **Behavior change:** existing deployments drop composition
  rules and expiry unless you set the new variables.
- **Backup policy couldn't run:** it targeted `FedRAMPComplianceVault`, which
  nothing created. `account-baseline` now creates it (CMK-encrypted, rotation
  on; `create_backup_vault`), and `org-governance` takes `backup_vault_name`.
  Added a real cross-region copy (`copy_destination_region`), because the policy
  said "cross-region compliance" but had no copy action. Corrected
  `backup_regions` (it sets where the plan runs, not replication) and the
  retention description (FedRAMP assigns no CP-9 value). Added a >= 120-day
  retention validation for AWS's cold-storage minimum.
- **FIPS endpoints:** the `high/` roots now set `use_fips_endpoint = true`
  (variable), since Class D MUST use validated crypto (`CMU-CSO-UVM`). Corrected
  the claim that only kms/ec2/sts have FIPS VPC endpoint service names: AWS
  lists many more (s3-fips, sqs-fips, dynamodb-fips, ...).
- Rewrote `docs/CONTINUOUS-MONITORING.md` for CR26 (quarterly CCM, VDR
  timeframes, SCN); it still described the pre-2026 monthly POA&M model.
  `POAM-TEMPLATE.md` is marked legacy (VER replaces provider POA&Ms).
- Checkov CKV_AWS_144 skips no longer claim replication is "handled" by the org
  backup policy or a DR baseline.
- Removed stale copies `moderate/docs/` and `moderate/fedramp-20x/` (they
  floated a nonexistent `KSI-AFR` cluster), and replaced `moderate/README.md`,
  an old copy of the root README, with a Moderate-track README.
- README: the High track description now matches what it changes.
- **`guardduty-org` failed `terraform validate` on every AWS provider v6
  release** the module allows: v6 removed `auto_enable` and made
  `auto_enable_organization_members` required. The module now sets it from a
  new `auto_enable_organization_members` variable (default `NEW`, matching the
  old behavior; `ALL` also covers existing members). `auto_enable = false`
  must now be paired with `"NONE"`, and a precondition says so. This also
  fixes `examples/management-account-baseline`.


### Security
- `modules/org-cloudtrail`: the trail bucket policy now pins CloudTrail's
  write and ACL-check statements to this trail's ARN (`aws:SourceArn`), so
  another account's trail can no longer deliver into the audit bucket, and
  denies non-TLS access. The access-log bucket now uses SSE-S3 (S3 server
  access logging cannot deliver to an SSE-KMS bucket, so logs were being
  dropped silently) and has the log-delivery and TLS-only bucket policy it
  was missing. The alert topic gains the topic policy CloudTrail requires,
  and the key policy allows `kms:Decrypt` for it.
- `modules/config-conformance-pack`: same access-log bucket fix (SSE-S3 +
  log-delivery policy), and TLS-only policies on both buckets.
- `modules/ssm-patching-hardened`: TLS-only bucket policy on patch logs.
- `modules/waf-hardened`: WAF logging now redacts the `authorization` and
  `cookie` headers so credentials/session tokens are not written to the
  log group in cleartext.
- `modules/eks-hardened`: control-plane logs go to a module-managed,
  KMS-encrypted log group with bounded retention (new
  `log_retention_days`, default 365). Previously EKS auto-created an
  unencrypted, never-expiring group.
- `modules/guardduty-org`, `moderate/incident-response/incident-notifications`,
  `moderate/logging-monitoring`, `moderate/iam-access-control`: SNS topics
  moved off the AWS-managed `alias/aws/sns` key, which EventBridge and
  CloudWatch cannot publish to (notifications were silently dropped), onto
  customer-managed keys. Topic policies now carry `aws:SourceArn` /
  `aws:SourceAccount` conditions.
- `moderate/iam-access-control`: the root-usage alert was a CloudWatch
  alarm on a custom metric nothing emitted, so it could never fire. It is
  now an EventBridge rule on root activity, as the README describes.
- `modules/org-scp-boundary`: also denies the current-name GuardDuty and
  Security Hub administrator-disassociation actions
  (`...FromAdministratorAccount`, distinct from the legacy `...FromMasterAccount`
  names), member deletion/stop-monitoring, `securityhub:BatchDisableStandards`
  and `cloudtrail:PutEventSelectors`.
- CI: third-party actions pinned to commit SHAs, checkouts no longer
  persist the token, and `security-events: write` is scoped to the one job
  that uploads SARIF.

### Added
- Compliance documentation: Customer Responsibility Matrix
  (`docs/CUSTOMER-RESPONSIBILITY-MATRIX.md`), coverage gap analysis
  (`docs/COVERAGE-GAPS.md`), POA&M starter template
  (`docs/POAM-TEMPLATE.md`), and continuous monitoring mapping
  (`docs/CONTINUOUS-MONITORING.md`)
- `docs/FEDRAMP-20X-CHEAT-SHEET.md` — plain-language rundown of the 2026
  "Consolidated Rules" terminology and timeline changes. This file was
  already referenced from two READMEs before it existed; it's now real.
- `fedramp-20x/ksi-cmt/`, `ksi-rpl/`, `ksi-piy/`, `ksi-scr/`, `ksi-ced/` —
  5 new KSI category folders, matching the finalized 10-cluster structure
  FedRAMP published for the 2026-06-24 20x Class B launch

### Changed
- Retired `fedramp-20x/ksi-cnbc/`: `KSI-CNBC` (Configuration and Network
  Boundary Controls) does not exist in FedRAMP's finalized 2026 KSI
  structure. Its scope split between `KSI-CNA` (network/traffic controls)
  and `KSI-SVC` (configuration drift, encryption). Remapped every
  `docs/control-mapping.md` entry that previously pointed to `KSI-CNBC-*`,
  and replaced placeholder numeric KSI IDs (`KSI-MLA-01`, etc.) across
  that file with FedRAMP's actual mnemonic indicator codes
  (`KSI-MLA-OSM`, etc.) where a page-level source could confirm them

## 2026-08-23

### Added
- 11 additional modules: `account-baseline`, `ecr-hardened`,
  `ecs-fargate-hardened`, `eks-hardened`, `fips-vpc-endpoints`,
  `network-perimeter-vpc`, `org-governance`, `org-scp-boundary`,
  `rds-postgres-hardened`, `ssm-patching-hardened`, `waf-hardened`
- `docs/NIST-800-53-REV5-MATRIX.md` — control-ID-oriented mapping across
  all modules
- Hardened CI pipeline (`ci.yml`): Gitleaks secret scanning, `terraform
  fmt`/tflint, Checkov (blocking) + Trivy (reporting)

### Fixed
- KMS key policies on `waf-hardened`, `ecs-fargate-hardened`,
  `network-perimeter-vpc`, and `ssm-patching-hardened` were missing the
  service-principal (or writer-role) grant needed for the encrypted
  resource to actually function — these are functional bugs, not just
  hardening gaps, and would have failed at deploy/runtime
- `fips-vpc-endpoints` defaulted to services with no genuine FIPS-suffixed
  VPC endpoint name, meaning the module silently created ordinary
  interface endpoints while being labeled FIPS-specific; corrected to
  only auto-suffix the services that actually have one (`kms`, `ec2`,
  `sts`), with the rest split into a separate, honestly-labeled variable
- `docs/NIST-800-53-REV5-MATRIX.md` contained three verified-inaccurate
  claims (S3 Object Lock enforcement, backup vault immutability, non-root
  container UID enforcement) that didn't match any module's actual code —
  rewritten using only claims checked directly against the implementation

## Initial release

- Core modules: `org-cloudtrail`, `config-conformance-pack`,
  `guardduty-org`, `security-hub-org`, `iam-password-policy`
- `moderate/iam-access-control`, `moderate/logging-monitoring`
- `high/example-tfvars` illustrating the parameter-override pattern
- `fedramp-20x/` KSI cross-reference
- Initial CI (`terraform fmt`/validate, tflint, Checkov)
