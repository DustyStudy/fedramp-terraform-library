# trust-policy-auditor

Audits who can reach into your AWS accounts from outside them, on a
schedule: IAM role trust policies (OIDC and cross-account), Lambda
function policies, and RAM resource shares. **Detective only**. It never
edits a policy or share, because cutting off a deploy pipeline or a vendor
integration by surprise is its own incident. A human reviews and fixes.

## The risk this targets

Most cloud intrusions now start with identity, not the network. Three
patterns come up again and again:

- A role that trusts GitHub Actions through OIDC with no `sub` condition,
  or a wildcard in it. Any workflow in any repository (or in any
  repository of your organization) can then get your credentials.
- A role or function that trusts `"*"` or an account nobody recognizes,
  left over from a proof of concept or a vendor trial.
- A vendor role that is configured "correctly", with an External ID, but
  that anyone holding the vendor's own AWS credentials can assume from
  anywhere. In October 2026 an attacker used Qubole's AWS account to
  assume roles in many customer accounts, most of them unused, then read
  Secrets Manager, SSM parameters and Lambda environment variables and
  copied S3 buckets
  ([Wiz](https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild)).
  Every request carried the right External ID.
- A resource share or Lambda permission that quietly reaches outside the
  organization.

SCPs can stop some of this from being created (see
[aws-org-guardrails](https://github.com/DustyStudy/aws-org-guardrails) for
a resource-sharing SCP), but they can't read what a trust policy says.
This module does.

## What it reports

| Check | Finding | Severity |
|---|---|---|
| OIDC trust | GitHub trust with no `sub` condition | CRITICAL |
| | `sub` wildcard in the owner (`repo:*`, `repo:acme*/...`) | CRITICAL |
| | `sub` wildcard in the repository (`repo:acme/*`) | HIGH |
| | Other OIDC provider (EKS, Cognito, ...) with no `sub` condition | HIGH |
| | No `aud` condition | HIGH |
| | `sub` wildcard in the branch, environment or pull request (`repo:acme/app:*`), other than the pull request number of a workflow-pinned `sub` | MEDIUM |
| | Owner and repository IDs not pinned in the `repo:OWNER@ID/REPO@ID` format | LOW |
| | GitHub trust pinned to a branch, tag or pull request whose `sub` doesn't name the workflow file (`job_workflow_ref`) | LOW |
| Cross-account trust | `Principal: "*"` with no `aws:PrincipalOrgID`, account or ARN condition | CRITICAL |
| | An account outside the organization, with no `sts:ExternalId` condition, or one that admits any value (`StringLike "*"`, negated, `Null`, `...IfExists`) | HIGH |
| | An account outside the organization, with no `aws:SourceIp` or `aws:SourceVpce` condition that narrows where it calls from | MEDIUM |
| | An account outside the organization named as a whole (`123456789012` or `arn:...:root`) rather than one role | LOW |
| Unused outside trust | A role trusting an account outside the organization, not used in `unused_role_days` (default 90) | MEDIUM |
| Lambda function policy | `Principal: "*"` with no source or organization condition | CRITICAL |
| | Public function URL (`AuthType NONE`) | HIGH |
| | An account outside the organization can invoke it | HIGH |
| | A service principal with no `aws:SourceArn` or `aws:SourceAccount` (confused deputy) | MEDIUM |
| RAM share | Shared with an account outside the organization | HIGH |
| | Allows principals outside the organization | MEDIUM |

`sub` patterns are only treated as wildcards under a `*Like` operator.
Under `StringEquals`, a `*` is a literal character and matches nothing
else. Condition keys are compared case-insensitively, as IAM does.

One wildcard is not reported: the pull request number of a workflow-pinned
`sub`, `repo:acme/app:pull_request:job_workflow_ref:acme/app/PATH@refs/pull/*/merge`
with no other `*` or `?`. GitHub writes `job_workflow_ref`, so behind that
literal prefix the `*` can only vary the number, which a `pull_request`
`sub` with no wildcard admits anyway.

The workflow-pin finding is reported only when the trust has no other
OIDC finding. A `sub` pinned to a branch matches every workflow file on
that branch, so anyone who can push a workflow there can assume the
role; the October 2026 GhostAction campaign did that with stolen
maintainer tokens
([Socket](https://socket.dev/blog/ghostaction-cloud-credentials)). A
`sub` pinned to a deployment environment is not reported, because the
environment's protection rules decide which runs reach it.

To pin the workflow, add `job_workflow_ref` to the repository's OIDC
subject template (`PUT /repos/{owner}/{repo}/actions/oidc/customization/sub`)
and match the resulting `sub`. IAM evaluates only the `amr`, `aud`,
`email`, `oaud` and `sub` keys for GitHub
([IAM docs](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html#condition-keys-wif)),
so a separate `token.actions.githubusercontent.com:job_workflow_ref`
condition never matches and the role can't be assumed at all; the
finding says so when it sees one.

The network, whole-account and unused checks apply to every account
outside the organization, including those in `trusted_account_ids`: an
External ID is not a secret (it is logged in CloudTrail and stored by the
vendor), so it does not help once the vendor itself is breached.
`trusted_account_ids` silences only the missing-External-ID finding and the
Lambda and RAM findings. Ranges that together cover every address
(`0.0.0.0/0`, `::/0`, or halves adding up to them), any wildcard
(`vpce-*`), a negated operator and `...IfExists` don't count as narrowing.
A `Principal: "*"` pinned by `aws:PrincipalAccount` or `aws:PrincipalArn`
is checked as the account or role it names. If
you limit the vendor with an SCP instead, such as `DenyVendorOffNetwork`
in [aws-org-guardrails](https://github.com/DustyStudy/aws-org-guardrails),
this module can't see it and still reports the trust.

Last use comes from `iam:GetRole`, called only for roles that trust an
account outside the organization. IAM keeps it for 400 days, so
`unused_role_days` can be at most 400 and a role with no recorded use is
reported by its age, up to that window.

A condition only counts when it restricts the caller. `Principal: "*"`
or a service principal is still reported when its only condition is
negated (`StringNotEquals`), is `Null` alone, or matches everyone (`"*"`,
or an ARN pattern open to any account such as `arn:aws:iam::*:role/*`).
`...IfExists` and `ForAllValues` count only when the key is certain to be
in the request: `aws:PrincipalAccount` and `aws:PrincipalArn` always are,
and any key is when the statement also sets `Null` to `false` for it. A
value with a policy variable is reported for review by hand.

Findings go to one SNS summary, grouped by severity. A clean, complete
run sends nothing. An account the Lambda couldn't reach, a region that
failed part way, and any account left when the 15-minute run was about to
time out are listed under "Not scanned" rather than left out, so a
failure never looks clean; findings from everything else are still
reported. A report over the SNS size limit is cut at the least severe end
and says so, and a failed publish fails the invocation.

A failed invocation is not retried (a retry would repeat the whole scan).
It lands in the dead-letter queue, and two CloudWatch alarms, on the
Lambda's `Errors` metric and on the queue's depth, notify the same SNS
topic. The queue alarm stays in alarm until the queue is emptied.

## Routing findings to owners

The SNS summary names no owner and keeps no state: the same finding
arrives every day until someone fixes it. `scripts/route_findings.py`
turns the Lambda's response into one GitHub issue per finding, in the
repository that owns the resource. It runs outside the Lambda, wherever
you have a GitHub token, and uses only the Python standard library. It
makes no AWS calls and never edits a policy, so the module stays
detective only.

```sh
# <name_prefix>-audit. Invoking it also sends the usual SNS summary.
aws lambda invoke --function-name trust-policy-auditor-audit \
  --cli-read-timeout 900 response.json

export GITHUB_TOKEN=...                  # Issues read and write on every owner repository
python modules/trust-policy-auditor/scripts/route_findings.py response.json \
  --owners owners.json --default-repo acme/security-triage
```

`owners.json` maps resource globs to repositories. The first match in
file order wins, and anything unmatched goes to `--default-repo`:

```json
{
  "arn:*:iam::*:role/deploy-*": "acme/platform",
  "arn:*:lambda:*:111122223333:function:*": "acme/payments"
}
```

- Each finding gets a fingerprint (a hash of its check, account, resource
  and detail), stored in a hidden comment on the first line of the issue
  body. An open issue with that fingerprint is left alone, one closed as
  completed is reopened with a comment, one closed as not planned stays
  closed, and only a finding with no issue gets a new one. Running it
  again on the same file creates nothing.
- Existing issues are found by listing every issue in the owner
  repository and keeping those that carry the `trust-policy-finding`
  label, then fetching by number the issues created after the newest one
  listed. Live, the listing (with or without its `labels` filter) left
  out a new issue for up to 9 seconds, so a replay straight after a run
  filed a duplicate; fetching by number returned it at once. Search is
  not used for the same reason. The cost of a run therefore grows with
  the number of issues in the owner repository.
- The label is created on first use. Only an issue that carries it
  counts, because anyone who can open an issue can write a fingerprint
  into it, and only people with triage rights can set a label. A new
  issue that comes back without the label is reported as a failure,
  because the next run could not find it and would file it again.
- It never closes an issue. Accounts the Lambda could not scan report
  nothing, so closing what is missing would close real work; they are
  printed as a warning. Close an issue from the pull request that fixes
  it (`Closes #N`).
- `--dry-run` prints where each finding would go and makes no network
  calls. Exit codes: 0 done, 1 a GitHub call failed (the rest of that
  repository's findings are skipped, other repositories are still
  handled, and a rerun picks up what was missed), 2 unusable input or
  arguments. `GITHUB_API_URL` overrides the API base and must be
  `https`. Redirects are refused, so the token is only ever sent to that
  base.

Limits:

- Issue text holds account IDs and ARNs. Route to private repositories.
- The whole response is routed: every finding in it gets an issue. Run
  with `--dry-run` first, or filter the file with `jq`.
- The fingerprint includes the detail text, so an auditor release that
  rewords a finding opens a second issue for it.
- To accept a risk, close the issue as "not planned"; it stays closed
  while the auditor keeps reporting the finding. An issue closed as
  completed while the auditor still reports the finding is reopened on
  the next run.
- The script believes the file it is given. Replaying an old response
  after a fix reopens the issue.
- Nothing stops two runs at the same moment from both creating an issue.
  Run it from one place.
- If two closed issues carry the same fingerprint and the label, the newer
  one decides: it is reopened, or left closed if not planned. Take the label off a duplicate when you close it.
- Keep the first line of the issue body; without it the next run opens a
  new issue.
- Redirects are refused, so a renamed or transferred owner repository
  fails with `301` until the owners map (or `--default-repo`) names its
  new location. A token GitHub rejects (`401`) stops the run at once.

[docs/FINDING-TO-FIX.md](../../docs/FINDING-TO-FIX.md) walks one finding
through routing, fix, verification and evidence, and says which of those
steps have been run live.

## Using Terraform

Single account:

```hcl
module "trust_policy_auditor" {
  source = "../../modules/trust-policy-auditor"

  notification_email = "you@example.com"
  regions            = ["us-east-1", "us-west-2"]
}
```

Whole organization: deploy in the management account or a delegated
administrator (the Lambda needs `organizations:ListAccounts`), and give
each member account a read-only role for it to assume.

```hcl
module "trust_policy_auditor" {
  source = "../../modules/trust-policy-auditor"

  notification_email  = "you@example.com"
  regions             = ["us-east-1", "us-west-2"]
  member_role_name    = "trust-policy-audit-read"
  trusted_account_ids = ["111122223333"] # a vendor you've reviewed
}

# In each member account (for example with a provider alias per account):
resource "aws_iam_role" "trust_policy_audit_read" {
  name = "trust-policy-audit-read"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = module.trust_policy_auditor.lambda_role_arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "trust_policy_audit_read" {
  role   = aws_iam_role.trust_policy_audit_read.id
  policy = module.trust_policy_auditor.member_role_policy_json
}
```

An existing read-only audit role works too, if it allows
`iam:ListRoles`, `iam:GetRole`, `lambda:ListFunctions`, `lambda:ListAliases`,
`lambda:ListVersionsByFunction`, `lambda:GetPolicy`,
`ram:GetResourceShares` and `ram:GetResourceShareAssociations` and trusts
the Lambda role.

`use_fips_endpoint` defaults to `true`. In commercial AWS every API it calls
resolves to a FIPS endpoint in us-east-1, us-east-2 and us-west-2. Check the
regions you list in `regions` if you add others.

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1` with
`use_fips_endpoint = true` on 2026-12-06: 14 resources, every ARN in the
`arn:aws-us-gov:` partition. Set `regions` to GovCloud regions, for example
`["us-gov-west-1", "us-gov-east-1"]`. FIPS endpoints for STS, IAM, Lambda, RAM, Organizations and SNS were
checked for `us-gov-west-1`. With FIPS on, IAM resolves to `iam.us-gov.amazonaws.com`, Lambda to
`lambda-fips.us-gov-west-1.amazonaws.com`, and the others to their regional
`us-gov-west-1` hosts, which are the FIPS endpoints in that partition.
Deployed and probed in a test GovCloud organization on 2026-12-06 and
2026-12-24.

Live results: see docs/LIVE-PROOF.md.

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| AC-3, AC-6, AC-21, IA-5, SC-7 | KSI-IAM-SNU, KSI-IAM-ELP |

Supports the review of non-user authentication (OIDC federation for
pipelines) and of access granted across the authorization boundary.
Detective only: a human still decides what to change.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| code_signing_config_arn | Optional ARN of an existing aws_lambda_code_signing_config to enforce on this function. Leave null to skip. | `string` | `null` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| member_role_name | Name of a read-only role to assume in every other active account of the organization. Empty scans only the account the module is deployed in. The role must trust this module's Lambda role (output lambda_role_arn) and allow the actions in output member_role_policy_json. | `string` | `""` | no |
| name_prefix | Prefix used for naming all resources created by this module. | `string` | `"trust-policy-auditor"` | no |
| notification_email | Optional email address to subscribe to the SNS topic. Leave empty to skip. | `string` | `""` | no |
| regions | Regions to audit Lambda function policies and RAM shares in. Empty means the region the module is deployed in. IAM roles are global and always audited. | `list(string)` | `[]` | no |
| reserved_concurrent_executions | Concurrency reserved for the Lambda. Set -1 to reserve none: accounts at the 10-execution quota floor (new and sandbox accounts) reject any reservation. 0 is rejected because it throttles every run. | `number` | `2` | no |
| schedule_expression | EventBridge schedule expression controlling how often the audit runs. | `string` | `"rate(1 day)"` | no |
| trusted_account_ids | Accounts outside the organization to treat as trusted, such as a vendor you've reviewed. Their roles aren't reported for a missing sts:ExternalId, and their Lambda and RAM access isn't reported; trust in them is still reported when it has no network condition, names the whole account, or is unused. | `list(string)` | `[]` | no |
| unused_role_days | Days without use after which a role trusting an account outside the organization is reported. | `number` | `90` | no |
| use_fips_endpoint | Make the Lambda's AWS SDK calls through FIPS 140 validated endpoints (sets AWS_USE_FIPS_ENDPOINT). Default true, matching the provider setting in this library's root configurations. | `bool` | `true` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| lambda_function_arn | ARN of the auditor Lambda function. |
| lambda_role_arn | ARN of the auditor's execution role. Member-account roles named by member_role_name must trust it. |
| member_role_policy_json | Read-only permissions the member-account role needs. Attach it to the role named by member_role_name in each account. |
| sns_topic_arn | ARN of the SNS topic used for audit notifications. |
<!-- END_TF_DOCS -->

## Notes

- Without `organizations:ListAccounts` (for example, deployed in a member
  account), "outside the organization" can't be known. Those checks are
  skipped and every run sends a report that says so; the OIDC and `"*"`
  checks still run. An account that isn't in an organization treats every
  other account as outside.
- Service-linked roles and SAML federation are skipped: AWS manages the
  first, and SAML trust is governed by your identity provider.
- False positives are expected. A vendor role without an `sts:ExternalId`
  is reported even if you trust the vendor; add reviewed vendors to
  `trusted_account_ids`. A vendor that publishes no source ranges can't
  meet the network check; the finding stays until you accept the risk.
- This complements [`org-scp-boundary`](../org-scp-boundary/) and
  [`identity-center-access-auditor`](../identity-center-access-auditor/),
  which cover what principals may do and how people get access. This
  module covers who outside the account can become a principal.
