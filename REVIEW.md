# Review rules

For Claude Code Review and `/code-review` on this repo. These are public Terraform modules
that consumers deploy to FedRAMP Moderate and High workloads in both the `aws` and
`aws-us-gov` partitions, plus Lambda auditors and `proof/` stacks applied in test accounts.
The worst failure here is a module that silently breaks in GovCloud or weakens a NIST SP
800-53 control for everyone who upgrades.

## Important

Mark a finding **Important** only when it is one of these:

- A hardcoded `arn:aws:` (or `amazonaws.com` where the DNS suffix applies) instead of
  `data.aws_partition.current.partition`, including in provider `assume_role` blocks and
  policy documents, or Lambda Python that builds an ARN or checks a partition without
  handling `aws-us-gov`.
- A missing FIPS endpoint where the module or root sets one (`use_fips_endpoint`, the
  `fips-vpc-endpoints` lists), a GovCloud region other than `us-gov-west-1` or
  `us-gov-east-1`, or a service, endpoint, API or condition key GovCloud does not offer.
- A KMS key without `enable_key_rotation = true`, with a `deletion_window_in_days` outside
  7-30 or not set, or a resource that falls back to the default `aws/s3` or `aws/ebs` key.
- An S3 bucket missing its public access block, versioning, server access logging, or the
  deny on `aws:SecureTransport = "false"`.
- A security group rule that allows `0.0.0.0/0` (or `::/0`) ingress on 22 or 3389.
- IAM wider than needed: a `Resource = "*"` or wildcard action a specific ARN would cover,
  a trust policy without `aws:SourceAccount`/`aws:SourceArn` or a pinned OIDC subject, a
  weakened SCP or permissions boundary in `org-scp-boundary` or `iam-access-control`, or a
  key policy broader than its services.
- A breaking change to a module's inputs or outputs (removed or renamed variable or output,
  a new required variable, a changed default that changes what gets deployed, stricter
  validation) without a `CHANGELOG.md` entry under `[Unreleased]` that says it is breaking.
- A workflow change that weakens hardening: an action not pinned to a full SHA, wider
  `permissions` than the top-level `contents: read`, `persist-credentials` not false, a
  harden-runner step removed, static AWS keys instead of OIDC, untrusted PR input in a
  `run:` line, or an `if:` on or a rename of a required job (`Terraform Format & TFLint`,
  `Module README tables (terraform-docs)`, `Terraform Module Tests`,
  `Lambda unit tests (pytest, ruff)`, `SQL role audit (PostgreSQL 16)`).

What broke before: `fips-vpc-endpoints` defaulted to `ec2-fips` and `sts-fips`, which do not
exist in `us-gov-west-1`, and missed the Secrets Manager and ECR FIPS endpoints (5.0.0);
`waf-hardened` accepted `scope = "CLOUDFRONT"` in `aws-us-gov` (5.0.0); `org-scp-boundary`
checked the SCP against the wrong size limit (5.0.0); `org-cloudtrail` passed the SNS topic
ARN as `sns_topic_name` (5.0.0); `account-baseline` accepted fractional KMS deletion windows
(5.0.0); the Logs Insights detectors left queries running past the Lambda timeout (5.0.0,
5.0.1); `route_findings.py` filed duplicate issues on a quick replay and reopened issues
closed as not planned (4.2.x).

## Evidence

Every finding names the file and line. A finding about an AWS API, endpoint, condition key,
GovCloud availability or IAM evaluation links the AWS documentation that shows it. A
breaking-change finding names the input or output and the consumer code that stops working.
No evidence, no finding.

## Skip

- Generated files: `requirements-dev.txt` hashes, `proof/member/dataplane/requirements.txt`,
  `.terraform.lock.hcl` files, and the terraform-docs tables between the `BEGIN_TF_DOCS` and
  `END_TF_DOCS` markers in module READMEs.
- Recorded proof output under `docs/proof/`.
- Anything `scripts/check.sh` or CI already checks: `terraform fmt`, terraform-docs tables,
  ruff, pytest, `terraform validate` and `terraform test`, TFLint, the SQL role audit,
  Checkov, Trivy, Gitleaks, zizmor, CodeQL.
- Wording and style preferences in prose that is factually right.

## Nits

Report at most 5 nits per review, and none once the PR has had a review/fix round. Never
block a merge on a nit.
