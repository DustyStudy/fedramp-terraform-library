# FedRAMP Terraform Library

**Start your FedRAMP build from 25 AWS modules that are already tested.**

FedRAMP control implementations get rebuilt by hand for every system, and a plan that passes `terraform validate` can still grant too much. This library gives you reusable Terraform modules for common controls, with tests that read the rendered IAM and bucket policies before anything is deployed. It is for teams on AWS, including GovCloud, that are pursuing FedRAMP Moderate, High or 20x.

The modules support your control implementation. They do not, by themselves, make a system [FedRAMP authorized](#good-to-know).

[Quick start](#quick-start) · [What you get](#what-you-get) · [How it works](#how-it-works) · [Proven](#proven) · [Docs](#documentation)

[![Release](https://img.shields.io/github/v/release/DustyStudy/fedramp-terraform-library)](https://github.com/DustyStudy/fedramp-terraform-library/releases/latest)
[![CI](https://github.com/DustyStudy/fedramp-terraform-library/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/fedramp-terraform-library/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/fedramp-terraform-library/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/fedramp-terraform-library)

A 110-second film (narrated):

https://github.com/user-attachments/assets/867a789e-5001-4879-9e3f-1247f56c8b13

<details>
<summary>Transcript</summary>

The same FedRAMP controls get rebuilt by hand, for every system. This code passes terraform validate. Everything looks
right. But inside, one permission is far too wide.

This is the FedRAMP Terraform Library. 25 shared modules that implement common controls. Made once, to fit together. One
set of modules, three tracks. Moderate. High: the same modules, with tighter values. And a map to the 10 FedRAMP 20x KSI
clusters.

At the top, organization guardrails deny switching off logging, or using unapproved regions. Activity goes to an
encrypted archive. And findings reach the people who respond.

Now, that permission from the opening. The tests read the rendered policy at plan time, before anything is deployed.
Caught. This IAM permission has to stay on one role path, and only for Lambda. 392 test runs and 531 Python tests run
again on every pull request.

And it was proven live. All 25 modules, in a test AWS GovCloud organization. All 145 checks passed.

Modules don't make you authorized. That still takes an assessment, a security plan, and people.

Free, and open source. Start with parts that have been tested.

The film shows v5.1.0. The too-wide permission was added on purpose, in a scratch copy, and the failure message is that
module's real test output, shortened. The guardrail, archive and findings shots are illustrations.

</details>

## Quick start

**Run a module's tests first.** This needs Terraform 1.12 or later and no AWS account: the tests plan with dummy credentials.

```sh
git clone --depth 1 --branch v5.1.0 https://github.com/DustyStudy/fedramp-terraform-library.git
cd fedramp-terraform-library/modules/org-cloudtrail
terraform init -backend=false
terraform test
```

```text
Success! 26 passed, 0 failed.
```

**Then call a module from your own configuration.** This one creates an organization-wide, KMS-encrypted CloudTrail trail:

```hcl
provider "aws" {
  region            = "us-gov-west-1"
  use_fips_endpoint = true # modules don't configure providers, so set this yourself
}

module "org_cloudtrail" {
  source          = "github.com/DustyStudy/fedramp-terraform-library//modules/org-cloudtrail?ref=v5.1.0"
  organization_id = "o-xxxxxxxxxx"
}
```

Run `terraform plan` from the management account or a CloudTrail delegated administrator, and review it before you apply. Applying creates real, billed resources: S3 data events are on by default and can cost a lot in busy accounts (`log_s3_data_events = false` turns them off).

Next: [use the library](docs/USING-THE-LIBRARY.md), or start from a composed [management-account or member-account baseline](examples/README.md).

## What you get

| You need | Modules |
|---|---|
| Organization guardrails | [`org-scp-boundary`](modules/org-scp-boundary/README.md), [`org-governance`](modules/org-governance/README.md) |
| Audit logs and alarms | [`org-cloudtrail`](modules/org-cloudtrail/README.md), [`logging-monitoring`](modules/logging-monitoring/README.md), [`incident-notifications`](modules/incident-notifications/README.md) |
| Threat detection and configuration checks | [`guardduty-org`](modules/guardduty-org/README.md), [`security-hub-org`](modules/security-hub-org/README.md), [`config-conformance-pack`](modules/config-conformance-pack/README.md) |
| Account and identity baseline | [`account-baseline`](modules/account-baseline/README.md), [`iam-access-control`](modules/iam-access-control/README.md), [`iam-password-policy`](modules/iam-password-policy/README.md) |
| Daily or scheduled access audits | [`identity-center-access-auditor`](modules/identity-center-access-auditor/README.md), [`trust-policy-auditor`](modules/trust-policy-auditor/README.md), [`rds-access-auditor`](modules/rds-access-auditor/README.md), [`stale-account-detector`](modules/stale-account-detector/README.md) |
| Traffic and secret-access detectors (off by default) | [`secret-access-burst-detector`](modules/secret-access-burst-detector/README.md), [`weak-tls-traffic-detector`](modules/weak-tls-traffic-detector/README.md) |
| Network perimeter | [`network-perimeter-vpc`](modules/network-perimeter-vpc/README.md), [`fips-vpc-endpoints`](modules/fips-vpc-endpoints/README.md), [`waf-hardened`](modules/waf-hardened/README.md) |
| Hardened workloads | [`eks-hardened`](modules/eks-hardened/README.md), [`ecs-fargate-hardened`](modules/ecs-fargate-hardened/README.md), [`ecr-hardened`](modules/ecr-hardened/README.md), [`rds-postgres-hardened`](modules/rds-postgres-hardened/README.md), [`ssm-patching-hardened`](modules/ssm-patching-hardened/README.md) |

- **Trace every module to a control.** The [control mapping](docs/control-mapping.md) lists NIST 800-53 Rev5 control IDs and 20x KSI IDs per module, ready to cite in your System Security Plan (SSP).
- **Use the same code in GovCloud.** ARNs follow the partition, and every test suite includes an `aws-us-gov` run.
- **Know what is left to do.** The [responsibility matrix](docs/CUSTOMER-RESPONSIBILITY-MATRIX.md) and [coverage gaps](docs/COVERAGE-GAPS.md) say what AWS covers, what this library automates and what stays a manual process.

See the [full catalog](docs/MODULES.md) for what each module does, plus three smaller components under `moderate/`.

## How it works

```mermaid
flowchart LR
  subgraph mgmt["Management / delegated admin account"]
    scp["org-scp-boundary<br/>org-governance"]
    trail["org-cloudtrail"]
    gd["guardduty-org"]
    sh["security-hub-org"]
  end
  subgraph member["Every member account, every region"]
    base["account-baseline<br/>iam-password-policy"]
    cfg["config-conformance-pack"]
    wl["Workload modules<br/>eks / ecs / rds / waf / vpc"]
  end
  scp -- "SCPs deny disabling logging<br/>and unapproved regions" --> member
  member -- "API activity" --> trail
  cfg -- "config history" --> s3[("KMS-encrypted<br/>S3 archive")]
  trail --> s3
  gd -- "findings >= Medium" --> sns["SNS / incident response"]
  member -- "findings" --> sh
```

One set of modules serves three tracks:

- **[`moderate/`](moderate/README.md)** and **[`high/`](high/README.md)** hold root configurations for the NIST SP 800-53 Rev5 baselines. High reuses the Moderate modules with tighter values, such as longer log and backup retention.
- **[`fedramp-20x/`](fedramp-20x/README.md)** maps the 10 Key Security Indicator (KSI) clusters to the modules that already produce evidence for them. It holds no Terraform.

## Proven

- **All 25 modules passed a live GovCloud run.** On 2026-12-24 they were deployed to a test AWS GovCloud (US) organization with FIPS endpoints, and [all 145 checks passed](docs/LIVE-PROOF.md#later-run-aws-govcloud-gaps-closed). The checks included blocked web attacks, a Fargate task with a logged ECS Exec session, and patching a real server. The result includes `fips-vpc-endpoints` updates made during the run and released in v5.1.0.
- **Sixteen modules ran in a commercial AWS organization** of four accounts, checked with real API calls. See the [live proof](docs/LIVE-PROOF.md).
- **392 `terraform test` runs and 531 Python tests pass** at v5.1.0, and CI reruns both on every pull request. See [what is verified, and what is not](docs/PROOF.md).
- **One real finding was followed to a verified fix**, from `trust-policy-auditor` output to a check in AWS and signed evidence. See the [runbook](docs/FINDING-TO-FIX.md).

The live runs used the maintainer's own organizations, not customer systems.

## Good to know

- **This is not an authorization.** An Authority to Operate (ATO) requires an agency sponsor, a 3PAO (Third Party Assessment Organization) assessment and an approved SSP. Treat this repo as a starting point for your control implementation evidence, not a substitute for the assessment. Modules come as-is with no warranty: review every variable, resource and IAM policy before you apply. Read the [full disclaimer](docs/COVERAGE-GAPS.md#disclaimer).
- **FIPS endpoints are on in the root configurations, not in the modules.** The roots under `moderate/`, `high/` and `examples/` default `use_fips_endpoint` to `true`. In your own root, set it on the provider. It protects AWS API calls; data-plane TLS is configured separately. See [FIPS endpoints](docs/USING-THE-LIBRARY.md#fips-endpoints).
- **Not everything was run live.** The Moderate, High and example roots were not applied as a whole, and nothing was deployed in `us-gov-east-1`. See the [full list](docs/LIVE-PROOF.md#not-covered).
- **Pin a release.** Use a tag or commit SHA in `source`, and read the [changelog](CHANGELOG.md) upgrade notes before you move. You can [verify a release](SECURITY.md#verifying-a-release).
- **Requirements:** Terraform 1.12 or later and AWS provider 6.x. You pay for the AWS resources the modules create.

## Documentation

- [Using the library](docs/USING-THE-LIBRARY.md): tracks, repository layout, pinning, FIPS endpoints
- [Module catalog](docs/MODULES.md) and [examples](examples/README.md)
- [Control mapping](docs/control-mapping.md) and [NIST 800-53 Rev5 matrix](docs/NIST-800-53-REV5-MATRIX.md)
- [Customer responsibility matrix](docs/CUSTOMER-RESPONSIBILITY-MATRIX.md), [coverage gaps](docs/COVERAGE-GAPS.md) and [continuous monitoring](docs/CONTINUOUS-MONITORING.md)
- [Verification record](docs/PROOF.md), [live proof](docs/LIVE-PROOF.md) and [finding-to-fix runbook](docs/FINDING-TO-FIX.md)
- [Changelog](CHANGELOG.md)

**Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md). Control mapping for new modules is especially welcome.

**Security:** report privately, as [SECURITY.md](SECURITY.md) describes, not in a public issue.

**License:** [MIT](LICENSE). Releases up to and including v1.0.0 were published under Apache License 2.0.
