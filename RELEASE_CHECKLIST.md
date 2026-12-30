# Release checklist: v5.0.0

Release branch: `release/5.0.0` (cut from `main` at `54ada96`).
Scope: the CHANGELOG entries since v4.2.1: the new
`weak-tls-traffic-detector` module, opt-out and bring-your-own inputs for
low-cost GovCloud organizations, GovCloud support and a live run of all 25
modules, and dependency updates.
Process: `CONTRIBUTING.md` > Releasing (release PR, then a maintainer tags
`v5.0.0` on `main`; `release.yml` publishes).

Supported environments (from `versions.tf` and `ci.yml`): Terraform `>= 1.12`
(CI floor 1.12.0, latest 1.17.2), AWS provider `>= 6.0, < 7.0`, archive
provider `>= 2.4`, Lambda Python 3.12, commercial and GovCloud partitions.

Status: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner or an
external change), N/A.

| # | Criterion | Status | Evidence / blocker |
|---|-----------|--------|--------------------|
| 1 | `terraform fmt -check -recursive` passes | PASS | Local, release branch, 2026-12-06, and CI |
| 2 | TFLint (`--minimum-failure-severity=warning`) passes | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517 (not run locally) |
| 3 | Module README tables match terraform-docs | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517 |
| 4 | Every module and root validates; `terraform test` passes at floor and latest versions | PASS (local) | Release branch, TF 1.16.6: `terraform validate` 39/39 directories; `terraform test` 379 runs in 29 directories, all pass (`identity-center-access-auditor` on a rerun). Floor (TF 1.12.0) and latest (TF 1.17.2) legs pass in PR DustyStudy/fedramp-terraform-library#126 at `f6daf93` |
| 5 | Committed root lock files complete | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517 |
| 6 | Lambda/script unit tests and ruff pass | PASS | Release branch: pytest 525 passed, `ruff check` clean |
| 7 | SQL role audit passes on PostgreSQL 16 | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517 |
| 8 | Security Scan (gitleaks, Checkov, Trivy, zizmor) and CodeQL pass; no open code-scanning, Dependabot or secret-scanning alerts | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517; alert APIs returned 0 open for all three, 2026-12-06 |
| 9 | Independent security review of the release diff: no open blocker or should-fix | PASS | Review of `v4.2.1..54ada96` (`proof/` excluded): 0 blockers, no should-fix item left open, one minor item accepted (`secret-access-burst-detector` has no deadline on its Logs Insights poll in v5.0.0) |
| 10 | Docs consistent: CHANGELOG, module READMEs, links, `?ref=` pins | PASS | `?ref=v5.0.0` in README, `stale-account-detector` README and SECURITY.md; no `v4.2.1` pin left outside history |
| 11 | Release PR: CHANGELOG `[5.0.0]` section with upgrade notes, README `?ref=v5.0.0`, README test summary | PASS | `release.yml`'s awk extracts the 5.0.0 section (upgrade notes first) |
| 12 | Full CI green on the release PR head | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517: all 13 checks pass. This docs-only checklist commit reruns CI before merge |
| 13 | Live checks of changed behaviour | PASS (partial) | All 25 modules deployed and probed in a GovCloud test organization on 2026-12-06, 112/116 checks, misses explained (`docs/LIVE-PROOF.md`). The dotted-bucket check and query deadline in `weak-tls-traffic-detector` and the exemption wildcard check in `org-governance` are covered by tests only. The ELB log path of `weak-tls-traffic-detector` has not run against real ALB/NLB logs |
| 14 | Tag `v5.0.0` and `release.yml` publishes attested assets | PASS | Release PR squash-merged as `b3d3314` (tree identical to the CI-tested head `db496e1`); annotated tag `v5.0.0` on `b3d3314`; release run 47719777905 succeeded; immutable release published 2026-12-07 00:03 UTC with `fedramp-terraform-library-5.0.0.tar.gz`, `SHA256SUMS`, `sbom.spdx.json`; `gh release verify v5.0.0` verified the attestations. The CHANGELOG section is dated 2026-12-06 (UTC 2026-12-07 at publication) |

## Decisions

- Version 5.0.0 (major): `fips-vpc-endpoints` now rejects a non-`-fips`
  name in `fips_endpoint_services` and needs
  `ec2:DescribeVpcEndpointServices` at plan. Stricter validation on a few
  existing inputs is listed in the upgrade notes. With default inputs no
  module changes resources on upgrade.

## Mocked or local-only checks

- pytest mocks boto3 and the GitHub API.
- `terraform test` plans against the real AWS provider with dummy
  credentials.

## AWS resources created for this run

None for the release itself. The GovCloud live run created and
destroyed its own stacks; see `docs/LIVE-PROOF.md`.
