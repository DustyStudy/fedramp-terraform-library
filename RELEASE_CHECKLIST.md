# Release checklist: v5.0.0

Release branch: `release/5.0.0` (cut from `main` at `54ada96`).
Scope: the `[Unreleased]` CHANGELOG entries since v4.2.1 (#116 to #125):
the new `weak-tls-traffic-detector` module (#121), opt-out and
bring-your-own inputs for low-cost GovCloud organizations (#122), the
GovCloud fixes and live run of all 25 modules (#125), dependency bumps, and
fixes from the release review below. The v4.2.0 tracker is in git history
(`v4.2.0:RELEASE_CHECKLIST.md`).
Process: `CONTRIBUTING.md` > Releasing (release PR, then a maintainer tags
`v5.0.0` on `main`; `release.yml` publishes). The owner asked for the
major release on 2026-12-06.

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
| 4 | Every module and root validates; `terraform test` passes at floor and latest versions | PASS (local) | Release branch, TF 1.16.6: `terraform validate` 39/39 directories; `terraform test` 379 runs in 29 directories, all pass. `identity-center-access-auditor` failed 1 run once while another test run shared the plugin cache, and passed 13/13 on rerun (the intermittent archive-provider crash). Floor (TF 1.12.0) and latest (TF 1.17.2) legs pass in PR DustyStudy/fedramp-terraform-library#126 at `f6daf93` |
| 5 | Committed root lock files complete | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517 |
| 6 | Lambda/script unit tests and ruff pass | PASS | Release branch: pytest 525 passed, `ruff check` clean |
| 7 | SQL role audit passes on PostgreSQL 16 | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517 |
| 8 | Security Scan (gitleaks, Checkov, Trivy, zizmor) and CodeQL pass; no open code-scanning, Dependabot or secret-scanning alerts | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517; alert APIs returned 0 open for all three, 2026-12-06 |
| 9 | Independent security review of the release diff: no open blocker or should-fix | PASS | #125 had two Codex reviews (findings fixed in the PR). An Opus review of `v4.2.1..54ada96` (proof/ excluded) found 0 blockers, 2 should-fix and 5 nits, all fixed below (R1-R7) |
| 10 | Docs consistent: CHANGELOG, module READMEs, links, `?ref=` pins | PASS | `?ref=v5.0.0` in README, `stale-account-detector` README and SECURITY.md; no `v4.2.1` pin left outside history |
| 11 | Release PR: CHANGELOG `[5.0.0]` section with upgrade notes, README `?ref=v5.0.0`, README test summary | PASS | `release.yml`'s awk extracts the 5.0.0 section (upgrade notes first) |
| 12 | Full CI green on the release PR head | PASS | PR DustyStudy/fedramp-terraform-library#126 at `f6daf93`: pipeline 47718433449, Security Scan 47718433721, CodeQL 47718433517: all 13 checks pass. This docs-only checklist commit reruns CI before merge |
| 13 | Live checks of changed behaviour | PASS (partial) | All 25 modules deployed and probed in a GovCloud test organization on 2026-12-06, 112/116 checks, misses explained (`docs/LIVE-PROOF.md`). The review fixes R1, R2, R5 and R7 are covered by tests only. The ELB log path of `weak-tls-traffic-detector` has not run against real ALB/NLB logs |
| 14 | Tag `v5.0.0` and `release.yml` publishes attested assets | PASS | Owner asked for the release 2026-12-06. #126 squash-merged as `b3d3314` (tree identical to the CI-tested head `db496e1`); annotated tag `v5.0.0` on `b3d3314`; release run 47719777905 succeeded; immutable release published 2026-12-07 00:03 UTC with `fedramp-terraform-library-5.0.0.tar.gz`, `SHA256SUMS`, `sbom.spdx.json`; `gh release verify v5.0.0` verified the attestations. The CHANGELOG section is dated 2026-12-06 (UTC 2026-12-07 at publication); immutable notes, left as is |

## Decisions

- Version 5.0.0 (major): `fips-vpc-endpoints` now rejects a non-`-fips`
  name in `fips_endpoint_services` and needs
  `ec2:DescribeVpcEndpointServices` at plan. Stricter validation on a few
  existing inputs is listed in the upgrade notes. With default inputs no
  module changes resources on upgrade.

## Findings

| ID | Source | Severity | Status | Summary |
|----|--------|----------|--------|---------|
| R1 | Opus review of v4.2.1..54ada96 | should-fix | Fixed | `weak-tls-traffic-detector` accepted dotted `elb_log_bucket` names, which S3 FIPS (virtual-hosted) endpoints cannot serve. Now rejected like `org-cloudtrail`; test `dotted_bucket_is_rejected` |
| R2 | same | should-fix (docs) | Fixed | No upgrade notes for a major release. Added `### Upgrade notes` covering the breaking change, the new plan permission, stricter validation and state moves |
| R3 | same | nit (docs) | Fixed | CHANGELOG missed `unused_access_analyzer_arn` returning null and `backup_vault_kms_key_deletion_window_in_days` |
| R4 | same | nit | Fixed | Older ALB connection log lines with no load-balancer field folded every ALB into one finding; the ID now comes from the object name. Test `test_old_alb_lines_take_the_load_balancer_from_the_object_name` |
| R5 | same | nit | Fixed | The Logs Insights poll had no deadline and left a query running after a Lambda timeout. It now stops the query before the timeout (`logs:StopQuery` added to the role, no resource type). Test `test_query_running_near_the_timeout_is_stopped` |
| R6 | same | nit (docs) | Fixed | `use_fips_endpoint` now says FIPS endpoints for Logs and Security Hub exist only in US commercial regions and GovCloud |
| R7 | same | nit | Fixed | `org-governance` `iam_user_exempt_principal_arns` blocked a leading `*` but not `?`, so `role/?*` exempted every role. Test `rejects_single_char_wildcard_any_role_exemption` |
| R8 | Same review, noticed during the R5 fix | nit | Accepted, follow-up | `secret-access-burst-detector` has the same unbounded Logs Insights poll; not changed in this release |

## Mocked or local-only checks

- pytest mocks boto3 and the GitHub API.
- `terraform test` plans against the real AWS provider with dummy
  credentials.

## AWS resources created for this run

None for the release itself. The GovCloud live run (#125) created and
destroyed its own stacks; see `docs/LIVE-PROOF.md`.
