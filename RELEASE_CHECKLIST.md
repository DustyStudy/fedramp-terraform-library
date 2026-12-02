# Release checklist: v4.2.0

Release branch: `release/4.2.0` (cut from `main` at `59bd2c2`).
Scope: the `[Unreleased]` CHANGELOG entries, PRs #97 to #114, merged after
v4.1.0: `trust-policy-auditor` `scripts/route_findings.py` (new), the
workflow-pinned pull-request `sub` fix, the `iam-access-control`
`logs:GetQueryResults` scoping, dependency bumps and the FINDING-TO-FIX
runbook. The v4.1.0 tracker is in git history (`v4.1.0:RELEASE_CHECKLIST.md`).
Process: `CONTRIBUTING.md` > Releasing (release PR, then a maintainer tags
`v4.2.0` on `main`; `release.yml` publishes). Merging to `main`, tagging and
publishing need the owner's approval.

Supported environments (from `versions.tf` and `ci.yml`): Terraform `>= 1.12`
(CI floor 1.12.0, latest 1.17.2), AWS provider `>= 6.0, < 7.0`, archive
provider `>= 2.4`, Lambda Python 3.12, commercial and GovCloud partitions.
`route_findings.py`: Python 3.12, standard library only, GitHub REST API.

Status: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner or an
external change), N/A.

| # | Criterion | Status | Evidence / blocker |
|---|-----------|--------|--------------------|
| 1 | `terraform fmt -check -recursive` passes | PASS | Fresh clone of `6b2e9e8`, 2026-12-01, and CI |
| 2 | TFLint (`--minimum-failure-severity=warning`) passes | PASS | PR DustyStudy/fedramp-terraform-library#115 at `6b2e9e8`: pipeline 46805805870, Security Scan 46805806105, CodeQL 46805805817 (not run locally) |
| 3 | Module README tables match terraform-docs | PASS | PR DustyStudy/fedramp-terraform-library#115 at `6b2e9e8`: pipeline 46805805870, Security Scan 46805806105, CodeQL 46805805817 |
| 4 | Every module and root validates; `terraform test` passes at floor and latest versions | PASS | Fresh clone of `6b2e9e8`, TF 1.16.6: `terraform validate` 39/39 directories; `terraform test` 254 runs, 254 passed, 28 directories. CI: floor (TF 1.12.0, AWS 6.0.0) and latest (TF 1.17.2) legs pass |
| 5 | Committed root lock files complete | PASS | PR DustyStudy/fedramp-terraform-library#115 at `6b2e9e8`: pipeline 46805805870, Security Scan 46805806105, CodeQL 46805805817. Local init also writes an untracked `high/account-baseline/tests/legacy/.terraform.lock.hcl` (not a root, not checked by CI); pre-existing, not in scope |
| 6 | Lambda/script unit tests and ruff pass | PASS | Fresh clone of `6b2e9e8`: pytest 474 passed (465 at baseline + 9 new regression tests; boto3 and GitHub mocked), `ruff check` clean; CI pytest + ruff pass |
| 7 | SQL role audit passes on PostgreSQL 16 | PASS | PR DustyStudy/fedramp-terraform-library#115 at `6b2e9e8`: pipeline 46805805870, Security Scan 46805806105, CodeQL 46805805817 |
| 8 | Security Scan (gitleaks, Checkov, Trivy, zizmor) and CodeQL pass; no open code-scanning, Dependabot or secret-scanning alerts | PASS | PR DustyStudy/fedramp-terraform-library#115 at `6b2e9e8`: pipeline 46805805870, Security Scan 46805806105, CodeQL 46805805817; alert APIs returned 0 open for all three, 2026-12-01 |
| 9 | Independent security review of the release diff: no open blocker or should-fix | PASS | Two Opus reviews (v4.1.0..main, then the fix commit 211ea7a). 0 blockers; findings R1-R12 below fixed or accepted. Wildcard-sub relaxation: no bypass found (counterexamples run). Workflow changes are a SHA-pinned harden-runner bump; no `permissions:` change |
| 10 | Docs consistent: CHANGELOG, module READMEs, links, `?ref=` pins | PASS | `trust-policy-auditor` README and `docs/FINDING-TO-FIX.md` updated for not-planned, redirects, exit codes; no `v4.1.0` pins left outside history and proof |
| 11 | Release PR: CHANGELOG `[4.2.0]` section, README `?ref=v4.2.0`, README test summary | PASS | `release.yml`'s awk extracts 81 lines (Upgrade notes, Added, Fixed) for 4.2.0 |
| 12 | Full CI green on the release PR head | PASS | PR DustyStudy/fedramp-terraform-library#115 at `6b2e9e8`: pipeline 46805805870, Security Scan 46805806105, CodeQL 46805805817: all 13 checks pass. Docs-only commits after `6b2e9e8` rerun CI before merge |
| 13 | Live checks of changed behaviour | PASS (partial, see notes) | `iam-access-control`: read-only `iam:SimulateCustomPolicy` (partition `aws`, us-east-1) of the boundary statements: `GetQueryResults`/`StartQuery` allowed on `/aws/lambda/*`, implicit deny on a CloudTrail log group and on another account; actual service enforcement of a log-group-scoped `GetQueryResults` was shown live in v4.1.0 (`docs/LIVE-PROOF.md`). `route_findings.py`: create, label and replay ran live on 2026-11-30 (`docs/FINDING-TO-FIX.md`); the review fixes (not-planned, failure isolation, redirect refusal, 401 stop) are covered by mocks and a real local HTTP server only, not by the GitHub API |
| 14 | Tag `v4.2.0` and `release.yml` publishes attested assets | PASS | Owner approved 2026-12-02. #115 squash-merged as `eedd372` (tree identical to the CI-tested head `dd4826f`); annotated tag `v4.2.0` on `eedd372`; release run 46897578215 succeeded; immutable release published 2026-12-02 14:00 UTC with `fedramp-terraform-library-4.2.0.tar.gz`, `SHA256SUMS`, `sbom.spdx.json`; `gh release verify v4.2.0` verified the attestations. The CHANGELOG section is dated 2026-12-01 (candidate cut), one day before publication; immutable notes, left as is |

## Decisions

- Version 4.2.0 (minor): `route_findings.py` is new and opt-in; the auditor
  change only removes a false positive. The `iam-access-control` boundary
  change narrows a permission on upgrade; it is called out in the CHANGELOG
  upgrade notes.

## Findings

| ID | Source | Severity | Status | Summary |
|----|--------|----------|--------|---------|
| R1 | Opus review of v4.1.0..main | should-fix | Fixed 211ea7a | `route_findings.py` reopened issues closed as "not planned" on every run; no accepted-risk path. Regression test `test_an_issue_closed_as_not_planned_is_left_closed` (failed before, passes after) |
| R2 | same | should-fix | Fixed 211ea7a | One failing owner repo (archived, Issues off, 403/404) aborted routing for every later finding on every run. Test `test_a_failing_owner_repo_does_not_stop_the_other_repos` |
| R3 | same | should-fix (security) | Fixed 211ea7a | urllib forwarded the `Authorization` token on a 30x to any host or to `http`, bypassing the https check. Redirects now refused; test `test_github_helper_refuses_redirects_so_the_token_stays_put` uses a real local HTTP server |
| R4 | same | nit | Fixed 211ea7a | A non-list issue listing crashed with a traceback. Test `test_a_listing_that_is_not_a_list_of_issues_is_a_github_error` |
| R5 | same | nit | Fixed 211ea7a | A created issue without the label (GitHub drops it silently) caused a duplicate next run; now a failure. Test `test_an_issue_created_without_the_label_is_an_error` |
| R6 | same | nit | Accepted | Changing the owners map leaves the old issue open in the old repo and files a new one. Globs come from a trusted file; not changed |
| R7 | same | nit | Fixed 211ea7a | `_only_pr_number_is_wild` docstring overstated what `*` can vary. Review ran counterexample subs and found no bypass |
| R8 | Review of 211ea7a | should-fix | Fixed 9e1ef19 | PATCH-then-comment: a failed comment left an open issue that a rerun never commented on. Comment now goes first; test `test_a_failed_reopen_still_gets_its_comment_and_is_reopened_on_rerun` |
| R9 | same | should-fix (docs) | Fixed 9e1ef19 | `FINDING-TO-FIX.md` still said there is no accepted-risk state, and did not say a not-planned duplicate blocks the original |
| R10 | same | should-fix (docs) | Fixed 9e1ef19 | Refusing redirects makes a renamed owner repo fail with 301; README now says to update the owners map |
| R11 | same | nit | Fixed 9e1ef19 | A 401 tried every repo; malformed labels in a listing crashed the run; `failed` mixed failures and skips. Tests `test_a_rejected_token_stops_the_run_at_the_first_repo`, `test_an_issue_with_odd_labels_in_the_listing_is_skipped_not_a_crash` |
| R12 | same | nit | Accepted | A token that cannot set the label still produces one unlabeled issue per run per repo until fixed; the run now fails loudly and names the issue. `state_reason: duplicate` is reopened like completed (documented duplicate handling applies) |
| E1 | Baseline | tooling | Accepted | `requirements-dev.txt` is compiled for Linux; `pip install --require-hashes` fails on Windows (`colorama`). CI is Linux; the local run used the same hashes plus pinned `colorama==0.4.6` |

## Mocked or local-only checks

- pytest mocks boto3 and the GitHub API (`tests/python`); the redirect test
  uses a real HTTP server on 127.0.0.1.
- `terraform test` plans against the real AWS provider with dummy credentials.
- The IAM boundary was checked with the policy simulator, not by a principal
  calling CloudWatch Logs.

## AWS resources created for this run

None. Only read-only calls: `sts:GetCallerIdentity` and
`iam:SimulateCustomPolicy`.

## Next step

None for this release: v4.2.0 is published. Still not shown live: the
`route_findings.py` not-planned and reopen paths against the real GitHub
API (covered by mocks only).
