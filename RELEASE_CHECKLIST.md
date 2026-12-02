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
| 1 | `terraform fmt -check -recursive` passes | OPEN | |
| 2 | TFLint (`--minimum-failure-severity=warning`) passes | OPEN | CI only (tflint blocked locally) |
| 3 | Module README tables match terraform-docs | OPEN | CI only |
| 4 | Every module and root validates; `terraform test` passes at floor and latest versions | OPEN | |
| 5 | Committed root lock files complete | OPEN | |
| 6 | Lambda/script unit tests and ruff pass | OPEN | |
| 7 | SQL role audit passes on PostgreSQL 16 | OPEN | CI only |
| 8 | Security Scan (gitleaks, Checkov, Trivy, zizmor) and CodeQL pass; no open code-scanning, Dependabot or secret-scanning alerts | OPEN | |
| 9 | Independent security review of the release diff: no open blocker or should-fix | OPEN | |
| 10 | Docs consistent: CHANGELOG, module READMEs, links, `?ref=` pins | OPEN | |
| 11 | Release PR: CHANGELOG `[4.2.0]` section, README `?ref=v4.2.0`, README test summary | OPEN | |
| 12 | Full CI green on the release PR head | OPEN | |
| 13 | Live checks of changed behaviour | OPEN | |
| 14 | Tag `v4.2.0` and `release.yml` publishes attested assets | BLOCKED | Needs owner approval to merge and tag |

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
| E1 | Baseline | tooling | Accepted | `requirements-dev.txt` is compiled for Linux; `pip install --require-hashes` fails on Windows (`colorama`). CI is Linux; the local run used the same hashes plus pinned `colorama==0.4.6` |

## AWS resources created for this run

None.

## Next step

Run the baseline and the security review.
