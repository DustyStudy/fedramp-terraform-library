# From one finding to a verified fix

This is the runbook for taking one real `trust-policy-auditor` finding
from detection to a work item, a reviewed fix, a check in AWS and signed
evidence. It names every command, and says for each step whether it has
been run. Most of it has not: the live steps need AWS credentials and a
second maintainer. Nothing here is a result until the
[record](#record) at the end is filled in.

## The finding

The Prowler scanner in `DustyStudy/prowler-aws` runs from GitHub Actions
and assumes a runner role through OIDC. Its Terraform
(`terraform/scanner/main.tf`) builds the role's trust like this:

- `sub` must equal `repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:refs/heads/main`;
- `:job_workflow_ref:<owner>/<repo>/<scan_workflow_path>@refs/heads/main`
  is appended only when the `scan_workflow_path` variable is set, and it
  defaults to `null`.

With the default, every workflow file on `main` can assume the runner
role, not only `prowler-scan.yml`. The runner role can `sts:AssumeRole`
into the read-only scan role in every account of the organization, so a
workflow added to `main` by anyone who can push there reads the
configuration of all of them. The auditor reports this as **LOW**
`oidc-trust` (branch pinned, workflow not pinned).

The role is named by the scanner's `runner_role_name` variable, default
`prowler-gha-runner`. The deployed `terraform.tfvars` is not in git, so
whether the live role is still in the default state is not known from
the code. Step 1 finds out. If the live `sub` already ends in a
`job_workflow_ref`, there is no finding and this runbook stops there.

## Status

| Step | What | Status |
|---|---|---|
| 1 | Confirm the live trust and produce the findings file | **Pending, live** (read-only AWS). The local snippet was run on a synthetic role with the same trust shape and gave one LOW finding, and none with the workflow pinned |
| 2 | Route the finding to its owner and replay once | Logic **done in CI** against a fake GitHub (`tests/python/test_route_findings.py`). Live run **pending** |
| 3 | Narrow fix, approved by a second person | Fix pull request open: PROWLER_PR_URL. Approval **pending, needs a second maintainer** |
| 4 | Apply, and the rollback | **Pending, live** |
| 5 | Verify in AWS | **Pending, live** |
| 6 | Signed evidence | **Pending, live**, and limited: the evidence collector does not record this role's trust today (see the step) |
| 7 | What this does not prove | Written below |

## Before you start

- Work from the root of this repository. The router needs Python 3.12
  and nothing else. The local auditor snippet in step 1 also needs
  `pip install --require-hashes -r requirements-dev.txt` (for boto3; it
  makes no AWS calls).
- Keep output outside the repository. The files hold account IDs:

  ```sh
  WORK=$(mktemp -d)
  ```

- A GitHub token with Issues read and write on `DustyStudy/prowler-aws`,
  in `GITHUB_TOKEN`.
- `DustyStudy/prowler-aws` is private, so the issue and the fix pull
  request are visible only to its collaborators.

## 1. Confirm the live trust and get the findings (pending, live)

Before any AWS command, print where you are and check it is the scanner
account:

```sh
ARN=$(aws sts get-caller-identity --query Arn --output text)
echo "partition=$(echo "$ARN" | cut -d: -f2) account=$(echo "$ARN" | cut -d: -f5) region=${AWS_REGION:-$(aws configure get region)}"
```

Read the role. This changes nothing:

```sh
aws iam get-role --role-name prowler-gha-runner --output json > "$WORK/role-before.json"
jq '.Role.AssumeRolePolicyDocument.Statement[].Condition' "$WORK/role-before.json"
sha256sum "$WORK/role-before.json"
```

The finding is live if the `sub` value ends at `:ref:refs/heads/main`.

Then produce the auditor's findings as JSON, one of two ways.

**If the auditor Lambda is deployed** (management account or delegated
administrator; print the identity again if that is another profile).
Invoking it also sends its usual SNS summary. The response holds every
finding in the organization and the router files all of them, so keep
only this role's:

```sh
# trust-policy-auditor-audit is <name_prefix>-audit with the module's default prefix.
aws lambda invoke --function-name trust-policy-auditor-audit \
  --cli-read-timeout 900 "$WORK/response-all.json"
jq '.findings |= map(select(.resource | endswith(":role/prowler-gha-runner")))' \
  "$WORK/response-all.json" > "$WORK/findings-before.json"
```

**Otherwise, run the same check locally** on the `get-role` output. This
loads the Lambda module and calls `check_role_trust`, the function the
Lambda calls for each role. With no organization account list only the
OIDC and `"*"` checks run, which is all this role's trust needs:

```sh
AWS_DEFAULT_REGION=us-east-1 python - "$WORK/role-before.json" > "$WORK/findings-before.json" <<'EOF'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("auditor", "modules/trust-policy-auditor/lambda/audit_trust_policies.py")
auditor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(auditor)
role = json.load(open(sys.argv[1]))["Role"]
account = role["Arn"].split(":")[4]
findings = auditor.check_role_trust(role, account, auditor.Context(None))
json.dump({"counts": {}, "accounts_scanned": 1, "errors": [], "findings": findings}, sys.stdout, indent=2)
EOF
```

Expected: one finding, `"severity": "LOW"`, `"check": "oidc-trust"`, the
runner role's ARN, and a detail that starts "any workflow file on the
trusted ref can assume it". Any other finding on this role (a missing
`aud`, a wildcard) is more serious than this runbook assumes; stop and
handle that first.

## 2. Route it to the owner, then replay (CI done, live pending)

The owner of the runner role is the repository whose Terraform creates
it:

```sh
cat > "$WORK/owners.json" <<'EOF'
{"arn:*:iam::*:role/prowler-gha-runner": "DustyStudy/prowler-aws"}
EOF

route() {
  python modules/trust-policy-auditor/scripts/route_findings.py "$WORK/findings-before.json" \
    --owners "$WORK/owners.json" --default-repo DustyStudy/prowler-aws "$@"
}

route --dry-run   # no network calls; check the repository it names
route             # first run
route             # replay, straight away
# No labels= filter: it misses an issue for some seconds after it is created.
gh api "repos/DustyStudy/prowler-aws/issues?state=all&per_page=100" \
  --jq '[.[] | select(has("pull_request") | not) | select(any(.labels[]; .name == "trust-policy-finding"))] | length'
```

Expected, and what to record:

- First run: `created DustyStudy/prowler-aws#N: <fingerprint> [LOW] oidc-trust <role ARN>`
  and `1 finding(s): 1 created, 0 reopened, 0 already open`.
- Replay: `exists DustyStudy/prowler-aws#N: ...` with the same `N`, and
  `1 finding(s): 0 created, 0 reopened, 1 already open`.
- The count printed by the last command is `1`.

The replay is run immediately on purpose. The router finds existing
issues by listing every issue in the repository and checking the label
itself. It does not use search or the list endpoint's `labels` filter.
In a live run against a private repository (2026-11-30) the label filter
returned nothing for some seconds after an issue was created, and a
replay one second later filed a duplicate; the unfiltered list returned
the new issue at once. The router with that fix has not been replayed
live yet, so an immediate replay here is the live test of it.

Two things this live run can't show, because there is only one owner
repository so far. With `--default-repo` set to the same repository, the
output is the same whether the glob matched or the fallback was used;
`test_first_matching_glob_wins_and_the_rest_go_to_the_default` covers
that. And the "owner" is a repository, not a person: who picks the issue
up is that repository's business.

## 3. The narrow fix and a second approval (pending, needs a second maintainer)

The fix is PROWLER_PR_URL. It pins the runner role's trust to the scan
workflow file and changes nothing else. Once step 2 has given the issue
its number, put `Closes #N` in the pull request body so the merge closes
the work item.

The approval has to be enforced by GitHub, not by habit. On 2026-11-30
`DustyStudy/prowler-aws` had no rulesets (`gh api
repos/DustyStudy/prowler-aws/rulesets` returned `[]`). Create one that
requires an approving review from someone other than the author, drops
the approval when the branch changes, and exempts nobody:

```sh
gh api -X POST repos/DustyStudy/prowler-aws/rulesets --input - <<'EOF'
{
  "name": "main-needs-a-second-approval",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
  "rules": [{
    "type": "pull_request",
    "parameters": {
      "required_approving_review_count": 1,
      "dismiss_stale_reviews_on_push": true,
      "require_last_push_approval": true,
      "require_code_owner_review": false,
      "required_review_thread_resolution": false
    }
  }]
}
EOF
```

GitHub never counts an author's review of their own pull request, so one
required approval means a second person. The second maintainer needs
write access to the repository for the approval to count. Whether
GitHub enforces rulesets on a private repository depends on the
account's plan; that was not checked, so confirm the ruleset is listed
as active after the call.

Run the refusal checks on a throwaway pull request under the same
ruleset (a one-line documentation change), not on the fix. If a refusal
you expect turns out to be a merge, nothing that matters was merged, and
that merge is the result to record: the control does not hold.

| Check | How | Expected |
|---|---|---|
| No review yet | Author calls `gh api -X PUT repos/DustyStudy/prowler-aws/pulls/<PR>/merge` | Refused, with a message that names the review requirement. Record the status and message |
| Approved | Second maintainer approves; `gh api repos/DustyStudy/prowler-aws/pulls/<PR>/reviews --jq '.[] \| {user: .user.login, state, id}'` | `APPROVED` by the second maintainer |
| Approval revoked | `gh api -X PUT repos/DustyStudy/prowler-aws/pulls/<PR>/reviews/<REVIEW_ID>/dismissals -f message="testing revocation" -f event=DISMISS`, then the author tries the merge again | The review shows `DISMISSED` and the merge is refused again |
| Stale approval | Second maintainer approves again; the author pushes one more commit; list the reviews | The approval is dismissed by the push, and the merge is refused until the new head is approved |

Then have the second maintainer approve the fix pull request itself and
merge it. The issue from step 2 closes on merge.

## 4. Apply, and the rollback (pending, live)

Two things have to change together or the scan breaks: the repository's
OIDC subject template, so GitHub puts `job_workflow_ref` in the token's
`sub`, and the role's trust, so IAM expects it. Between the two changes
no token matches the trust. That window fails closed (the scan can't
assume the role; nothing is more open), so pick a time when no scan is
due. The schedule is Sundays 06:00 UTC.

```sh
# 0. Nothing running, and the template as it is now, for the rollback.
gh run list --repo DustyStudy/prowler-aws --workflow prowler-scan.yml --limit 3
gh api repos/DustyStudy/prowler-aws/actions/oidc/customization/sub

# 1. Subject template first.
gh api -X PUT repos/DustyStudy/prowler-aws/actions/oidc/customization/sub \
  -F use_default=false -f 'include_claim_keys[]=repo' \
  -f 'include_claim_keys[]=context' -f 'include_claim_keys[]=job_workflow_ref'
```

Then Terraform, from `terraform/scanner` of the merged `main` of
`DustyStudy/prowler-aws`, with `scan_workflow_path` set to
`.github/workflows/prowler-scan.yml` (in the deployed `terraform.tfvars`
unless the fix made it the default). Print the partition, account and
region again as in step 1, then (after the usual `terraform init` with
the deployment's backend settings):

```sh
terraform plan -out="$WORK/pin.tfplan"
```

Expected: `Plan: 0 to add, 1 to change, 0 to destroy`, and the one change
is `aws_iam_role.runner`, attribute `assume_role_policy`, where the `sub`
value gains the `:job_workflow_ref:...` suffix. If the plan shows
anything else, stop: the deployment has drifted and that is a separate
problem. Otherwise:

```sh
terraform apply "$WORK/pin.tfplan"

# One account, to prove the scan still gets in.
gh workflow run prowler-scan.yml --repo DustyStudy/prowler-aws --ref main -f accounts=<one account ID>
gh run list --repo DustyStudy/prowler-aws --workflow prowler-scan.yml --limit 1
```

Expected: the run succeeds. `Not authorized to perform
sts:AssumeRoleWithWebIdentity` means the template and the trust don't
agree; roll back.

**Rollback.** Remove `scan_workflow_path` again, `terraform plan` (the
same single change, in reverse), `terraform apply` the saved plan, then
reset the template:

```sh
gh api -X PUT repos/DustyStudy/prowler-aws/actions/oidc/customization/sub -F use_default=true
```

Dispatch the scan for one account again to confirm it works. Reopen the
issue with a note on what happened; the next routed auditor run would
reopen it anyway.

## 5. Verify in AWS (pending, live)

Print the partition, account and region, then read the role again:

```sh
aws iam get-role --role-name prowler-gha-runner --output json > "$WORK/role-after.json"
jq -r '.Role.AssumeRolePolicyDocument.Statement[].Condition.StringEquals["token.actions.githubusercontent.com:sub"]' "$WORK/role-after.json"
sha256sum "$WORK/role-after.json"
```

Expected: one value, ending in
`:ref:refs/heads/main:job_workflow_ref:DustyStudy/prowler-aws/.github/workflows/prowler-scan.yml@refs/heads/main`.

Run the auditor again exactly as in step 1, writing
`$WORK/findings-after.json`. Expected: no finding for the runner role.
Route that new file with the step 2 command. Expected: no line for the
role, and the issue is still closed:

```sh
gh api repos/DustyStudy/prowler-aws/issues/<N> --jq '{state, state_reason, closed_at}'
```

**What a replay of the old file does.** The router believes the file it
is given; it never looks at AWS. Replaying `findings-before.json` after
the fix reopens issue `N` and comments that the finding was reported
again. That is the intended behaviour when a fix is reverted or never
took effect, and it is wrong when the input is stale. It is still one
work item: the count from step 2 stays `1` and nothing else is touched.
So after a fix, route only fresh auditor output. To see the behaviour
once on purpose, replay the old file, expect
`reopened DustyStudy/prowler-aws#N`, and close the issue again by hand
with a comment that the reopen came from a stale file. CI covers it
either way (`test_closed_issue_is_reopened_not_duplicated`).

## 6. Signed evidence (pending, live, and limited)

[grc-evidence-automation](https://github.com/DustyStudy/grc-evidence-automation)
signs each run's manifest with a KMS key and chains it to the run
before. From a checkout whose `grc.yaml` has the scanner account under
`accounts`, a `signing:` key and the S3 sink (or use the deployed
collector's next scheduled run instead of the first command):

```sh
grc-evidence collect --config grc.yaml --only aws.iam_privileged_access
grc-evidence verify s3://<evidence-bucket>/<prefix> --key-id <signing_key_arn>
```

`collect` prints `run <run_id>: ...`. `verify` must print
`OK: <n> run(s) verified (manifest and evidence hashes, <n> signature(s), chain links)`
and exit 0. `--key-id` matters: without it a run signed by any key
passes. If the line says `hidden runs NOT checked`, the caller lacks
`s3:ListBucketVersions` and a deleted run would not be noticed.

The record that covers IAM roles is
`<prefix>/dt=<date>/<run_id>/aws.iam_privileged_access__<account>__<region>.json`
(the region is the first one configured; the collector is global).

**What that record does not show.** The collector reads every role's
trust policy, but it only judges AWS principals in it: `"*"` with no
condition, and another account with no `sts:ExternalId`. It does not
evaluate federated principals, and its own `data.limitations` field
says so. A role is listed under `data.resources` only when it is
administrator-equivalent, can pass any role, or has one of those two
trust findings. As far as its Terraform shows, the runner role is none
of these, so it is not named in the record before or after the fix, and
the `sub` condition is not stored anywhere in the run. **Today there is no signed record of this
role's trust policy.** Closing that gap is a change to
grc-evidence-automation (record each role's federated provider and `sub`
values); it is not part of this work.

What the signed run does support, and only by absence: the scanner
account was collected at `collected_at`, `data.principals_examined`
principals were read, and neither `findings` nor `data.resources` names
`prowler-gha-runner`. That means the collector saw no wildcard or
cross-account AWS principal in its trust and no administrator-equivalent
or pass-any-role grant. It says nothing about which workflow can assume
the role.

Paste into the issue, in two clearly separate parts:

- Signed: the `run_id`, the manifest's `sha256`, `signature.key_id`, the
  record's `sha256` and `collected_at`, and the `verify` command with
  its `OK:` line.
- Not signed, collected by the operator: the `sub` value from step 5 and
  the SHA-256 of `role-before.json` and `role-after.json`.

## 7. What this does not prove

- **Anything live, yet.** Steps 1 to 6 are pending. The local auditor
  snippet has only been run on a synthetic role document.
- **All of the router's writes against real GitHub.** Creating an issue
  with the label ran against the real API in a live run against a
  private repository (2026-11-30), not against the role in this runbook.
  Running it live found two bugs, both fixed: JSON bodies went out
  without a `Content-Type` and were refused, and the label-filtered
  listing missed an issue created a second earlier, so the replay filed
  a duplicate. The fixed listing, reopening and commenting have only run
  against the fake in the tests. One failure path was also checked
  against the real API: a 404 is reported with its status and message.
- **That a second workflow is refused.** Step 5 reads the policy and
  reruns the auditor. Neither one tries to assume the role from another
  workflow file on `main`. To show it, dispatch a throwaway workflow that
  only requests the runner role and expect `Not authorized to perform
  sts:AssumeRoleWithWebIdentity`.
- **That the workflow file itself is safe.** The fix narrows "any
  workflow file on `main`" to "this file on `main`". Anyone who can push
  to `main` can still change what that file does. The ruleset in step 3
  is what covers that, and it protects only as long as it stays active.
- **Separation of duties against the owner.** The repository admin who
  wrote the fix can also edit or disable the ruleset. A second approval
  shows the process was followed, not that it could not be skipped.
- **Signed evidence of the trust policy.** See step 6.
- **One work item under concurrency or rewording.** Two router runs at
  the same moment can both create an issue, and a later auditor version
  that rewords a finding's detail gives it a new fingerprint.
- **Closure tracking.** The router never closes anything, has no
  accepted-risk state, and assigns no person and no due date.
- **More than one finding.** This is a single LOW finding on one role,
  chosen because it is real and safe to change, not a sample of the
  auditor's output across the organization.

## Record

Fill in when the live steps are run. Replace account IDs with
`111122223333`.

| Item | Value |
|---|---|
| Date, operator, second maintainer | |
| Step 1: `sub` before, SHA-256 of `role-before.json` | |
| Step 2: issue, first-run output, replay output, issue count | |
| Step 3: ruleset ID; result of each of the four checks | |
| Step 4: plan summary line; scan run URL and result | |
| Step 5: `sub` after, SHA-256 of `role-after.json`; auditor findings for the role; issue state | |
| Step 6: `run_id`, manifest `sha256`, signing key, `verify` output | |
