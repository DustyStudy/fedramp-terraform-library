# From one finding to a verified fix

This is the runbook for taking one real `trust-policy-auditor` finding
from detection to a work item, a reviewed fix, a check in AWS and signed
evidence. It names every command, and says for each step whether it has
been run. Detection and routing have run live. The fix is written; its
reviewer is a second account of the owner's, not a second person.
Applying it, the check in AWS and the signed evidence have not run. The
[record](#record) at the end holds what was observed.

The role belongs to a private repository, so this document uses
placeholders: `OWNER/REPO` for the owner repository, `<deploy-role>` and
`<plan-role>` for the role names, and `@ID` for GitHub's numeric owner
and repository IDs. Account IDs, issue and pull request numbers in the
owner repository and the finding's fingerprint are left out on purpose.

## The finding

On 2026-11-30 the auditor's checks were run, read-only, over all four
accounts of the organization. Ten IAM roles trust GitHub's OIDC
provider:

| Result | Roles | What it means |
|---|---|---|
| LOW `oidc-trust` | 6 | The ref is pinned, the workflow file is not: any workflow file on the trusted ref can assume the role |
| MEDIUM `oidc-trust` | 1 | An over-report. The auditor took a wildcard pull request number for a wider wildcard; fixed in [#105](https://github.com/DustyStudy/fedramp-terraform-library/pull/105) |
| No finding | 3 | Clean |

Nothing was CRITICAL or HIGH.

This runbook follows one of the six LOW findings: the deploy role of a
private repository that manages billing and cost resources. The role is
in the organization's management account. Its trust is one
`StringEquals` condition on `sub`:

```text
repo:OWNER@ID/REPO@ID:ref:refs/heads/main
```

The repository's OIDC subject template is the default, so a token's
`sub` names the repository and the ref a job runs on, and nothing about
the workflow file. Every workflow file on `main` can assume the deploy role, not only
the CI workflow that is meant to. The auditor's finding reads:

```text
any workflow file on the trusted ref can assume it; add job_workflow_ref to the repository's OIDC subject template and match it in sub
```

The same repository's plan role has the same LOW finding. The fix in
step 3 covers both roles. The work item and the steps below follow the
deploy role.

**Why not the role this runbook first named.** The first version was
written from the Terraform of a scanner's runner role in another private
repository, where the workflow pin was off by default. The live audit
found that role already pinned to its workflow file, so it has no
finding. A separate change, since merged, made that code's default match
what is deployed. That is why step 1 reads the live trust before
anything else.

## Status

| Step | What | Status |
|---|---|---|
| 1 | Audit the live trust and pick the finding | **Done live** (2026-11-30, read-only AWS): 10 roles, 6 LOW, 1 MEDIUM over-report, 3 clean |
| 2 | Route the finding to its owner and replay | Create, label and replay **done live** (2026-11-30); two bugs found and fixed on the way. Reopen and comment **done in CI** only (`tests/python/test_route_findings.py`) |
| 3 | Narrow fix, approved by a second person | Fix pull request **open** in the owner repository, with a plan-only Terraform test. Reviewer **requested** (owner-controlled second account, not independent). Ruleset **not yet in place**; refusal checks **pending**. Independent second operator **pending** |
| 4 | Apply, and the rollback | **Pending, live** |
| 5 | Verify in AWS | **Pending, live** |
| 6 | Signed evidence | **Pending**: needs [grc-evidence-automation #64](https://github.com/DustyStudy/grc-evidence-automation/pull/64), which is not merged, and has not run live |
| 7 | What this does not prove | Written below |

## Before you start

- Work from the root of this repository. The router needs Python 3.12
  and nothing else. The local auditor snippet in step 1 also needs
  `pip install --require-hashes -r requirements-dev.txt` (for boto3; it
  makes no AWS calls).
- Keep output outside the repository. The files hold account IDs. Set
  the two names the commands use:

  ```sh
  WORK=$(mktemp -d)
  REPO='OWNER/REPO'       # the owner repository
  ROLE='<deploy-role>'    # the deploy role's name
  ```

- A GitHub token with Issues read and write on the owner repository, in
  `GITHUB_TOKEN`.
- The owner repository is private, so the issue and the fix pull request
  are visible only to its collaborators.

## 1. Audit the live trust and pick the finding (done live, read-only)

The result is under [The finding](#the-finding). To repeat it for the
one role, print where you are first and check it is the management
account:

```sh
ARN=$(aws sts get-caller-identity --query Arn --output text)
echo "partition=$(echo "$ARN" | cut -d: -f2) account=$(echo "$ARN" | cut -d: -f5) region=${AWS_REGION:-$(aws configure get region)}"
```

Read the role and the repository's subject template. Neither command
changes anything:

```sh
aws iam get-role --role-name "$ROLE" --output json > "$WORK/role-before.json"
jq '.Role.AssumeRolePolicyDocument.Statement[].Condition' "$WORK/role-before.json"
sha256sum "$WORK/role-before.json"
gh api "repos/$REPO/actions/oidc/customization/sub"
```

The finding is live if the `sub` value ends at `:ref:refs/heads/main`
and the template says `use_default` is `true`. If the `sub` already
holds a `job_workflow_ref`, there is no finding and the runbook stops
here, as it did for the first role it named.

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
jq --arg role "$ROLE" '.findings |= map(select(.resource | endswith("/" + $role)))' \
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

Expected, and what the 2026-11-30 audit reported for this role: one
finding, `"severity": "LOW"`, `"check": "oidc-trust"`, the deploy role's
ARN, and the detail quoted above. Any other finding on this role (a
missing `aud`, a wildcard) is more serious than this runbook assumes;
stop and handle that first.

## 2. Route it to the owner, then replay (create and replay done live)

The owner of the deploy role is the repository whose Terraform creates
it:

```sh
cat > "$WORK/owners.json" <<EOF
{"arn:*:iam::*:role/$ROLE": "$REPO"}
EOF

route() {
  python modules/trust-policy-auditor/scripts/route_findings.py "$WORK/findings-before.json" \
    --owners "$WORK/owners.json" --default-repo "$REPO" "$@"
}

route --dry-run   # no network calls; check the repository it names
route             # first run
route             # replay, straight away
# No labels= filter: it misses an issue for some seconds after it is created.
gh api "repos/$REPO/issues?state=all&per_page=100" \
  --jq '[.[] | select(has("pull_request") | not) | select(any(.labels[]; .name == "trust-policy-finding"))] | length'
```

Expected in a repository that has no issue for the finding yet:

- First run: `created OWNER/REPO#N: <fingerprint> [LOW] oidc-trust <role ARN>`
  and `1 finding(s): 1 created, 0 reopened, 0 already open`.
- Replay: `exists OWNER/REPO#N: ...` with the same `N`, and
  `1 finding(s): 0 created, 0 reopened, 1 already open`.
- The count printed by the last command is `1`.

**What happened on 2026-11-30.** It took two fixes to get there:

1. The dry run named the owner repository and made no network calls.
2. The first real write was refused with `415`: the router sent its JSON
   body without a `Content-Type`. Fixed in `e9dca1a`.
3. The next run created one issue in the owner repository, with the
   `trust-policy-finding` label and the fingerprint marker on the first
   line of the body.
4. A replay straight after created a second issue for the same finding.
   The router listed existing issues with the list endpoint's `labels`
   filter, and that filter returned nothing for some seconds after the
   issue was created; the unfiltered list returned it at once. Fixed in
   `b2e146e`: the router now lists every issue and checks the label
   itself. The second issue was closed as a duplicate.
5. With both fixes, two replays one second apart (23:52:54Z and
   23:52:55Z) each printed `exists ...` and
   `1 finding(s): 0 created, 0 reopened, 1 already open`.

So the replay is run immediately on purpose: that is the case that
failed.

**The closed duplicate needs one more action.** When two issues carry
the same fingerprint and the label, the router uses the open one. When
both are closed it reopens the one GitHub lists first, which is the
newer one: the duplicate. Before the fix closes the original, take the
label off the duplicate so that only the original can be reopened, and
the count above goes back to `1`:

```sh
gh api -X DELETE "repos/$REPO/issues/<duplicate number>/labels/trust-policy-finding"
```

Whether that has been done is not recorded here; it is an open item in
the [record](#record).

Not run live: reopening a closed issue and commenting on it. Step 5 says
how to see that once on purpose.

Two things this live run can't show, because there is only one owner
repository so far. With `--default-repo` set to the same repository, as
in the commands above, the output is the same whether the glob matched
or the fallback was used;
`test_first_matching_glob_wins_and_the_rest_go_to_the_default` covers
that. And the "owner" is a repository, not a person: who picks the issue
up is that repository's business.

## 3. The narrow fix and a second approval (fix open; reviewer not independent; ruleset pending)

The fix is a pull request in the owner repository. It is private, so it
is not linked here. It changes the trust of the two roles and nothing
else:

| Role | Operator | `sub` after the fix |
|---|---|---|
| Deploy | `StringEquals` | `repo:OWNER@ID/REPO@ID:ref:refs/heads/main:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/heads/main` |
| Plan | `StringLike`, in its own statement | `repo:OWNER@ID/REPO@ID:pull_request:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/pull/*/merge` |

The plan role needs the one `*` because every pull request has its own
merge ref. Nobody can push to a repository's `refs/pull/` namespace, so
the wildcard can only vary the pull request number.

The pull request comes with a plan-only Terraform test. Nothing has been
applied. Checked against the auditor without an apply: with the new
trust the deploy role goes from LOW to no finding. The plan role shows
the MEDIUM over-report from the table at the top until
[#105](https://github.com/DustyStudy/fedramp-terraform-library/pull/105)
is merged; with #105 it has no finding either.

Check that the pull request body says `Closes #N` with the number of the
issue from step 2, so the merge closes the work item.

**Who approves, as of 2026-12-01.** The owner has no second person
available. The approval is being exercised with `SysTekGuy`, a second
GitHub account controlled by the repository owner. It was added to the
owner repository as a collaborator and requested as reviewer on the fix
pull request on 2026-12-01. That exercises the mechanics: an approval
from an account that is not the author, a dismissed approval, a stale
approval, a new push after an approval. It is not an independent review
and does not show separation of duties. Below, "second maintainer" means
this account until a second person takes over. The handoff to a second,
independent operator (approve, receive the alert, roll back through the
pipeline) is pending.

**What is enforced, as of 2026-12-01.** Nothing: the owner repository
has no ruleset and no branch protection on `main`, so the fix could be
merged without an approval. The step still needs a ruleset that requires
one approving review, dismisses stale approvals on a push and requires
approval of the most recent push.

The approval has to be enforced by GitHub, not by habit. See what the
owner repository enforces today:

```sh
gh api "repos/$REPO/rulesets"
```

If nothing there requires an approving review on the default branch,
create a ruleset that requires one from someone other than the author,
drops the approval when the branch changes, and exempts nobody:

```sh
gh api -X POST "repos/$REPO/rulesets" --input - <<'EOF'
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
required approval means a second account. The second maintainer needs
write access to the repository for the approval to count. GitHub
enforces rulesets and branch protection on a private repository only on
a paid plan, and the plan was not checked. A ruleset listed as active is
not proof: confirm enforcement with the first check below (try to merge
without an approval and record the refusal).

Run the refusal checks on a throwaway pull request under the same
ruleset (a one-line documentation change), not on the fix. If a refusal
you expect turns out to be a merge, nothing that matters was merged, and
that merge is the result to record: the control does not hold.

| Check | How | Expected |
|---|---|---|
| No review yet | Author calls `gh api -X PUT repos/OWNER/REPO/pulls/<PR>/merge` | Refused, with a message that names the review requirement. Record the status and message |
| Approved | Second maintainer approves; `gh api repos/OWNER/REPO/pulls/<PR>/reviews --jq '.[] \| {user: .user.login, state, id}'` | `APPROVED` by the second maintainer |
| Approval revoked | `gh api -X PUT repos/OWNER/REPO/pulls/<PR>/reviews/<REVIEW_ID>/dismissals -f message="testing revocation" -f event=DISMISS`, then the author tries the merge again | The review shows `DISMISSED` and the merge is refused again |
| Stale approval | Second maintainer approves again; the author pushes one more commit; list the reviews | The approval is dismissed by the push, and the merge is refused until the new head is approved |

Then have the second maintainer approve the fix pull request itself and
merge it. The issue from step 2 closes on merge.

## 4. Apply, and the rollback (pending, live)

Two things have to change together or CI breaks: the repository's OIDC
subject template, so GitHub puts `job_workflow_ref` in the token's
`sub`, and the two roles' trust, so IAM expects it. Between the two
changes no token matches the trust. That window fails closed (CI can't
assume either role; nothing is more open), so pick a time when no pull
request is waiting on CI and nothing is being merged.

CI can't apply this change itself: the roles being changed are the ones
it assumes. The operator plans and applies from a workstation, with
credentials for the management account.

```sh
# 0. Nothing running, and the template as it is now, for the rollback.
gh run list --repo "$REPO" --workflow ci.yml --limit 3
gh api "repos/$REPO/actions/oidc/customization/sub"

# 1. Subject template first.
gh api -X PUT "repos/$REPO/actions/oidc/customization/sub" \
  -F use_default=false -f 'include_claim_keys[]=repo' \
  -f 'include_claim_keys[]=context' -f 'include_claim_keys[]=job_workflow_ref'
```

Then Terraform, from the merged `main` of the owner repository, in the
directory that defines the two roles. Print the partition, account and
region again as in step 1, then (after the usual `terraform init` with
the deployment's backend settings):

```sh
terraform plan -out="$WORK/pin.tfplan"
```

Expected: `Plan: 0 to add, 2 to change, 0 to destroy`, and the two
changes are the `assume_role_policy` of the deploy role and of the plan
role, with the `sub` values from step 3. If the plan shows anything
else, stop: the deployment has drifted and that is a separate problem.
Otherwise:

```sh
terraform apply "$WORK/pin.tfplan"
```

Then prove CI still gets in, once for each role:

```sh
# Plan role: open a pull request with any small change and let CI run on it.
gh run list --repo "$REPO" --workflow ci.yml --event pull_request --limit 1
# Deploy role: a run of the same workflow on main.
gh run list --repo "$REPO" --workflow ci.yml --branch main --limit 1
```

Expected: both runs succeed.

**This is also the first test of an assumption.** The fix assumes GitHub
fills `job_workflow_ref` in the `sub` for a job that is defined directly
in a workflow file, in the form shown in step 3, and not only for a job
that calls a reusable workflow. That has not been verified. If it does
not hold, the new `sub` matches no token, both runs fail with `Not
authorized to perform sts:AssumeRoleWithWebIdentity`, and nothing is
more open than before. The same error means the template and the trust
don't agree for any other reason. Either way, roll back.

**Rollback.** Check out the commit before the fix, `terraform plan` (the
same two changes, in reverse), `terraform apply` the saved plan, then
reset the template:

```sh
gh api -X PUT "repos/$REPO/actions/oidc/customization/sub" -F use_default=true
```

Run CI on a pull request and on `main` again to confirm both work, and
revert the fix on `main` through a normal pull request so the code
matches what is deployed. Reopen the issue with a note on what happened;
the next routed auditor run would reopen it anyway.

## 5. Verify in AWS (pending, live)

Print the partition, account and region, then read the deploy role
again:

```sh
aws iam get-role --role-name "$ROLE" --output json > "$WORK/role-after.json"
jq -r '.Role.AssumeRolePolicyDocument.Statement[].Condition.StringEquals["token.actions.githubusercontent.com:sub"]' "$WORK/role-after.json"
sha256sum "$WORK/role-after.json"
```

Expected: one value, the deploy `sub` from step 3. Read the plan role
the same way; its value is under `StringLike`.

Run the auditor again exactly as in step 1, writing
`$WORK/findings-after.json`. Expected: no finding for the deploy role.
For the plan role: no finding once the auditor includes #105, and the
known MEDIUM over-report before that. Route the new file with the step 2
command. Expected: no line for the deploy role, and the issue is still
closed:

```sh
gh api "repos/$REPO/issues/<N>" --jq '{state, state_reason, closed_at}'
```

**What a replay of the old file does.** The router believes the file it
is given; it never looks at AWS. Replaying `findings-before.json` after
the fix reopens issue `N` and comments that the finding was reported
again. That is the intended behaviour when a fix is reverted or never
took effect, and it is wrong when the input is stale. It is still one
work item, provided the duplicate from step 2 has lost its label. So
after a fix, route only fresh auditor output. Reopening has not run
against real GitHub. To see it once on purpose, replay the old file,
expect `reopened OWNER/REPO#N`, and close the issue again by hand with a
comment that the reopen came from a stale file. CI covers it either way
(`test_closed_issue_is_reopened_not_duplicated`).

## 6. Signed evidence (pending; needs grc-evidence-automation #64)

[grc-evidence-automation](https://github.com/DustyStudy/grc-evidence-automation)
signs each run's manifest with a KMS key and chains it to the run
before. Its `aws.iam_privileged_access` record stores no role's `sub`
today: it judges only AWS principals in a trust policy and lists a role
only when it is administrator-equivalent, can pass any role, or has a
trust finding.
[#64](https://github.com/DustyStudy/grc-evidence-automation/pull/64)
changes that. Every role that trusts an OIDC provider is listed, with
the provider and its conditions on `aud` and `sub` under `oidc_trusts`.
#64 is open, and this step has not run. Do it once #64 is merged and the
collector runs that version.

From a checkout whose `grc.yaml` has the management account under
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

Then find the role in the record (the region in the name is the first
one configured; the collector is global):

```sh
aws s3 cp "s3://<evidence-bucket>/<prefix>/dt=<date>/<run_id>/aws.iam_privileged_access__<account>__<region>.json" "$WORK/record.json"
jq --arg role "$ROLE" '.data.resources[] | select(.id == $role) | .attributes | {arn, oidc_trusts}' "$WORK/record.json"
sha256sum "$WORK/record.json"
```

Expected: the deploy role's ARN and one `oidc_trusts` entry for the
GitHub provider, whose `StringEquals` conditions hold the `aud` value
and the `sub` from step 3. If the role is missing, check
`max_items_per_check` first: the record lists principals up to that cap.

If #64 is running before step 4, collect once before the apply as well.
The chain then holds the old `sub` and the new one, both signed.

Paste into the issue: the `run_id`, the manifest's `sha256`,
`signature.key_id`, the record's `sha256` and `collected_at`, the `sub`
value from `oidc_trusts`, and the `verify` command with its `OK:` line.

**What the record does not show.** The collector records the ref and
workflow parts of `sub`; it does not judge them. A `pass` on the record
does not say the `sub` is pinned tightly enough. The signed value is the
evidence of what the trust was, and the judgement on it is the auditor's
in step 5.

**If the fix is applied before #64 is available**, no signed record
shows this role's trust. The only evidence is then the operator's
`get-role` output from step 5 and its SHA-256, which nobody signed. Say
that in the issue; don't cite a signed run for it.

## 7. What this does not prove

- **Anything about the fix in AWS, yet.** Steps 4 to 6 are pending. The
  audit and the routing ran live. The fix has a plan-only test and an
  auditor check on the trust it would produce, and no apply.
- **That GitHub fills `job_workflow_ref` as the fix expects.** Not
  verified for a job defined directly in a workflow file. Step 4 is the
  test, and it fails closed.
- **All of the router's writes against real GitHub.** Creating the label
  and an issue, and finding that issue on an immediate replay, ran
  against the real API in the owner repository (2026-11-30). Running it
  live found two bugs, both fixed: JSON bodies went out without a
  `Content-Type` and were refused, and the label-filtered listing missed
  an issue created a second earlier, so the replay filed a duplicate.
  Reopening and commenting have only run against the fake in the tests.
  One failure path was also checked against the real API: a 404 is
  reported with its status and message.
- **That a second workflow is refused.** Step 5 reads the policy and
  reruns the auditor. Neither one tries to assume the role from another
  workflow file on `main`. To show it, dispatch a throwaway workflow that
  only requests the deploy role and expect `Not authorized to perform
  sts:AssumeRoleWithWebIdentity`.
- **That the workflow file itself is safe.** The fix narrows "any
  workflow file on `main`" to "this file on `main`". Anyone who can push
  to `main` can still change what that file does. The ruleset in step 3
  is what covers that, and it protects only as long as it stays active.
  The plan role's pin is weaker: on a pull request the workflow file is
  the pull request's own version, so a pull request from a branch of the
  repository that edits `ci.yml` runs its edited file with the plan
  role. The pin stops other workflow files, not changes to this one.
- **An independent review.** The reviewer account, `SysTekGuy`, is
  controlled by the repository owner (step 3). Its approval shows the
  mechanics work, not that a second person looked at the change. As of
  2026-12-01 nothing enforces it either: `main` has no ruleset or branch
  protection, and whether the plan enforces one on a private repository
  is unconfirmed. The handoff to a second, independent operator is
  pending.
- **Separation of duties against the owner.** The repository admin who
  wrote the fix can also edit or disable the ruleset. A second approval
  shows the process was followed, not that it could not be skipped.
- **Signed evidence of the trust policy.** Not until #64 is merged and
  step 6 has run. Even then the record stores the `sub` and does not
  judge it.
- **One work item under concurrency or rewording.** Two router runs at
  the same moment can both create an issue, and a later auditor version
  that rewords a finding's detail gives it a new fingerprint. The one
  duplicate this run produced came from neither; it came from the
  lagging label filter, which is fixed.
- **Closure tracking.** The router never closes anything, has no
  accepted-risk state, and assigns no person and no due date.
- **More than one finding.** The audit reported six LOW findings. This
  follows one of them to a work item, and its fix also covers the same
  repository's plan role. The other four have no work item and no fix
  here.

## Record

Observed values so far. Account IDs, the owner repository's name, its
issue and pull request numbers and the fingerprint are withheld. Fill in
the pending rows when the steps are run, with account IDs replaced by
`111122223333`.

| Item | Value |
|---|---|
| Date, second maintainer | Steps 1 and 2: 2026-11-30. Second maintainer: none. Reviewer account `SysTekGuy` (owner-controlled) added and requested 2026-12-01 |
| Step 1: audit result; `sub` before; subject template | 4 accounts, 10 roles that trust GitHub OIDC: 6 LOW, 1 MEDIUM (over-report, #105), 3 clean, no CRITICAL or HIGH. Deploy role: `StringEquals` `repo:OWNER@ID/REPO@ID:ref:refs/heads/main`, LOW `oidc-trust`. Template: default. SHA-256 of `role-before.json`: not recorded |
| Step 2: issue, first-run output, replay output | First write refused with `415` (fixed in `e9dca1a`). Then one issue created with the label and marker. Immediate replay created a duplicate (fixed in `b2e146e`; closed as duplicate). After both fixes, replays at 23:52:54Z and 23:52:55Z: `exists ...`, `0 created, 0 reopened, 1 already open` |
| Step 2: label removed from the closed duplicate; issue count | Open item |
| Step 3: fix; ruleset ID; result of each of the four checks | Fix pull request open in the owner repository, plan-only test, not applied. Auditor on the new trust: deploy role no finding, plan role the MEDIUM over-report until #105. No ruleset or branch protection on `main` as of 2026-12-01. Ruleset and the four checks: pending |
| Step 4: plan summary line; CI run on a pull request and on `main` | Pending |
| Step 5: `sub` after, SHA-256 of `role-after.json`; auditor findings for the two roles; issue state | Pending |
| Step 6: `run_id`, manifest `sha256`, signing key, `verify` output, `sub` in `oidc_trusts` | Pending, needs #64 |
