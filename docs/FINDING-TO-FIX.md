# From one finding to a verified fix

This is the runbook for taking one real `trust-policy-auditor` finding
from detection to a work item, a reviewed fix, a check in AWS and signed
evidence. It names every command, and says for each step whether it has
been run. Detection, routing, the apply, the check in AWS and a signed
evidence run have all run live. The fix was approved by a second account
of the owner's, not a second person, and nothing enforced that approval.
[Section 7](#7-what-this-does-not-prove) lists what is still unproven.
[Section 8](#8-change-and-rollback-rehearsal-solo-done-live) is a solo
rehearsal of a reversible change and its rollback through the same
pipeline.
The [record](#record) at the end holds what was observed.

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
| 2 | Route the finding to its owner and replay | Create, label and replay **done live** (2026-11-30); two bugs found and fixed on the way. Reopen and comment, "not planned", a rejected token and a renamed repository **done live** in a live check on 2026-12-02 in a throwaway private repository; it found a third bug (below), fixed after v4.2.0 (CHANGELOG `[Unreleased]`) |
| 3 | Narrow fix, approved by a second person | Fix pull request **approved and merged** (2026-12-01); the approver is an owner-controlled second account, **not independent**. Work item **closed** through it. Ruleset on `main` **added after the merge** (2026-12-01); on test pull requests it **refused** an unapproved merge, **allowed** the merge once the second account approved, and **refused** it again after that approval was dismissed. A new push **dismissed** a fresh approval and blocked the merge (stale-approval check). Independent second operator **pending** |
| 4 | Apply, and the rollback | Apply **done live**: subject template set (2026-12-01 00:28Z), `0 to add, 2 to change, 0 to destroy`, and a CI run on `main` succeeded afterwards. A pull-request run (2026-12-01) got plan-role credentials too |
| 5 | Verify in AWS | **Done live** (read-only AWS): both roles hold the pinned `sub`, and a re-audit with [#105](https://github.com/DustyStudy/fedramp-terraform-library/pull/105) rates both clean. Another workflow file on `main` was **denied** both roles (2026-12-01). Pull requests then lost AWS and secrets: an edited workflow on a pull request got **no secret, neither role, and no `billing` job** (2026-12-01) |
| 6 | Signed evidence | **Done live, with limits**: [grc-evidence-automation #64](https://github.com/DustyStudy/grc-evidence-automation/pull/64) is merged, and a one-off CLI run to a local directory was signed and verified. Fixed state only; no snapshot from before the fix |
| 7 | What this does not prove | Written below |
| 8 | Change and rollback rehearsal | **Done live, solo** (2026-12-01): a tag added and removed through the protected workflow on `main`, each confirmed by a direct read from AWS; final plan `No changes`. A first choice of resource was **stopped before apply** because its plan held a second change |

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
label off the duplicate so that only the original can be reopened
(closing the duplicate as "not planned" is not enough: the newer issue
decides, so it would keep the original closed), and
the count above goes back to `1`:

```sh
gh api -X DELETE "repos/$REPO/issues/<duplicate number>/labels/trust-policy-finding"
```

Whether that has been done is not recorded here; it is an open item in
the [record](#record).

**A third bug, found on 2026-12-02.** The fix in step 4 assumed the
unfiltered list is immediate. In a live check on 2026-12-02 in a throwaway private repository, a replay straight after the
first run filed a duplicate again: the unfiltered list left out the new
issue for 7 to 9 seconds in two probes, while fetching the issue by
number returned it, with its label, at once. The router now also
fetches, by number, the issues created after the newest one listed.
With that fix, the same check printed `exists` on two immediate
replays; reopened an issue closed as completed, with its comment; left
an issue closed as "not planned" closed on two runs; stopped with `401`
on a bad token; and refused the `301` of a renamed repository. Step 5
on Nov 30 passed because by then the issue was no longer new: it had
existed since step 3.

Two things this live run can't show, because there is only one owner
repository so far. With `--default-repo` set to the same repository, as
in the commands above, the output is the same whether the glob matched
or the fallback was used;
`test_first_matching_glob_wins_and_the_rest_go_to_the_default` covers
that. And the "owner" is a repository, not a person: who picks the issue
up is that repository's business.

## 3. The narrow fix and a second approval (fix merged; approver not independent; ruleset added after)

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

The pull request comes with a plan-only Terraform test. Before the
apply, the new trust was checked against the auditor: the deploy role
goes from LOW to no finding. The older auditor rated the plan role
MEDIUM for its wildcard pull request number, the over-report from the
table at the top.
[#105](https://github.com/DustyStudy/fedramp-terraform-library/pull/105),
since merged, fixed that; with it the plan role has no finding either.

Check that the pull request body says `Closes #N` with the number of the
issue from step 2, so the merge closes the work item.

**Who approved, on 2026-12-01.** The owner has no second person
available. The approval was exercised with `SysTekGuy`, a second GitHub
account controlled by the repository owner. It was added to the owner
repository as a collaborator and requested as reviewer on the fix pull
request on 2026-12-01. It approved the fix pull request, which was
merged on 2026-12-01, and the work item from step 2 was closed through
it. That is one approval from an account that is not the author. It is
not an independent review and does not show separation of duties. Below,
"second maintainer" means this account until a second person takes over.
The handoff to a second, independent operator (approve, receive the
alert, roll back through the pipeline) is pending.

**What is enforced, as of 2026-12-01.** Nothing required the approval
the fix was merged with: the ruleset below was created on `main` after
the merge. It requires one approving review, dismisses stale approvals
on a push and requires approval of the most recent push. The first
refusal check below ran on a throwaway pull request, which was then
closed unmerged: the unapproved merge was refused, so GitHub enforces
the ruleset on this private repository. The refusal message names the
most-recent-push rule, not the approval count. On a second test
pull request (2026-12-01), the owner's second account approved and
GitHub then reported it mergeable; after the author dismissed that
approval, it reported it blocked and refused the merge with the same
message. That is a solo test of the rule with the owner's own second
account, not an independent review. On the same pull request the
second account approved again (mergeable), the author pushed one more
commit, and GitHub dismissed the approval by itself and reported the
pull request blocked until the new head was approved. After a third
approval of that head it merged.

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

## 4. Apply, and the rollback (apply and both CI paths done live)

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

**What happened.**

1. The repository's subject template was set to `repo`, `context`,
   `job_workflow_ref` at 2026-12-01 00:28Z.
2. The owner ran the Terraform apply of the owner repository's
   bootstrap stack from their own machine. It was
   `0 to add, 2 to change, 0 to destroy`.
3. A CI run on `main` after the apply succeeded, so the deploy role
   still gets credentials, now with `job_workflow_ref` in the `sub`.
4. A CI run on a one-line documentation pull request (2026-12-01)
   succeeded: its plan job assumed the plan role through the
   `pull_request` subject and planned `No changes`. So the plan role
   still gets credentials on a pull request.

**This is also the first test of an assumption.** The fix assumes GitHub
fills `job_workflow_ref` in the `sub` for a job that is defined directly
in a workflow file, in the form shown in step 3, and not only for a job
that calls a reusable workflow. If it does not hold, the new `sub`
matches no token, both runs fail with `Not authorized to perform
sts:AssumeRoleWithWebIdentity`, and nothing is more open than before.
The same error means the template and the trust don't agree for any
other reason. Either way, roll back.

The successful runs show `job_workflow_ref` is filled for a job defined
directly in the workflow file, in both forms: the deploy role's `sub` on
`main` and the plan role's `refs/pull/*/merge` form on a pull request.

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

## 5. Verify in AWS (done live, read-only; another workflow file denied)

Print the partition, account and region, then read the deploy role
again:

```sh
aws iam get-role --role-name "$ROLE" --output json > "$WORK/role-after.json"
jq -r '.Role.AssumeRolePolicyDocument.Statement[].Condition.StringEquals["token.actions.githubusercontent.com:sub"]' "$WORK/role-after.json"
sha256sum "$WORK/role-after.json"
```

Expected: one value, the deploy `sub` from step 3. Read the plan role
the same way; its pull request value is under `StringLike`.

Run the auditor again exactly as in step 1, writing
`$WORK/findings-after.json`. Expected: no finding for the deploy role.
For the plan role: no finding once the auditor includes #105, and the
known MEDIUM over-report before that. Route the new file with the step 2
command. Expected: no line for the deploy role, and the issue is still
closed:

```sh
gh api "repos/$REPO/issues/<N>" --jq '{state, state_reason, closed_at}'
```

**What the read showed.** Read-only `aws iam get-role`, after the apply:

| Role | Operator | `sub` |
|---|---|---|
| Deploy | `StringEquals` | `repo:OWNER@ID/REPO@ID:ref:refs/heads/main:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/heads/main` |
| Plan | `StringEquals` | The same `main` value as the deploy role |
| Plan | `StringLike` | `repo:OWNER@ID/REPO@ID:pull_request:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/pull/*/merge` |

The deploy role trusts only that one `sub`, and its `aud` is
`sts.amazonaws.com`.

**What the re-audit showed.** A read-only re-audit with the current
auditor, at the commit that includes #105, rates both roles clean.
Across the four accounts audited:

| Result | Roles | What it means |
|---|---|---|
| LOW `oidc-trust` | 4 | In other repositories' roles, not this one |
| No finding | 6 | Clean |

Ten roles trust GitHub's OIDC provider, as before. Nothing was CRITICAL,
HIGH or MEDIUM. The older auditor rated the plan role MEDIUM for the
wildcard pull request number; #105 fixed that over-report.

**What another workflow file got.** The owner repository has a second
workflow, `trust-check.yml`, run by hand on `main`. It asks GitHub for an
OIDC token with audience `sts.amazonaws.com`, prints its `sub`, and calls
`aws sts assume-role-with-web-identity` for both roles with that token.
It passes only if both calls fail with `AccessDenied` on
`AssumeRoleWithWebIdentity`, and fails if a role returns credentials or
a call fails for another reason. Its only permission is
`id-token: write`, and it calls nothing but STS. Run on `main`
(2026-12-01):

```text
sub: repo:OWNER@ID/REPO@ID:ref:refs/heads/main:job_workflow_ref:OWNER/REPO/.github/workflows/trust-check.yml@refs/heads/main
PLAN: denied as expected: An error occurred (AccessDenied) when calling the AssumeRoleWithWebIdentity operation: Not authorized to perform sts:AssumeRoleWithWebIdentity
DEPLOY: denied as expected: (the same error)
```

Same repository, same branch, a different workflow file: both roles
refused it. The workflow stays in the repository so the check can be
re-run after any trust change. It was added through a pull request
approved by the owner's second account (a solo test of the approval
rule, not an independent review).

**What a pull request gets from the plan role.** The pin cannot stop a
pull request from a branch of the repository that edits `ci.yml` itself:
the plan job runs the edited file with the plan role. So the plan role's
own permissions are the boundary. Its definition in the owner
repository is one inline policy of reads, and a read of the live role
(2026-12-01) found exactly that: no managed policies and no permissions
boundary.

A throwaway pull request then edited `ci.yml` to add a step after
`Plan` that tried 17 calls with the plan role's credentials, printing
only outcomes and error codes (closed unmerged; its plan still reported
`No changes`). The one write attempt sent a wrong `Content-MD5`, so S3
would have rejected it even if the role were allowed to write.

| Call | Result |
|---|---|
| Read the billing state object | Allowed (the plan needs it) |
| List the organization's accounts | Allowed |
| List the alerts topic's subscriptions | Allowed |
| Read a KMS key policy (any key in the region) | Allowed |
| List the cost export bucket | Allowed |
| Read an object in the cost export bucket | `AccessDenied` |
| Secrets Manager `ListSecrets` | `AccessDeniedException` |
| SSM `GetParametersByPath` with decryption | `AccessDeniedException` |
| KMS `GenerateDataKey` on the alerts key | `AccessDeniedException` |
| KMS `Sign` with the evidence signing key | `AccessDeniedException` |
| Write to the state bucket | `AccessDenied` |
| Assume the deploy role | `AccessDenied` |
| EC2 `CreateKeyPair` (dry run) | `UnauthorizedOperation` |
| Cost Explorer `GetCostAndUsage` | `AccessDeniedException` |
| IAM `ListRoles` | `AccessDenied` |
| S3 `ListBuckets` | `AccessDenied` |
| CloudTrail `LookupEvents` | `AccessDeniedException` |

Reading another object in the state bucket was not tried: the bucket
holds only the billing state. A missing key is no test, because S3
answers `404` to anyone with `s3:ListBucket` on the bucket.

Writes were also checked without attempting them, with
`iam simulate-principal-policy` from the owner's machine: 136
action-and-resource pairs, 0 allowed. They covered writes to the state
and export buckets, KMS `Decrypt` and `Sign` and key or alias creation,
IAM changes to the CI roles and new users, keys, policies and OIDC
providers, and assuming the deploy role and each member account's
administrator role. A first run of 34 SNS, budgets, Cost Explorer,
export and Organizations writes also allowed none. The resource policies, which the simulator does
not read, grant the role nothing more: the buckets add only a TLS deny
and service writes, the customer keys defer to IAM and have no grants,
and no role in the account trusts the plan role or the account root.

What the plan role does give a pull request that edits `ci.yml` is
read access that matters:

- the whole billing state, which holds the alert email addresses and
  is encrypted with S3-managed keys, so reading the object is enough;
- the organization's account list, with each account's email address;
- the alert topic's subscriptions, budgets and anomaly monitors;
- the policy and metadata of every KMS key in the region;
- the cost export bucket's configuration and object names, but not the
  objects.

The same pull request also gets the repository's Actions secrets,
including the tfvars secret that holds the alert emails. Only
accounts with write access can open a pull request from a branch of the
repository; pull requests from forks get no secrets and no plan.

**Closing that path (2026-12-01).** The owner repository then took AWS
and secrets away from pull requests altogether:

- The plan and apply jobs run only on a push to `main`, and both name a
  GitHub environment, `billing`, whose deployment branch policy allows
  only `main`. Pull requests still run format, validate, lint and
  Trivy, with no AWS credentials.
- Both roles trust one `sub` under `StringEquals`. The plan role's
  pull-request statement is gone:
  `repo:OWNER@ID/REPO@ID:environment:billing:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/heads/main`.
  A job in an environment gets `environment:<name>` as its context, in
  place of the ref.
- The role ARNs and the tfvars moved from repository secrets to
  environment secrets. The repository has no Actions secrets left.

The owner applied the trust change from their machine (`0 to add,
2 to change, 0 to destroy`), and the pull request that made it was
approved by the owner's second account (a solo test of the approval
rule, not an independent review) and merged straight after. Afterwards:

- CI on `main` assumed both roles in `billing`. The plan said `No
  changes` and the apply `0 added, 0 changed, 0 destroyed`. It ran again
  after the tfvars moved, with the same result.
- `trust-check.yml` on `main`, now also in `billing`, was refused by both
  roles. Its `sub` differs from CI's only in the workflow file.
- A throwaway pull request edited `ci.yml` to add two jobs (closed
  unmerged):

```text
Probe (PR, no environment)
AWS_PLAN_ROLE_ARN: 0 chars
AWS_DEPLOY_ROLE_ARN: 0 chars
BILLING_TFVARS: 0 chars
sub: repo:OWNER@ID/REPO@ID:pull_request:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/pull/N/merge
plan: An error occurred (AccessDenied) when calling the AssumeRoleWithWebIdentity operation: Not authorized to perform sts:AssumeRoleWithWebIdentity
deploy: (the same error)

Probe (PR, billing environment)
Branch "refs/pull/N/merge" is not allowed to deploy to billing due to environment protection rules.
```

So a pull request that edits the workflow gets no secret, neither role,
and no job in the environment that holds them. The billing state, the
account list and the other reads listed above are now reachable only
from `main`, which needs an approved pull request (step 3).

The tfvars had no other copy, and GitHub cannot return a secret's
value. It was rebuilt from the live stack and accepted only once a
plan with it reported `No changes`. That proves the same result today,
not the same file: an account override equal to the default would not
show.

**What a replay of the old file does.** The router believes the file it
is given; it never looks at AWS. Replaying `findings-before.json` after
the fix reopens issue `N` and comments that the finding was reported
again. That is the intended behaviour when a fix is reverted or never
took effect, and it is wrong when the input is stale. It is still one
work item, provided the duplicate from step 2 has lost its label. So
after a fix, route only fresh auditor output. Reopening and its comment
ran live in a live check on 2026-12-02 in a throwaway private repository; a replay of the old file prints
`reopened OWNER/REPO#N`, and the issue then has to be closed again by
hand with a comment that the reopen came from a stale file.

## 6. Signed evidence (done live, with limits)

[grc-evidence-automation](https://github.com/DustyStudy/grc-evidence-automation)
signs each run's manifest with a KMS key and chains it to the run
before. Before
[#64](https://github.com/DustyStudy/grc-evidence-automation/pull/64) its
`aws.iam_privileged_access` record stored no role's `sub`: it judged
only AWS principals in a trust policy and listed a role only when it was
administrator-equivalent, could pass any role, or had a trust finding.
#64, now merged, changed that. Every role that trusts an OIDC provider
is listed, with the provider and its conditions on `aud` and `sub` under
`oidc_trusts`. Run this step with a collector that includes #64. What
was run, and how it differs from the procedure, is under
[What was run](#what-was-run) below.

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

If the collector includes #64 before step 4, collect once before the
apply as well. The chain then holds the old `sub` and the new one, both
signed.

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

### What was run

Not the procedure above as written: a one-off run from the CLI, not the
Lambda, and to a local directory, not S3.

1. The `aws.iam_privileged_access` collector ran once from the CLI
   against the management account and wrote to a local directory. Its
   manifest was signed by an asymmetric `ECC_NIST_P256` KMS key created
   for this purpose. That key is now managed in Terraform in the owner's
   private organization repository.
2. `grc-evidence verify <dir> --key-id <signing key ARN>` printed
   `OK: 1 run(s) verified` and exited 0.
3. The record lists the deploy role's `oidc_trusts` with the pinned
   `ci.yml` `sub`, and both roles are compliant.
4. The record of that first signed run was a `FAIL` all the same, for a
   reason unrelated to this role: two other roles in the management
   account trust the organization's security account without
   `sts:ExternalId`.
5. A second signed run passes, and only because the operator declared
   the organization's own accounts with
   `parameters.first_party_account_ids`
   ([grc-evidence-automation #66](https://github.com/DustyStudy/grc-evidence-automation/pull/66)).
   The record lists the declared accounts. The declaration is not
   checked against AWS Organizations.

The limits of this evidence:

- **Each run is a chain of one.** The two runs are in separate
  directories, so no link from one run to the next was verified.
- **The wrong-key check was weak.** It used only a key ID that does not
  exist. That does not prove a different real key is rejected.
- **Fixed state only.** No snapshot was collected before the fix, so no
  signed record holds the old `sub`.

## 7. What this does not prove

- **All of the router's writes against real GitHub.** Creating the label
  and an issue, and finding that issue on an immediate replay, ran
  against the real API in the owner repository (2026-11-30). Running it
  live found two bugs, both fixed: JSON bodies went out without a
  `Content-Type` and were refused, and the label-filtered listing missed
  an issue created a second earlier, so the replay filed a duplicate.
  Reopening and commenting have only run against the fake in the tests.
  One failure path was also checked against the real API: a 404 is
  reported with its status and message.
- **That every other workflow is refused.** Step 5 shows one other
  workflow file on `main` refused by both roles. It does not try other
  branches, tags, reusable workflows or other events; the trust policy
  and the re-audit cover those only on paper.
- **That the workflow file itself is safe.** The fix narrows "any
  workflow file on `main`" to "this file on `main`". Anyone who can push
  to `main` can still change what that file does. The ruleset in step 3
  now covers that, but only as long as it stays active, and the owner
  can edit or disable it (below).
  The plan role used to be weaker: a pull request ran its own edited
  `ci.yml` with the plan role, and step 5 shows the reads that gave it.
  Pull requests now get no role and no secrets (step 5, "Closing that
  path"). The probe ran one edited file. Two limits remain. A repository
  admin can bypass the environment's branch rule. And Dependabot,
  Codespaces and organization secrets were not checked.
- **An independent review.** The account that approved the fix,
  `SysTekGuy`, is controlled by the repository owner (step 3). Its
  approval shows an account other than the author approved, not that a
  second person looked at the change. Nothing enforced it either: the ruleset
  on `main` was created after the fix merged. It has since refused an
  unapproved merge, allowed an approved one and refused it again once
  the approval was dismissed, and dropped a fresh approval when a new
  commit was pushed, all with the owner's own second account.
  The handoff to a second, independent operator is pending.
- **Separation of duties against the owner.** The repository admin who
  wrote the fix can also edit or disable a ruleset. A second approval
  shows the process was followed, not that it could not be skipped.
- **More than the fixed state, in signed evidence.** The signed record
  in step 6 holds the pinned `sub`. No snapshot was collected before the
  fix, so nothing signed shows the change. The collector ran one-off
  from the CLI to a local directory, not as the Lambda writing to S3.
  The two runs are in separate directories, so each is a chain of one. The wrong-key check used only a key ID that does not exist, which
  does not prove a different real key is rejected. The run that passes
  does so only because the operator declared the organization's own
  accounts, and that declaration is not checked against AWS
  Organizations. And the record stores the `sub`; it does not judge it.
- **One work item under concurrency or rewording.** Two router runs at
  the same moment can both create an issue, and a later auditor version
  that rewords a finding's detail gives it a new fingerprint. The one
  duplicate this run produced came from neither; it came from the
  lagging label filter, which is fixed.
- **Closure tracking.** The router never closes anything and assigns
  no person and no due date. Since v4.2.0 an issue closed as "not
  planned" stays closed, which is the accepted-risk state; this run did
  not use it. It ran live in a live check on 2026-12-02 in a throwaway private repository.
- **More than one finding.** The audit reported six LOW findings. This
  follows one of them to a work item, and its fix also covers the same
  repository's plan role. The other four have no work item and no fix
  here, and the re-audit in step 5 still reports them.

## 8. Change and rollback rehearsal (solo, done live)

A rehearsal of the normal change path, run by the owner alone: one
harmless, reversible change applied through the protected workflow,
read back from AWS, rolled back the same way, read back again, and a
final plan for drift. The approvals came from the owner's second
account, so this shows the pipeline and the runbook working, not a
second person operating them.

**The path.** Pull requests run format, validate, lint and Trivy with
no AWS credentials (step 5). The plan and apply jobs run only on a push
to `main`, in the `billing` environment, and the apply job starts as
soon as the plan job finishes. Nothing pauses between them. So the
approval point is the merge: the ruleset needs one approval from
someone other than the last pusher (step 3). Before each approval, the
owner ran the same plan from their own machine with read-only use of
their administrator session (`terraform plan -lock=false`), and the
merge went ahead only if that plan held exactly the intended change.
The plan on `main` was then checked against it from the run log; it
could not have stopped the apply.

**The change.** No disposable sandbox resource sits behind this
workflow. The change was one tag, `Rehearsal = 2026-12-01`, on the
billing stack's linked-account anomaly monitor in the management
account. A tag has no effect on anomaly detection, and the deploy role
may tag and untag Cost Explorer resources.

**The stop.** The first choice was the alert topic. Its pre-merge plan
showed `0 to add, 2 to change, 0 to destroy`: the tag, and the topic's
policy shown as `known after apply`. The policy comes from a data
source that reads the topic, so any change to the topic defers that
read to apply time. The policy would most likely have come out the same,
but it was a second change, so nothing was applied and the change moved
to the anomaly monitor, which only resources refer to.

**What ran** (UTC, 2026-12-01; the owner repository's pull request
numbers are withheld):

| Time | Event | Evidence |
|---|---|---|
| 21:40:45 | Alert topic tags read; pre-merge plan of the first choice | `Project`, `ManagedBy`. Plan `0 to add, 2 to change, 0 to destroy`. **Stopped**, nothing applied |
| 21:43:09 | Monitor tags read before the change | `Project = aws-cost-management`, `ManagedBy = terraform`. No `Rehearsal` |
| 21:43 | Pre-merge plan of the change, at head `424a08c` | `aws_ce_anomaly_monitor.accounts will be updated in-place`, `+ "Rehearsal" = "2026-12-01"`, `Plan: 0 to add, 1 to change, 0 to destroy`. Pull request checks passed without AWS |
| 21:44:40 | Change approved | `APPROVED` by `SysTekGuy` (owner-controlled) at `424a08c` |
| 21:45:01 | Change merged | `main` at `d9c55ad` |
| 21:45:54 | Plan on `main`, run `46752306613` | The same single change, `Plan: 0 to add, 1 to change, 0 to destroy` |
| 21:46:25 | Apply on `main`, same run | `Apply complete! Resources: 0 added, 1 changed, 0 destroyed.` |
| 21:47:10 | Monitor tags read after the change | `Project`, `Rehearsal = 2026-12-01`, `ManagedBy` |
| 21:47 | Pre-merge plan of the rollback, at head `df11f22` | `- "Rehearsal" = "2026-12-01" -> null`, `Plan: 0 to add, 1 to change, 0 to destroy`. The rollback's `anomaly.tf` is identical to `main` before the change |
| 21:55:36 | Rollback approved | `APPROVED` by `SysTekGuy` at `df11f22` |
| 21:55:58 | Rollback merged | `main` at `ebb66a4` |
| 21:56:45 | Plan on `main`, run `46754297558` | The same single removal, `Plan: 0 to add, 1 to change, 0 to destroy` |
| 21:57:14 | Apply on `main`, same run | `Apply complete! Resources: 0 added, 1 changed, 0 destroyed.` |
| 21:57:36 | Final plan from the owner's machine | `No changes. Your infrastructure matches the configuration.` |
| 21:58:35 | Final plan on `main`, run `46754297558` attempt 2 | `No changes.` Its apply: `0 added, 0 changed, 0 destroyed` |
| 22:10:13 | Monitor tags read after the rollback | `Project`, `ManagedBy`. The same as before the change |

Merge to applied took 84 seconds for the change and 76 for the
rollback.

The reads, with the account ID and monitor ID replaced:

```powershell
$env:AWS_PROFILE = '<admin-profile>'; $env:AWS_DEFAULT_REGION = 'us-east-1'
aws sts get-caller-identity --query Account --output text    # 111122223333
$mon = aws ce get-anomaly-monitors --query "AnomalyMonitors[?MonitorName=='org-linked-accounts'].MonitorArn | [0]" --output text
# arn:aws:ce::111122223333:anomalymonitor/<monitor-id>
aws ce list-tags-for-resource --resource-arn $mon --output json
terraform plan -lock=false -no-color | Select-String -Pattern "will be|must be|Plan:|No changes|Rehearsal"
```

**What this does not show.**

- A second operator. Both approving accounts are the owner's.
- A pause between plan and apply on `main`. The stop point is the
  pre-merge plan from the owner's machine, which reads the same state
  and code as CI but runs with different credentials and no lock.
- A functional rollback. A tag changes nothing the stack does, so this
  says nothing about undoing a change that broke alerting.
- A rollback with CI itself broken, or with the owner's machine
  unavailable.
- A sandbox. The resource is live, in the management account.

## Record

Observed values so far. Account IDs, the owner repository's name, its
issue and pull request numbers and the fingerprint are withheld. Fill in
the pending rows when the steps are run, with account IDs replaced by
`111122223333`.

| Item | Value |
|---|---|
| Date, second maintainer | Steps 1 and 2: 2026-11-30. Fix merged and subject template set: 2026-12-01. Second maintainer: none. Reviewer account `SysTekGuy` (owner-controlled) added and requested 2026-12-01; it approved the fix |
| Step 1: audit result; `sub` before; subject template | 4 accounts, 10 roles that trust GitHub OIDC: 6 LOW, 1 MEDIUM (over-report, #105), 3 clean, no CRITICAL or HIGH. Deploy role: `StringEquals` `repo:OWNER@ID/REPO@ID:ref:refs/heads/main`, LOW `oidc-trust`. Template: default. SHA-256 of `role-before.json`: not recorded |
| Step 2: issue, first-run output, replay output | First write refused with `415` (fixed in `e9dca1a`). Then one issue created with the label and marker. Immediate replay created a duplicate (fixed in `b2e146e`; closed as duplicate). After both fixes, replays at 23:52:54Z and 23:52:55Z: `exists ...`, `0 created, 0 reopened, 1 already open` |
| Step 2: label removed from the closed duplicate; issue count | Open item |
| Step 3: fix; ruleset ID; result of each of the four checks | Fix pull request approved by `SysTekGuy` (owner-controlled, not independent) and merged 2026-12-01; the work item was closed through it. Ruleset `main-needs-a-second-approval` created after the merge (2026-12-01 03:38Z; active, no bypass). Check 1, on a throwaway pull request closed unmerged: refused, `405` `Repository rule violations found` / `New changes require approval from someone other than the last pusher.` Check 2, on a second test pull request: `APPROVED` by `SysTekGuy` (owner-controlled), merge state `clean`. Check 3: review `DISMISSED` by the author, merge state `blocked`, merge refused with the same `405` message. Check 4: `APPROVED` by `SysTekGuy` at one head (merge state `clean`); after one more pushed commit that review shows `DISMISSED` with no dismissal message and the merge state is `blocked`. Independent second operator: pending |
| Step 4: plan summary line; CI run on a pull request and on `main` | Subject template set to `repo`, `context`, `job_workflow_ref` at 2026-12-01 00:28Z. Apply, run by the owner from their machine: `0 to add, 2 to change, 0 to destroy`. CI run on `main` after the apply: succeeded. CI run on a pull request (2026-12-01): plan job assumed the plan role and planned `No changes` |
| Step 5: `sub` after, SHA-256 of `role-after.json`; auditor findings for the two roles; issue state | Deploy role: `StringEquals` `repo:OWNER@ID/REPO@ID:ref:refs/heads/main:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/heads/main`, `aud` `sts.amazonaws.com`. Plan role: the same `main` value under `StringEquals`, plus `StringLike` `repo:OWNER@ID/REPO@ID:pull_request:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/pull/*/merge`. SHA-256 of `role-after.json`: not recorded. Re-audit at the commit that includes #105: both roles clean; 4 accounts, 10 roles, 0 CRITICAL, 0 HIGH, 0 MEDIUM, 4 LOW (other repositories' roles), 6 clean. Work item: closed through the fix pull request. A different workflow file on `main` (`trust-check.yml`), run 2026-12-01: both roles `AccessDenied` on `AssumeRoleWithWebIdentity`. Later on 2026-12-01: both roles moved to the single `sub` `repo:OWNER@ID/REPO@ID:environment:billing:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/heads/main` (apply `0 to add, 2 to change, 0 to destroy`), and the secrets moved to the `billing` environment. CI on `main`: `No changes`, apply 0/0/0. `trust-check.yml` in `billing`: both denied. Edited `ci.yml` on a pull request: 0 characters of each secret, both roles `AccessDenied`, `billing` job rejected by the branch policy |
| Step 6: `run_id`, manifest `sha256`, signing key, `verify` output, `sub` in `oidc_trusts` | #64 merged. One-off CLI run of `aws.iam_privileged_access` against the management account, to a local directory, signed by an `ECC_NIST_P256` KMS key. `grc-evidence verify <dir> --key-id <signing key ARN>`: `OK: 1 run(s) verified`, exit 0. Deploy role's `oidc_trusts` holds the pinned `ci.yml` `sub`; both roles compliant. First run's record: `FAIL`, from two other roles that trust the security account without `sts:ExternalId`. Second run: passes only with `parameters.first_party_account_ids` declared (#66), not checked against AWS Organizations. Each run a chain of one. Wrong-key check: a key ID that does not exist only. No run from before the fix. `run_id`, manifest `sha256` and key ARN: not recorded here |
| Step 8: rehearsal commits, runs, plans, readbacks | Change: head `424a08c`, merged as `d9c55ad` (21:45:01Z), run `46752306613`, plan and apply `0 to add, 1 to change, 0 to destroy`. Rollback: head `df11f22`, merged as `ebb66a4` (21:55:58Z), run `46754297558`, the same. Monitor tags: before `Project`, `ManagedBy`; after the change plus `Rehearsal = 2026-12-01`; after the rollback `Project`, `ManagedBy`. Final plan on `main` (run `46754297558`, attempt 2) and from the owner's machine: `No changes`. Approvals: `SysTekGuy` (owner-controlled). First choice of resource stopped before apply: its plan held a second change |
