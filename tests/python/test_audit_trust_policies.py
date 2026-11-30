import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

LAMBDA = "modules/trust-policy-auditor/lambda/audit_trust_policies.py"
ACCOUNT = "111111111111"
ORG_PEER = "222222222222"
OUTSIDER = "999999999999"
GITHUB = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"


@pytest.fixture
def fn(load_lambda):
    return load_lambda(LAMBDA)


@pytest.fixture
def ctx(fn):
    return fn.Context([ACCOUNT, ORG_PEER])


def _role(*statements, path="/"):
    return {
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/r",
        "Path": path,
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)},
    }


def _github(condition):
    return {
        "Effect": "Allow",
        "Principal": {"Federated": GITHUB},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": condition,
    }


AUD = {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}
WORKFLOW = {"token.actions.githubusercontent.com:job_workflow_ref": "acme/app/.github/workflows/deploy.yml@refs/heads/main"}


def _severities(findings):
    return [f["severity"] for f in findings]


# --- OIDC trust --------------------------------------------------------------


def test_github_trust_pinned_to_a_branch_only_is_low(fn, ctx):
    role = _role(_github({
        "StringEquals": {**AUD, "token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main"},
    }))

    findings = fn.check_role_trust(role, ACCOUNT, ctx)

    assert _severities(findings) == ["LOW"]
    assert "OIDC subject template" in findings[0]["detail"]


def test_github_trust_pinned_to_an_environment_is_clean(fn, ctx):
    role = _role(_github({
        "StringEquals": {**AUD, "token.actions.githubusercontent.com:sub": "repo:acme@1/app@2:environment:production"},
    }))

    assert fn.check_role_trust(role, ACCOUNT, ctx) == []


@pytest.mark.parametrize("operator", ["StringEqualsIgnoreCase", "StringLike"])
def test_a_job_workflow_ref_condition_is_not_a_pin_and_blocks_the_role(fn, ctx, operator):
    # IAM evaluates only amr, aud, email, oaud and sub for GitHub tokens.
    role = _role(_github({
        "StringEquals": {**AUD, "token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main"},
        operator: WORKFLOW,
    }))

    findings = fn.check_role_trust(role, ACCOUNT, ctx)

    assert _severities(findings) == ["LOW"]
    assert "cannot be assumed" in findings[0]["detail"]


def test_excluding_an_environment_is_not_an_environment_pin(fn, ctx):
    role = _role(_github({
        "StringEquals": {**AUD, "token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main"},
        "StringNotEquals": {"token.actions.githubusercontent.com:sub": "repo:acme/app:environment:production"},
    }))

    assert _severities(fn.check_role_trust(role, ACCOUNT, ctx)) == ["LOW"]


def test_environment_pin_with_a_presence_check_is_clean(fn, ctx):
    role = _role(_github({
        "StringEquals": {**AUD, "token.actions.githubusercontent.com:sub": "repo:acme/app:environment:production"},
        "Null": {"token.actions.githubusercontent.com:sub": "false"},
    }))

    assert fn.check_role_trust(role, ACCOUNT, ctx) == []


def test_mixed_environment_and_branch_subs_are_low(fn, ctx):
    role = _role(_github({
        "StringEquals": {
            **AUD,
            "token.actions.githubusercontent.com:sub": ["repo:acme/app:environment:production", "repo:acme/app:ref:refs/heads/main"],
        },
    }))

    assert _severities(fn.check_role_trust(role, ACCOUNT, ctx)) == ["LOW"]


def test_workflow_pinned_inside_a_custom_sub_is_clean(fn, ctx):
    sub = "repo:acme/app:ref:refs/heads/main:job_workflow_ref:acme/app/.github/workflows/deploy.yml@refs/heads/main"
    role = _role(_github({"StringEquals": {**AUD, "token.actions.githubusercontent.com:sub": sub}}))

    assert fn.check_role_trust(role, ACCOUNT, ctx) == []


def test_github_trust_without_sub_is_critical(fn, ctx):
    findings = fn.check_role_trust(_role(_github({"StringEquals": AUD})), ACCOUNT, ctx)

    assert _severities(findings) == ["CRITICAL"]
    assert "no subject (sub) condition" in findings[0]["detail"]


def test_github_trust_without_aud_is_high(fn, ctx):
    role = _role(_github({"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:acme/app:ref:refs/heads/main"}}))

    assert _severities(fn.check_role_trust(role, ACCOUNT, ctx)) == ["HIGH"]


@pytest.mark.parametrize(
    ("sub", "severity"),
    [
        ("*", "CRITICAL"),
        ("repo:*", "CRITICAL"),
        ("repo:*/app:*", "CRITICAL"),
        ("repo:acme/*", "HIGH"),
        ("repo:acme/app-*:ref:refs/heads/main", "HIGH"),
        ("repo:acme*/app:ref:refs/heads/main", "CRITICAL"),
        ("repo:acme/app:*", "MEDIUM"),
        ("repository_owner_id:123:*", "MEDIUM"),
        # The subject format with immutable IDs: a wildcard ID keeps the name.
        ("repo:acme@*/app@*:*", "MEDIUM"),
        ("repo:acme@*/app@*:ref:refs/heads/main", "LOW"),
        ("repo:acme@*/*:ref:refs/heads/main", "HIGH"),
    ],
)
def test_github_sub_wildcards_are_graded(fn, ctx, sub, severity):
    role = _role(_github({"StringEquals": AUD, "StringLike": {"token.actions.githubusercontent.com:sub": sub}}))

    assert _severities(fn.check_role_trust(role, ACCOUNT, ctx)) == [severity]


PR_WORKFLOW = "pull_request:job_workflow_ref:acme/app/.github/workflows/plan.yml@refs/pull/*/merge"


@pytest.mark.parametrize("repo", ["repo:acme@1/app@2", "repo:acme/app"])
def test_a_wildcard_only_in_the_pull_request_number_of_a_pinned_workflow_is_clean(fn, ctx, repo):
    # GitHub writes job_workflow_ref, so behind this prefix the * is the number.
    role = _role(_github({"StringEquals": AUD, "StringLike": {"token.actions.githubusercontent.com:sub": f"{repo}:{PR_WORKFLOW}"}}))

    assert fn.check_role_trust(role, ACCOUNT, ctx) == []


def test_a_wildcard_pull_request_number_keeps_the_unpinned_ids_finding(fn, ctx):
    role = _role(_github({"StringEquals": AUD, "StringLike": {"token.actions.githubusercontent.com:sub": f"repo:acme@*/app@*:{PR_WORKFLOW}"}}))

    findings = fn.check_role_trust(role, ACCOUNT, ctx)

    assert _severities(findings) == ["LOW"]
    assert "IDs aren't pinned" in findings[0]["detail"]


@pytest.mark.parametrize(
    "context",
    [
        # No /merge after it: the * runs on to the end of the subject.
        PR_WORKFLOW.removesuffix("/merge"),
        PR_WORKFLOW + ":*",
        # A second wildcard, in the ref, the workflow path, the repository or the context.
        PR_WORKFLOW.replace("pull/*", "pull/*/*"),
        PR_WORKFLOW.replace("pull/*", "*"),
        PR_WORKFLOW.replace("plan.yml", "*.yml"),
        PR_WORKFLOW.replace("plan.yml", "pl?n.yml"),
        PR_WORKFLOW.replace("acme/app/.github/workflows/plan.yml", "*"),
        PR_WORKFLOW.replace("acme/app/", "acme/*/"),
        PR_WORKFLOW.replace("pull_request:", "pull_request*:"),
        PR_WORKFLOW.replace("pull_request:", "*:"),
        PR_WORKFLOW.replace(":job_workflow_ref:", ":*:"),
        # One character is not the pull request number slot.
        PR_WORKFLOW.replace("pull/*", "pull/?"),
        # Another repository's pull requests, or another event's refs.
        PR_WORKFLOW.replace("acme/app/", "acme/other/"),
        PR_WORKFLOW.replace("pull_request:", "ref:refs/heads/main:"),
        PR_WORKFLOW.replace("refs/pull/*/merge", "refs/heads/*/merge"),
        # No workflow pin at all.
        "pull_request*",
        "ref:refs/pull/*/merge",
    ],
)
@pytest.mark.parametrize("repo", ["repo:acme@1/app@2", "repo:acme/app"])
def test_any_wider_wildcard_in_a_pull_request_sub_is_still_medium(fn, ctx, repo, context):
    role = _role(_github({"StringEquals": AUD, "StringLike": {"token.actions.githubusercontent.com:sub": f"{repo}:{context}"}}))

    findings = fn.check_role_trust(role, ACCOUNT, ctx)

    assert _severities(findings) == ["MEDIUM"]
    assert "matches any branch, environment or pull request of acme/app" in findings[0]["detail"]


def test_a_star_under_string_equals_is_a_literal_not_a_wildcard(fn, ctx):
    role = _role(_github({"StringEquals": {**AUD, "token.actions.githubusercontent.com:sub": "repo:acme/*"}}))

    # Only the workflow-pin LOW; no wildcard finding.
    assert _severities(fn.check_role_trust(role, ACCOUNT, ctx)) == ["LOW"]


def test_condition_keys_match_case_insensitively(fn, ctx):
    role = _role(_github({
        "StringEquals": {
            "Token.Actions.GithubUserContent.com:AUD": "sts.amazonaws.com",
            "token.actions.githubusercontent.com:Sub": (
                "repo:acme/app:ref:refs/heads/main:job_workflow_ref:acme/app/.github/workflows/deploy.yml@refs/heads/main"
            ),
        }
    }))

    assert fn.check_role_trust(role, ACCOUNT, ctx) == []


def test_other_oidc_provider_without_sub_is_high(fn, ctx):
    statement = {
        "Effect": "Allow",
        "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringEquals": {"oidc.eks.us-east-1.amazonaws.com/id/ABC:aud": "sts.amazonaws.com"}},
    }

    assert _severities(fn.check_role_trust(_role(statement), ACCOUNT, ctx)) == ["HIGH"]


EKS_HOST = "oidc.eks.us-east-1.amazonaws.com/id/ABC"


def _eks(sub_condition):
    return {
        "Effect": "Allow",
        "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/{EKS_HOST}"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringEquals": {f"{EKS_HOST}:aud": "sts.amazonaws.com"}, **sub_condition},
    }


@pytest.mark.parametrize(
    "sub_condition",
    [
        {"StringLike": {f"{EKS_HOST}:sub": "*"}},
        {"StringNotEquals": {f"{EKS_HOST}:sub": "system:serviceaccount:kube-system:bad"}},
        {"Null": {f"{EKS_HOST}:sub": "false"}},
    ],
    ids=["wildcard", "negated-only", "null-only"],
)
def test_other_oidc_provider_with_unrestricting_sub_is_high(fn, ctx, sub_condition):
    findings = fn.check_role_trust(_role(_eks(sub_condition)), ACCOUNT, ctx)

    assert _severities(findings) == ["HIGH"]
    assert "does not restrict" in findings[0]["detail"]


def test_other_oidc_provider_with_pinned_sub_is_clean(fn, ctx):
    pinned = {"StringEquals": {f"{EKS_HOST}:aud": "sts.amazonaws.com", f"{EKS_HOST}:sub": "system:serviceaccount:app:web"}}
    statement = {**_eks({}), "Condition": pinned}

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx) == []
    # Every web identity token has a sub, so IfExists still pins it.
    if_exists = _eks({"StringEqualsIfExists": {f"{EKS_HOST}:sub": "system:serviceaccount:app:web"}})
    assert fn.check_role_trust(_role(if_exists), ACCOUNT, ctx) == []


def test_other_oidc_sub_with_a_policy_variable_is_left_for_review(fn, ctx):
    statement = _eks({"StringLike": {f"{EKS_HOST}:sub": "system:serviceaccount:payments:${aws:PrincipalTag/sa}"}})

    findings = fn.check_role_trust(_role(statement), ACCOUNT, ctx)

    assert _severities(findings) == ["MEDIUM"]
    assert "review it by hand" in findings[0]["detail"]


def test_saml_trust_is_out_of_scope(fn, ctx):
    statement = {"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:saml-provider/idp"}}

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx) == []


# --- cross-account trust -------------------------------------------------------


def test_trust_in_any_principal_is_critical(fn, ctx):
    statement = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}

    assert _severities(fn.check_role_trust(_role(statement), ACCOUNT, ctx)) == ["CRITICAL"]


def test_trust_in_any_principal_limited_to_the_org_is_clean(fn, ctx):
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}},
    }

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx) == []


VENDOR_ROLE = f"arn:aws:iam::{OUTSIDER}:role/vendor"
EXTERNAL_ID = {"sts:ExternalId": "vendor-123"}
VENDOR_NETWORK = {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}


def _vendor_trust(principal=VENDOR_ROLE, /, **condition):
    return {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole", "Condition": condition}


def test_outside_account_without_external_id_is_high(fn, ctx):
    statement = _vendor_trust(**VENDOR_NETWORK)

    findings = fn.check_role_trust(_role(statement), ACCOUNT, ctx)

    assert _severities(findings) == ["HIGH"]
    assert OUTSIDER in findings[0]["detail"]


def test_vendor_role_with_external_id_and_network_condition_is_clean(fn, ctx):
    statement = _vendor_trust(StringEquals=EXTERNAL_ID, **VENDOR_NETWORK)

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx) == []


@pytest.mark.parametrize("condition", [
    {"StringLike": {"sts:ExternalId": "*"}},
    {"Null": {"sts:ExternalId": "false"}},
    {"StringNotEquals": {"sts:ExternalId": "someone-else"}},
    {"StringEqualsIfExists": EXTERNAL_ID},
])
def test_external_id_condition_that_admits_any_caller_is_high(fn, ctx, condition):
    findings = fn.check_role_trust(_role(_vendor_trust(**condition, **VENDOR_NETWORK)), ACCOUNT, ctx)

    assert _severities(findings) == ["HIGH"]
    assert "does not restrict the caller" in findings[0]["detail"]


def test_external_id_alone_is_not_enough(fn, ctx):
    # Qubole, 2026: every attacker AssumeRole carried the right External ID.
    findings = fn.check_role_trust(_role(_vendor_trust(StringEquals=EXTERNAL_ID)), ACCOUNT, ctx)

    assert _severities(findings) == ["MEDIUM"]
    assert "aws:SourceIp" in findings[0]["detail"]


@pytest.mark.parametrize("condition", [
    {"NotIpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}},
    {"IpAddress": {"aws:SourceIp": ["0.0.0.0/0"]}},
    {"IpAddressIfExists": {"aws:SourceIp": ["203.0.113.0/24"]}},
    {"StringLike": {"aws:SourceVpce": "*"}},
    {"StringLike": {"aws:SourceVpce": ["vpce-*", "vpce-0abc"]}},
    {"IpAddress": {"aws:SourceIp": ["0:0:0:0:0:0:0:0/0"]}},
    {"IpAddress": {"aws:SourceIp": ["0.0.0.0/1", "128.0.0.0/1"]}},
])
def test_network_conditions_that_admit_anywhere_are_medium(fn, ctx, condition):
    statement = _vendor_trust(StringEquals=EXTERNAL_ID)
    statement["Condition"].update(condition)

    assert _severities(fn.check_role_trust(_role(statement), ACCOUNT, ctx)) == ["MEDIUM"]


def test_vpc_endpoint_condition_pins_the_network(fn, ctx):
    statement = _vendor_trust(StringEquals={**EXTERNAL_ID, "aws:SourceVpce": "vpce-0abc"})

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx) == []


@pytest.mark.parametrize("principal", [OUTSIDER, f"arn:aws:iam::{OUTSIDER}:root"])
def test_trusting_the_whole_outside_account_is_low(fn, ctx, principal):
    statement = _vendor_trust(principal, StringEquals=EXTERNAL_ID, **VENDOR_NETWORK)

    findings = fn.check_role_trust(_role(statement), ACCOUNT, ctx)

    assert _severities(findings) == ["LOW"]
    assert "whole account" in findings[0]["detail"]


def test_trusted_accounts_skip_only_the_external_id_finding(fn):
    ctx = fn.Context([ACCOUNT, ORG_PEER], trusted=[OUTSIDER])
    statement = _vendor_trust([f"arn:aws:iam::{ORG_PEER}:role/x", VENDOR_ROLE])

    findings = fn.check_role_trust(_role(statement), ACCOUNT, ctx)

    assert _severities(findings) == ["MEDIUM"]
    assert VENDOR_ROLE in findings[0]["detail"]


@pytest.mark.parametrize("condition, low", [
    ({"aws:PrincipalAccount": OUTSIDER}, True),
    ({"aws:PrincipalArn": VENDOR_ROLE}, False),
])
def test_any_principal_pinned_to_an_outside_account_is_checked(fn, ctx, condition, low):
    statement = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole",
                 "Condition": {"StringEquals": {**EXTERNAL_ID, **condition}}}

    findings = fn.check_role_trust(_role(statement), ACCOUNT, ctx, get_role=_fetched(), now=NOW)

    expected = ["MEDIUM", "LOW", "MEDIUM"] if low else ["MEDIUM", "MEDIUM"]
    assert _severities(findings) == expected
    assert findings[-1]["check"] == "unused-outside-trust"


def test_org_accounts_are_inside(fn, ctx):
    statement = {"Effect": "Allow", "Principal": {"AWS": ORG_PEER}, "Action": "sts:AssumeRole"}

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx, get_role=pytest.fail) == []


# --- unused outside trust ----------------------------------------------------

NOW = datetime(2026, 11, 12, tzinfo=UTC)
CLEAN_VENDOR = _vendor_trust(StringEquals=EXTERNAL_ID, **VENDOR_NETWORK)


def _fetched(days_since_use=None, days_since_created=400):
    role = {"CreateDate": NOW - timedelta(days=days_since_created), "RoleLastUsed": {}}
    if days_since_use is not None:
        role["RoleLastUsed"] = {"LastUsedDate": NOW - timedelta(days=days_since_use), "Region": "us-east-1"}
    return lambda: role


@pytest.mark.parametrize("fetched, expected", [
    (_fetched(days_since_use=120), "was last used 120 days ago"),
    (_fetched(), "since it was created 400 days ago"),
    (_fetched(days_since_created=1000), "no recorded use in the last 400 days"),
])
def test_unused_role_trusting_an_outside_account_is_medium(fn, ctx, fetched, expected):
    findings = fn.check_role_trust(_role(CLEAN_VENDOR), ACCOUNT, ctx, get_role=fetched, now=NOW)

    assert [(f["check"], f["severity"]) for f in findings] == [("unused-outside-trust", "MEDIUM")]
    assert expected in findings[0]["detail"]


@pytest.mark.parametrize("fetched", [
    _fetched(days_since_use=89),
    _fetched(days_since_created=30),
    lambda: {},  # deleted mid-scan
])
def test_recently_used_or_new_roles_are_not_unused(fn, ctx, fetched):
    assert fn.check_role_trust(_role(CLEAN_VENDOR), ACCOUNT, ctx, get_role=fetched, now=NOW) == []


def test_unknown_org_turns_the_outside_check_off(fn):
    statement = {"Effect": "Allow", "Principal": {"AWS": OUTSIDER}, "Action": "sts:AssumeRole"}

    assert fn.check_role_trust(_role(statement), ACCOUNT, fn.Context(None)) == []


def test_service_linked_roles_are_skipped(fn, ctx):
    statement = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}

    assert fn.check_role_trust(_role(statement, path="/aws-service-role/x/"), ACCOUNT, ctx) == []


def test_deny_statements_are_ignored(fn, ctx):
    statement = {"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx) == []


# --- Lambda function policies ---------------------------------------------------

FUNCTION = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:f"


def _policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def test_public_invoke_is_critical(fn, ctx):
    policy = _policy({"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"})

    assert _severities(fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx)) == ["CRITICAL"]


def test_public_function_url_is_high(fn, ctx):
    policy = _policy({
        "Effect": "Allow",
        "Principal": "*",
        "Action": "lambda:InvokeFunctionUrl",
        "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}},
    })

    findings = fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx)

    assert _severities(findings) == ["HIGH"]
    assert "function URL" in findings[0]["detail"]


def test_service_principal_without_source_is_medium(fn, ctx):
    policy = _policy({"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "lambda:InvokeFunction"})

    assert _severities(fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx)) == ["MEDIUM"]


def test_service_principal_with_source_arn_is_clean(fn, ctx):
    # lambda:AddPermission writes the key as AWS:SourceArn.
    policy = _policy({
        "Effect": "Allow",
        "Principal": {"Service": "events.amazonaws.com"},
        "Action": "lambda:InvokeFunction",
        "Condition": {"ArnLike": {"AWS:SourceArn": f"arn:aws:events:us-east-1:{ACCOUNT}:rule/r"}},
    })

    assert fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx) == []


def test_outside_account_can_invoke_is_high(fn, ctx):
    policy = _policy({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUTSIDER}:root"}, "Action": "lambda:InvokeFunction"})

    assert _severities(fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx)) == ["HIGH"]


# --- RAM ----------------------------------------------------------------------

SHARE = {"name": "s", "resourceShareArn": "arn:aws:ram:us-east-1:111111111111:resource-share/s", "status": "ACTIVE"}


def test_share_open_to_outside_principals_is_medium(fn, ctx):
    share = {**SHARE, "allowExternalPrincipals": True}

    assert _severities(fn.check_resource_share(share, [ORG_PEER], ACCOUNT, ctx)) == ["MEDIUM"]


def test_share_with_an_outside_account_is_high(fn, ctx):
    share = {**SHARE, "allowExternalPrincipals": True}

    assert _severities(fn.check_resource_share(share, [OUTSIDER], ACCOUNT, ctx)) == ["MEDIUM", "HIGH"]


def test_share_inside_the_org_is_clean(fn, ctx):
    share = {**SHARE, "allowExternalPrincipals": False}
    principals = ["arn:aws:organizations::111111111111:ou/o-abc/ou-xyz", ORG_PEER]

    assert fn.check_resource_share(share, principals, ACCOUNT, ctx) == []


# --- collection and handler ------------------------------------------------------


def _paginated(pages_by_operation):
    client = MagicMock()
    client.get_paginator.side_effect = lambda op: MagicMock(
        paginate=MagicMock(side_effect=lambda **kwargs: pages_by_operation[op])
    )
    return client


def _account_clients(roles=(), functions=(), policies=None, shares=(), associations=(), aliases=(), versions=()):
    iam = _paginated({"list_roles": [{"Roles": list(roles)}]})
    lam = _paginated({
        "list_functions": [{"Functions": list(functions)}],
        "list_aliases": [{"Aliases": list(aliases)}],
        "list_versions_by_function": [{"Versions": [{"Version": "$LATEST", "FunctionArn": FUNCTION}, *versions]}],
    })
    policies = policies or {}

    def get_policy(FunctionName):
        if FunctionName not in policies:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetPolicy")
        return {"Policy": policies[FunctionName]}

    lam.get_policy.side_effect = get_policy
    ram = _paginated({
        "get_resource_shares": [{"resourceShares": list(shares)}],
        "get_resource_share_associations": [{"resourceShareAssociations": list(associations)}],
    })
    by_service = {"iam": iam, "lambda": lam, "ram": ram}
    return lambda service, region: by_service[service]


def test_audit_account_runs_every_check(fn, ctx):
    client = _account_clients(
        roles=[_role(_github({"StringEquals": AUD}))],
        functions=[{"FunctionArn": FUNCTION}, {"FunctionArn": FUNCTION + "2"}],
        policies={FUNCTION: _policy({"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"})},
        shares=[{**SHARE, "allowExternalPrincipals": True}, {**SHARE, "status": "DELETED"}],
        associations=[{"associatedEntity": OUTSIDER, "status": "ASSOCIATED"}, {"associatedEntity": "888888888888", "status": "DISASSOCIATED"}],
    )

    findings = fn.audit_account(ACCOUNT, client, ["us-east-1"], ctx)

    assert sorted((f["check"], f["severity"]) for f in findings) == [
        ("lambda-policy", "CRITICAL"),
        ("oidc-trust", "CRITICAL"),
        ("ram-share", "HIGH"),
        ("ram-share", "MEDIUM"),
    ]


def test_audit_account_looks_up_last_use_only_for_outside_trust(fn, ctx):
    inside = {**_role({"Effect": "Allow", "Principal": {"AWS": ORG_PEER}, "Action": "sts:AssumeRole"}), "RoleName": "inside"}
    vendor = {**_role(CLEAN_VENDOR), "RoleName": "vendor"}
    client = _account_clients(roles=[inside, vendor])
    iam = client("iam", None)
    iam.get_role.return_value = {"Role": {"CreateDate": datetime(2020, 1, 1, tzinfo=UTC), "RoleLastUsed": {}}}

    findings = fn.audit_account(ACCOUNT, client, [], ctx)

    iam.get_role.assert_called_once_with(RoleName="vendor")
    assert [f["check"] for f in findings] == ["unused-outside-trust"]


def test_a_role_deleted_mid_scan_is_skipped_but_other_errors_fail(fn, ctx):
    client = _account_clients(roles=[{**_role(CLEAN_VENDOR), "RoleName": "vendor"}])
    iam = client("iam", None)
    iam.get_role.side_effect = ClientError({"Error": {"Code": "NoSuchEntity"}}, "GetRole")
    assert fn.audit_account(ACCOUNT, client, [], ctx) == []

    iam.get_role.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "GetRole")
    with pytest.raises(ClientError):
        fn.audit_account(ACCOUNT, client, [], ctx)


def test_alias_and_version_policies_are_audited(fn, ctx):
    open_policy = _policy({"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"})
    client = _account_clients(
        functions=[{"FunctionArn": FUNCTION}],
        aliases=[{"AliasArn": FUNCTION + ":live"}],
        versions=[{"Version": "3", "FunctionArn": FUNCTION + ":3"}],
        policies={FUNCTION + ":live": open_policy, FUNCTION + ":3": open_policy},
    )

    findings = fn.audit_account(ACCOUNT, client, ["us-east-1"], ctx)

    assert sorted(f["resource"] for f in findings) == [FUNCTION + ":3", FUNCTION + ":live"]


def test_a_function_deleted_mid_scan_is_skipped(fn, ctx):
    client = _account_clients(functions=[{"FunctionArn": FUNCTION}])
    lam = client("lambda", "us-east-1")
    not_found = ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "ListAliases")
    pages = {"list_functions": [{"Functions": [{"FunctionArn": FUNCTION}]}]}

    def paginator(op):
        if op == "list_aliases":
            return MagicMock(paginate=MagicMock(side_effect=not_found))
        return MagicMock(paginate=MagicMock(return_value=pages.get(op, [])))

    lam.get_paginator.side_effect = paginator

    assert fn.audit_account(ACCOUNT, client, ["us-east-1"], ctx) == []
    lam.get_policy.assert_not_called()


def test_a_region_error_is_recorded_and_keeps_the_iam_findings(fn, ctx):
    client = _account_clients(roles=[_role(_github({"StringEquals": AUD}))], functions=[{"FunctionArn": FUNCTION}])
    client("lambda", "us-east-1").get_policy.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "GetPolicy")
    errors = []

    findings = fn.audit_account(ACCOUNT, client, ["us-east-1"], ctx, errors)

    assert [f["check"] for f in findings] == ["oidc-trust"]
    assert errors == [(f"{ACCOUNT} us-east-1", "AccessDenied")]


def test_a_failed_region_does_not_stop_the_next_one(fn, ctx):
    client = _account_clients(shares=[{**SHARE, "allowExternalPrincipals": True}])
    working = client("lambda", None)
    broken = MagicMock()
    broken.get_paginator.side_effect = ReadTimeoutError(endpoint_url="https://lambda-fips.us-west-2.amazonaws.com")
    errors = []

    def by_region(service, region):
        return broken if (service, region) == ("lambda", "us-west-2") else client(service, region)

    findings = fn.audit_account(ACCOUNT, by_region, ["us-west-2", "us-east-1"], ctx, errors)

    assert [f["check"] for f in findings] == ["ram-share"]
    assert errors == [(f"{ACCOUNT} us-west-2", "ReadTimeoutError")]
    working.get_paginator.assert_called()


@pytest.fixture
def handler(load_lambda, monkeypatch):
    def _make(member_role_name="", org_accounts=(ACCOUNT, ORG_PEER), assume_fails=()):
        module = load_lambda(
            LAMBDA,
            SNS_TOPIC_ARN="arn:aws:sns:us-east-1:111111111111:audit",
            MEMBER_ROLE_NAME=member_role_name,
            REGIONS="us-east-1",
        )
        module.sts = MagicMock()
        module.sts.get_caller_identity.return_value = {"Account": ACCOUNT, "Arn": f"arn:aws-us-gov:sts::{ACCOUNT}:x"}

        def assume_role(RoleArn, RoleSessionName):
            if any(a in RoleArn for a in assume_fails):
                raise ClientError({"Error": {"Code": "AccessDenied"}}, "AssumeRole")
            return {"Credentials": {"AccessKeyId": "a", "SecretAccessKey": "s", "SessionToken": "t"}}

        module.sts.assume_role.side_effect = assume_role
        module.organizations = _paginated({"list_accounts": [{"Accounts": [{"Id": a, "Status": "ACTIVE"} for a in org_accounts]}]})
        module.sns = MagicMock()
        module.audited = []

        def audit_account(account_id, client, regions, ctx, errors=None):
            module.audited.append(account_id)
            return [module._finding("HIGH", "oidc-trust", account_id, "r", "d")]

        monkeypatch.setattr(module, "audit_account", audit_account)
        return module

    return _make


def test_handler_scans_only_its_own_account_by_default(handler):
    module = handler()

    result = module.lambda_handler({}, None)

    assert module.audited == [ACCOUNT]
    module.sts.assume_role.assert_not_called()
    assert result["counts"]["HIGH"] == 1


def test_handler_assumes_the_member_role_in_other_accounts(handler):
    module = handler(member_role_name="audit-read")

    module.lambda_handler({}, None)

    assert module.audited == [ACCOUNT, ORG_PEER]
    role_arn = module.sts.assume_role.call_args.kwargs["RoleArn"]
    assert role_arn == f"arn:aws-us-gov:iam::{ORG_PEER}:role/audit-read"


def test_unreachable_account_is_reported_not_hidden(handler):
    module = handler(member_role_name="audit-read", assume_fails=[ORG_PEER])

    result = module.lambda_handler({}, None)

    assert result["errors"] == [(ORG_PEER, "AccessDenied")]
    message = module.sns.publish.call_args.kwargs["Message"]
    assert "Not scanned (1)" in message
    assert ORG_PEER in message


def test_report_says_when_the_org_could_not_be_listed(handler):
    module = handler(member_role_name="audit-read")
    module.organizations.get_paginator.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "ListAccounts")

    module.lambda_handler({}, None)

    assert module.audited == [ACCOUNT]
    assert "could not be listed" in module.sns.publish.call_args.kwargs["Message"]


def test_clean_scan_sends_nothing(handler, monkeypatch):
    module = handler()
    monkeypatch.setattr(module, "audit_account", lambda *args: [])

    module.lambda_handler({}, None)

    module.sns.publish.assert_not_called()


def test_single_character_wildcard_in_the_ref_is_medium(fn, ctx):
    role = _role(_github({
        "StringEquals": AUD,
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme@1/app@2:ref:refs/heads/ma?n"},
    }))

    assert _severities(fn.check_role_trust(role, ACCOUNT, ctx)) == ["MEDIUM"]


# --- conditions that don't restrict the caller --------------------------------


@pytest.mark.parametrize(
    "condition",
    [
        {"ArnLike": {"aws:PrincipalArn": "*"}},
        {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/*"}},
        {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::*:role/*"}},
        {"StringLike": {"aws:PrincipalAccount": "????????????"}},
        {"StringEquals": {"aws:PrincipalAccount": "${aws:PrincipalAccount}"}},
        {"StringNotEquals": {"aws:PrincipalAccount": OUTSIDER}},
        {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abc"}},
        {"ForAllValues:StringLike": {"aws:PrincipalOrgPaths": "o-abc/r-1/*"}},
        {"Null": {"aws:PrincipalOrgID": "false"}},
    ],
)
def test_any_principal_with_a_condition_that_does_not_restrict_is_critical(fn, ctx, condition):
    statement = {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": condition}

    findings = fn.check_role_trust(_role(statement), ACCOUNT, ctx)

    assert _severities(findings) == ["CRITICAL"]
    assert "does not restrict" in findings[0]["detail"]


@pytest.mark.parametrize(
    "condition",
    [
        {"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{ORG_PEER}:role/deploy-*"}},
        {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abc/r-1/ou-1/*"}},
        {"StringEquals": {"aws:PrincipalAccount": [ACCOUNT, ORG_PEER]}},
        # The key is in every request, so IfExists still restricts.
        {"StringEqualsIfExists": {"aws:PrincipalAccount": ACCOUNT}},
        # ForAllValues guarded against an empty set, as AWS recommends.
        {"ForAllValues:StringLike": {"aws:PrincipalOrgPaths": "o-abc/r-1/*"}, "Null": {"aws:PrincipalOrgPaths": "false"}},
        # One condition that restricts is enough; the other is noise.
        {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}, "ArnLike": {"aws:PrincipalArn": "*"}},
    ],
)
def test_any_principal_with_a_restricting_condition_is_clean(fn, ctx, condition):
    statement = {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": condition}

    assert fn.check_role_trust(_role(statement), ACCOUNT, ctx) == []


def test_public_invoke_with_a_wildcard_source_is_critical(fn, ctx):
    policy = _policy({
        "Effect": "Allow",
        "Principal": "*",
        "Action": "lambda:InvokeFunction",
        "Condition": {"ArnLike": {"aws:SourceArn": "*"}},
    })

    assert _severities(fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx)) == ["CRITICAL"]


def test_service_principal_with_a_wildcard_source_is_medium(fn, ctx):
    policy = _policy({
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "lambda:InvokeFunction",
        "Condition": {"ArnLike": {"aws:SourceArn": "*"}},
    })

    assert _severities(fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx)) == ["MEDIUM"]


def test_service_principal_with_any_bucket_as_source_is_medium(fn, ctx):
    policy = _policy({
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "lambda:InvokeFunction",
        "Condition": {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::*"}},
    })

    assert _severities(fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx)) == ["MEDIUM"]


def test_service_principal_with_a_bucket_source_arn_is_clean(fn, ctx):
    # S3 ARNs have an empty account field; that is not a wildcard.
    policy = _policy({
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "lambda:InvokeFunction",
        "Condition": {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::uploads"}},
    })

    assert fn.check_function_policy(FUNCTION, policy, ACCOUNT, ctx) == []


# --- incomplete audits and delivery -------------------------------------------


def test_clean_scan_still_reports_an_org_that_could_not_be_listed(handler, monkeypatch):
    module = handler()
    module.organizations.get_paginator.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "ListAccounts")
    monkeypatch.setattr(module, "audit_account", lambda *args: [])

    module.lambda_handler({}, None)

    assert "could not be listed" in module.sns.publish.call_args.kwargs["Message"]


def test_account_outside_any_organization_treats_every_other_account_as_outside(handler, monkeypatch):
    module = handler()
    module.organizations.get_paginator.side_effect = ClientError(
        {"Error": {"Code": "AWSOrganizationsNotInUseException"}}, "ListAccounts"
    )
    seen = []
    monkeypatch.setattr(module, "audit_account", lambda account_id, client, regions, ctx, errors: seen.append(ctx) or [])

    module.lambda_handler({}, None)

    assert seen[0].is_external(OUTSIDER)
    module.sns.publish.assert_not_called()


def test_oversized_report_is_cut_to_fit_sns(handler, monkeypatch):
    module = handler()
    many = [module._finding("LOW", "oidc-trust", ACCOUNT, f"role-{i}", "d" * 400) for i in range(1000)]
    monkeypatch.setattr(module, "audit_account", lambda *args: list(many))

    module.lambda_handler({}, None)

    message = module.sns.publish.call_args.kwargs["Message"]
    assert len(message.encode("utf-8")) <= 256 * 1024
    assert "truncated" in message


def test_failed_publish_fails_the_run(handler):
    module = handler()
    module.sns.publish.side_effect = ClientError({"Error": {"Code": "KMSAccessDenied"}}, "Publish")

    with pytest.raises(ClientError):
        module.lambda_handler({}, None)


def test_cut_report_keeps_the_accounts_that_were_not_scanned(handler, monkeypatch):
    module = handler(member_role_name="audit-read", assume_fails=[ORG_PEER])
    many = [module._finding("LOW", "oidc-trust", ACCOUNT, f"role-{i}", "d" * 400) for i in range(1000)]
    monkeypatch.setattr(module, "audit_account", lambda *args: list(many))

    module.lambda_handler({}, None)

    message = module.sns.publish.call_args.kwargs["Message"]
    assert "truncated" in message
    assert f"{ORG_PEER}: AccessDenied" in message


def test_a_network_error_in_one_account_does_not_stop_the_run(handler):
    module = handler(member_role_name="audit-read")
    module.sts.assume_role.side_effect = ReadTimeoutError(endpoint_url="https://sts-fips.us-gov-west-1.amazonaws.com")

    result = module.lambda_handler({}, None)

    assert result["errors"] == [(ORG_PEER, "ReadTimeoutError")]
    assert result["accounts_scanned"] == 1
    assert f"{ORG_PEER}: ReadTimeoutError" in module.sns.publish.call_args.kwargs["Message"]


def test_accounts_left_when_time_runs_out_are_reported(handler, monkeypatch):
    module = handler(member_role_name="audit-read")
    # Deadline is 900 - 120 seconds after the first reading; the second account starts past it.
    monkeypatch.setattr(module, "time", MagicMock(monotonic=MagicMock(side_effect=[0, 0, 800])))
    context = MagicMock()
    context.get_remaining_time_in_millis.return_value = 900_000

    result = module.lambda_handler({}, context)

    assert module.audited == [ACCOUNT]
    assert result["accounts_scanned"] == 1
    assert result["counts"]["HIGH"] == 1
    assert f"{ORG_PEER}: ran out of time" in module.sns.publish.call_args.kwargs["Message"]
