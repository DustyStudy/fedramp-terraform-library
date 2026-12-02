"""
Audits who can reach into an AWS account from outside it, on a schedule,
and publishes a summary to SNS. Detective only - never edits a trust
policy, function policy or resource share, since cutting off a pipeline
or a vendor integration by surprise is its own incident.

Four checks:

1. OIDC trust (IAM roles). A role trusting an OIDC provider with no
   subject condition, or a wildcard in the owner or repository part of a
   GitHub subject, can be assumed by other people's workflows. A missing
   audience condition is reported too, and so is a GitHub trust that is
   otherwise clean but lets any workflow file on the branch assume the
   role.
2. Cross-account trust (IAM roles). A role any AWS principal can assume
   ("*" with no organization, account or ARN condition), or one trusting
   an account outside the organization without an sts:ExternalId
   condition. An External ID doesn't stop someone holding the vendor's
   own credentials, so every trust in an account outside the
   organization, trusted or not, is also reported when it has no
   aws:SourceIp or aws:SourceVpce condition, names the whole account
   rather than one principal, or the role hasn't been used in
   UNUSED_ROLE_DAYS (Wiz, 2026: Qubole's AWS account was used to assume
   customer roles, mostly unused, with the right External ID).
3. Lambda function policies. Invocation granted to everyone, a public
   function URL with no auth, a service principal with no SourceArn or
   SourceAccount (confused deputy), or an account outside the
   organization.
4. RAM resource shares owned by the account that allow principals outside
   the organization, or are shared with one.

"Outside the organization" needs organizations:ListAccounts, so run this
from the management account or a delegated administrator. Without it the
cross-account parts of checks 2-4 are skipped and every run's report says
so. An account that isn't in an organization treats every other account
as outside.

Set MEMBER_ROLE_NAME to scan every active account in the organization by
assuming that role in each; leave it empty to scan only this account.

Env vars:
  SNS_TOPIC_ARN        - where to send the audit summary
  MEMBER_ROLE_NAME     - role to assume in member accounts ("" = this
                         account only)
  REGIONS              - comma-separated regions for Lambda and RAM
                         (default: the Lambda's own region). IAM is global.
  TRUSTED_ACCOUNT_IDS  - comma-separated accounts outside the organization
                         to treat as trusted (for example a vendor you've
                         reviewed): no missing-External-ID finding and no
                         Lambda or RAM finding for them
  UNUSED_ROLE_DAYS     - days without use before a role trusting an outside
                         account is reported (default 90)
"""

import ipaddress
import json
import logging
import os
import re
import time
from datetime import UTC, datetime, timedelta

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

sts = boto3.client("sts")
organizations = boto3.client("organizations")
sns = boto3.client("sns")

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")
MEMBER_ROLE_NAME = os.environ.get("MEMBER_ROLE_NAME", "").strip()
REGIONS = [r.strip() for r in os.environ.get("REGIONS", "").split(",") if r.strip()]
TRUSTED_ACCOUNT_IDS = {a.strip() for a in os.environ.get("TRUSTED_ACCOUNT_IDS", "").split(",") if a.strip()}
# IAM keeps role last-used data for 400 days, so a longer threshold can't be judged.
IAM_LAST_USED_WINDOW_DAYS = 400
UNUSED_ROLE_DAYS = min(int(os.environ.get("UNUSED_ROLE_DAYS") or 90), IAM_LAST_USED_WINDOW_DAYS)

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
MAX_MESSAGE_BYTES = 250_000  # SNS rejects a message over 256 KB
GITHUB_OIDC_HOST = "token.actions.githubusercontent.com"
ACCOUNT_ID = re.compile(r"^\d{12}$")

# One of these on a statement pins "*" or a service principal to known
# callers, so it isn't reported as open - if the condition restricts
# anything (see _restricts).
PRINCIPAL_SCOPING_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
}
SERVICE_SCOPING_KEYS = {"aws:sourcearn", "aws:sourceaccount", "aws:sourceorgid", "lambda:eventsourcetoken"}
# In every request an AWS principal makes, so ...IfExists on them still restricts.
ALWAYS_PRESENT_KEYS = {"aws:principalaccount", "aws:principalarn"}
# Pin an outside account's AssumeRole calls to the network it calls from.
NETWORK_KEYS = {"aws:sourceip", "aws:sourcevpce"}


class Context:
    """What counts as "inside": the organization's accounts plus any
    trusted extras. org_accounts is None when the organization couldn't be
    listed, which turns the outside-the-org checks off."""

    def __init__(self, org_accounts, trusted=()):
        self.org_accounts = set(org_accounts) if org_accounts is not None else None
        self.trusted = set(trusted)

    def is_external(self, account_id):
        if self.org_accounts is None:
            return False
        return account_id not in self.org_accounts and account_id not in self.trusted

    def outside_org(self, account_id):
        """Outside the organization, trusted or not."""
        return self.org_accounts is not None and account_id not in self.org_accounts


def _finding(severity, check, account_id, resource, detail):
    return {"severity": severity, "check": check, "account": account_id, "resource": resource, "detail": detail}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _statements(document):
    if isinstance(document, str):
        document = json.loads(document)
    return [s for s in _as_list((document or {}).get("Statement")) if s.get("Effect") == "Allow"]


def _principals(statement):
    """(kind, value) pairs. A bare "*" principal counts as AWS "*"."""
    principal = statement.get("Principal")
    if principal == "*":
        return [("AWS", "*")]
    return [(kind, value) for kind, values in (principal or {}).items() for value in _as_list(values)]


def _conditions(statement):
    """{lowercased key: [(operator, [values])]}. Condition keys are case
    insensitive; values are not."""
    found = {}
    for operator, keyed in (statement.get("Condition") or {}).items():
        for key, values in keyed.items():
            found.setdefault(key.lower(), []).append((operator, [str(v) for v in _as_list(values)]))
    return found


def _matches_everyone(pattern):
    """A wildcard value that is all wildcards, an ARN open to any account,
    or an ARN with no account field (S3) open to any resource."""
    if not pattern.strip("*?"):
        return True
    parts = pattern.split(":")
    if parts[0] != "arn":
        return False
    account = parts[4] if len(parts) > 4 else parts[-1]
    return _wild(account) or (not account and not "".join(parts[5:]).strip("*?"))


def _restricts(conditions, keys, always_present=()):
    """True when one of these condition keys narrows who can call. The
    operator has to require a matching value: a negated one admits everyone
    else and Null only asks whether the key exists. ...IfExists passes when
    the key is absent and ForAllValues passes on an empty set, so those two
    count only when the key is certain to be in the request. A value with a
    policy variable can't be judged here, so it doesn't count."""
    for key in keys & conditions.keys():
        present = key in ALWAYS_PRESENT_KEYS or key in always_present or any(
            operator == "Null" and [v.lower() for v in values] == ["false"] for operator, values in conditions[key]
        )
        for operator, values in conditions[key]:
            if "Not" in operator or operator == "Null":
                continue
            if (operator.endswith("IfExists") or operator.startswith("ForAllValues")) and not present:
                continue
            # ArnEquals matches wildcards exactly as ArnLike does.
            wildcards = "Like" in operator or "Arn" in operator
            if values and not any("${" in v or (wildcards and _matches_everyone(v)) for v in values):
                return True
    return False


def _unrestricting_note(conditions, keys):
    present = sorted(keys & conditions.keys())
    return f"; its {', '.join(present)} condition does not restrict the caller" if present else ""


def _account_of(principal):
    if ACCOUNT_ID.match(principal):
        return principal
    parts = principal.split(":")
    return parts[4] if len(parts) > 4 and ACCOUNT_ID.match(parts[4]) else None


# --- check 1 and 2: IAM role trust ------------------------------------------


def _wild(text):
    return "*" in text or "?" in text


def _only_pr_number_is_wild(context, repository):
    """True for pull_request:job_workflow_ref:REPOSITORY/PATH@refs/pull/*/merge
    with no other wildcard. GitHub writes job_workflow_ref and owns the
    repository's refs/pull/ namespace, so behind that literal prefix the *
    (which in IAM also matches / and :) only admits pull_request runs of
    that workflow in that repository: it varies the pull request number, and
    with a sub template that adds claims after job_workflow_ref it can also
    span those claims. A pull_request sub with no wildcard admits every
    number too."""
    prefix = f"pull_request:job_workflow_ref:{repository}/"
    suffix = "@refs/pull/*/merge"
    # No overlap: the suffix starts with @ and the prefix has none.
    return context.startswith(prefix) and context.endswith(suffix) and not _wild(context[len(prefix):-len(suffix)])


def _github_sub_problem(pattern):
    """Severity and reason for one GitHub sub pattern used with a *Like
    operator, or None if it has no wildcard, or none but the pull request
    number of a workflow-pinned pull_request sub.

    Handles both subject formats: repo:OWNER/REPO:... and the one with
    immutable IDs, repo:OWNER@OWNER_ID/REPO@REPO_ID:... A wildcard in an ID
    slot still pins the name, so it isn't "any owner"."""
    if not _wild(pattern):
        return None
    parts = pattern.split(":", 2)
    if parts[0] != "repo" or len(parts) < 2:
        if _wild(parts[0]):
            return "CRITICAL", f"sub '{pattern}' matches every GitHub repository"
        return "MEDIUM", f"sub '{pattern}' uses a custom claim format with a wildcard; review it by hand"

    owner, _, repo = parts[1].partition("/")
    owner_name, _, owner_id = owner.partition("@")
    repo_name, _, repo_id = repo.partition("@")
    if _wild(owner_name):
        return "CRITICAL", f"sub '{pattern}' matches repositories of any GitHub owner"
    if _wild(repo_name):
        return "HIGH", f"sub '{pattern}' matches every repository of {owner_name}"

    ids_note = ""
    if _wild(owner_id) or _wild(repo_id):
        ids_note = "; the owner and repository IDs aren't pinned, so a reused name would match"
    if len(parts) < 3 or (_wild(parts[2]) and not _only_pr_number_is_wild(parts[2], f"{owner_name}/{repo_name}")):
        detail = f"sub '{pattern}' matches any branch, environment or pull request of {owner_name}/{repo_name}"
        return "MEDIUM", detail + ids_note
    if ids_note:
        return "LOW", f"sub '{pattern}'{ids_note}"
    return None


def _check_oidc(statement, federated, account_id, role_arn):
    # Lowercased to match _conditions: EKS provider IDs are upper case.
    host = federated.split("oidc-provider/", 1)[-1].lower()
    conditions = _conditions(statement)
    findings = []

    if f"{host}:aud" not in conditions:
        findings.append(_finding("HIGH", "oidc-trust", account_id, role_arn, f"trusts {host} with no audience (aud) condition"))

    subs = conditions.get(f"{host}:sub")
    if not subs:
        other_claims = sorted(k for k in conditions if k.startswith(f"{host}:") and not k.endswith(":aud"))
        if other_claims:
            detail = f"trusts {host} with no subject (sub) condition; limited only by {', '.join(other_claims)}"
            findings.append(_finding("HIGH", "oidc-trust", account_id, role_arn, detail))
        else:
            severity = "CRITICAL" if host == GITHUB_OIDC_HOST else "HIGH"
            detail = f"trusts {host} with no subject (sub) condition: any identity the provider issues can assume it"
            findings.append(_finding(severity, "oidc-trust", account_id, role_arn, detail))
        return findings

    if host != GITHUB_OIDC_HOST:
        # A sub of "*", or only negated or Null conditions, admits every identity.
        # Every web identity token has a sub, so ...IfExists still restricts.
        sub_key = f"{host}:sub"
        if not _restricts(conditions, {sub_key}, always_present={sub_key}):
            if any("${" in v for _, values in subs for v in values):
                detail = f"trusts {host} with a subject (sub) condition that uses a policy variable; review it by hand"
                findings.append(_finding("MEDIUM", "oidc-trust", account_id, role_arn, detail))
            else:
                detail = f"trusts {host} with a subject (sub) condition that does not restrict who can assume it"
                findings.append(_finding("HIGH", "oidc-trust", account_id, role_arn, detail))
        return findings
    for operator, values in subs:
        if "Like" not in operator:
            continue
        for value in values:
            problem = _github_sub_problem(value)
            if problem:
                findings.append(_finding(problem[0], "oidc-trust", account_id, role_arn, problem[1]))

    # Reported only once the rest is clean, so it reads as the next step and
    # not as noise beside a wildcard. A deployment environment has its own
    # protection rules, so a sub pinned to one is left alone.
    # Negated and Null operators say what the subject is not, never what it is.
    values = [v for operator, vs in subs if "Not" not in operator and operator != "Null" for v in vs]
    environment_only = bool(values) and all(v.split(":", 2)[-1].startswith("environment:") for v in values)
    # IAM evaluates only amr, aud, email, oaud and sub for GitHub, so the
    # workflow can only be pinned through a customized sub.
    in_sub = bool(values) and all(":job_workflow_ref:" in v for v in values)
    if not findings and not (environment_only or in_sub):
        if f"{host}:job_workflow_ref" in conditions:
            detail = ("has a job_workflow_ref condition, which IAM does not evaluate for GitHub, so no token "
                      "matches it and the role cannot be assumed; pin the workflow in a customized sub instead")
        else:
            detail = ("any workflow file on the trusted ref can assume it; add job_workflow_ref to the "
                      "repository's OIDC subject template and match it in sub")
        findings.append(_finding("LOW", "oidc-trust", account_id, role_arn, detail))
    return findings


def _network_pinned(conditions):
    """A SourceIp or SourceVpce condition that narrows where the call comes
    from. Stricter than _restricts: any wildcard (vpce-*) or a set of ranges
    covering every address doesn't narrow anything."""
    for key in NETWORK_KEYS & conditions.keys():
        for operator, values in conditions[key]:
            if "Not" in operator or operator == "Null" or "IfExists" in operator or operator.startswith("ForAllValues"):
                continue
            if not values or any("${" in v or _wild(v) for v in values):
                continue
            if key == "aws:sourceip" and _covers_everything(values):
                continue
            return True
    return False


def _covers_everything(cidrs):
    """True when the ranges together cover all of IPv4 or all of IPv6
    (0.0.0.0/0, ::/0, or halves that add up to them)."""
    try:
        networks = [ipaddress.ip_network(c, strict=False) for c in cidrs]
    except ValueError:
        return True  # IAM rejects a malformed range; don't count it as a pin
    return any(
        n.prefixlen == 0
        for version in (4, 6)
        for n in ipaddress.collapse_addresses(x for x in networks if x.version == version)
    )


def _unused_detail(role, now):
    """Why a role that IAM reports as unused is stale, or None. role needs
    RoleLastUsed and CreateDate, which only iam:GetRole returns."""
    last = (role.get("RoleLastUsed") or {}).get("LastUsedDate")
    since = last or role.get("CreateDate")
    if since is None or now - since < timedelta(days=UNUSED_ROLE_DAYS):
        return None
    if last:
        return f"was last used {(now - last).days} days ago"
    age = (now - since).days
    if age > IAM_LAST_USED_WINDOW_DAYS:
        return f"has no recorded use in the last {IAM_LAST_USED_WINDOW_DAYS} days, as far back as IAM tracks"
    return f"has no recorded use since it was created {age} days ago"


def _condition_principals(conditions):
    """Accounts and ARNs a positive aws:PrincipalAccount or aws:PrincipalArn
    condition names."""
    return [
        v
        for key in ("aws:principalaccount", "aws:principalarn")
        for operator, values in conditions.get(key, [])
        if "Not" not in operator and operator != "Null"
        for v in values
    ]


def _check_outside_trust(value, conditions, account_id, role_arn, ctx):
    """Findings for one trusted AWS principal, or None when it isn't in an
    account outside the organization."""
    other = _account_of(value)
    if not other or other == account_id or not ctx.outside_org(other):
        return None
    findings = []
    # A wildcard, negated or Null External ID condition admits any caller.
    if ctx.is_external(other) and not _restricts(conditions, {"sts:externalid"}):
        detail = f"trusts {value}, outside the organization, with no sts:ExternalId condition"
        detail += _unrestricting_note(conditions, {"sts:externalid"})
        findings.append(_finding("HIGH", "cross-account-trust", account_id, role_arn, detail))
    if not _network_pinned(conditions):
        detail = (f"trusts {value}, outside the organization, from any network: anyone holding that "
                  "account's credentials can assume it; add an aws:SourceIp or aws:SourceVpce "
                  "condition for the vendor's documented ranges")
        findings.append(_finding("MEDIUM", "cross-account-trust", account_id, role_arn, detail))
    if value == other or value.endswith(":root"):
        detail = (f"trusts every principal in {other}, outside the organization; "
                  "name the vendor's role instead of the whole account")
        findings.append(_finding("LOW", "cross-account-trust", account_id, role_arn, detail))
    return findings


def check_role_trust(role, account_id, ctx, get_role=None, now=None):
    """Findings for one IAM role (as returned by iam:ListRoles). get_role()
    returns the role as iam:GetRole does; it is called only for a role that
    trusts an account outside the organization, to check when it was used."""
    if role.get("Path", "/").startswith("/aws-service-role/"):
        return []
    role_arn = role["Arn"]
    findings = []
    trusts_outside = False
    for statement in _statements(role.get("AssumeRolePolicyDocument")):
        conditions = _conditions(statement)
        for kind, value in _principals(statement):
            if kind == "Federated" and "saml-provider/" not in value:
                findings += _check_oidc(statement, value, account_id, role_arn)
            elif kind == "AWS" and value == "*" and not _restricts(conditions, PRINCIPAL_SCOPING_KEYS):
                detail = "any AWS principal in any account can assume it (Principal '*' with no org, account or ARN condition)"
                detail += _unrestricting_note(conditions, PRINCIPAL_SCOPING_KEYS)
                findings.append(_finding("CRITICAL", "cross-account-trust", account_id, role_arn, detail))
            elif kind == "AWS":
                # Principal "*" pinned by aws:PrincipalAccount or aws:PrincipalArn
                # trusts whoever those conditions name.
                named = _condition_principals(conditions) if value == "*" else [value]
                for trusted in named:
                    outside = _check_outside_trust(trusted, conditions, account_id, role_arn, ctx)
                    if outside is not None:
                        trusts_outside = True
                        findings += outside

    if trusts_outside and get_role:
        stale = _unused_detail(get_role(), now or datetime.now(UTC))
        if stale:
            detail = f"trusts an account outside the organization and {stale}; remove the role or that trust"
            findings.append(_finding("MEDIUM", "unused-outside-trust", account_id, role_arn, detail))
    return findings


# --- check 3: Lambda function policies --------------------------------------


def check_function_policy(function_arn, policy, account_id, ctx):
    findings = []
    for statement in _statements(policy):
        conditions = _conditions(statement)
        for kind, value in _principals(statement):
            if kind == "AWS" and value == "*":
                url_auth = [v for _, values in conditions.get("lambda:functionurlauthtype", []) for v in values]
                if "NONE" in url_auth:
                    detail = "has a public function URL (AuthType NONE): anyone on the internet can invoke it"
                    findings.append(_finding("HIGH", "lambda-policy", account_id, function_arn, detail))
                elif not _restricts(conditions, PRINCIPAL_SCOPING_KEYS):
                    detail = "any AWS principal can invoke it (Principal '*' with no source or org condition)"
                    detail += _unrestricting_note(conditions, PRINCIPAL_SCOPING_KEYS)
                    findings.append(_finding("CRITICAL", "lambda-policy", account_id, function_arn, detail))
            elif kind == "Service":
                if not _restricts(conditions, SERVICE_SCOPING_KEYS):
                    detail = (
                        f"{value} can invoke it with no aws:SourceArn or aws:SourceAccount condition, "
                        "so another account's resource can trigger it (confused deputy)"
                    ) + _unrestricting_note(conditions, SERVICE_SCOPING_KEYS)
                    findings.append(_finding("MEDIUM", "lambda-policy", account_id, function_arn, detail))
            elif kind == "AWS":
                other = _account_of(value)
                if other and other != account_id and ctx.is_external(other):
                    detail = f"{value}, outside the organization, can invoke it"
                    findings.append(_finding("HIGH", "lambda-policy", account_id, function_arn, detail))
    return findings


# --- check 4: RAM resource shares -------------------------------------------


def check_resource_share(share, principals, account_id, ctx):
    findings = []
    share_ref = f"{share['name']} ({share['resourceShareArn']})"
    if share.get("allowExternalPrincipals"):
        findings.append(
            _finding("MEDIUM", "ram-share", account_id, share_ref, "allows principals outside the organization")
        )
    for principal in principals:
        other = _account_of(principal)
        if other and ctx.is_external(other):
            findings.append(_finding("HIGH", "ram-share", account_id, share_ref, f"is shared with {principal}, outside the organization"))
    return findings


# --- collection -------------------------------------------------------------


def _paginate(client, operation, result_key, **kwargs):
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page.get(result_key, [])


def _get_role(iam, role):
    try:
        return iam.get_role(RoleName=role["RoleName"])["Role"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return {}  # deleted mid-scan: nothing left to report as unused
        raise


def audit_account(account_id, client, regions, ctx, errors=None):
    """Run every check in one account. client(service, region) returns a
    boto3 client with that account's credentials. A region that fails is
    added to errors as ("<account> <region>", code); what was already found
    is kept."""
    findings = []
    iam = client("iam", None)
    for role in _paginate(iam, "list_roles", "Roles"):
        findings += check_role_trust(role, account_id, ctx, get_role=lambda r=role: _get_role(iam, r))

    for region in regions:
        try:
            _audit_region(account_id, client, region, ctx, findings)
        except (ClientError, BotoCoreError) as exc:
            logger.exception("Could not finish auditing %s in %s", account_id, region)
            if errors is not None:
                errors.append((f"{account_id} {region}", _error_code(exc)))
    return findings


def _audit_region(account_id, client, region, ctx, findings):
    """Lambda and RAM checks for one region, added to findings as they are
    found so an error part way keeps the earlier ones."""
    lambda_client = client("lambda", region)
    for function in _paginate(lambda_client, "list_functions", "Functions"):
        arn = function["FunctionArn"]
        # Each alias and published version has its own resource policy.
        targets = [arn]
        try:
            targets += [a["AliasArn"] for a in _paginate(lambda_client, "list_aliases", "Aliases", FunctionName=arn)]
            targets += [
                v["FunctionArn"]
                for v in _paginate(lambda_client, "list_versions_by_function", "Versions", FunctionName=arn)
                if v["Version"] != "$LATEST"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue  # deleted mid-scan
            raise
        for target in targets:
            try:
                policy = lambda_client.get_policy(FunctionName=target)["Policy"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    continue
                raise
            findings += check_function_policy(target, policy, account_id, ctx)

    ram = client("ram", region)
    for share in _paginate(ram, "get_resource_shares", "resourceShares", resourceOwner="SELF"):
        if share.get("status") != "ACTIVE":
            continue
        associations = _paginate(
            ram,
            "get_resource_share_associations",
            "resourceShareAssociations",
            associationType="PRINCIPAL",
            resourceShareArns=[share["resourceShareArn"]],
        )
        principals = [a["associatedEntity"] for a in associations if a.get("status") == "ASSOCIATED"]
        findings += check_resource_share(share, principals, account_id, ctx)


def _error_code(exc):
    return exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__


def _organization_accounts():
    """Active organization account IDs, or None without Organizations access."""
    try:
        return [
            a["Id"]
            for page in organizations.get_paginator("list_accounts").paginate()
            for a in page["Accounts"]
            if (a.get("State") or a.get("Status") or "ACTIVE") == "ACTIVE"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AWSOrganizationsNotInUseException":
            return []  # a standalone account: every other account is outside
        logger.exception("Could not list organization accounts; outside-the-org checks are off")
        return None


def _client_factory(credentials=None):
    session = boto3.Session(
        aws_access_key_id=credentials and credentials["AccessKeyId"],
        aws_secret_access_key=credentials and credentials["SecretAccessKey"],
        aws_session_token=credentials and credentials["SessionToken"],
    )
    return lambda service, region: session.client(service, region_name=region)


def _member_client(partition, account_id):
    role_arn = f"arn:{partition}:iam::{account_id}:role/{MEMBER_ROLE_NAME}"
    credentials = sts.assume_role(RoleArn=role_arn, RoleSessionName="trust-policy-auditor")["Credentials"]
    return _client_factory(credentials)


def _report(findings, errors, ctx):
    lines = [f"Trust policy audit: {len(findings)} finding(s)."]
    if ctx.org_accounts is None:
        lines.append(
            "Organization accounts could not be listed, so trust in accounts outside the organization was not checked."
        )
    # Above the findings, so a report cut to the SNS size limit keeps them.
    if errors:
        lines.append(f"\n=== Not scanned ({len(errors)}) ===")
        lines.extend(f"{scope}: {error}" for scope, error in errors)
    for severity in SEVERITIES:
        matching = [f for f in findings if f["severity"] == severity]
        if not matching:
            continue
        lines.append(f"\n=== {severity} ({len(matching)}) ===")
        for f in matching:
            lines.append(f"[{f['check']}] {f['account']} {f['resource']}\n  {f['detail']}")
    return "\n".join(lines)


def _notify(subject, message):
    if not SNS_TOPIC_ARN:
        logger.info("SNS_TOPIC_ARN not set, skipping notification")
        return
    body = message.encode("utf-8")
    if len(body) > MAX_MESSAGE_BYTES:
        message = body[:MAX_MESSAGE_BYTES].decode("utf-8", "ignore") + "\n... report truncated to fit SNS. Findings are listed most severe first; invoke the function for the full list."
    # A publish error propagates: a report nobody received must fail the run
    # (Lambda Errors metric / DLQ), not look delivered.
    sns.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject[:100], Message=message)


def lambda_handler(event, context):
    identity = sts.get_caller_identity()
    own_account = identity["Account"]
    partition = identity["Arn"].split(":")[1]
    regions = REGIONS or [os.environ.get("AWS_REGION") or os.environ["AWS_DEFAULT_REGION"]]

    org_accounts = _organization_accounts()
    ctx = Context(org_accounts, TRUSTED_ACCOUNT_IDS)

    targets = [own_account]
    if MEMBER_ROLE_NAME and org_accounts:
        targets += sorted(a for a in org_accounts if a != own_account)

    # Leave two minutes to sort and publish what was found.
    remaining = context.get_remaining_time_in_millis() / 1000 if context else 900
    deadline = time.monotonic() + max(remaining - 120, 0)

    findings, errors = [], []
    scanned = 0
    for account_id in targets:
        # shortcut: checked between accounts only, so one account slower than
        # the two-minute margin still times out; check per region if that happens.
        if time.monotonic() >= deadline:
            errors.append((account_id, "ran out of time"))
            continue
        try:
            client = _client_factory() if account_id == own_account else _member_client(partition, account_id)
            findings += audit_account(account_id, client, regions, ctx, errors)
            scanned += 1
        except (ClientError, BotoCoreError) as exc:
            # One unreachable account shouldn't hide the others' findings,
            # but it must show up in the report, not look clean.
            logger.exception("Could not audit account %s", account_id)
            errors.append((account_id, _error_code(exc)))

    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["account"], f["resource"]))
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    logger.info(json.dumps({"counts": counts, "accounts": len(targets), "errors": len(errors)}))

    # An organization that couldn't be listed turns checks off, so the run
    # is reported even when nothing else was found.
    if findings or errors or org_accounts is None:
        subject = f"Trust policy audit: {counts['CRITICAL']} critical, {counts['HIGH']} high"
        _notify(subject, _report(findings, errors, ctx))

    return {"counts": counts, "accounts_scanned": scanned, "errors": errors, "findings": findings}
