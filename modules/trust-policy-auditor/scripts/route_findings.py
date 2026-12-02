#!/usr/bin/env python3
"""
Turns the trust-policy auditor's findings into one GitHub issue per
finding, in the repository that owns the resource.

The auditor's SNS summary names no owner and keeps no state: the same
finding arrives every day and nobody is assigned. This reads the Lambda's
response (the file `aws lambda invoke` writes), picks each finding's owner
repository from a map of resource globs, and keeps exactly one issue per
finding there: created when new, left alone when open or closed as not
planned, reopened when closed as completed. Running it again on the same
file changes nothing.

It never closes an issue. A run that could not reach an account reports
nothing for it, so closing whatever is missing would close real work. The
pull request that fixes a finding closes its issue ("Closes #N").

Detective only, like the auditor: it never touches AWS. Standard library
only; it is not part of the Lambda package.

usage: route_findings.py RESPONSE.json --default-repo OWNER/REPO
                         [--owners FILE] [--dry-run]

Env vars:
  GITHUB_TOKEN    - token with Issues read and write on every owner
                    repository (not needed with --dry-run)
  GITHUB_API_URL  - API base (default https://api.github.com)

Exit codes: 0 done; 1 a GitHub call failed (the rest of that repository's
findings are skipped, other repositories are still handled, and a rerun
picks up what was missed; a rejected token stops the run); 2 the input or arguments can't be used.
"""

import argparse
import fnmatch
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import UTC, datetime

LABEL = "trust-policy-finding"
FIELDS = ("severity", "check", "account", "resource", "detail")
# Goes into the request path, so "." and ".." are refused as a repository name.
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.{1,2}$)[A-Za-z0-9_.-]+")
PER_PAGE = 100
# A discussion, or an issue moved to a repository the token can't read, answers 404
# between issues; this many 404s in a row end the fetch past the listing.
MISSES = 3


class GitHubError(Exception):
    """A failed call. status is None when no response came back; codes are
    the `code` values of GitHub's validation errors."""

    def __init__(self, status, message, codes=()):
        super().__init__(f"{status or 'no response'}: {message}")
        self.status = status
        self.codes = codes


def fingerprint(finding):
    # shortcut: detail is part of the identity because one role can have
    # several findings of the same check. A later auditor version that rewords
    # a detail gives that finding a new fingerprint and a second issue; give
    # findings a stable rule ID in the Lambda when the wording starts to change.
    identity = [finding[key] for key in ("check", "account", "resource", "detail")]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:16]


def marker(finding):
    return f"<!-- {LABEL}:{fingerprint(finding)} -->"


def owner_repo(resource, owners, default_repo):
    """The first glob that matches, in file order, names the owner."""
    return next((repo for glob, repo in owners.items() if fnmatch.fnmatchcase(resource, glob)), default_repo)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib copies the Authorization header to any redirect target, other
    # hosts and plain http included, so a 30x is an error here instead.
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _api_base():
    return os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")


def _github(method, path, body=None):
    """The only function that talks to GitHub. Returns the decoded response."""
    request = urllib.request.Request(  # noqa: S310 - main() refuses a base URL that isn't https
        _api_base() + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "trust-policy-auditor-route-findings",
            # GitHub answers 415 to a JSON body sent without it.
            **({} if body is None else {"Content-Type": "application/json"}),
        },
    )
    try:
        with _OPENER.open(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        try:
            error = json.load(exc)
        except ValueError:
            error = {}
        codes = [e.get("code") for e in error.get("errors") or [] if isinstance(e, dict)]
        raise GitHubError(exc.code, f"{method} {path}: {error.get('message') or exc.reason}", codes) from exc
    except (OSError, ValueError) as exc:
        raise GitHubError(None, f"{method} {path}: {exc}") from exc


def _labels(issue):
    # GitHub matches label names without case.
    return [label["name"].lower() for label in issue.get("labels") or [] if isinstance(label, dict) and isinstance(label.get("name"), str)]


def existing_issues(repo):
    """{marker: issue} for every issue with the label in repo, open or closed.

    Lists every issue and checks the label here, then fetches by number the
    issues created after the newest one listed. Live, the listing (with or
    without its `labels` filter) left out a new issue for up to 9 seconds,
    so a replay straight after a run filed it twice; fetching an issue by
    number returned it, with its label, at once. Search is indexed with a
    delay too."""
    # shortcut: lists every issue in the owner repo, so cost grows with the repo's issue count; switch to a stored fingerprint->issue map if that gets slow
    listed = []
    page = 1
    while True:
        path = f"/repos/{repo}/issues?state=all&per_page={PER_PAGE}&page={page}"
        batch = _github("GET", path)
        if not isinstance(batch, list) or not all(isinstance(issue, dict) for issue in batch):
            raise GitHubError(None, f"GET {path}: the response is not a list of issues")
        listed += batch
        if len(batch) < PER_PAGE:
            break
        page += 1
    # shortcut: assumes the listing lags only at its newest end; an older issue missing while a newer one is listed is not found
    unlisted = []
    if not all(type(i.get("number")) is int for i in listed):
        raise GitHubError(None, f"GET /repos/{repo}/issues: an issue in the listing has no number")
    number = max((i["number"] for i in listed), default=0) + 1
    misses = 0
    while misses < MISSES:
        try:
            issue = _github("GET", f"/repos/{repo}/issues/{number}")
        except GitHubError as exc:
            if exc.status == 404:  # not created yet, or a discussion or out-of-reach issue
                misses += 1
            elif exc.status not in (301, 410):  # transferred or deleted: a gap, keep going
                raise
        else:
            if not isinstance(issue, dict):
                raise GitHubError(None, f"GET /repos/{repo}/issues/{number}: the response is not an issue")
            unlisted.insert(0, issue)  # newest first, like the listing
            misses = 0
        number += 1

    found = {}
    for issue in unlisted + listed:
        if "pull_request" in issue:  # the issues API lists pull requests too
            continue
        # Anyone who can open an issue can write a marker; only people with
        # triage rights can set the label.
        if LABEL not in _labels(issue):
            continue
        # Only the first line counts as the marker: the rest of the body
        # quotes the finding, whose text comes from the trust policy.
        first_line = (issue.get("body") or "").split("\n", 1)[0].strip()
        if first_line not in found or issue.get("state") == "open":
            found[first_line] = issue
    return found


def ensure_label(repo):
    # GitHub drops a label the token may not set without failing the request,
    # and its docs don't promise that a missing label is created. An issue
    # without the label is invisible to existing_issues, so the next run would
    # file it again; a token that can't create the label stops here instead.
    try:
        _github("POST", f"/repos/{repo}/labels", {"name": LABEL, "color": "b60205", "description": "Reported by trust-policy-auditor"})
    except GitHubError as exc:
        if exc.status != 422 or "already_exists" not in exc.codes:
            raise


def _body(finding, today):
    # In a code block so that policy text can't mention people or pose as markup.
    rows = []
    for key in ("account", "resource", "detail"):
        value = finding[key].replace("```", "` ` `")
        rows.append(f"{key + ':':<10}{value}")
    quoted = "\n".join(rows)
    return (
        f"{marker(finding)}\n"
        "Reported by the trust-policy auditor, which is detective only: nothing was changed.\n\n"
        f"```text\n{quoted}\n```\n\n"
        f"First seen: {today} (the day this issue was opened).\n\n"
        'Close this from the pull request that fixes it ("Closes #N"). If the auditor reports '
        "the finding again after that, this issue is reopened; a second one is never opened. "
        'To accept the risk instead, close it as "not planned": it then stays closed.\n'
    )


def route(findings, owners, default_repo, dry_run=False):
    """Print one line per finding as it is handled and return the counts."""
    today = datetime.now(UTC).date().isoformat()
    issues = {}  # owner repo -> existing_issues(), filled on first use
    labeled = set()
    failed = set()  # repos that had a failed call; their later findings are skipped
    counts = Counter()
    for finding in findings:
        repo = owner_repo(finding["resource"], owners, default_repo)
        what = f"{fingerprint(finding)} [{finding['severity']}] {finding['check']} {finding['resource']}"
        if dry_run:
            print(f"would file in {repo}, unless it already has an issue for it: {what}")
            continue
        if repo in failed:
            counts["skipped"] += 1
            print(f"skipped {repo}, an earlier call to it failed: {what}")
            continue
        # One repo that is archived, has Issues off or is out of the token's
        # reach must not stop the findings of every other repo.
        try:
            action, issue = _route_one(finding, repo, issues, labeled, today)
        except GitHubError as exc:
            if exc.status == 401:  # a bad token fails every repo; don't try them all
                raise
            failed.add(repo)
            counts["failed"] += 1
            print(f"error: GitHub API call failed for {repo}: {exc}", file=sys.stderr)
            continue
        counts[action] += 1
        print(f"{action} {repo}#{issue['number']}: {what}")
    return counts


def _route_one(finding, repo, issues, labeled, today):
    """(action, issue) for one finding whose owner is repo."""
    if repo not in issues:
        issues[repo] = existing_issues(repo)
    issue = issues[repo].get(marker(finding))
    if issue is None:
        if repo not in labeled:
            ensure_label(repo)
            labeled.add(repo)
        title = f"[{finding['severity']}] {finding['check']}: {finding['resource']}"[:256]
        issue = _github("POST", f"/repos/{repo}/issues", {"title": title, "body": _body(finding, today), "labels": [LABEL]})
        issues[repo][marker(finding)] = issue  # a repeat later in the same file finds it
        # An issue without the label is invisible to the next run, which would file it again.
        if LABEL not in _labels(issue):
            raise GitHubError(None, f"{repo}#{issue.get('number')} was created without the {LABEL} label; give the token permission to set it")
        return "created", issue
    if issue["state"] == "open":
        return "exists", issue
    # Closed as not planned is a decision (risk accepted, false positive): reopening
    # it every day would only teach people to remove the label.
    if issue.get("state_reason") == "not_planned":
        return "not planned", issue
    number = issue["number"]
    # Comment first: if the reopen then fails, the rerun reopens it (and comments
    # twice); the other order would leave an open issue that never gets the comment.
    comment = f"The trust-policy auditor reported this again on {today}, so the issue is reopened."
    _github("POST", f"/repos/{repo}/issues/{number}/comments", {"body": comment})
    issue = _github("PATCH", f"/repos/{repo}/issues/{number}", {"state": "open"})
    issues[repo][marker(finding)] = issue
    return "reopened", issue


def _repo(value):
    if not REPO.fullmatch(value):
        raise argparse.ArgumentTypeError(f"{value!r} is not OWNER/REPO")
    return value


def _load(path, owners_path):
    """(response, owners) from the two input files. ValueError says what is wrong."""
    try:
        with open(path, encoding="utf-8") as handle:
            response = json.load(handle)
    except (OSError, ValueError) as exc:
        raise ValueError(f"can't read {path}: {exc}") from exc
    findings = response.get("findings") if isinstance(response, dict) else None
    if not isinstance(findings, list) or not all(
        isinstance(f, dict) and all(isinstance(f.get(key), str) for key in FIELDS) for f in findings
    ):
        # A function that failed writes {"errorMessage": ...} to the same file.
        raise ValueError(f"{path} is not a trust-policy auditor response: no findings list with {', '.join(FIELDS)}")

    owners = {}
    if owners_path:
        try:
            with open(owners_path, encoding="utf-8") as handle:
                owners = json.load(handle)
        except (OSError, ValueError) as exc:
            raise ValueError(f"can't read {owners_path}: {exc}") from exc
        if not isinstance(owners, dict) or not all(isinstance(r, str) and REPO.fullmatch(r) for r in owners.values()):
            raise ValueError(f'{owners_path} must be a JSON object of resource glob to "OWNER/REPO"')
    return response, owners


def main(argv=None):
    parser = argparse.ArgumentParser(description="File one GitHub issue per trust-policy auditor finding, in its owner's repository.")
    parser.add_argument("response", metavar="RESPONSE.json", help="the auditor Lambda's response, as written by `aws lambda invoke`")
    parser.add_argument("--default-repo", required=True, type=_repo, metavar="OWNER/REPO", help="where findings go that no --owners glob matches")
    parser.add_argument("--owners", metavar="FILE", help='JSON object of resource glob to "OWNER/REPO"; the first match in file order wins')
    parser.add_argument("--dry-run", action="store_true", help="print where each finding would go; no network calls")
    args = parser.parse_args(argv)

    try:
        response, owners = _load(args.response, args.owners)
        if not args.dry_run:
            if not os.environ.get("GITHUB_TOKEN"):
                raise ValueError("GITHUB_TOKEN is not set")
            # The token goes out in a header.
            if not _api_base().startswith("https://"):
                raise ValueError("GITHUB_API_URL must start with https://")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for entry in response.get("errors") or []:
        scope = ": ".join(map(str, entry)) if isinstance(entry, list) else entry
        print(f"warning: not scanned: {scope}. Its findings are missing from this run; their issues are left as they are.", file=sys.stderr)

    try:
        counts = route(response["findings"], owners, args.default_repo, args.dry_run)
    except GitHubError as exc:
        print(f"error: GitHub API call failed, run stopped: {exc}", file=sys.stderr)
        return 1
    if not args.dry_run:
        summary = f"{len(response['findings'])} finding(s): {counts['created']} created, {counts['reopened']} reopened, {counts['exists']} already open"
        if counts["not planned"]:
            summary += f", {counts['not planned']} closed as not planned"
        if counts["failed"] or counts["skipped"]:
            summary += f", {counts['failed']} failed, {counts['skipped']} skipped after a failure"
        print(summary)
    return 1 if counts["failed"] or counts["skipped"] else 0


if __name__ == "__main__":
    sys.exit(main())
