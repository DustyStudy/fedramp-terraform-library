import http.server
import io
import json
import threading
from urllib.parse import parse_qsl, urlsplit

import pytest

SCRIPT = "modules/trust-policy-auditor/scripts/route_findings.py"
AUDITOR = "modules/trust-policy-auditor/lambda/audit_trust_policies.py"
ACCOUNT = "111111111111"
RUNNER = f"arn:aws:iam::{ACCOUNT}:role/prowler-gha-runner"
OWNER_REPO = "acme/prowler"
DEFAULT_REPO = "acme/security"
LABEL = "trust-policy-finding"
FINDING = {
    "severity": "LOW",
    "check": "oidc-trust",
    "account": ACCOUNT,
    "resource": RUNNER,
    "detail": "any workflow file on the trusted ref can assume it",
}


@pytest.fixture
def fn(load_lambda):
    return load_lambda(SCRIPT)


@pytest.fixture
def github(fn, monkeypatch):
    """An in-memory GitHub behind the script's one HTTP helper. Like the real
    API it lists pull requests as issues and, stricter than the real one,
    drops a label that doesn't exist yet."""

    class Fake:
        def __init__(self):
            self.issues = {}  # repo -> issues, newest first as the API lists them
            self.labels = {}
            self.comments = []
            self.calls = []
            self.fail_on = None
            self.fail_repo = None  # every call to this repo fails, like an archived one
            self.drop_labels = False  # GitHub silently drops labels the token may not set
            self.unlisted = 0  # the newest issues the listing does not show yet, as live
            self.gone = set()  # issue numbers that answer 410, like a deleted issue

        def add(self, repo, body, state="open", **extra):
            issues = self.issues.setdefault(repo, [])
            issue = {"number": len(issues) + 1, "state": state, "body": body, "labels": [{"name": LABEL}], **extra}
            issues.insert(0, issue)
            return issue

        def __call__(self, method, path, body=None):
            self.calls.append((method, path))
            if self.fail_on == (method, len(self.calls)):
                raise fn.GitHubError(403, "Resource not accessible by personal access token")
            url = urlsplit(path)
            _, _, owner, name, kind, *rest = url.path.split("/")
            repo = f"{owner}/{name}"
            if repo == self.fail_repo:
                raise fn.GitHubError(410, "Issues are disabled for this repo")
            issues = self.issues.setdefault(repo, [])
            labels = self.labels.setdefault(repo, set())
            if (method, kind, rest) == ("GET", "issues", []):
                query = dict(parse_qsl(url.query))
                # The real `labels` filter lags behind new issues, so it must not be used.
                assert "labels" not in query and query["state"] == "all"
                size, page = int(query["per_page"]), int(query["page"])
                return issues[self.unlisted :][(page - 1) * size : page * size]
            if (method, kind) == ("GET", "issues"):
                if int(rest[0]) in self.gone:
                    raise fn.GitHubError(410, "This issue was deleted")
                found = [i for i in issues if i["number"] == int(rest[0])]
                if not found:
                    raise fn.GitHubError(404, "Not Found")
                return found[0]
            if (method, kind) == ("POST", "labels"):
                if body["name"] in labels:
                    raise fn.GitHubError(422, "Validation Failed", ["already_exists"])
                labels.add(body["name"])
                return {"name": body["name"]}
            if (method, kind, rest) == ("POST", "issues", []):
                issue = {
                    "number": len(issues) + 1,
                    "state": "open",
                    "title": body["title"],
                    "body": body["body"],
                    "labels": [{"name": name} for name in body["labels"] if name in labels and not self.drop_labels],
                }
                issues.insert(0, issue)
                return issue
            issue = next(i for i in issues if i["number"] == int(rest[0]))
            if method == "PATCH":
                issue.update(body)
                return issue
            if (method, rest[1:]) == ("POST", ["comments"]):
                self.comments.append((repo, issue["number"], body["body"]))
                return {}
            raise AssertionError(f"unexpected call {method} {path}")

        def real_issues(self, repo):
            return [i for i in self.issues.get(repo, []) if "pull_request" not in i]

    fake = Fake()
    monkeypatch.setattr(fn, "_github", fake)
    monkeypatch.setenv("GITHUB_TOKEN", "testing")
    return fake


@pytest.fixture
def run(fn, tmp_path):
    def _run(findings=(FINDING,), owners=None, errors=(), extra=()):
        response = tmp_path / "response.json"
        response.write_text(json.dumps({"counts": {}, "accounts_scanned": 1, "errors": list(errors), "findings": list(findings)}))
        argv = [str(response), "--default-repo", DEFAULT_REPO, *extra]
        if owners is not None:
            owners_file = tmp_path / "owners.json"
            owners_file.write_text(json.dumps(owners))
            argv += ["--owners", str(owners_file)]
        return fn.main(argv)

    return _run


# --- one work item per finding ------------------------------------------------


def test_first_run_creates_one_labeled_issue_in_the_owner_repo(fn, github, run, capsys):
    assert run(owners={"arn:*:iam::*:role/prowler-gha-runner": OWNER_REPO}) == 0

    (issue,) = github.real_issues(OWNER_REPO)
    assert github.real_issues(DEFAULT_REPO) == []
    assert issue["labels"] == [{"name": LABEL}]
    assert issue["title"] == f"[LOW] oidc-trust: {RUNNER}"
    assert issue["body"].startswith(f"<!-- {LABEL}:{fn.fingerprint(FINDING)} -->\n")
    for text in (ACCOUNT, RUNNER, FINDING["detail"], "First seen: 20"):
        assert text in issue["body"]
    assert f"created {OWNER_REPO}#1" in capsys.readouterr().out


def test_replaying_the_same_input_creates_nothing(github, run, capsys):
    run()
    writes_after_first_run = [c for c in github.calls if c[0] != "GET"]
    capsys.readouterr()

    assert run() == 0

    assert len(github.real_issues(DEFAULT_REPO)) == 1
    assert [c for c in github.calls if c[0] != "GET"] == writes_after_first_run
    out = capsys.readouterr().out
    assert f"exists {DEFAULT_REPO}#1" in out
    assert "0 created, 0 reopened, 1 already open" in out


def test_an_immediate_replay_finds_an_issue_the_listing_does_not_show_yet(github, run, capsys):
    # Live, 2026-12-02: the unfiltered listing left out a new issue for 7-9 s,
    # so a replay at once filed a duplicate. Fetching by number is immediate.
    run()
    github.unlisted = 1
    capsys.readouterr()

    assert run() == 0

    assert len(github.real_issues(DEFAULT_REPO)) == 1
    assert "0 created, 0 reopened, 1 already open" in capsys.readouterr().out


def test_issues_past_the_listing_skip_deleted_numbers(fn, github, run):
    github.add(DEFAULT_REPO, "unrelated")  # 1
    github.add(DEFAULT_REPO, "deleted")  # 2
    github.add(DEFAULT_REPO, fn.marker(FINDING))  # 3, the finding's issue
    github.unlisted = 2
    github.gone = {2}

    assert run() == 0

    assert len(github.real_issues(DEFAULT_REPO)) == 3
    assert [path for method, path in github.calls if method == "GET"][-3:] == [
        f"/repos/{DEFAULT_REPO}/issues/{n}" for n in (4, 5, 6)
    ]  # stops after three 404s in a row


def test_a_404_gap_past_the_listing_does_not_hide_a_newer_issue(fn, github, run):
    # A discussion number answers 404 between issues; issue 3 must still be found.
    github.add(DEFAULT_REPO, "unrelated")  # 1
    github.add(DEFAULT_REPO, "discussion")  # 2, stands in for a discussion number
    github.add(DEFAULT_REPO, fn.marker(FINDING))  # 3
    github.unlisted = 2
    github.issues[DEFAULT_REPO] = [i for i in github.issues[DEFAULT_REPO] if i["number"] != 2]

    assert run() == 0

    assert len(github.real_issues(DEFAULT_REPO)) == 2


def test_an_unlisted_closed_issue_is_newer_and_decides(fn, github, run, capsys):
    github.add(DEFAULT_REPO, fn.marker(FINDING), state="closed")  # 1, listed
    github.add(DEFAULT_REPO, fn.marker(FINDING), state="closed", state_reason="not_planned")  # 2, not listed yet
    github.unlisted = 1

    assert run() == 0

    assert f"not planned {DEFAULT_REPO}#2" in capsys.readouterr().out
    assert [c for c in github.calls if c[0] != "GET"] == []


def test_the_same_finding_twice_in_one_file_is_one_issue(github, run):
    run(findings=[FINDING, dict(FINDING)])

    assert len(github.real_issues(DEFAULT_REPO)) == 1


def test_closed_issue_is_reopened_not_duplicated(fn, github, run, capsys):
    github.add(DEFAULT_REPO, fn.marker(FINDING) + "\nold body", state="closed")

    assert run() == 0

    (issue,) = github.real_issues(DEFAULT_REPO)
    assert issue["state"] == "open"
    assert [(repo, number) for repo, number, _ in github.comments] == [(DEFAULT_REPO, 1)]
    assert "reported this again" in github.comments[0][2]
    assert f"reopened {DEFAULT_REPO}#1" in capsys.readouterr().out


def test_an_issue_closed_as_not_planned_is_left_closed(fn, github, run, capsys):
    github.add(DEFAULT_REPO, fn.marker(FINDING), state="closed", state_reason="not_planned")

    assert run() == 0

    assert github.real_issues(DEFAULT_REPO)[0]["state"] == "closed"
    assert [c for c in github.calls if c[0] != "GET"] == []
    out = capsys.readouterr().out
    assert f"not planned {DEFAULT_REPO}#1" in out
    assert "1 closed as not planned" in out


@pytest.mark.parametrize("states", [("open", "closed"), ("closed", "open")])
def test_an_open_issue_wins_over_a_closed_one_with_the_same_marker(fn, github, run, capsys, states):
    # ("open", "closed") is what a duplicate closed by hand leaves: #1 open, #2 closed.
    for state in states:
        github.add(DEFAULT_REPO, fn.marker(FINDING), state=state)

    assert run() == 0

    assert [i["state"] for i in github.real_issues(DEFAULT_REPO)] == list(reversed(states))
    assert github.comments == []
    assert [c for c in github.calls if c[0] != "GET"] == []
    assert f"exists {DEFAULT_REPO}#{states.index('open') + 1}" in capsys.readouterr().out


def test_issues_are_listed_without_the_label_filter(github, run):
    run()

    assert [path for method, path in github.calls if method == "GET"] == [
        f"/repos/{DEFAULT_REPO}/issues?state=all&per_page=100&page=1",
        *(f"/repos/{DEFAULT_REPO}/issues/{n}" for n in (1, 2, 3)),  # past the newest listed: none yet
    ]


@pytest.mark.parametrize("labels", [[], [{"name": "bug"}]])
def test_a_marker_on_an_issue_without_the_label_does_not_count(fn, github, run, labels):
    github.add(DEFAULT_REPO, fn.marker(FINDING), labels=labels)

    run()

    assert len(github.real_issues(DEFAULT_REPO)) == 2


def test_the_label_is_matched_without_case(fn, github, run):
    github.add(DEFAULT_REPO, fn.marker(FINDING), labels=[{"name": LABEL.title()}])

    run()

    assert len(github.real_issues(DEFAULT_REPO)) == 1


def test_a_match_on_the_second_page_is_found(fn, github, run):
    github.add(DEFAULT_REPO, fn.marker(FINDING))  # oldest, so listed last
    for n in range(fn.PER_PAGE):
        github.add(DEFAULT_REPO, f"<!-- {LABEL}:other{n} -->")

    assert run() == 0

    assert len(github.real_issues(DEFAULT_REPO)) == fn.PER_PAGE + 1
    pages = [path.rsplit("page=", 1)[1] for method, path in github.calls if method == "GET" and "page=" in path]
    assert pages == ["1", "2"]


def test_pull_requests_in_the_listing_are_ignored(fn, github, run):
    github.add(DEFAULT_REPO, fn.marker(FINDING), pull_request={"url": "https://example.invalid"})

    run()

    assert len(github.real_issues(DEFAULT_REPO)) == 1


def test_a_marker_quoted_inside_another_issue_does_not_count(fn, github, run):
    github.add(DEFAULT_REPO, f"<!-- {LABEL}:someoneelse -->\ndetail: {fn.marker(FINDING)}")

    run()

    assert len(github.real_issues(DEFAULT_REPO)) == 2


def test_policy_text_cannot_break_out_of_the_code_block(github, run):
    run(findings=[{**FINDING, "detail": "x\n```\n@someone <!-- hi -->"}])

    (issue,) = github.real_issues(DEFAULT_REPO)
    assert issue["body"].count("```") == 2


def test_existing_label_is_not_an_error(github, run):
    github.labels[DEFAULT_REPO] = {LABEL}

    assert run() == 0
    assert github.real_issues(DEFAULT_REPO)[0]["labels"] == [{"name": LABEL}]


# --- routing -------------------------------------------------------------------


def test_first_matching_glob_wins_and_the_rest_go_to_the_default(github, run):
    other = {**FINDING, "resource": f"arn:aws:iam::{ACCOUNT}:role/deploy"}
    owners = {"arn:*:role/prowler-*": OWNER_REPO, "arn:*:role/*runner": "acme/never"}

    run(findings=[FINDING, other], owners=owners)

    assert len(github.real_issues(OWNER_REPO)) == 1
    assert len(github.real_issues(DEFAULT_REPO)) == 1
    assert github.real_issues("acme/never") == []


def test_dry_run_makes_no_calls_and_needs_no_token(github, run, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN")

    assert run(owners={"*prowler-gha-runner": OWNER_REPO}, extra=["--dry-run"]) == 0

    assert github.calls == []
    assert f"would file in {OWNER_REPO}" in capsys.readouterr().out


def test_fingerprint_is_stable_and_follows_the_detail(fn):
    assert fn.fingerprint(FINDING) == fn.fingerprint(dict(FINDING)) == "61daf41416524922"
    assert fn.fingerprint({**FINDING, "severity": "HIGH"}) == fn.fingerprint(FINDING)
    for key in ("check", "account", "resource", "detail"):
        assert fn.fingerprint({**FINDING, key: FINDING[key] + "x"}) != fn.fingerprint(FINDING)


def test_auditor_output_for_a_branch_pinned_role_becomes_one_issue(fn, load_lambda, github, run):
    auditor = load_lambda(AUDITOR)
    host = "token.actions.githubusercontent.com"
    role = {
        "Arn": RUNNER,
        "Path": "/",
        "AssumeRolePolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": f"arn:aws:iam::{ACCOUNT}:oidc-provider/{host}"},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {"StringEquals": {f"{host}:aud": "sts.amazonaws.com", f"{host}:sub": "repo:acme@1/prowler@2:ref:refs/heads/main"}},
            }],
        },
    }  # fmt: skip
    findings = auditor.check_role_trust(role, ACCOUNT, auditor.Context(None))

    run(findings=findings)
    run(findings=findings)

    (issue,) = github.real_issues(DEFAULT_REPO)
    assert issue["title"] == f"[LOW] oidc-trust: {RUNNER}"


# --- failures --------------------------------------------------------------------


def test_unscanned_accounts_are_a_warning_and_close_nothing(fn, github, run, capsys):
    github.add(DEFAULT_REPO, fn.marker(FINDING))

    assert run(findings=[], errors=[[ACCOUNT, "AccessDenied"]]) == 0

    assert github.real_issues(DEFAULT_REPO)[0]["state"] == "open"
    assert github.calls == []
    assert f"warning: not scanned: {ACCOUNT}: AccessDenied" in capsys.readouterr().err


def test_github_failure_exits_1_after_reporting_what_succeeded(github, run, capsys):
    second = {**FINDING, "resource": RUNNER + "-2"}
    github.fail_on = ("POST", 7)  # list, three past-the-list fetches, label, first issue, then the second issue fails

    assert run(findings=[FINDING, second]) == 1

    captured = capsys.readouterr()
    assert f"created {DEFAULT_REPO}#1" in captured.out
    assert "403: Resource not accessible" in captured.err
    assert len(github.real_issues(DEFAULT_REPO)) == 1


def test_a_failing_owner_repo_does_not_stop_the_other_repos(github, run, capsys):
    other = {**FINDING, "resource": RUNNER + "-2"}
    github.fail_repo = OWNER_REPO

    assert run(findings=[FINDING, other, dict(FINDING)], owners={RUNNER: OWNER_REPO}) == 1

    (issue,) = github.real_issues(DEFAULT_REPO)
    assert issue["title"].endswith(RUNNER + "-2")
    assert len([c for c in github.calls if c[1].startswith(f"/repos/{OWNER_REPO}/")]) == 1  # not retried per finding
    captured = capsys.readouterr()
    assert "410: Issues are disabled" in captured.err
    assert "1 created, 0 reopened, 0 already open, 1 failed, 1 skipped after a failure" in captured.out


def test_an_issue_created_without_the_label_is_an_error(github, run, capsys):
    github.drop_labels = True

    assert run() == 1

    assert f"{DEFAULT_REPO}#1 was created without the {LABEL} label" in capsys.readouterr().err
    assert run() == 1
    assert len(github.real_issues(DEFAULT_REPO)) == 2  # one per run until the token is fixed, as documented


def test_a_failed_reopen_still_gets_its_comment_and_is_reopened_on_rerun(fn, github, run):
    github.add(DEFAULT_REPO, fn.marker(FINDING), state="closed")
    github.fail_on = ("PATCH", 6)  # list, three past-the-list fetches, comment, then the reopen fails

    assert run() == 1
    assert len(github.comments) == 1
    github.fail_on = None

    assert run() == 0
    assert github.real_issues(DEFAULT_REPO)[0]["state"] == "open"


def test_a_rejected_token_stops_the_run_at_the_first_repo(fn, github, run, monkeypatch, capsys):
    def unauthorized(method, path, body=None):
        github.calls.append((method, path))
        raise fn.GitHubError(401, "Bad credentials")

    monkeypatch.setattr(fn, "_github", unauthorized)

    assert run(findings=[FINDING, {**FINDING, "resource": RUNNER + "-2"}], owners={RUNNER: OWNER_REPO}) == 1
    assert len(github.calls) == 1
    assert "run stopped: 401" in capsys.readouterr().err


def test_an_issue_with_odd_labels_in_the_listing_is_skipped_not_a_crash(fn, github, run):
    github.add(DEFAULT_REPO, fn.marker(FINDING), labels=["trust-policy-finding", {"no": "name"}])

    assert run() == 0
    assert len(github.real_issues(DEFAULT_REPO)) == 2


def test_missing_token_exits_2_before_any_call(github, run, monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN")

    assert run() == 2
    assert github.calls == []
    assert "GITHUB_TOKEN" in capsys.readouterr().err


def test_api_base_must_be_https(github, run, monkeypatch):
    monkeypatch.setenv("GITHUB_API_URL", "http://ghe.example.com/api/v3")

    assert run() == 2
    assert github.calls == []


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        '{"errorMessage": "Task timed out", "errorType": "Sandbox.Timedout"}',
        '{"findings": [{"severity": "LOW"}]}',
        '{"findings": "none"}',
    ],
)
def test_bad_input_exits_2(fn, github, tmp_path, content):
    response = tmp_path / "response.json"
    response.write_text(content)

    assert fn.main([str(response), "--default-repo", DEFAULT_REPO]) == 2
    assert github.calls == []


def test_missing_input_file_exits_2(fn, github, tmp_path):
    assert fn.main([str(tmp_path / "absent.json"), "--default-repo", DEFAULT_REPO]) == 2


@pytest.mark.parametrize("owners", [["a"], {"arn:*": "not-a-repo"}, {"arn:*": "acme/prowler/issues"}, {"arn:*": "acme/.."}])
def test_bad_owners_file_exits_2(github, run, owners):
    assert run(owners=owners) == 2
    assert github.calls == []


@pytest.mark.parametrize("repo", ["../evil", "acme/..", "acme", "acme/prowler\n"])
def test_bad_default_repo_exits_2(fn, tmp_path, repo):
    with pytest.raises(SystemExit) as exit_info:
        fn.main([str(tmp_path / "response.json"), "--default-repo", repo])

    assert exit_info.value.code == 2


# --- the real HTTP helper ----------------------------------------------------------


def test_github_helper_sends_json_bodies_with_a_content_type(fn, monkeypatch):
    sent = []

    class Opener:
        def open(self, request, timeout):
            sent.append(request)
            return io.BytesIO(b'{"name": "trust-policy-finding"}')

    monkeypatch.setattr(fn, "_OPENER", Opener())
    monkeypatch.setenv("GITHUB_TOKEN", "testing")
    monkeypatch.setenv("GITHUB_API_URL", "https://ghe.example.com/api/v3/")

    assert fn._github("POST", "/repos/acme/prowler/labels", {"name": LABEL}) == {"name": LABEL}
    fn._github("GET", "/repos/acme/prowler/issues?page=1")

    post, get = sent
    assert post.get_method() == "POST"
    assert post.full_url == "https://ghe.example.com/api/v3/repos/acme/prowler/labels"
    assert post.get_header("Content-type") == "application/json"  # urllib capitalizes header names
    assert post.get_header("Authorization") == "Bearer testing"
    assert json.loads(post.data) == {"name": LABEL}
    assert get.get_method() == "GET"
    assert get.data is None
    assert not get.has_header("Content-type")


def test_github_helper_refuses_redirects_so_the_token_stays_put(fn, monkeypatch):
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path.startswith("/api/"):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/elsewhere")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"[]")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("GITHUB_TOKEN", "testing")
    monkeypatch.setenv("GITHUB_API_URL", f"http://127.0.0.1:{server.server_port}/api")
    try:
        with pytest.raises(fn.GitHubError) as error:
            fn._github("GET", "/repos/acme/prowler/issues")
    finally:
        server.shutdown()

    assert error.value.status == 302
    assert seen == [("/api/repos/acme/prowler/issues", "Bearer testing")]


@pytest.mark.parametrize("page", [{"message": "odd"}, ["not an issue"]])
def test_a_listing_that_is_not_a_list_of_issues_is_a_github_error(fn, monkeypatch, page):
    monkeypatch.setattr(fn, "_github", lambda method, path, body=None: page)

    with pytest.raises(fn.GitHubError):
        fn.existing_issues("acme/prowler")
