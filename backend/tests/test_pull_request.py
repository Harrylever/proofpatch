"""Pure helpers and GitHub publication for a saved run."""
import base64
import json
from pathlib import Path

import httpx
import pytest

from proofpatch.clerk_auth import AuthError
from proofpatch.github_app import GitHubApp
from proofpatch.patch import unified_diff
from proofpatch.pull_request import (PullRequestError, PullRequestService, apply_diff, diff_paths, parse_source,
                                     pull_request_body, pull_request_title)


def make_diff(path, before, after):
    return unified_diff({path: (before, after)})


def test_parse_source_handles_root_git_suffix_branch_and_folder():
    assert parse_source("https://github.com/Acme/Demo") == ("acme/demo", None, "")
    assert parse_source("https://github.com/Acme/Demo.git/") == ("acme/demo", None, "")
    assert parse_source("https://github.com/Acme/Demo/tree/main/targets/vuln-express") == (
        "acme/demo", "main", "targets/vuln-express")


@pytest.mark.parametrize("source", ["pasted code", "/tmp/demo", "https://gitlab.com/acme/demo", "not a url"])
def test_parse_source_rejects_non_github_and_local_sources(source):
    with pytest.raises(PullRequestError) as error:
        parse_source(source)
    assert error.value.status == 400


def test_apply_diff_changes_multiple_hunks_and_files():
    first_before = "\n".join(f"line {n}" for n in range(1, 21)) + "\n"
    first_after = first_before.replace("line 2", "changed 2").replace("line 18", "changed 18")
    second_before = "const query = input;\n"
    second_after = "const query = clean(input);\n"
    files = {"first.js": first_before, "second.js": second_before, "untouched.js": "same\n"}
    patch = make_diff("first.js", first_before, first_after) + make_diff("second.js", second_before, second_after)
    original = dict(files)

    changed = apply_diff(patch, files)

    assert changed == {"first.js": first_after, "second.js": second_after}
    assert files == original


def test_apply_diff_prefixes_a_source_folder():
    before, after = "const value = input;\n", "const value = Number(input);\n"
    changed = apply_diff(make_diff("server.js", before, after),
                         {"targets/vuln-express/server.js": before}, prefix="targets/vuln-express")
    assert changed == {"targets/vuln-express/server.js": after}


def test_diff_header_prefix_is_removed_once_and_real_a_folder_is_preserved():
    before, after = "old\n", "new\n"
    assert apply_diff(make_diff("a/server.js", before, after), {"a/server.js": before}) == {"a/server.js": after}
    assert parse_source("https://github.com/acme/demo/tree/main/a") == ("acme/demo", "main", "a")
    assert diff_paths(make_diff("a/server.js", before, after), "a") == ["a/a/server.js"]


def test_apply_diff_refuses_stale_context():
    patch = make_diff("server.js", "const value = input;\n", "const value = Number(input);\n")
    with pytest.raises(PullRequestError) as error:
        apply_diff(patch, {"server.js": "const value = somethingElse;\n"})
    assert error.value.status == 409


def test_apply_diff_preserves_crlf_and_unicode_line_separator_characters():
    crlf = "one\r\nold\r\nthree\r\n"
    patch = make_diff("server.js", "one\nold\nthree\n", "one\nnew\nthree\n")
    assert apply_diff(patch, {"server.js": crlf}) == {"server.js": "one\r\nnew\r\nthree\r\n"}

    original = 'text = "a\fb\u2028c"\nold\n'
    expected = 'text = "a\fb\u2028c"\nnew\n'
    assert apply_diff(make_diff("server.py", original, expected), {"server.py": original}) == {"server.py": expected}


def test_apply_diff_handles_no_final_newline_and_deleted_sql_comment():
    patch = ("--- a/server.js\n+++ b/server.js\n@@ -1 +1 @@\n-old\n"
             "\\ No newline at end of file\n+new\n\\ No newline at end of file\n")
    assert apply_diff(patch, {"server.js": "old"}) == {"server.js": "new"}

    before = "SELECT 1;\n-- comment\nSELECT 2;\n"
    after = "SELECT 1;\nSELECT 2;\n"
    assert apply_diff(make_diff("query.py", before, after), {"query.py": before}) == {"query.py": after}


@pytest.mark.parametrize(("before", "after"), [("old", "new\n"), ("old", "new\n\n"), ("old\n", "new")])
def test_apply_diff_preserves_eof_newline_transitions(before, after):
    patch = make_diff("server.js", before, after)
    assert "\\ No newline at end of file" in patch
    assert apply_diff(patch, {"server.js": before}) == {"server.js": after}


def test_apply_diff_adds_a_final_newline_with_crlf_consistently():
    patch = make_diff("server.js", "a\r\nlast", "a\r\nnew\n")
    assert apply_diff(patch, {"server.js": "a\r\nlast"}) == {"server.js": "a\r\nnew\r\n"}


def test_apply_diff_does_not_add_cr_to_an_lf_file():
    before = "one\nold\nthree\n"
    patch = make_diff("server.js", before, "one\nnew\r\nthree\n")
    assert apply_diff(patch, {"server.js": before}) == {"server.js": "one\nnew\nthree\n"}


def test_apply_diff_rejects_missing_old_eof_marker_only_when_hunk_reaches_eof():
    patch = "--- a/server.js\n+++ b/server.js\n@@ -1 +1 @@\n-old\n+new\n"
    with pytest.raises(PullRequestError) as error:
        apply_diff(patch, {"server.js": "old"})
    assert error.value.status == 409
    assert apply_diff(patch, {"server.js": "old\nlast"}) == {"server.js": "new\nlast"}


def test_real_gallery_run_derives_changed_paths_from_its_diff():
    gallery = Path(__file__).parents[2] / "gallery" / "20261221-160105-1885" / "result.json"
    result = json.loads(gallery.read_text())
    patch = result["exploit"]["patch"]
    assert "files" not in patch
    paths = diff_paths(patch["diff"], "targets/vuln-fastify")
    assert paths and all(path.startswith("targets/vuln-fastify/") for path in paths)
    for path in paths:
        assert path in pull_request_body(result, "20261221-160105-1885")


@pytest.mark.parametrize("path", ["../secrets.py", "/etc/passwd.py", "a/../../secrets.py"])
def test_apply_diff_rejects_path_escape_and_absolute_paths(path):
    patch = f"--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+new\n"
    with pytest.raises(PullRequestError) as error:
        apply_diff(patch, {"secrets.py": "old\n", "etc/passwd.py": "old\n"})
    assert error.value.status == 400


@pytest.mark.parametrize("patch", [
    "GIT binary patch\nliteral 0\n",
    "deleted file mode 100644\n--- a/server.js\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n",
    "similarity index 90%\nrename from old.js\nrename to new.js\n",
    "old mode 100644\nnew mode 100755\n",
    "--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n-old\n+new\n",
])
def test_apply_diff_rejects_binary_delete_rename_and_mode_only_changes(patch):
    with pytest.raises(PullRequestError) as error:
        apply_diff(patch, {"server.js": "old\n", "package.json": "old\n"})
    assert error.value.status == 400


def run_result():
    finding = {"path": {"id": "P1", "file": "server.js", "route": "/login", "method": "POST"},
               "vuln_type": "SQL injection"}
    return {"source": "https://github.com/acme/demo", "findings": [finding],
            "exploit": {"proven": {"finding_id": "P1", "proof": "marker",
                                    "plan": {"marker": "pp123", "steps": []}},
                        "patch": {"fixed": True, "diff": make_diff("server.js", "old\n", "new\n"),
                                  "outcome": "root_cause_verified", "root_cause_verified": True}}}


def test_pr_title_and_body_describe_the_actual_proof_and_link_the_run():
    result = run_result()
    title = pull_request_title(result)
    body = pull_request_body(result, "20261222-010203-abcd", "https://proofpatch.test")

    assert title.startswith("fix(security):") and "SQL injection" in title and "POST /login" in title
    assert len(title) <= 72
    for text in ("SQL injection", "POST /login", "marker", "root_cause_verified", "server.js",
                 "https://proofpatch.test/?run=20261222-010203-abcd"):
        assert text in body
    assert "pp123" not in body  # exploit payloads and markers belong in the run, not the public PR body


class FakeAuth:
    def __init__(self, login="octocat"):
        self.login = login

    def verify_session(self, token):
        assert token == "session-token"
        return "user_123"

    def github_login(self, user_id):
        assert user_id == "user_123"
        return self.login


class FakeStore:
    def __init__(self, installed=True):
        self.installed = installed

    def repo(self, name):
        assert name == "acme/demo"
        return {"installation_id": 7} if self.installed else None


def github_route(calls, permission="write", open_prs=None, ref_conflict=False, repo_status=200, file_mode="100644"):
    def route(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        path = request.url.path
        if path == "/repos/acme/demo":
            return httpx.Response(repo_status, json={"default_branch": "main"} if repo_status == 200 else None,
                                  text="secret-response" if repo_status != 200 else None)
        if path == "/repos/acme/demo/collaborators/octocat/permission":
            return httpx.Response(200, json={"permission": permission})
        if path.startswith("/repos/acme/demo/git/ref/heads/"):
            return httpx.Response(200, json={"object": {"sha": "basecommit"}})
        if path == "/repos/acme/demo/git/commits/basecommit":
            return httpx.Response(200, json={"tree": {"sha": "basetree"}})
        if path == "/repos/acme/demo/git/trees/basetree":
            return httpx.Response(200, json={"tree": [{"path": "targets/vuln-express/server.js",
                                                       "mode": file_mode, "type": "blob", "sha": "oldblob"}]})
        if path == "/repos/acme/demo/git/blobs/oldblob":
            return httpx.Response(200, json={"encoding": "base64",
                                              "content": base64.encodebytes(b"old\n").decode()})
        if (request.method, path) == ("POST", "/repos/acme/demo/git/blobs"):
            assert base64.b64decode(body["content"]) == b"new\n"
            return httpx.Response(201, json={"sha": "newblob"})
        if (request.method, path) == ("POST", "/repos/acme/demo/git/trees"):
            assert body["base_tree"] == "basetree"
            assert body["tree"] == [{"path": "targets/vuln-express/server.js", "mode": file_mode,
                                      "type": "blob", "sha": "newblob"}]
            return httpx.Response(201, json={"sha": "newtree"})
        if (request.method, path) == ("POST", "/repos/acme/demo/git/commits"):
            assert body["tree"] == "newtree" and body["parents"] == ["basecommit"]
            return httpx.Response(201, json={"sha": "newcommit"})
        if (request.method, path) == ("POST", "/repos/acme/demo/git/refs"):
            if ref_conflict:
                return httpx.Response(422, text="reference already exists")
            assert body == {"ref": "refs/heads/proofpatch/20261222-010203-abcd", "sha": "newcommit"}
            return httpx.Response(201, json={})
        if (request.method, path) == ("GET", "/repos/acme/demo/pulls"):
            assert request.url.params["state"] == "open"
            assert request.url.params["head"] == "acme:proofpatch/20261222-010203-abcd"
            return httpx.Response(200, json=open_prs or [])
        if (request.method, path) == ("POST", "/repos/acme/demo/pulls"):
            assert body["head"] == "proofpatch/20261222-010203-abcd" and body["base"] == "main"
            return httpx.Response(201, json={"number": 12,
                                              "html_url": "https://github.com/acme/demo/pull/12"})
        return httpx.Response(404, text="unexpected")
    return route


def service(route, **kwargs):
    app = GitHubApp(1, "unused", transport=httpx.MockTransport(route))
    app._tokens[7] = ("tok", 9e12)  # noqa: SLF001
    return PullRequestService(app, kwargs.pop("store", FakeStore()), kwargs.pop("auth", FakeAuth()),
                              site_url="https://proofpatch.test")


def eligible_folder_result():
    result = run_result()
    result["source"] = "https://github.com/acme/demo/tree/main/targets/vuln-express"
    return result


def test_open_pr_requires_eligible_marker_fixed_run():
    calls = []
    svc = service(github_route(calls))
    for change in ({"proof": "judged"}, {"fixed": False}, {"diff": "   "}):
        result = run_result()
        if "proof" in change:
            result["exploit"]["proven"]["proof"] = change["proof"]
        else:
            result["exploit"]["patch"].update(change)
        with pytest.raises(PullRequestError) as error:
            svc.open("20261222-010203-abcd", result, "session-token")
        assert error.value.status == 400
    assert calls == []


def test_open_pr_requires_github_connection_installation_and_write_permission():
    calls = []
    with pytest.raises(PullRequestError) as no_github:
        service(github_route(calls), auth=FakeAuth(None)).open("20261222-010203-abcd", run_result(), "session-token")
    assert no_github.value.status == 400 and calls == []

    class UnavailableAuth(FakeAuth):
        def github_login(self, user_id):
            raise AuthError("Clerk is unavailable", status=503)

    with pytest.raises(PullRequestError) as outage:
        service(github_route(calls), auth=UnavailableAuth()).open("20261222-010203-abcd", run_result(), "session-token")
    assert outage.value.status == 503 and calls == []
    with pytest.raises(PullRequestError) as missing:
        service(github_route(calls), store=FakeStore(False)).open("20261222-010203-abcd", run_result(), "session-token")
    assert missing.value.status == 404 and "github.com/apps/proofpatch-guard" in str(missing.value)
    with pytest.raises(PullRequestError) as readonly:
        service(github_route(calls, permission="read")).open("20261222-010203-abcd", run_result(), "session-token")
    assert readonly.value.status == 403
    assert not [call for call in calls if call[0] == "POST"]


def test_open_pr_builds_only_the_changed_tree_entries():
    calls = []
    out = service(github_route(calls)).open("20261222-010203-abcd", eligible_folder_result(), "session-token")
    assert out == {"url": "https://github.com/acme/demo/pull/12", "number": 12,
                   "branch": "proofpatch/20261222-010203-abcd", "base": "main"}
    assert [call[:2] for call in calls if call[0] == "POST"] == [
        ("POST", "/repos/acme/demo/git/blobs"), ("POST", "/repos/acme/demo/git/trees"),
        ("POST", "/repos/acme/demo/git/commits"), ("POST", "/repos/acme/demo/git/refs"),
        ("POST", "/repos/acme/demo/pulls")]


def test_open_pr_preserves_an_existing_executable_source_file_mode():
    calls = []
    service(github_route(calls, file_mode="100755")).open(
        "20261222-010203-abcd", eligible_folder_result(), "session-token")
    tree_call = next(body for method, path, body in calls if (method, path) == ("POST", "/repos/acme/demo/git/trees"))
    assert tree_call["tree"][0]["mode"] == "100755"


def test_open_pr_returns_existing_pr_instead_of_duplicating():
    existing = {"number": 9, "html_url": "https://github.com/acme/demo/pull/9", "base": {"ref": "main"}}
    calls = []
    out = service(github_route(calls, open_prs=[existing])).open(
        "20261222-010203-abcd", eligible_folder_result(), "session-token", base="dev")
    assert out["number"] == 9 and out["url"] == existing["html_url"] and out["base"] == "main"
    assert not [call for call in calls if call[0] == "POST"]


def test_existing_branch_without_pr_is_not_overwritten():
    calls = []
    with pytest.raises(PullRequestError) as error:
        service(github_route(calls, ref_conflict=True)).open(
            "20261222-010203-abcd", eligible_folder_result(), "session-token")
    assert error.value.status == 409
    assert not [call for call in calls if call[0] == "PATCH"]


def test_github_failure_returns_safe_mapped_error():
    calls = []
    with pytest.raises(PullRequestError) as error:
        service(github_route(calls, repo_status=500)).open("20261222-010203-abcd", run_result(), "session-token")
    assert error.value.status == 502
    assert "secret-response" not in str(error.value)


def test_branch_reuse_recovers_when_a_concurrent_request_creates_the_pr():
    calls = []
    fallback = github_route(calls, ref_conflict=True)
    existing = {"number": 9, "html_url": "https://github.com/acme/demo/pull/9", "base": {"ref": "main"}}
    state = {"lookups": 0}

    def route(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/acme/demo/pulls" and request.method == "GET":
            calls.append((request.method, path, None))
            state["lookups"] += 1
            return httpx.Response(200, json=[existing] if state["lookups"] >= 3 else [])
        if path == "/repos/acme/demo/pulls" and request.method == "POST":
            calls.append((request.method, path, json.loads(request.content)))
            return httpx.Response(422, text="pull request already exists")
        if path == "/repos/acme/demo/git/ref/heads/proofpatch/20261222-010203-abcd":
            calls.append((request.method, path, None))
            return httpx.Response(200, json={"object": {"sha": "newcommit"}})
        if path == "/repos/acme/demo/git/commits/newcommit":
            calls.append((request.method, path, None))
            return httpx.Response(200, json={"tree": {"sha": "newtree"}, "parents": [{"sha": "basecommit"}]})
        return fallback(request)

    out = service(route).open("20261222-010203-abcd", eligible_folder_result(), "session-token")
    assert out["number"] == 9 and out["base"] == "main"
    assert state["lookups"] == 3


def test_failed_pr_creation_can_be_retried_from_the_existing_matching_branch():
    calls = []
    fallback = github_route(calls)
    state = {"branch": None, "pr": None, "fail_pr": True}

    def route(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/acme/demo/pulls" and request.method == "GET":
            return httpx.Response(200, json=[state["pr"]] if state["pr"] else [])
        if path == "/repos/acme/demo/git/refs" and request.method == "POST":
            calls.append((request.method, path, json.loads(request.content)))
            if state["branch"]:
                return httpx.Response(422)
            state["branch"] = "newcommit"
            return httpx.Response(201, json={})
        if path == "/repos/acme/demo/git/ref/heads/proofpatch/20261222-010203-abcd":
            calls.append((request.method, path, None))
            return httpx.Response(200, json={"object": {"sha": state["branch"]}})
        if path == "/repos/acme/demo/git/commits/newcommit":
            calls.append((request.method, path, None))
            return httpx.Response(200, json={"tree": {"sha": "newtree"}, "parents": [{"sha": "basecommit"}]})
        if path == "/repos/acme/demo/pulls" and request.method == "POST" and state["fail_pr"]:
            calls.append((request.method, path, json.loads(request.content)))
            state["fail_pr"] = False
            return httpx.Response(500, text="temporary outage")
        response = fallback(request)
        if path == "/repos/acme/demo/pulls" and request.method == "POST" and response.status_code == 201:
            state["pr"] = response.json()
        return response

    svc = service(route)
    with pytest.raises(PullRequestError) as first:
        svc.open("20261222-010203-abcd", eligible_folder_result(), "session-token")
    assert first.value.status == 502
    out = svc.open("20261222-010203-abcd", eligible_folder_result(), "session-token")
    assert out["number"] == 12
    assert not [call for call in calls if call[0] == "PATCH"]
