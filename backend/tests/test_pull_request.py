"""Pure helpers for turning a saved run into a GitHub pull request."""
import difflib

import pytest

from proofpatch.pull_request import (PullRequestError, apply_diff, parse_source,
                                     pull_request_body, pull_request_title)


def make_diff(path, before, after):
    return "".join(difflib.unified_diff(before.splitlines(keepends=True), after.splitlines(keepends=True),
                                        fromfile=f"a/{path}", tofile=f"b/{path}"))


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


def test_apply_diff_refuses_stale_context():
    patch = make_diff("server.js", "const value = input;\n", "const value = Number(input);\n")
    with pytest.raises(PullRequestError) as error:
        apply_diff(patch, {"server.js": "const value = somethingElse;\n"})
    assert error.value.status == 409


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
                                  "files": ["server.js"], "outcome": "root_cause_verified",
                                  "root_cause_verified": True}}}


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
