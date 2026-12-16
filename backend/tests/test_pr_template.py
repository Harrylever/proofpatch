"""The PR description check: an open pull request must follow .github/pull_request_template.md."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("check_pr_template", ROOT / "scripts" / "check_pr_template.py")
pr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pr)

TEMPLATE = (ROOT / ".github" / "pull_request_template.md").read_text()

GOOD = """## What and why

Fixes the login check.

## What changed

- one thing

## How it was tested

- [x] `cd backend && uv run pytest`

<details>
<summary>Test output / run evidence</summary>

```
135 passed
```

</details>

## Checklist

- [x] No secrets or `.env` files committed (the Fireworks API key stays out of commits, logs and output)
- [x] Sandbox rules unchanged — or, if this PR touches them, the change and why are explained above
- [x] If this PR touches patch logic: patches still apply to source files only, never `Dockerfile` or `package.json`
- [x] README updated for user-visible changes (Build log line if appropriate)
"""


def test_filled_template_passes():
    assert pr.check(GOOD, TEMPLATE) == []


def test_empty_body_fails():
    assert pr.check("", TEMPLATE) == ["PR description is empty"]


def test_missing_heading_is_reported():
    problems = pr.check(GOOD.replace("## What changed", "## Changes"), TEMPLATE)
    assert any("What changed" in p and "missing" in p.lower() for p in problems)


def test_headings_out_of_order_fail():
    body = GOOD.replace("## What and why\n\nFixes the login check.\n\n", "") + "\n## What and why\n\nFixes it.\n"
    problems = pr.check(body, TEMPLATE)
    assert any("order" in p.lower() for p in problems)


def test_section_with_only_the_template_comment_fails():
    body = GOOD.replace("Fixes the login check.", "<!-- One or two sentences -->")
    problems = pr.check(body, TEMPLATE)
    assert any("What and why" in p and "empty" in p.lower() for p in problems)


def test_unchecked_checkbox_is_accepted_but_a_removed_item_is_not():
    unchecked = GOOD.replace("- [x] README updated", "- [ ] README updated")
    assert pr.check(unchecked, TEMPLATE) == []
    removed = GOOD.replace("- [x] README updated for user-visible changes (Build log line if appropriate)\n", "")
    problems = pr.check(removed, TEMPLATE)
    assert any("README updated" in p and "checklist" in p.lower() for p in problems)


def test_template_itself_does_not_pass():
    assert pr.check(TEMPLATE, TEMPLATE) != []


def test_main_exits_nonzero_on_bad_body_and_zero_on_good(monkeypatch, capsys, tmp_path):
    bad = tmp_path / "bad.md"
    bad.write_text("## What and why\n\nhi\n")
    tpl = str(ROOT / ".github" / "pull_request_template.md")
    monkeypatch.setenv("PR_BODY", "## What and why\n\nhi\n")
    assert pr.main(["check_pr_template.py", tpl]) == 1
    assert "missing" in capsys.readouterr().out.lower()
    monkeypatch.setenv("PR_BODY", GOOD)
    assert pr.main(["check_pr_template.py", tpl]) == 0
    assert "matches" in capsys.readouterr().out.lower()
