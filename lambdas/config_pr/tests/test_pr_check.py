"""L6 가 만든 커밋을 Config 의 필수 검사(pr-check)가 받아들이는가: 두 코드의 계약. 임시 Git 저장소만 쓴다."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from prfakes import PATH, WL, manifest
from test_propose import Env

DRAFT = Path(__file__).resolve().parents[3] / "config-draft"
sys.path.insert(0, str(DRAFT / "scripts"))
import check_incidentops_pr as checker  # noqa: E402

BOT = "incidentops-lab[bot]"


class Repo:
    def __init__(self, root: Path):
        self.root = root
        self.git("init", "-q", "-b", "main")
        (root / "pr-allow.json").write_text('{"%s": {"deployment": "%s", "container": "app", "max": "1Gi"}}' % (PATH, WL))
        self.commit(manifest("128Mi"), "add")
        self.commit(manifest("32Mi"), "lower")

    def git(self, *args, author="human"):
        return subprocess.run(["git", "-C", str(self.root), "-c", f"user.name={author}", "-c", "user.email=t@example.invalid",
                               "-c", "core.autocrlf=false", *args], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, text, message, author="human", path=PATH):
        f = self.root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(text.encode())
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message, author=author)

    def branch(self, text, message, author=BOT):
        self.git("checkout", "-q", "-b", "incidentops/x", "main")
        self.commit(text, message, author)
        return self.git("rev-parse", "HEAD")

    def check(self, head, ref="incidentops/x", author="Bot"):
        self.git("checkout", "-q", "main")
        return checker.check(str(self.root), self.git("rev-parse", "main"), head, ref, author)


@pytest.fixture(scope="module")
def produced():
    e = Env()
    assert e.propose()["result"] == "opened"
    b = e.gh.branches[e.gh.pulls[1]["branch"]]
    return b["files"][PATH], b["message"]


def test_l6_commit_passes(tmp_path, produced):
    r = Repo(tmp_path)
    assert r.check(r.branch(*produced)).startswith("통과")


def test_update_branch_still_passes(tmp_path, produced):
    r = Repo(tmp_path)
    r.branch(*produced)
    r.git("checkout", "-q", "main")
    r.commit("tag", "ci", path="apps/other/kustomization.yaml")
    r.git("checkout", "-q", "incidentops/x")
    r.git("merge", "-q", "--no-edit", "main", author="operator")
    assert r.check(r.git("rev-parse", "HEAD")).startswith("통과")


def test_stale_main_fails(tmp_path, produced):
    r = Repo(tmp_path)
    head = r.branch(*produced)
    r.git("checkout", "-q", "main")
    r.commit(manifest("48Mi"), "human change")
    with pytest.raises(checker.Fail, match="현재 값"):
        r.check(head)


@pytest.mark.parametrize("text,why", [(manifest("512Mi"), "IncidentOps-To"), (manifest("128Mi", "8Mi"), "한 줄")])
def test_tampered_content_fails(tmp_path, produced, text, why):
    r = Repo(tmp_path)
    with pytest.raises(checker.Fail, match=why):
        r.check(r.branch(text, produced[1]))


def test_operator_commit_fails(tmp_path, produced):
    r = Repo(tmp_path)
    r.branch(*produced)
    r.commit(manifest("128Mi") + "# x\n", "edit", author="operator")
    with pytest.raises(checker.Fail):
        r.check(r.git("rev-parse", "HEAD"))


def test_ordinary_pr_is_not_blocked(tmp_path):
    r = Repo(tmp_path)
    head = r.branch(manifest("512Mi", "64Mi"), "human change", author="human")
    assert "대상 아님" in r.check(head, ref="feature/x", author="User")


def test_workflow_uses_base_checker_and_required_name():
    text = (DRAFT / ".github/workflows/incidentops-pr-check.yml").read_text(encoding="utf-8")
    assert "name: pr-check" in text and "  pr-check:" in text and "check_incidentops_pr.py" in text
    assert "ref: ${{ github.event.pull_request.base.ref }}" in text and "contents: read" in text and "secrets." not in text


def test_other_bots_are_not_blocked_once_app_login_is_set(tmp_path, produced):
    r = Repo(tmp_path)
    head = r.branch(manifest("512Mi", "64Mi"), "bump", author="dependabot[bot]")
    args = (str(r.root), "main", head)
    r.git("checkout", "-q", "main")
    assert "대상 아님" in checker.check(*args, "dependabot/x", "Bot", "dependabot[bot]", BOT)
    for ref, login, app in (("dependabot/x", "dependabot[bot]", ""), ("other", BOT, BOT), ("incidentops/x", "someone", BOT)):
        with pytest.raises(checker.Fail):
            checker.check(*args, ref, "Bot", login, app)
