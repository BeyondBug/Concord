"""Exercise a provisioned Concord deployment through its HTTP contract."""

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from time import monotonic, sleep

import httpx
import pytest


@pytest.fixture(scope="module")
def cases():
    if not os.environ.get("CONCORD_CONTRACT_URL"):
        pytest.skip("Set CONCORD_CONTRACT_URL to run the standalone HTTP contract")
    return json.loads(Path(os.environ["CONCORD_CONTRACT_CASES"]).read_text())


@pytest.fixture(scope="module")
def api(cases):
    with httpx.Client(
        base_url=os.environ["CONCORD_CONTRACT_URL"],
        headers={"X-API-Key": os.environ["CONCORD_CONTRACT_API_KEY"]},
        timeout=15,
    ) as client:
        yield client


@pytest.fixture
def webhook_secret(cases, monkeypatch):
    monkeypatch.setenv("WEBHOOK_SECRET", os.environ["CONCORD_CONTRACT_WEBHOOK_SECRET"])


@pytest.mark.parametrize("signature", ["missing", "wrong", "valid"])
def test_webhook_signature(cases, webhook_secret, post_github, signature):
    def change_signature(request):
        name = "X-Hub-Signature-256"
        if signature == "missing":
            del request.headers[name]
        elif signature == "wrong":
            request.headers[name] = "sha256=" + "0" * 64

    with httpx.Client(
        base_url=os.environ["CONCORD_CONTRACT_URL"], timeout=15,
        event_hooks={"request": [change_signature]},
    ) as client:
        response = post_github(client, {"zen": "HTTP contract ping"}, {"X-GitHub-Event": "ping"})

    assert response.status_code == (202 if signature == "valid" else 401)
    if signature == "valid":
        assert response.json()["status"] == "pong"


@pytest.fixture(scope="module")
def scanned_artifacts(api, cases):
    # Module-level caching lets both scan assertions share the same job.
    return {}


@pytest.fixture
def scan_results(api, cases, post_github, webhook_secret, scanned_artifacts):
    if scanned_artifacts:
        return scanned_artifacts["findings"]

    push = cases["scan"]["push"]
    with httpx.Client(base_url=api.base_url, timeout=15) as webhook:
        response = post_github(webhook, push, {"X-GitHub-Event": "push"})
    assert response.status_code == 202
    receipt = response.json()
    assert receipt["status"] == "queued"
    job_id = receipt["job_id"]

    deadline = monotonic() + 120
    while True:
        job = api.get(f"/jobs/{job_id}").raise_for_status().json()
        if job["state"] == "done":
            break
        assert job["state"] in {"queued", "running"}, f"Scan ended in {job['state']}"
        assert monotonic() < deadline, "Timed out waiting for the scan job"
        sleep(0.25)

    assert job["id"] == job_id
    assert job["kind"] == "scan"
    assert job["repository"] == push["repository"]["full_name"]
    assert job["commit"] == push["head_commit"]["id"]
    findings = [
        api.get(f"/findings/{finding_id}").raise_for_status().json()
        for finding_id in job["finding_ids"]
    ]
    scanned_artifacts["findings"] = findings
    return findings


def test_scans_the_requested_commit(cases, scan_results):
    artifacts = {finding["artifact"] for finding in scan_results}
    assert cases["scan"]["artifact"] in artifacts
    assert cases["scan"]["other_commit_artifact"] not in artifacts


def test_agent_without_violations_cannot_win(cases, scan_results):
    scan = cases["scan"]
    finding, = [finding for finding in scan_results if finding["artifact"] == scan["artifact"]]
    result = finding["result"]
    empty_agent = scan["zero_violation_agent"]
    expected_agent = scan["evidence_agent"]

    assert result["analyses"][empty_agent]["violations"] == 0
    assert result["analyses"][expected_agent]["violations"] > 0
    assert empty_agent not in result["agents"]
    assert result["agent"] == expected_agent


def pending_case(api, cases, name):
    finding_id = cases["approvals"][name]
    finding = api.get(f"/findings/{finding_id}").raise_for_status().json()
    assert finding["id"] == finding_id
    assert finding_id in pending_ids(api)
    assert cases["approval_agent"] in finding["result"]["agents"]
    return finding


def pending_ids(api):
    pending = api.get("/events/approvals/pending", params={"limit": 500}).raise_for_status().json()
    return {item["id"] for item in pending["pending"]}


def approve(api, cases, finding_id, **kwargs):
    return api.post(f"/events/findings/{finding_id}/approve/{cases['approval_agent']}", **kwargs)


def race(first, second):
    start = Barrier(2, timeout=5)

    def request(operation):
        start.wait()
        return operation()

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = [pool.submit(request, operation) for operation in (first, second)]
        return tuple(response.result() for response in responses)


def final_decisions(api, finding_id):
    entries = api.get("/audit/", params={"finding_id": finding_id, "limit": 1000})
    return [
        entry for entry in entries.raise_for_status().json()["entries"]
        if entry["finding_id"] == finding_id
        and entry["reason"].partition(":")[0] in {
            "human_approved", "human_rejected", "approval_expired",
        }
    ]


def assert_finalized(api, finding_id, winner):
    finding = api.get(f"/findings/{finding_id}").raise_for_status().json()
    result = finding["result"]
    assert (bool(result.get("approved_by")), bool(result.get("rejected")), bool(result.get("expired"))) == (
        winner == "human_approved", winner == "human_rejected", winner == "approval_expired",
    )
    assert finding_id not in pending_ids(api)
    decision, = final_decisions(api, finding_id)
    assert decision["reason"].partition(":")[0] == winner
    return decision


def observed_issues(finding_id):
    headers = {}
    if token := os.getenv("CONCORD_CONTRACT_ISSUES_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    response = httpx.get(
        os.environ["CONCORD_CONTRACT_ISSUES_URL"],
        params={"state": "all", "per_page": 100},
        headers=headers,
        timeout=15,
    ).raise_for_status()
    assert "next" not in response.links, "Use a dedicated, small issue fixture"
    id_chars = r"[A-Za-z0-9._:-]"
    exact_id = re.compile(rf"(?<!{id_chars}){re.escape(finding_id)}(?!{id_chars})")
    return [
        issue["number"] for issue in response.json()
        if any(exact_id.search(issue.get(field) or "") for field in ("title", "body"))
    ]


def test_two_approvals_finalize_once(api, cases):
    finding_id = pending_case(api, cases, "approve_approve")["id"]
    assert not observed_issues(finding_id)

    responses = race(
        lambda: approve(api, cases, finding_id),
        lambda: approve(api, cases, finding_id),
    )
    assert sorted(response.status_code for response in responses) == [200, 409]
    approved = next(response.json() for response in responses if response.status_code == 200)
    assert_finalized(api, finding_id, "human_approved")
    assert not approved.get("github_error")
    issues = observed_issues(finding_id)
    assert len(issues) == 1, f"Expected one observable issue for {finding_id}, found {issues}"


def test_approve_and_reject_finalize_once(api, cases):
    finding_id = pending_case(api, cases, "approve_reject")["id"]
    approval, rejection = race(
        lambda: approve(api, cases, finding_id),
        lambda: api.post(f"/events/findings/{finding_id}/reject", params={"reason": "Contract check"}),
    )
    assert sorted([approval.status_code, rejection.status_code]) == [200, 409]
    assert_finalized(api, finding_id, "human_approved" if approval.is_success else "human_rejected")


def test_approve_and_expire_finalize_once(api, cases):
    finding = pending_case(api, cases, "approve_expire")
    finding_id = finding["id"]
    max_age = cases["expiry_age_hours"]
    assert datetime.fromisoformat(finding["timestamp"]) < datetime.now(UTC) - timedelta(hours=max_age)

    approval, expiry = race(
        lambda: approve(api, cases, finding_id),
        lambda: api.post("/events/approvals/expire", params={"max_age_hours": max_age}),
    )
    assert approval.status_code in {200, 409}
    assert expiry.status_code == 200
    expired = expiry.json()["expired"]
    assert expired.count(finding_id) == int(approval.status_code == 409)
    assert_finalized(api, finding_id, "human_approved" if approval.is_success else "approval_expired")


def test_approver_identity_comes_from_the_credential(api, cases):
    finding_id = pending_case(api, cases, "identity")["id"]
    response = approve(api, cases, finding_id, json={"approver": {"subject": "request-body"}})
    assert response.status_code == 200
    assert response.json()["approver"]["subject"] == cases["approver_subject"]
    decision = assert_finalized(api, finding_id, "human_approved")
    assert decision["actor"]["subject"] == cases["approver_subject"]


def post_comment(api, post_github, cases, login, text):
    payload = {
        "action": "created",
        "repository": {"full_name": cases["comments"]["repository"]},
        "issue": {"number": 1, "pull_request": {}},
        "comment": {"body": text, "user": {"login": login}},
    }
    with httpx.Client(base_url=api.base_url, timeout=15) as webhook:
        response = post_github(webhook, payload, {"X-GitHub-Event": "issue_comment"})
    assert response.status_code == 202
    return response.json()


def test_pr_comment_from_writer_resolves_once(api, cases, post_github, webhook_secret):
    finding_id = pending_case(api, cases, "comment_writer")["id"]
    writer = cases["comments"]["writer"]
    command = f"/approve {cases['approval_agent']} {finding_id}"
    replies = race(
        lambda: post_comment(api, post_github, cases, writer, command),
        lambda: post_comment(api, post_github, cases, writer, command),
    )
    assert sorted(reply["status"] for reply in replies) == ["approved", "ignored"]
    decision = assert_finalized(api, finding_id, "human_approved")
    assert decision["actor"]["subject"] == f"github:{writer}"


def test_pr_comment_without_write_access_is_ignored_and_audited(api, cases, post_github, webhook_secret):
    finding_id = pending_case(api, cases, "comment_reader")["id"]
    reader = cases["comments"]["reader"]
    reply = post_comment(api, post_github, cases, reader, f"/approve {cases['approval_agent']} {finding_id}")
    assert reply["status"] == "ignored"
    assert finding_id in pending_ids(api)
    assert not final_decisions(api, finding_id)
    entries = api.get("/audit/", params={"finding_id": finding_id, "limit": 1000}).raise_for_status().json()["entries"]
    assert any(
        entry["reason"].startswith("approval_command_ignored:") and reader in entry["reason"]
        for entry in entries
    )
