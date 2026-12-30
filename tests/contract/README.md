# HTTP contract tests

Run the suite against a disposable Concord deployment. The tests use HTTP for
webhooks, scan jobs, findings, approvals, audit entries and GitHub issue counts.
The Python server is expected to fail some cases for behavior planned in the API
contract. The suite skips in ordinary test runs when `CONCORD_CONTRACT_URL` is unset.

Install `requirements/dev.txt` in a virtual environment. Set these environment
variables before running the suite.

| Variable | Value |
| --- | --- |
| `CONCORD_CONTRACT_URL` | Concord base URL |
| `CONCORD_CONTRACT_API_KEY` | Credential authorized to scan, approve, reject, expire and read the audit trail |
| `CONCORD_CONTRACT_WEBHOOK_SECRET` | Webhook signing secret configured on the target |
| `CONCORD_CONTRACT_CASES` | Path to the JSON fixture manifest described below |
| `CONCORD_CONTRACT_ISSUES_URL` | GitHub-compatible issue list URL for the dedicated approval repository |
| `CONCORD_CONTRACT_ISSUES_TOKEN` | Read token for the issue list, if required |

```sh
python -m pytest -q tests/contract
```

To run it against the Go server with everything provisioned (Postgres, a local
HTTPS git server, a fake GitHub issue API and the seeded approval fixtures):

```sh
CONCORD_TEST_CONTRACT=1 CONCORD_TEST_POSTGRES_DSN=postgresql://... \
  go test -count=1 -v ./internal/contract
```

It needs Docker with the scanner images and a Python with `requirements/dev.txt`
(`CONCORD_CONTRACT_PYTHON` picks the interpreter). CI runs it in the
`scanners` job.

## Fixture manifest

Provision the fixture on the target using its own deployment tools. Use a fresh
fixture for each run because the suite submits a webhook and finalizes approvals.

| JSON field | Value |
| --- | --- |
| `scan.push` | GitHub push object with `repository.full_name`, `repository.clone_url` and the full `head_commit.id` |
| `scan.artifact` | Expected artifact path reported only at the requested commit |
| `scan.other_commit_artifact` | Artifact path the scanners would report if they scanned the default branch tip |
| `scan.zero_violation_agent` | Name of an agent that returns an analysis with zero violations for the expected artifact |
| `scan.evidence_agent` | Name of the only agent that reports violations for that artifact |
| `approvals.approve_approve`, `approvals.approve_reject`, `approvals.approve_expire`, `approvals.identity` | Four distinct pending finding IDs with the approval agent as a candidate |
| `approvals.comment_writer`, `approvals.comment_reader` | Two more pending finding IDs for the `/approve` comment cases, in `comments.repository` |
| `comments.repository` | `owner/name` the comment fixtures belong to |
| `comments.writer`, `comments.reader` | GitHub logins with and without write access to that repository, as the target's GitHub integration reports them |
| `approval_agent` | Candidate agent name used in approval requests |
| `approver_subject` | Identity bound to the test credential |
| `expiry_age_hours` | Positive cutoff in hours. Only the expiry fixture should be older than this cutoff |

Use a test repository reachable by the scan worker. Put the requested commit
behind the default branch tip and give the two revisions distinct, detectable
fixtures. Omit artifact hints from the webhook so the assertions check the scan
output. Configure an isolated GitHub integration for the two-approval fixture
and point the issue list URL at that same repository. The list must include open
and closed issues and return each issue number, title and body. Issues created
for the fixture should include the finding ID in their title or body. The
suite expects the winning approval to create one observable issue in this setup.
