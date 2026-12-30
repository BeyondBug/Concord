# Go dashboard

The Go server embeds the dashboard in its binary. The dashboard reads findings,
incidents, audit entries, and agent status from the same origin.

Set `CONCORD_DATABASE_URL` and configure at least one authentication method
before running `go run ./cmd/concord serve`. Open `http://127.0.0.1:8080` for
the default listener. The server applies the Go schema migrations at startup.
Use TLS in front of the listener for deployment beyond loopback.

## Scans

`serve` also needs `WEBHOOK_SECRET` (generate one with `openssl rand -hex 32`)
and refuses to start without it. Point a GitHub push webhook at
`/events/github` with the same secret. A signed push queues a scan job and
returns its ID; `GET /jobs/{job_id}` reports its state. The clone URL must be
HTTPS on a host listed in `CONCORD_GIT_HOSTS` (comma-separated, default
`github.com`).

Run `go run ./cmd/concord worker` with the same `CONCORD_DATABASE_URL` to work
the queue. The worker fetches exactly the pushed commit into a temporary
directory and deletes it afterwards. A scan that fails five times is recorded
as `dead`. Only public repositories can be fetched for now.

The worker runs Trivy, Checkov and Semgrep on each checkout, one Docker
container per scanner, with no network, a read-only source and CPU, memory and
time limits. It needs access to a Docker daemon and should run as a non-root
user. Semgrep reads its rules from `CONCORD_SEMGREP_RULES` (a YAML file); when
that is unset the worker downloads the `p/default` registry ruleset once at
start, outside the sandbox. Each violation becomes one finding with a
stable fingerprint, pending triage.

Any other tool can push results as SARIF 2.1.0 (up to 20 MiB) with a
`triager` credential:

```sh
curl -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/sarif+json' \
  --data-binary @results.sarif \
  "http://127.0.0.1:8080/ingest/sarif?repository=owner/repo&commit=$SHA"
```

Pushing the same log again updates the existing findings instead of adding
copies. Change a finding's state or assignee with `PATCH /findings/{id}`;
every change is audited with the actor.

## DefectDojo

Concord can triage findings that already live in DefectDojo:

```sh
DEFECTDOJO_URL=https://defectdojo.example.com DEFECTDOJO_API_KEY=... \
  go run ./cmd/concord defectdojo sync --product 3 --repository owner/repo
```

It reads the product's active findings through the API v2, records and
triages them like any other finding, and writes each decision back as a
`concord:<decision>` tag plus a note with the reason. It only adds tags and
notes; it never changes a DefectDojo field such as `active` or `false_p`.
Findings that already carry a `concord:` tag are skipped, so running it again
(for example from cron) only handles new findings. Tested against DefectDojo
3.6.300 in CI.

## AI suggestions

Set `LLM_PROVIDER` to `anthropic`, `openai` or `ollama` to let a model draft a
root cause, a fix and rollback steps for escalated findings:

| Provider | Settings |
| --- | --- |
| `anthropic` | `ANTHROPIC_API_KEY` (or an `ant auth login` profile), `ANTHROPIC_MODEL` (default `claude-opus-5-6`, which needs 30-day data retention; use `claude-opus-5-5` under zero data retention) |
| `openai` | Any OpenAI-compatible API: `OPENAI_BASE_URL` (default `https://api.openai.com/v1`), `OPENAI_API_KEY`, `OPENAI_MODEL` (required) |
| `ollama` | `OLLAMA_BASE_URL` (default `http://localhost:11434`), `OLLAMA_MODEL` (default `llama3.2`) |

The prompt carries the finding and its scanner evidence as data. The answer
must match a JSON schema, and Concord labels it "AI suggestion" itself, so
the label never depends on the model. A suggestion never decides anything
and never runs: a person applies the fix and any rollback.

## Pull request comment

When the worker has `GITHUB_TOKEN` (permission to write pull request
comments), each completed scan updates one Concord comment on every open pull
request that contains the scanned commit. Later runs edit that comment rather
than adding new ones. It lists the escalated findings, the `/approve` and
`/reject` commands for those waiting on a person and, when `LLM_PROVIDER` is
set, the labeled AI suggestion for each (at most 10 per run). Rollback steps
are guidance only: Concord never runs them.

## HolmesGPT witness

Set `HOLMESGPT_URL` (and optionally `HOLMESGPT_MODEL`) for the worker to let
HolmesGPT corroborate close calls from live observability. It never gives its
own verdict: it only adds the paper's `e_k` to the agents whose claim it
confirms with real tool results. See `docs/scoring.md`. Plaintext `http://` is
only accepted to loopback (a port-forward) unless
`CONCORD_ALLOW_INSECURE_TRANSPORT=1`.

## Tiebreaks

When two agents disagree, the finding waits for a human. A `triager` resolves
it with `POST /events/findings/{id}/approve/{agent}` or `/reject`, and exactly
one of any racing requests wins. Reviewers can also answer on GitHub: add
`issue_comment` to the webhook's events and comment

```text
/approve <agent> <finding-id>
/reject <finding-id> [reason]
```

as the first line. Concord checks through the GitHub API (`GITHUB_TOKEN`) that
the commenter has write access to the repository the finding belongs to, and
records them as `github:<login>`. Comments from anyone else, or with no token
set, are ignored and audited. Edited comments are never treated as commands.

## Credentials and roles

- `CONCORD_API_KEYS` accepts a JSON array of objects with `id`, `key`, and
  `role`. Generate a distinct key for each machine. The ID identifies the
  machine in the authenticated principal.
- `CONCORD_API_KEY` accepts the existing shared key as the `legacy` admin
  credential. Machine requests may use `X-API-Key` or `Authorization: Bearer`.
- `CONCORD_OIDC_ISSUER` and `CONCORD_OIDC_AUDIENCE` enable bearer access tokens
  from an HTTPS OIDC provider. Use the audience assigned to the Concord API.
  Configure the provider to issue signed JWT access tokens with an `at+jwt`
  or `application/at+jwt` header and a `role` string claim for Concord users.
  The token carries the issuer, audience, subject, client ID, issued time,
  expiry, and token ID. The dashboard accepts access tokens obtained from the
  provider and keeps the credential in the current page's memory.

The role order is `viewer`, `triager`, then `admin`. Each role inherits the
permissions below it. The read routes require at least `viewer`. The dashboard
page, health, and version remain public. Protected routes respond with
`401` for missing or invalid credentials and `403` for insufficient roles.
