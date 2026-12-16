# Go dashboard

The Go server embeds the dashboard in its binary. The dashboard reads findings,
incidents, audit entries, and agent status from the same origin.

Set `CONCORD_DATABASE_URL` and run `go run ./cmd/concord serve`, then open
`http://127.0.0.1:8080`. The server applies the Go schema migrations at startup.
The default listener uses loopback. Set `CONCORD_API_KEY` to authenticate with
the dashboard or to listen outside loopback.
