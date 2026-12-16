Run against compiled binaries:

```sh
go build -o /tmp/guardfil ./cmd/guardfil
go build -o /tmp/guardfil-approve ./cmd/guardfil-approve
python3 -B devenv/headless-e2e/run.py /tmp/guardfil /tmp/guardfil-approve
```

This starts a real GuardFil process and a local fake app on dynamically selected
ports. It uses fresh owner-only configuration and synthetic credentials. It
checks UI-absent and UI-inactive startup, live allow/monitor/deny decisions,
owner-socket approval/denial/expiry, Python decorator side effects and result
filtering, content and injection rules, gateway TCP/Unix transport and credential
redaction, named sessions and revocation, policy/content file changes across
restart, logs, and the standalone approval CLI. It cleans up its processes and
temporary files. No provider API or real credential is used. CI runs this suite.

Website enforcement has real TLS upstream tests in
`internal/gateway/website_test.go`; native fetch projection, deny precedence and
URL ambiguity checks are in `internal/approval/website_rules_test.go`. The
scripted Codex and Claude runtime suites also run with the UI omitted.

For the shipped Python agent, run this additional test with Docker, the pinned
executor image, and FUSE 3 (`user_allow_other` enabled in `/etc/fuse.conf`)
available. Build the `guardfil-workspace` helper and point
`GUARDFIL_WORKSPACE_BIN` at it so local runs can inspect symlink aliases and
mount mediated views.

```sh
go build -o /tmp/guardfil-workspace ./cmd/guardfil-workspace
GUARDFIL_WORKSPACE_BIN=/tmp/guardfil-workspace python3 -B devenv/headless-e2e/python_runtime.py /tmp/guardfil
```

It invokes `guardfil-local.sh run-agent --runtime python` with a scripted
neutral model broker over a mediated FUSE workspace. The real networkless
executor runs an allowed note write and read, confirms a blocked write leaves
no file, checks raw workspace and shell boundaries, and verifies decisions and
session cleanup. It also checks overlapping-workspace local-only symlink
privacy across registered parent and narrower FUSE views. This test runs in the
CI executor job. The broker override serves only local scripted replies and
never reads provider credentials.
