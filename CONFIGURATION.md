# Broker configuration

The standalone broker reads TOML from `--config`. The Juju charm renders this
file from its own options, controller secrets, and a secret-free policy. See the
[charm configuration](https://github.com/dwellir-public/dwellir-juju-access-broker-operator#configuration)
when deploying with Juju.

## `[server]`

| Field | Purpose |
| --- | --- |
| `host` | Listener address. Only `127.0.0.1` is accepted. Default: `127.0.0.1`. |
| `port` | Listener TCP port, 1–65535. Default: `8765`. |
| `database` | Absolute path to the SQLite lease and audit database. Required. |
| `audit_log` | Absolute path to the JSONL audit log. Defaults to the database path with an `.audit.jsonl` suffix; must differ from `database`. |
| `audit_public_read` | Allow local observability collection to read the audit file. Default: `false`. |
| `juju_bin` | Absolute path to the Juju CLI. Default: `/usr/local/bin/juju`. |
| `resource_url` | MCP URL presented to clients. Use private HTTPS ending in `/mcp`, or loopback HTTP. Default: `http://127.0.0.1:<port>/mcp`. |
| `reconcile_seconds` | Seconds between lease cleanup sweeps, 5–3600. Default: `30`. |

## `[controllers.<alias>]`

Create one table per controller. The alias is the exact name used in requests
and subject policy.

| Field | Purpose |
| --- | --- |
| `juju_data` | Required absolute path to this controller's isolated Juju client directory. |
| `password_file` | Optional absolute path to the broker login password, used to renew its Juju session. |
| `login_user` | Broker's controller user. Default: `access-broker`. It needs controller `superuser` and is never an eligible lease recipient. |

## `[blacklist]`

These denials apply to **every** subject. `names` is a list of
`controller:owner/model` glob patterns; `uuids` is a list of exact model UUIDs.
Both default to empty lists. The broker always protects controller models and
`admin`-owned models, even when omitted. The charm also adds its hosting model
UUID.

## `[[subjects]]`

Each API key belongs to one named subject. A request must satisfy every
restriction below. Unknown fields are rejected when the broker loads the
configuration.

| Field | Purpose |
| --- | --- |
| `name` | Required unique policy identity used when issuing keys. |
| `allow_users` | Exact recipient Juju users, or `["*"]` for all registered users. Default: `["*"]`. |
| `deny_users` | Exact recipients excluded even if `allow_users` permits them. Default: `[]`. |
| `controllers` | Required list of controller aliases this subject can request. |
| `model_patterns` | Required list of allowed `controller:owner/model` globs. A model must match one. |
| `deny_model_patterns` | Optional `controller:owner/model` globs excluded from the allow patterns for this subject only. Default: `[]`. Denials win. |
| `roles` | Required allowed model roles: `read`, `write`, and/or `admin`. |
| `max_ttl_seconds` | Required upper bound for a finite lease, 1–86400 seconds. |
| `allow_forever` | Permit a lease without expiry through MCP. Default: `false`. |

For example, `model_patterns = ["tor:*"]` and
`deny_model_patterns = ["tor:*/observability-*"]` let new Tor models match
while excluding matching observability models. Glob patterns match model names,
not model type or charm metadata. Review new infrastructure naming patterns as
models are created. A policy change can withdraw an existing lease on the next
reconciliation sweep.
