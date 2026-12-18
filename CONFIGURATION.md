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

## `[linear_feedback]` (optional)

Omit this table to keep the `submit_feedback` MCP tool disabled. When present
with `enabled = true`, the broker exposes `submit_feedback`, advertises
feedback instructions during MCP initialization, and appends a short feedback
hint to broker tool errors. Every report is saved in the private SQLite
database and recorded in the audit log without storing the free-text message in
the audit JSONL file.

Omit all Linear routing fields (`api_key_file`, `team_id`, `api_url`,
`project_id`, `assignee_id`, `label_ids`, `state_id`) to store reports locally
in SQLite only. Setting any Linear routing field requires both `api_key_file`
and `team_id`. If Linear delivery fails, the report stays in SQLite with
`delivery_status = "failed"` and `submit_feedback` still returns a non-blocking
`local_fallback` confirmation.

| Field | Purpose |
| --- | --- |
| `enabled` | Enable the `submit_feedback` MCP tool. Default: `true` when `[linear_feedback]` is present. |
| `max_per_hour` | Maximum feedback reports per API key in a rolling 60-minute window, 1 to 1000. Default: `20`. |
| `api_key_file` | Absolute path to an owner-only (`0600`) file containing the Linear API key. Required when forwarding to Linear. |
| `team_id` | Linear team UUID that owns created issues. Required when forwarding to Linear. |
| `api_url` | Linear GraphQL endpoint. Use HTTPS or loopback HTTP. Default: `https://api.linear.app/graphql`. |
| `project_id` | Optional Linear project UUID for created issues. |
| `assignee_id` | Optional Linear user UUID assigned to each created issue. |
| `label_ids` | Optional list of Linear label UUIDs applied to each created issue. Default: `[]`. |
| `state_id` | Optional Linear workflow state UUID for created issues. |
