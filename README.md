# Dwellir Juju Access Broker

This service issues expiring Juju model grants to registered controller users.
It runs with a dedicated controller `superuser` login and exposes policy-bound
MCP tools: `request_access`, `renew_access`, `release_access`, `my_leases`, and
`diagnostics`. The broker never gives callers its Juju credential.

## Access flow

1. A requester authenticates with its own API key. The key selects one policy
   subject with allowed recipients, controllers, models, roles, and durations.
2. The broker checks that the recipient exists and has controller login access.
   It resolves the exact model UUID and checks the deny list.
3. It records a lease, changes the model grant with Juju, and verifies the new
   role with `juju show-model`.
4. A single worker reconciles open leases every `reconcile_seconds` seconds
   and checks one idle target per sweep for out-of-band changes. It revokes
   access after the final lease expires or is released. An out-of-band grant
   change is treated as a conflict and is not overwritten.

Juju controller `superuser` is sufficient; the broker does not need its own
grant on target models. The controller model, the broker's own user, Juju
`admin`, and `everyone@external` are always protected. The broker cannot
create controller users or grant controller login. See [SECURITY.md](SECURITY.md).

Models owned by `admin` are also denied across every configured controller,
even when `*:admin/*` is absent from the policy blacklist.

## Configure

Copy [config.example.toml](config.example.toml) to a private `config.toml` and
replace `example-controller`, `example-user`, and `operator/example-model` with
your own values. Give the broker login controller `superuser` access. Keep one
private `JUJU_DATA` directory per controller, with a private password file for
session renewal. The sample policy allows only a five-minute `read` lease on
one model; expand it deliberately.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/dwellir-juju-access-broker --config config.toml init-db
.venv/bin/dwellir-juju-access-broker --config config.toml create-key \
  --subject example-operator --name operator-laptop \
  --output /private/path/operator.token
.venv/bin/dwellir-juju-access-broker --config config.toml serve
```

The key file is mode `0600`; distribute it through a secret manager. The HTTP
listener binds to loopback. For remote clients, use a private HTTPS proxy and
set `resource_url` to its `/mcp` URL. Do not expose the endpoint through a
public proxy. Each request uses `Authorization: Bearer <key>`.

## Issue and revoke MCP keys

An administrator adds a `[[subjects]]` policy entry for each permission set,
then creates a separate key for each operator or agent. A key selects its
subject's allowed recipients, controllers, models, roles, and lease duration;
it does not itself grant Juju access. Keep the output file private, deliver it
through a secret manager, and remove the provisioning copy after delivery.

```bash
BROKER=.venv/bin/dwellir-juju-access-broker
"$BROKER" --config config.toml create-key \
  --subject example-operator --name operator-laptop \
  --output /private/path/operator.token
"$BROKER" --config config.toml list-keys
```

`create-key` prints the key ID and output path, never the bearer value. Save
the key ID for revocation; `list-keys` shows names, IDs, subjects, creation,
last successful use, and revocation time in UTC, without tokens or hashes.
Older keys receive a `legacy-<key-id>` name during database migration. A
`null` last-used time means no successful authentication has been recorded.
The remote MCP client cannot create or revoke keys.
To revoke a key, stop the broker service, run the command below, then restart
the service. Revocation rejects the key immediately and the command attempts
to release its active leases before it returns. If the controller is offline,
lease cleanup remains pending and needs monitoring.

```bash
"$BROKER" --config config.toml revoke-key --key-id KEY_ID
```

## Use `jab` from the command line

The PyPI package installs `jab` and the existing
`dwellir-juju-access-broker-client`. Both call the broker's private MCP endpoint
over HTTPS. `jab` does not run Juju commands or read Juju client files.
Install Python 3.12 and the package:

```bash
uv tool install dwellir-juju-access-broker
```

For an existing installation, run `uv tool upgrade dwellir-juju-access-broker`.
Run `jab --version` to confirm which client is installed.

An administrator must first issue a broker key for your policy subject. Save it
in an owner-only file, then create `~/.config/jab/config.toml` from
[jab.config.example.toml](jab.config.example.toml):

```toml
[broker]
url = "https://broker.example.net/mcp"
token_file = "~/.config/jab/token"

[defaults]
ttl = "5m"
# controller = "frej"
recipient_user = "operator@external"
```

```bash
chmod 600 ~/.config/jab/config.toml ~/.config/jab/token
jab r 'frej:owner/model' 1h -r 'check something'
# Or use environment defaults:
JUJU_CONTROLLER=frej JUJU_MODEL=owner/model JAB_RECIPIENT_USER=operator@external \
  jab r --ttl 1h -r 'check something'
jab leases
jab leases --recent-closed 3
jab leases --utc
jab leases --raw
jab renew LEASE_ID 1h
jab release LEASE_ID
```

`r`, `w`, and `a` mean `read`, `write`, and `admin`; the full words also work.
For `owner/model` without a controller, set `controller` in the config or pass
`--controller`; `JUJU_CONTROLLER` also works. Omit the model argument when
`JUJU_MODEL` is set to an exact `owner/model` or `controller:owner/model`.
Set `recipient_user` in the config, `JAB_RECIPIENT_USER` in the environment,
or pass `--recipient-user`. `JAB_TTL` can override the config duration.
Command options take precedence over environment, then config. No client-side
Juju login is needed; the broker checks its policy and the recipient's
controller login.
Pass `--config PATH` before the command to
use another config file. A grant is usable only when `jab` reports `active`;
`requested` means the broker is still trying to verify it. Lease expiry is
checked on the broker's next reconciliation sweep.

`jab leases` displays `issued_at` and `expires_at` as local times with their
UTC offset and timezone name, for example `2026-12-11T01:34:57+01:00 (CET)`.
Use `--utc` for UTC times or `--raw` for the original MCP JSON with Unix epoch
seconds. Request, renew, and release also accept `--utc` for their expiry line.
The broker stores and returns epoch timestamps; `jab` converts them only for
display.
By default, lease listings contain only `requested`, `active`, and
`release_pending` leases. `--recent-closed N` adds up to ten recently closed
leases, ordered by verified closure time. Closed entries include `closed_at`.

See [RELEASING.md](RELEASING.md) for the tag-driven PyPI release process.

## Use the full client

Run the client from a host that can reach the private endpoint. It reads the
bearer key from an owner-only file, never a command argument:

```bash
CLIENT=dwellir-juju-access-broker-client
BROKER_URL=https://broker.example.net/mcp
"$CLIENT" --url "$BROKER_URL" \
  --token-file /private/path/operator.token diagnose
"$CLIENT" --url "$BROKER_URL" --token-file /private/path/operator.token request \
  --controller example-controller --recipient-user example-user \
  --model operator/example-model --role read --ttl 3m \
  --reason 'Investigate service issue'
"$CLIENT" --url "$BROKER_URL" --token-file /private/path/operator.token leases
"$CLIENT" --url "$BROKER_URL" --token-file /private/path/operator.token leases \
  --recent-closed 3
"$CLIENT" --url "$BROKER_URL" --token-file /private/path/operator.token diagnose \
  --controller example-controller --model operator/example-model
"$CLIENT" --url "$BROKER_URL" --token-file /private/path/operator.token release \
  --lease-id LEASE_ID
```

Use the returned lease ID to renew or release access. A lease is closed only
after Juju revocation is verified. For timed leases, expiry is checked on the
next reconciliation sweep; it is not an exact deadline. If the broker or
controller is unavailable, the grant remains until reconciliation succeeds or
an operator revokes it manually.

## Operate

The broker stores keys, leases, target state, and an append-only audit table in
SQLite. It mirrors audit events to a private JSONL logfile. Back up the
database, forward audit events to independent storage, and monitor `/healthz`.

`GET /metrics` on the loopback listener exposes durable lease, target, and audit
event counts plus the latest audit timestamp in Prometheus format. It has no
subjects, model names, reasons, keys, or lease IDs as labels. The audit JSONL
contains the full event record, including operator reasons and errors. The
`server.audit_public_read` option defaults to `false`; the charm sets it only
while a related local Alloy collector is running. When enabled, only the audit
directory and JSONL file become locally readable (0755/0644). The SQLite
database, keys, controller passwords, and Juju clients remain private.
`grant_verified` records the controller, model, recipient, effective and
requested roles, reason, and expiry for new grants. `lease_denied` records both
the denial cause and the requester's original reason. Older audit entries keep
their original fields; no history is rewritten.
The MCP `my_leases` tool defaults to open leases and permits at most ten recent
closures; the full lease history stays in the private SQLite database for
server administrators.
The endpoint returns 503 when grants need reconciliation or the sweep fails.
Run only one service process per database and Juju client directory.
If Juju times out during a grant or release, the lease remains `requested` or
`release_pending`; do not treat it as verified. The worker retries while the
controller is unavailable. Use `my_leases`, `diagnostics`, and the audit log
to confirm `grant_verified` or `release_verified`. A timeout audit now names
the Juju command that stalled.

```bash
.venv/bin/dwellir-juju-access-broker --config config.toml audit --last 20 --follow
```

Stop the service before using `reconcile-once`; the CLI uses the same process
lock. Keep a manual `juju revoke` procedure for outages.
The [charm repository](https://github.com/dwellir-public/dwellir-juju-access-broker-operator)
documents Juju deployment and operator actions.

Licensed under [Apache-2.0](LICENSE).
