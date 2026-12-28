# JAB — Juju Access Broker

`jab` connects to the Juju Access Broker’s MCP endpoint to request time-limited access to Juju models. Your broker token authenticates you. The policy attached to the token determines which Juju users, controllers, models, roles, and lease durations you can request.

## Get an access token

Ask a broker administrator for a token under the appropriate access subject. Include your Juju username, such as `operator@external`, the models you need, and the role and duration you expect to request. The administrator will share the token privately and provide the broker’s `/mcp` URL.

## Install or upgrade the client

The `dwellir-juju-access-broker` Python package requires Python 3.12 or later and provides both `jab` and `dwellir-juju-access-broker-client`. With `uv` installed, run the following commands.

```bash
uv tool install dwellir-juju-access-broker
jab --version
```

To upgrade an existing installation, run:

```bash
uv tool upgrade dwellir-juju-access-broker
jab --version
```

If the installation is pinned to an exact release such as `==0.1.12`, reinstall without the pin to move to the latest compatible release and enable future upgrades.

```bash
uv tool install --force dwellir-juju-access-broker
jab --version
```

## Configure the client

Save the token as `~/.config/jab/token` and create `~/.config/jab/config.toml`. Use the URL and Juju username your administrator provided.

```toml
[broker]
url = "https://broker.example.net/mcp"
token_file = "~/.config/jab/token"

[defaults]
recipient_user = "operator@external"
ttl = "5m"
# controller = "example-controller"
```

Restrict both files to your user and check the connection.

```bash
chmod 600 ~/.config/jab/config.toml ~/.config/jab/token
jab diagnose
```

If `XDG_CONFIG_HOME` is set to an absolute path, JAB looks for `jab/config.toml` under that directory. To select a different configuration file explicitly, pass `--config PATH` before the command. The token path must be absolute or start with `~`.

## Request access and check status

Use the full model name and include a reason for the request.

```bash
jab read 'controller:owner/model' 2m --reason 'Check model status'
```

When `jab` reports an `active` lease, use the matching Juju account to check the model.

```bash
juju status -m 'controller:owner/model'
```

Use `read`, `write`, or `admin` to select the model role. The aliases are `r`, `w`, and `a`. The recipient needs an existing Juju account with login access to the controller. `jab` uses the broker token for its own connection.

Juju enforces what each model role permits:

| Role | Typical Juju commands |
| --- | --- |
| `read` | Inspect model state (`juju status`, `juju models`, `juju show-unit`, `juju debug-log`). |
| `write` | Deploy and configure applications, and run charm actions (`juju run`). Does not permit `juju exec` or `juju ssh`. |
| `admin` | Full model administration, including arbitrary shell execution on units or machines (`juju exec`, `juju ssh`) and managing model permissions. |

Run `jab diagnose` (or call the `diagnostics` MCP tool) to check your allowed controllers, roles, maximum lease duration (`max_ttl`), and whether indefinite leases (`allow_forever`) are permitted.

- For an `owner/model` argument, set the controller with `--controller`, `JUJU_CONTROLLER`, or `defaults.controller`.
- To omit the model argument, set `JUJU_MODEL` to an exact `owner/model` or `controller:owner/model`.
- Set the recipient with `--recipient-user`, `JAB_RECIPIENT_USER`, or `defaults.recipient_user`.
- Supply the duration as a positional argument, use `--ttl` when taking the model from `JUJU_MODEL`, or set `JAB_TTL` or `defaults.ttl`. The default duration is five minutes.

Explicit command-line values take precedence over environment variables, which take precedence over configuration defaults.

```bash
JUJU_CONTROLLER=example-controller JUJU_MODEL=owner/model \
  JAB_RECIPIENT_USER=operator@external \
  jab read --ttl 5m --reason 'Check model status'
```

## View, renew, or release leases

```bash
jab leases
jab leases --recent-closed 3
jab leases --utc
jab leases --raw
jab renew LEASE_ID 1h
jab release LEASE_ID
```

`jab leases` lists open leases in `requested`, `active`, or `release_pending` state. Use `--recent-closed N` to add up to ten closed leases in order of verified closure time. Closed records include `closed_at`. The CLI displays local timestamps by default, `--utc` displays UTC, and `--raw` returns the broker JSON with timestamps in Unix epoch seconds. Request, renew, and release also accept `--utc` for the displayed expiry.

`max_ttl_seconds` limits the duration requested at creation or renewal. A renewal can extend a lease beyond its original expiry; reconciliation checks the time remaining against the current policy.

| State | Meaning |
| --- | --- |
| `requested` | The broker is still verifying the grant. |
| `active` | The broker verified the grant in Juju. |
| `release_pending` | The broker is still verifying cleanup. |
| `closed` | The broker verified cleanup in Juju. |

The worker checks expiry on its next reconciliation sweep. If the broker or controller is unavailable, the grant can remain in Juju until reconciliation succeeds or an operator handles revocation manually.

## Connect your AI client

Ask your broker administrator for the private `/mcp` URL and a separate token for the AI client. Save the token in an owner-only file or your client’s secret store. Keep the token out of prompts and chat messages. The AI client needs network access to the private endpoint.

For Codex CLI, register the endpoint as a Streamable HTTP MCP server. Replace the URL with the one your administrator provided. If you saved the AI token as `~/.config/jab/ai-token`, launch Codex with the token available for that session.

```bash
codex mcp add juju-access-broker \
  --url 'https://broker.example.net/mcp' \
  --bearer-token-env-var JAB_MCP_TOKEN

JAB_MCP_TOKEN="$(cat "$HOME/.config/jab/ai-token")" codex
```

Use `/mcp` inside Codex to check the connection. In another MCP client, configure Streamable HTTP and supply the token through its bearer authentication settings. [Codex MCP setup](https://developers.openai.com/codex/mcp)

Give the assistant the full model name, your Juju username, the role, the duration, and why you need access.

> Give `operator@external` read access to `controller:owner/model` for two minutes so I can check its status.

After the broker confirms an active lease, run `juju status -m 'controller:owner/model'`. You can also ask to show your leases, renew a lease by ID, or release it early. Ask for the broker’s stated reason if it denies the request.

## Use the full CLI client

The package also ships `dwellir-juju-access-broker-client`. It takes the endpoint and private token file as explicit arguments.

```bash
CLIENT=dwellir-juju-access-broker-client
BROKER_URL='https://broker.example.net/mcp'
TOKEN_FILE="$HOME/.config/jab/token"

"$CLIENT" --url "$BROKER_URL" --token-file "$TOKEN_FILE" diagnose \
  --controller example-controller --model owner/model

"$CLIENT" --url "$BROKER_URL" --token-file "$TOKEN_FILE" request \
  --controller example-controller --recipient-user operator@external \
  --model owner/model --role read --ttl 3m \
  --reason 'Investigate service issue'

"$CLIENT" --url "$BROKER_URL" --token-file "$TOKEN_FILE" leases --recent-closed 3

"$CLIENT" --url "$BROKER_URL" --token-file "$TOKEN_FILE" renew \
  --lease-id LEASE_ID --ttl 1h

"$CLIENT" --url "$BROKER_URL" --token-file "$TOKEN_FILE" release \
  --lease-id LEASE_ID

"$CLIENT" --url "$BROKER_URL" --token-file "$TOKEN_FILE" linear-feedback \
  --message 'Explain missing controller alias' --category confusing_output \
  --tool request_access --severity medium
```

## How the broker grants access

1. The caller authenticates with a key tied to one policy subject. The policy specifies allowed recipients, controllers, models, roles, and durations.
2. The broker checks the recipient’s controller login access, resolves the exact model UUID, and applies its protected-target rules and configured blacklist.
3. The broker records the lease, applies the grant in Juju, and checks the effective role with `juju show-model`.
4. A single worker reconciles open leases every `reconcile_seconds` seconds and checks one idle target per sweep for external changes. It cleans up the broker-managed grant after the last lease expires or is released. External grant changes are recorded as conflicts and preserved.

On Juju 3.6, `show-model` may contact the model's cloud API. If that API is unreachable, the broker refuses the request rather than granting itself model access or skipping exact-role verification.

The broker uses a dedicated controller `superuser` account and keeps its Juju credentials private. Controller models, models owned by `admin`, the broker’s own Juju account, Juju `admin`, and `everyone@external` are always protected. Administrators manage controller users and controller login access separately. [Broker security documentation](https://github.com/dwellir-public/dwellir-juju-access-broker/blob/HEAD/SECURITY.md)

Each `[[subjects]]` entry can set `deny_model_patterns` to exclude
`controller:owner/model` globs from its `model_patterns` allowlist. Denials win
over allowances and affect only that subject. For example,
`model_patterns = ["tor:*"]` with
`deny_model_patterns = ["tor:*/observability-*"]` permits new Tor models but
excludes matching observability models. The global `[blacklist]` still applies
to every subject. Changing a subject's denials withdraws its existing leases
on the next reconciliation sweep.

The MCP tools are `request_access`, `renew_access`, `release_access`, `my_leases`, `diagnostics`, and (when `[linear_feedback]` is configured) `submit_feedback`. Operators can send feedback with `jab linear-feedback "message" [--category CATEGORY] [--tool TOOL] [--severity SEVERITY]`, where categories are `tool_error`, `missing_capability`, `confusing_output`, `documentation`, or `other` and severities are `high`, `medium`, or `low`.

## Deploy and configure the broker

All standalone TOML fields, defaults, and policy precedence are listed in the
[configuration reference](https://github.com/dwellir-public/dwellir-juju-access-broker/blob/HEAD/CONFIGURATION.md).

For a source deployment, start in the broker repository. Copy `config.example.toml` to a private `config.toml` and replace the example controller, user, and model values. The example policy allows a five-minute `read` lease on one model. Give the dedicated broker login controller `superuser` access and keep a private `JUJU_DATA` directory and password file per controller for session renewal. [Example server configuration](https://github.com/dwellir-public/dwellir-juju-access-broker/blob/HEAD/config.example.toml)

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/dwellir-juju-access-broker --config config.toml init-db
```

If you are provisioning an initial operator, issue the token before starting the service. Start the standalone service with the following command.

```bash
.venv/bin/dwellir-juju-access-broker --config config.toml serve
```

The HTTP listener binds to loopback. For remote clients, put it behind a private HTTPS proxy, set `resource_url` to the proxy’s `/mcp` URL, and keep the endpoint restricted to the private network. Clients send `Authorization: Bearer <token>`. For a Juju-managed deployment, use the charm’s deployment and operator instructions. [Broker charm repository](https://github.com/dwellir-public/dwellir-juju-access-broker-operator)

## Issue, list, and revoke tokens — administrator

On the broker host, use the configuration and database used by the service. Choose an existing `[[subjects]]` policy entry, or configure the appropriate subject before issuing a key. Give each operator or agent a separate key and a name that identifies the user or device. Replace the example paths and names with values for your deployment.

```bash
BROKER=.venv/bin/dwellir-juju-access-broker
CONFIG=/path/to/broker/config.toml

"$BROKER" --config "$CONFIG" create-key \
  --subject example-operator \
  --name operator-laptop \
  --output /private/path/operator.token

"$BROKER" --config "$CONFIG" list-keys
```

`create-key` writes the bearer token to a `0600` file and prints the key ID and output path. Record the ID, deliver the token through your secret manager, and remove the provisioning copy after delivery. `list-keys` reports names, IDs, subjects, creation, last successful use, and revocation timestamps in UTC. A `null` last-used value indicates no recorded successful authentication. Older keys gain `legacy-<key-id>` names during migration. Key administration is handled on the broker host.

To revoke a key in a standalone deployment, stop the broker service, run the command below, then restart the service. Revocation invalidates the key and attempts to release its active leases before the command returns. An unavailable controller can leave leases pending cleanup.

```bash
"$BROKER" --config "$CONFIG" revoke-key --key-id KEY_ID
```

Removing a `[[subjects]]` entry and restarting the broker deletes every key
for that subject from the key table, including previously revoked keys. The
`key_removed` audit event retains the key ID, name, and reason, but no bearer
secret or hash. The append-only audit and lease records remain for review.
Existing model grants are withdrawn by reconciliation; an unavailable
controller can delay Juju revocation. Merely editing the file does not change
the running process until its configuration is applied.

## Monitor, audit, and recover

- Run one broker process per database and Juju client directory. The private SQLite database stores key records, leases, target state, and an append-only audit table. Back up the database and forward the mirrored JSONL audit log to independent storage.
- Monitor `/healthz`. The health endpoint can return HTTP 503 when grants need reconciliation or a sweep fails. The loopback `GET /metrics` endpoint exposes Prometheus counts for leases, targets, and audit events, plus the latest audit timestamp. The metrics omit subject, model, reason, key, and lease ID labels.
- Use the audit JSONL for request details. `grant_verified` records the controller, model, recipient, requested and effective roles, reason, and expiry. `lease_denied` records policy and access conflicts. If the broker cannot check a model role, `access_verification_unavailable` records the request ID and Juju error; no lease or grant is issued. An operator with existing model access can use Juju directly. Otherwise, a model administrator or controller superuser must grant access manually. Older audit entries retain their original fields.
- When a recipient already has access outside broker ownership, the request reports that recipient and role. Check `defaults.recipient_user`, `JAB_RECIPIENT_USER`, or `--recipient-user` if it is not the intended account. The broker does not replace, modify, or elevate existing unmanaged grants; an administrator must handle a temporary grant directly or remove the unmanaged grant before the broker can manage a lease. When both a standing baseline grant and temporary elevation are managed as overlapping broker leases, releasing the higher lease automatically downgrades access back to the remaining active lease.
- `server.audit_public_read` defaults to `false`. The charm enables it while a related local Alloy collector is running. It makes the audit directory and JSONL file locally readable with modes `0755` and `0644`. SQLite, keys, controller passwords, and Juju client data stay private.
- If a grant or release times out, check `my_leases`, `diagnostics`, and the audit log for `grant_verified` or `release_verified`. The reconciliation worker retries pending operations. MCP lease history is limited to open leases and up to ten recent closures. The complete history is available in the private SQLite database.
- If a model is removed while it has a lease, reconciliation checks its saved UUID against the controller's full model inventory. When the UUID is gone, the broker closes its leases and retires the target without issuing a Juju revoke. `lease_closed_model_removed` and `target_model_removed` identify this outcome in the audit log; `release_verified` is reserved for a verified role change. A controller outage or model rename keeps the target open for review.

```bash
"$BROKER" --config "$CONFIG" audit --last 20 --follow
"$BROKER" --config "$CONFIG" linear-feedback --last 20
```

`linear-feedback --last N` is a local host-administrator command that reads stored feedback reports across all subjects from the private SQLite database (1 to 500 records). It is not exposed over MCP or to `jab` callers.

Stop the service before running `reconcile-once`, which takes the same process lock. Maintain a manual `juju revoke` procedure for outages.

```bash
"$BROKER" --config "$CONFIG" reconcile-once
```

## Python package and releases

The project uses a tag-driven process for PyPI releases and is licensed under Apache-2.0. [Release instructions](https://github.com/dwellir-public/dwellir-juju-access-broker/blob/HEAD/RELEASING.md) · [License](https://github.com/dwellir-public/dwellir-juju-access-broker/blob/HEAD/LICENSE)
