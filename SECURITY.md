# Security model

The broker holds a dedicated Juju controller `superuser` login in a private
`JUJU_DATA` directory. Only the broker service can read that directory.
The broker uses controller-level model inventory and recipient access queries.
For `juju users` to report exact model roles without contacting the model's cloud
API, the broker establishes `read` access for its own login on each inspected
model. That grant does not add authority to its existing controller superuser
role; it remains on inspected models and is never available to a requester
through policy. Juju permits the controller superuser to grant or revoke
recipient access even before this inspection grant exists. A controller
superuser is highly privileged;
the broker policy, isolated credentials and audit log restrict its use.
It accepts per-requester API keys, stored as hashes, over a loopback MCP
listener. A private HTTPS proxy may expose that listener to authorized clients.
Do not use a public endpoint.
Only the local administrative CLI can create, list, or revoke keys. Each new
key has a unique active name; listing returns its ID, subject, and UTC
creation, last successful authentication, and revocation times, without the
bearer value or hash. Stop the service before revoking a key to exclude
in-flight requests.
When a subject is removed and the service restarts, its keys are deleted from
SQLite before the new listener accepts requests. Lease and audit records stay
available; `key_removed` records the cleanup without retaining the key hash.
Reconciliation then withdraws existing model grants, subject to controller
availability.

Each key maps to one requester subject. Each request names one target Juju
user and one model. `allow_users` defaults to `["*"]`; `deny_users` overrides
it. The broker's own controller login, Juju `admin`, and `everyone@external`
are always denied, including qualified names for the first two. The Juju
adapter repeats this guard before any grant or revoke. A recipient must also
appear exactly in the enabled controller user roster with at least `login`
access; an unregistered or misspelled external name is refused. Policy also
limits controller, model name pattern, role,
lease duration, and optional indefinite access. Controller models, all
`admin/*` models, and configured blacklists are denied. The `admin` grant role
requires an explicit subject role; it allows the
recipient to manage model permissions as well as workloads. Exact model UUIDs
are recorded to prevent a model
name from silently changing identity. Existing grants outside broker ownership
and later out-of-band permission changes stop automated mutation.

Juju enforces the resulting model permissions. A caller's own action policy
and approval controls remain separate; broker `write` does not authorize any
particular Juju action. The service has no arbitrary
command tool. It invokes only controller user and model inventory queries, grant,
and revoke with argument vectors. It checks the model UUID before and after each
role query. A single worker and persistent state make
lease cleanup restartable.

The audit table is append-only to the application, not tamper-proof against
the host administrator. Forward it to independent storage for stronger audit.
The private JSONL logfile mirrors database audit events for local inspection;
the two writes are not atomic, so SQLite remains authoritative. The diagnostic
tool is read-only and scoped to controllers allowed by the caller's policy.
Expiry is best-effort while the controller or service is unavailable. Alert on
unhealthy reconciliation, and keep an emergency manual revoke path. Protect
the host and the charm's Juju model: an administrator of either can read the
controller credential. Restrict charm action access because its operator
actions share one broker key; correlate Juju action history with the broker
audit to identify the human invoker.

Juju 3.6 permissions: [users and access levels](https://canonical.com/juju/docs/juju-cli/3.6/reference/user/),
[grant](https://canonical.com/juju/docs/juju-cli/3.6/reference/juju-cli/list-of-juju-cli-commands/grant/),
[revoke](https://canonical.com/juju/docs/juju-cli/3.6/reference/juju-cli/list-of-juju-cli-commands/revoke/).
