"""Local provisioning and single-process service entry point."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import uvicorn

from .broker import Broker
from .config import load_config
from .juju import JujuClient
from .server import create_app
from .store import Store


@contextmanager
def _service_lock(database: Path) -> Iterator[None]:
    path = database.with_suffix(".service.lock")
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    with os.fdopen(descriptor, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SystemExit("Stop the broker service before mutating leases from the CLI") from exc
        yield


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dwellir-juju-access-broker")
    parser.add_argument("--config", required=True, type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init-db")
    create = commands.add_parser("create-key")
    create.add_argument("--subject", required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--output", required=True, type=Path)
    revoke = commands.add_parser("revoke-key")
    revoke.add_argument("--key-id", required=True)
    keys = commands.add_parser("list-keys")
    keys.add_argument("--limit", type=int, default=100)
    commands.add_parser("reconcile-once")
    audit = commands.add_parser("audit")
    audit.add_argument("--last", type=int, default=20)
    audit.add_argument("--follow", action="store_true")
    linear_feedback = commands.add_parser("linear-feedback")
    linear_feedback.add_argument("--last", type=int, default=20)
    commands.add_parser("serve")
    return parser


def _show_audit(store: Store, last: int, follow: bool) -> None:
    if not 0 <= last <= 1000:
        raise SystemExit("--last must be between 0 and 1000")
    sequence = max(0, store.latest_audit_sequence() - last)
    try:
        while True:
            rows = store.audit_after(sequence)
            for row in rows:
                sequence = row["sequence"]
                row["timestamp"] = datetime.fromtimestamp(row.pop("at"), UTC).isoformat()
                print(json.dumps(row, sort_keys=True), flush=True)
            if rows:
                continue
            if not follow:
                return
            time.sleep(1)
    except KeyboardInterrupt:
        return


def _show_keys(store: Store, limit: int) -> None:
    keys = store.list_keys(limit)
    for key in keys:
        for field in ("created_at", "last_used_at", "revoked_at"):
            value = key[field]
            key[field] = None if value is None else datetime.fromtimestamp(value, UTC).isoformat()
    print(json.dumps(keys, indent=2))


def _show_feedback(store: Store, limit: int) -> None:
    entries = store.list_feedback(limit)
    for entry in entries:
        entry["created_at"] = datetime.fromtimestamp(entry["created_at"], UTC).isoformat()
    print(json.dumps(entries, indent=2))


def main() -> None:
    args = _parser().parse_args()
    config = load_config(args.config)
    store = Store(config.database, config.audit_log, audit_public_read=config.audit_public_read)
    store.initialize()
    if args.command == "serve":
        for model in config.missing_controller_denies:
            store.audit("policy_warning", detail={"protected_model_defaulted": model})
    if args.command == "init-db":
        print(f"Initialized private broker database: {config.database}")
    elif args.command == "audit":
        _show_audit(store, args.last, args.follow)
    elif args.command == "linear-feedback":
        try:
            _show_feedback(store, args.last)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
    elif args.command == "list-keys":
        try:
            _show_keys(store, args.limit)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
    elif args.command == "create-key":
        if args.subject not in config.subjects:
            raise SystemExit("Subject is not present in the policy")
        descriptor = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        key_id = None
        try:
            with os.fdopen(descriptor, "w") as output:
                key_id, token = store.create_key(args.subject, args.name)
                output.write(token + "\n")
        except BaseException as exc:
            args.output.unlink(missing_ok=True)
            if key_id is not None:
                store.revoke_key(key_id)
            if isinstance(exc, ValueError):
                raise SystemExit(str(exc)) from exc
            raise
        print(f"Created key {key_id} ({args.name}) for {args.subject} in {args.output}")
    elif args.command == "revoke-key":
        with _service_lock(config.database):
            store.revoke_key(args.key_id)
            broker = Broker(config, store, JujuClient(config))
            broker.reconcile()
            if broker.unhealthy_targets():
                raise SystemExit("Key revoked; some model grants still need reconciliation")
            print(f"Revoked key {args.key_id}")
    else:
        with _service_lock(config.database):
            broker = Broker(config, store, JujuClient(config))
            if args.command == "reconcile-once":
                store.prune_removed_subject_keys(set(config.subjects))
                broker.reconcile()
                if broker.unhealthy_targets():
                    raise SystemExit("Some grants need reconciliation; inspect the audit log")
                print("Reconciliation complete")
            else:
                app = create_app(config, store, broker)
                uvicorn.run(
                    app,
                    host=config.host,
                    port=config.port,
                    workers=1,
                    proxy_headers=False,
                    access_log=False,
                )


if __name__ == "__main__":
    main()
