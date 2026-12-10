"""Key administration never discloses bearer material through listings."""

import sqlite3
from pathlib import Path

import pytest

from dwellir_juju_access_broker.cli import _show_keys
from dwellir_juju_access_broker.store import Store


def test_list_keys_shows_only_metadata(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    key_id, token = store.create_key("operator-a", "alice-laptop")

    keys = store.list_keys()
    assert len(keys) == 1
    assert keys[0]["key_id"] == key_id
    assert keys[0]["subject"] == "operator-a"
    assert keys[0]["name"] == "alice-laptop"
    assert keys[0]["revoked_at"] is None
    assert keys[0]["last_used_at"] is None
    assert "secret_hash" not in keys[0]
    assert token not in str(keys)

    assert store.authenticate(token) == ("operator-a", key_id)
    assert store.list_keys()[0]["last_used_at"] is not None

    store.revoke_key(key_id)
    assert store.list_keys()[0]["revoked_at"] is not None
    assert store.authenticate(token) is None


def test_list_keys_bounds_result_size(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    with pytest.raises(ValueError, match="limit"):
        store.list_keys(0)


def test_active_key_names_are_unique_and_reusable_after_revocation(tmp_path: Path) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    key_id, _ = store.create_key("operator-a", "alice-laptop")
    with pytest.raises(ValueError, match="already uses"):
        store.create_key("operator-a", "alice-laptop")
    store.revoke_key(key_id)
    store.create_key("operator-a", "alice-laptop")


def test_existing_keys_get_legacy_names_on_upgrade(tmp_path: Path) -> None:
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    database = private / "broker.sqlite3"
    with sqlite3.connect(database) as db:
        db.execute(
            "CREATE TABLE api_keys (key_id TEXT PRIMARY KEY, subject TEXT NOT NULL, "
            "secret_hash BLOB NOT NULL, created_at REAL NOT NULL, revoked_at REAL)"
        )
        db.execute(
            "INSERT INTO api_keys VALUES (?,?,?,?,NULL)",
            ("old-key", "operator-a", b"x", 1.0),
        )
    database.chmod(0o600)

    store = Store(database)
    store.initialize()
    assert store.list_keys()[0]["name"] == "legacy-old-key"
    assert store.list_keys()[0]["last_used_at"] is None


def test_key_listing_formats_dates(tmp_path: Path, capsys) -> None:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    store.create_key("operator-a", "alice-laptop")
    _show_keys(store, 10)
    assert "+00:00" in capsys.readouterr().out
