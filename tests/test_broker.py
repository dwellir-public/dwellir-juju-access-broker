from __future__ import annotations

import time
from dataclasses import replace
from pathlib import Path

import pytest

from dwellir_juju_access_broker.broker import Broker, ConflictError
from dwellir_juju_access_broker.config import Config, ControllerConfig, SubjectPolicy
from dwellir_juju_access_broker.juju import JujuError, ModelRef
from dwellir_juju_access_broker.store import Store


class FakeJuju:
    def __init__(self) -> None:
        self.model = ModelRef("example-controller", "operator/example-model", "model-123", False)
        self.roles: dict[str, str] = {}
        self.registered_users = {"example-reader", "second-user"}
        self.fail_change = False
        self.offline = False
        self.removed = False

    def resolve_model(self, controller: str, model_name: str) -> ModelRef:
        if self.offline:
            raise JujuError("controller unavailable")
        if self.removed or model_name != self.model.name:
            raise ValueError("Model was not found uniquely on this controller")
        assert controller == self.model.controller
        return self.model

    def model_by_uuid(self, controller: str, model_uuid: str) -> ModelRef | None:
        if self.offline:
            raise JujuError("controller unavailable")
        assert controller == self.model.controller
        return self.model if not self.removed and model_uuid == self.model.uuid else None

    def current_access(self, model: ModelRef, user: str) -> str:
        assert model == self.model
        return self.roles.get(user, "none")

    def require_registered_user(self, controller: str, user: str) -> None:
        assert controller == self.model.controller
        if user not in self.registered_users:
            raise PermissionError("Juju user is not registered with controller login access")

    def controller_access(self, controller: str, user: str) -> str:
        assert controller == self.model.controller
        return "superuser" if user == "access-broker" else "none"

    def change_access(self, model: ModelRef, user: str, before: str, desired: str) -> None:
        if self.fail_change:
            raise JujuError("temporary controller failure")
        assert self.current_access(model, user) == before
        self.roles[user] = desired


@pytest.fixture
def setup(tmp_path: Path) -> tuple[Broker, FakeJuju, Store]:
    store = Store(tmp_path / "private" / "broker.sqlite3")
    store.initialize()
    policy = SubjectPolicy(
        name="example-reader",
        allow_users=frozenset({"example-reader", "second-user"}),
        deny_users=frozenset(),
        controllers=frozenset({"example-controller"}),
        model_patterns=("example-controller:operator/*",),
        roles=frozenset({"read", "write"}),
        max_ttl_seconds=3600,
    )
    config = Config(
        database=store.path,
        juju_bin=Path("/snap/bin/juju"),
        host="127.0.0.1",
        port=8765,
        resource_url="http://127.0.0.1:8765/mcp",
        reconcile_seconds=30,
        controllers={"example-controller": ControllerConfig("example-controller", tmp_path)},
        subjects={policy.name: policy},
        blacklist_names=(),
        blacklist_uuids=frozenset(),
    )
    juju = FakeJuju()
    return Broker(config, store, juju), juju, store


def request(
    broker: Broker,
    request_id: str,
    role: str = "read",
    ttl: int | None = 300,
    juju_user: str = "example-reader",
) -> dict:
    return broker.request(
        subject="example-reader",
        key_id="key-1",
        request_id=request_id,
        controller="example-controller",
        juju_user=juju_user,
        model_name="operator/example-model",
        role=role,
        ttl_seconds=ttl,
        reason="isolated test",
    )


def test_read_write_overlap_downgrades_on_release(setup) -> None:
    broker, juju, store = setup
    read = request(broker, "read-0001")
    assert read["state"] == "active"
    assert juju.roles["example-reader"] == "read"
    verified = next(event for event in store.audit_after(0) if event["event"] == "grant_verified")
    assert verified["detail"] == {
        "controller": "example-controller",
        "model_uuid": "model-123",
        "model_name": "operator/example-model",
        "juju_user": "example-reader",
        "requested_role": "read",
        "role": "read",
        "reason": "isolated test",
        "expires_at": read["expires_at"],
    }
    write = request(broker, "write-001", "write")
    assert juju.roles["example-reader"] == "write"
    assert (
        broker.release(subject="example-reader", key_id="key-1", lease_id=write["lease_id"])[
            "state"
        ]
        == "closed"
    )
    assert juju.roles["example-reader"] == "read"
    broker.release(subject="example-reader", key_id="key-1", lease_id=read["lease_id"])
    assert juju.roles["example-reader"] == "none"
    assert broker.unhealthy_targets() == 0
    assert (
        store.get_target("example-controller", "model-123", "example-reader")["expected_role"]
        == "none"
    )


def test_two_recipients_have_independent_leases(setup) -> None:
    broker, juju, _ = setup
    first = request(broker, "user-one-001")
    second = request(broker, "user-two-001", juju_user="second-user")
    assert first["juju_user"] == "example-reader"
    assert second["juju_user"] == "second-user"
    assert juju.roles == {"example-reader": "read", "second-user": "read"}
    broker.release(subject="example-reader", key_id="key-1", lease_id=first["lease_id"])
    assert juju.roles["example-reader"] == "none"
    assert juju.roles["second-user"] == "read"


def test_lease_list_defaults_to_open_with_optional_recent_closures(setup) -> None:
    broker, _, store = setup
    first = request(broker, "first-closed")
    second = request(broker, "second-closed")
    broker.release(subject="example-reader", key_id="key-1", lease_id=second["lease_id"])
    broker.release(subject="example-reader", key_id="key-1", lease_id=first["lease_id"])
    active = request(broker, "still-active")

    open_leases = broker.list_leases("example-reader")
    assert [item["lease_id"] for item in open_leases] == [active["lease_id"]]
    recent = broker.list_leases("example-reader", recent_closed=1)
    assert [item["lease_id"] for item in recent] == [active["lease_id"], first["lease_id"]]
    assert recent[1]["closed_at"] >= recent[1]["issued_at"]
    assert store.get_lease(second["lease_id"])["state"] == "closed"
    with pytest.raises(ValueError, match="recent_closed"):
        broker.list_leases("example-reader", recent_closed=11)


def test_request_id_cannot_be_reused_for_another_recipient(setup) -> None:
    broker, _, _ = setup
    request(broker, "same-id-001")
    with pytest.raises(ValueError, match="different access"):
        request(broker, "same-id-001", juju_user="second-user")


def test_recipient_outside_explicit_allow_list_is_denied(setup) -> None:
    broker, juju, store = setup
    with pytest.raises(PermissionError, match="outside requester policy"):
        request(broker, "other-user-001", juju_user="third-user")
    assert juju.roles == {}
    denied = next(event for event in store.audit_after(0) if event["event"] == "lease_denied")
    assert denied["detail"]["request_reason"] == "isolated test"
    assert "outside requester policy" in denied["detail"]["reason"]


@pytest.mark.parametrize(
    "juju_user",
    ["admin", "admin@local", "access-broker", "access-broker@local", "everyone@external"],
)
def test_protected_users_are_never_granted(setup, juju_user: str) -> None:
    broker, juju, store = setup
    policy = broker.config.subjects["example-reader"]
    broker.config = replace(
        broker.config,
        subjects={"example-reader": replace(policy, allow_users=frozenset({"*"}))},
    )
    with pytest.raises(PermissionError, match="protected"):
        request(broker, "protected-001", juju_user=juju_user)
    assert juju.roles == {}
    assert store.all_targets() == []


def test_reconcile_never_changes_a_protected_legacy_target(setup) -> None:
    broker, juju, store = setup
    store.put_target(
        "example-controller", "model-123", "operator/example-model", "access-broker", "none"
    )
    broker.reconcile()
    assert juju.roles == {}
    assert (
        store.get_target("example-controller", "model-123", "access-broker")["expected_role"]
        == "none"
    )
    assert any(event["event"] == "reconcile_failed" for event in store.audit_after(0))


def test_unregistered_recipient_is_denied_before_a_grant(setup) -> None:
    broker, juju, store = setup
    policy = broker.config.subjects["example-reader"]
    broker.config = replace(
        broker.config,
        subjects={"example-reader": replace(policy, allow_users=frozenset({"*"}))},
    )
    with pytest.raises(PermissionError, match="not registered"):
        request(broker, "typo-user-001", juju_user="typo@external")
    assert juju.roles == {}
    assert store.all_targets() == []


def test_removed_controller_user_lease_is_revoked_on_reconcile(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "removed-user-001", juju_user="second-user")
    juju.registered_users.remove("second-user")
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert juju.roles["second-user"] == "none"


def test_deny_users_overrides_wildcard_and_policy_withdrawal(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "deny-lease-001", juju_user="second-user")
    policy = broker.config.subjects["example-reader"]
    broker.config = replace(
        broker.config,
        subjects={
            "example-reader": replace(
                policy, allow_users=frozenset({"*"}), deny_users=frozenset({"second-user"})
            )
        },
    )
    with pytest.raises(PermissionError, match="outside requester policy"):
        request(broker, "deny-new-001", juju_user="second-user")
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert juju.roles["second-user"] == "none"


def test_subject_model_deny_blocks_diagnostics_and_withdraws_lease(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "deny-model-lease")
    policy = broker.config.subjects["example-reader"]
    broker.config = replace(
        broker.config,
        subjects={
            "example-reader": replace(
                policy, deny_model_patterns=("example-controller:operator/example-*",)
            )
        },
    )
    with pytest.raises(PermissionError, match="Model is outside requester policy"):
        request(broker, "deny-model-new")
    with pytest.raises(PermissionError, match="Model is outside requester policy"):
        broker.diagnostics("example-reader", "example-controller", "operator/example-model")
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert juju.roles["example-reader"] == "none"
    assert any(event["event"] == "lease_policy_withdrawn" for event in store.audit_after(0))


def test_admin_is_policy_bound_and_overlaps_lower_roles(setup) -> None:
    broker, juju, _ = setup
    with pytest.raises(PermissionError, match="outside requester policy"):
        request(broker, "admin-denied", "admin")
    policy = broker.config.subjects["example-reader"]
    broker.config = replace(
        broker.config,
        subjects={"example-reader": replace(policy, roles=policy.roles | {"admin"})},
    )
    read = request(broker, "admin-read")
    write = request(broker, "admin-write", "write")
    admin = request(broker, "admin-grant", "admin")
    assert admin["state"] == "active"
    assert juju.roles["example-reader"] == "admin"
    broker.release(subject="example-reader", key_id="key-1", lease_id=admin["lease_id"])
    assert juju.roles["example-reader"] == "write"
    broker.release(subject="example-reader", key_id="key-1", lease_id=write["lease_id"])
    assert juju.roles["example-reader"] == "read"
    broker.release(subject="example-reader", key_id="key-1", lease_id=read["lease_id"])
    assert juju.roles["example-reader"] == "none"


def test_reconcile_expired_lease(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "expired-001")
    store.update_expiry(lease["lease_id"], time.time() - 1)
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert juju.roles["example-reader"] == "none"


def test_restart_retries_pending_grant_and_release(setup) -> None:
    broker, juju, store = setup
    juju.fail_change = True
    lease = request(broker, "pending-001")
    assert lease["state"] == "requested"
    juju.fail_change = False
    Broker(broker.config, store, juju).reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "active"
    juju.fail_change = True
    released = broker.release(subject="example-reader", key_id="key-1", lease_id=lease["lease_id"])
    assert released["state"] == "release_pending"
    juju.fail_change = False
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "closed"


def test_unmanaged_access_and_drift_are_never_overwritten(setup) -> None:
    broker, juju, store = setup
    juju.roles["example-reader"] = "read"
    with pytest.raises(ConflictError, match="will not elevate or modify unmanaged grants to write"):
        request(broker, "elevate-unmanaged-001", role="write")
    assert juju.roles["example-reader"] == "read"
    assert store.all_targets() == []
    juju.roles["example-reader"] = "admin"
    with pytest.raises(ConflictError, match="outside broker ownership"):
        request(broker, "denied-001")
    juju.roles["example-reader"] = "none"
    lease = request(broker, "granted-001")
    juju.roles["example-reader"] = "write"
    with pytest.raises(ConflictError, match="last verified"):
        request(broker, "conflict-001")
    assert store.get_lease(lease["lease_id"])["state"] == "active"
    broker.reconcile()
    assert juju.roles["example-reader"] == "write"
    assert (
        store.get_target("example-controller", "model-123", "example-reader")["state"] == "conflict"
    )


def test_controller_outage_does_not_clear_a_conflict(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "outage-001")
    juju.roles["example-reader"] = "write"
    broker.reconcile()
    assert store.get_target("example-controller", "model-123", "example-reader")["state"] == (
        "conflict"
    )
    juju.offline = True
    broker.reconcile()
    assert store.get_target("example-controller", "model-123", "example-reader")["state"] == (
        "conflict"
    )
    # Juju now matches what the leases want, but the out-of-band change still needs review.
    juju.offline = False
    juju.roles["example-reader"] = "none"
    broker.release(subject="example-reader", key_id="key-1", lease_id=lease["lease_id"])
    broker.reconcile()
    assert store.get_target("example-controller", "model-123", "example-reader")["state"] == (
        "conflict"
    )


def test_policy_denies_blacklist_controller_model_and_forever(setup) -> None:
    broker, juju, _ = setup
    with pytest.raises(PermissionError, match=r"Indefinite.*1h \(3600s\)"):
        request(broker, "forever-001", ttl=None)
    with pytest.raises(PermissionError, match=r"outside requester policy.*1s to 1h, max 3600s"):
        request(broker, "too-long-001", ttl=7200)
    broker.config = replace(
        broker.config, blacklist_names=("example-controller:operator/example-model",)
    )
    with pytest.raises(PermissionError, match="protected"):
        request(broker, "blacklist-001")
    broker.config = replace(broker.config, blacklist_names=())
    juju.model = replace(juju.model, is_controller=True)
    with pytest.raises(PermissionError, match="protected"):
        request(broker, "controller-001")


def test_key_revocation_closes_leases(setup) -> None:
    broker, juju, store = setup
    key_id, token = store.create_key("example-reader", "reader-test")
    assert store.authenticate(token) == ("example-reader", key_id)
    lease = broker.request(
        subject="example-reader",
        key_id=key_id,
        request_id="revoke-001",
        controller="example-controller",
        juju_user="example-reader",
        model_name="operator/example-model",
        role="read",
        ttl_seconds=300,
        reason="test revocation",
    )
    store.revoke_key(key_id)
    assert store.authenticate(token) is None
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert juju.roles["example-reader"] == "none"


def test_renewed_lease_survives_reconcile_within_policy(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "renew-0001", ttl=3600)
    with store.connect() as db:
        db.execute(
            "UPDATE leases SET issued_at=? WHERE lease_id=?",
            (time.time() - 600, lease["lease_id"]),
        )
    renewed = broker.renew(
        subject="example-reader", key_id="key-1", lease_id=lease["lease_id"], ttl_seconds=3600
    )
    assert renewed["state"] == "active"
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "active"
    assert juju.roles["example-reader"] == "read"


def test_policy_withdrawal_releases_existing_lease(setup) -> None:
    broker, juju, store = setup
    key_id, token = store.create_key("example-reader", "withdrawn-client")
    lease = broker.request(
        subject="example-reader",
        key_id=key_id,
        request_id="policy-001",
        controller="example-controller",
        juju_user="example-reader",
        model_name="operator/example-model",
        role="read",
        ttl_seconds=300,
        reason="test withdrawal",
    )
    broker.config = replace(broker.config, subjects={})
    assert store.prune_removed_subject_keys(set()) == 1
    assert store.authenticate(token) is None
    broker.reconcile()
    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert juju.roles["example-reader"] == "none"


def test_controller_outage_degrades_health_until_reconciled(setup) -> None:
    broker, juju, store = setup
    request(broker, "outage-001")
    juju.offline = True
    broker.reconcile()
    assert broker.unhealthy_targets() == 1
    assert (
        store.get_target("example-controller", "model-123", "example-reader")["state"]
        == "unavailable"
    )
    juju.offline = False
    broker.reconcile()
    assert broker.unhealthy_targets() == 0


def test_removed_model_closes_lease_without_juju_revoke(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "removed-model-001", role="write")
    store.update_expiry(lease["lease_id"], time.time() - 1)
    juju.removed = True

    broker.reconcile()

    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert store.get_target("example-controller", "model-123", "example-reader") is None
    assert broker.unhealthy_targets() == 0
    assert juju.roles["example-reader"] == "write"  # No command against a removed model.
    events = store.audit_after(0)
    closed = next(event for event in events if event["event"] == "lease_closed_model_removed")
    assert closed["lease_id"] == lease["lease_id"]
    assert closed["detail"]["model_uuid"] == "model-123"
    assert any(event["event"] == "target_model_removed" for event in events)
    assert not any(event["event"] == "release_verified" for event in events)
    assert broker.list_leases("example-reader", recent_closed=1)[0]["closed_at"] is not None


def test_removed_model_closes_pending_release(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "removed-model-002")
    juju.removed = True

    result = broker.release(subject="example-reader", key_id="key-1", lease_id=lease["lease_id"])

    assert result["state"] == "closed"
    assert store.get_target("example-controller", "model-123", "example-reader") is None


def test_controller_outage_does_not_close_removed_model_lease(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "removed-model-003")
    juju.removed = True
    juju.offline = True

    broker.reconcile()

    assert store.get_lease(lease["lease_id"])["state"] == "active"
    assert broker.unhealthy_targets() == 1


def test_renamed_model_keeps_lease_for_review(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "renamed-model-001")
    juju.model = replace(juju.model, name="operator/renamed-model")

    broker.reconcile()

    assert store.get_lease(lease["lease_id"])["state"] == "active"
    target = store.get_target("example-controller", "model-123", "example-reader")
    assert target["state"] == "conflict"
    assert broker.unhealthy_targets() == 1


def test_recreated_model_name_does_not_keep_old_uuid_lease(setup) -> None:
    broker, juju, store = setup
    lease = request(broker, "recreated-model-001")
    juju.model = replace(juju.model, uuid="replacement-456")

    broker.reconcile()

    assert store.get_lease(lease["lease_id"])["state"] == "closed"
    assert store.get_target("example-controller", "model-123", "example-reader") is None


def test_background_reconcile_rotates_idle_targets_but_checks_active_leases(
    setup, monkeypatch
) -> None:
    broker, _, store = setup
    request(broker, "active-read-001")
    for suffix in ("a", "b"):
        store.put_target(
            "example-controller",
            f"idle-{suffix}",
            f"operator/idle-{suffix}",
            "example-reader",
            "none",
        )
    checked = []
    monkeypatch.setattr(broker, "_sync_target", lambda _, uuid, __: checked.append(uuid))

    broker.reconcile(full=False)
    assert checked == ["model-123", "idle-a"]
    checked.clear()
    broker.reconcile(full=False)
    assert checked == ["model-123", "idle-b"]
    checked.clear()
    broker.reconcile()
    assert set(checked) == {"model-123", "idle-a", "idle-b"}


def test_diagnostics_reports_broker_access_and_lease_health(setup) -> None:
    broker, _, _ = setup
    broker.config = replace(
        broker.config,
        missing_controller_denies=("example-controller:admin/controller", "other:admin/controller"),
    )
    result = broker.diagnostics("example-reader", "example-controller", "operator/example-model")
    assert result["status"] == "ok"
    assert result["policy"] == {
        "controllers": ["example-controller"],
        "roles": ["read", "write"],
        "min_ttl_seconds": 1,
        "max_ttl_seconds": 3600,
        "max_ttl": "1h",
        "allow_forever": False,
    }
    assert result["policy_defaults"] == ["example-controller:admin/controller"]
    assert result["controllers"][0]["controller_access"] == "superuser"
    assert result["controllers"][0]["model"]["broker_access"] == "none"
    assert result["audit"]["log_writable"] is True
    with pytest.raises(PermissionError, match="outside requester policy"):
        broker.diagnostics("example-reader", "other", None)
    policy = broker.config.subjects["example-reader"]
    broker.config = replace(
        broker.config,
        subjects={
            "example-reader": replace(policy, model_patterns=("example-controller:admin/other",))
        },
    )
    with pytest.raises(PermissionError, match="Model is outside requester policy"):
        broker.diagnostics("example-reader", "example-controller", "operator/example-model")
