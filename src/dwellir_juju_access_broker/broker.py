"""Lease state machine and Juju permission reconciliation."""

from __future__ import annotations

import fnmatch
import math
import os
import re
import threading
import time
import uuid
from typing import Any

from .config import Config
from .duration import format_ttl
from .juju import AccessVerificationUnavailable, JujuClient, JujuError
from .store import Store

RANK = {"none": 0, "read": 1, "write": 2, "admin": 3}
REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")


class ConflictError(RuntimeError):
    pass


class Broker:
    def __init__(self, config: Config, store: Store, juju: JujuClient) -> None:
        self.config = config
        self.store = store
        self.juju = juju
        self.lock = threading.RLock()
        self._idle_cursor = 0

    def request(
        self,
        *,
        subject: str,
        key_id: str,
        request_id: str,
        controller: str,
        juju_user: str,
        model_name: str,
        role: str,
        ttl_seconds: int | None,
        reason: str,
    ) -> dict[str, Any]:
        if not REQUEST_ID.fullmatch(request_id) or not 1 <= len(reason.strip()) <= 500:
            raise ValueError("A request ID and a short reason are required")
        with self.lock:
            try:
                requester = self.config.subjects.get(subject)
                if (
                    requester is None
                    or controller not in requester.controllers
                    or role not in requester.roles
                ):
                    raise PermissionError("Controller or role is outside requester policy")
                model = self.juju.resolve_model(controller, model_name)
                self.config.authorize(
                    subject,
                    controller,
                    juju_user,
                    model.name,
                    model.uuid,
                    model.is_controller,
                    role,
                    ttl_seconds,
                )
                self.juju.require_registered_user(controller, juju_user)
                existing = self.store.get_request(subject, request_id)
                if existing is not None:
                    if (
                        existing["controller"],
                        existing["model_uuid"],
                        existing["juju_user"],
                        existing["role"],
                        existing["reason"],
                    ) != (controller, model.uuid, juju_user, role, reason.strip()):
                        raise ValueError("Request ID was already used for different access")
                    return self._summary(existing)
                target = self.store.get_target(controller, model.uuid, juju_user)
                observed = self.juju.current_access(model, juju_user)
                if target is None:
                    if observed != "none":
                        if RANK[role] > RANK[observed]:
                            guidance = (
                                f"The broker will not elevate or modify unmanaged grants to "
                                f"{role}. Use a dedicated recipient with --recipient-user, or "
                                "ask an administrator to handle the temporary grant or remove "
                                "the unmanaged grant so the broker can manage access."
                            )
                        else:
                            guidance = (
                                "Check jab's recipient_user default or pass --recipient-user. "
                                "The account can use its existing Juju access; ask an "
                                "administrator to review the grant if a broker lease is needed."
                            )
                        raise ConflictError(
                            f"Recipient {juju_user} already has {observed} access to "
                            f"{controller}:{model.name} outside broker ownership. "
                            f"No lease was created. {guidance}"
                        )
                    self.store.put_target(controller, model.uuid, model.name, juju_user, "none")
                elif observed != target["expected_role"]:
                    self._conflict(target, observed)
                    raise ConflictError("Juju access differs from broker's last verified state")
                elif target["state"] == "unavailable":
                    self.store.put_target(
                        controller,
                        model.uuid,
                        model.name,
                        juju_user,
                        target["expected_role"],
                    )
                elif target["state"] != "managed":
                    raise ConflictError("Juju access conflict needs reconciliation")
                now = time.time()
                lease_id = str(uuid.uuid4())
                self.store.put_lease(
                    (
                        lease_id,
                        subject,
                        key_id,
                        request_id,
                        controller,
                        model.uuid,
                        model.name,
                        juju_user,
                        role,
                        reason.strip(),
                        now,
                        None if ttl_seconds is None else now + ttl_seconds,
                        "requested",
                    )
                )
                self.store.audit(
                    "lease_requested",
                    subject=subject,
                    key_id=key_id,
                    lease_id=lease_id,
                    detail={
                        "controller": controller,
                        "model_uuid": model.uuid,
                        "model_name": model.name,
                        "juju_user": juju_user,
                        "role": role,
                        "expires_at": None if ttl_seconds is None else now + ttl_seconds,
                        "reason": reason.strip(),
                    },
                )
                try:
                    self._sync_target(controller, model.uuid, juju_user)
                except (JujuError, ConflictError) as exc:
                    self.store.audit(
                        "grant_pending",
                        subject=subject,
                        key_id=key_id,
                        lease_id=lease_id,
                        detail={"error": str(exc)[:300]},
                    )
                return self._summary(self.store.get_lease(lease_id))
            except AccessVerificationUnavailable as exc:
                self.store.audit(
                    "access_verification_unavailable",
                    subject=subject,
                    key_id=key_id,
                    detail={
                        "request_id": request_id,
                        "controller": controller,
                        "model": model_name,
                        "juju_user": juju_user,
                        "role": role,
                        "error": str(exc)[:300],
                    },
                )
                raise
            except (PermissionError, ValueError, ConflictError, JujuError) as exc:
                self.store.audit(
                    "lease_denied",
                    subject=subject,
                    key_id=key_id,
                    detail={
                        "controller": controller,
                        "model": model_name,
                        "juju_user": juju_user,
                        "role": role,
                        "reason": str(exc)[:300],
                        "request_reason": reason.strip(),
                    },
                )
                raise

    def renew(
        self,
        *,
        subject: str,
        key_id: str,
        lease_id: str,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        with self.lock:
            lease = self._owned_lease(subject, lease_id)
            if lease["state"] != "active" or lease["expires_at"] is None:
                raise ValueError("Only active timed leases can be renewed")
            if lease["expires_at"] <= time.time():
                raise ValueError("Expired leases cannot be renewed")
            model = self.juju.resolve_model(lease["controller"], lease["model_name"])
            if model.uuid != lease["model_uuid"]:
                raise ConflictError("Model identity changed")
            self.config.authorize(
                subject,
                model.controller,
                lease["juju_user"],
                model.name,
                model.uuid,
                model.is_controller,
                lease["role"],
                ttl_seconds,
            )
            self.juju.require_registered_user(model.controller, lease["juju_user"])
            expires_at = time.time() + ttl_seconds
            self.store.update_expiry(lease_id, expires_at)
            self.store.audit(
                "lease_renewed",
                subject=subject,
                key_id=key_id,
                lease_id=lease_id,
                detail={"expires_at": expires_at},
            )
            return self._summary(self.store.get_lease(lease_id))

    def release(self, *, subject: str, key_id: str, lease_id: str) -> dict[str, Any]:
        with self.lock:
            lease = self._owned_lease(subject, lease_id)
            if lease["state"] == "closed":
                return self._summary(lease)
            self.store.set_lease_state(lease_id, "release_pending")
            self.store.audit("release_requested", subject=subject, key_id=key_id, lease_id=lease_id)
            try:
                self._sync_target(lease["controller"], lease["model_uuid"], lease["juju_user"])
            except (JujuError, ConflictError) as exc:
                self.store.audit(
                    "release_pending",
                    subject=subject,
                    key_id=key_id,
                    lease_id=lease_id,
                    detail={"error": str(exc)[:300]},
                )
            return self._summary(self.store.get_lease(lease_id))

    def list_leases(self, subject: str, recent_closed: int = 0) -> list[dict[str, Any]]:
        if type(recent_closed) is not int or not 0 <= recent_closed <= 10:
            raise ValueError("recent_closed must be between 0 and 10")
        return self.store.leases_for_subject(subject, recent_closed)

    def _reconcile_targets(self, full: bool) -> list[Any]:
        targets = self.store.all_targets()
        if full:
            return targets
        urgent, idle = [], []
        for target in targets:
            leases = self.store.leases_for_target(
                target["controller"], target["model_uuid"], target["juju_user"]
            )
            (urgent if leases or target["expected_role"] != "none" else idle).append(target)
        if idle:
            urgent.append(idle[self._idle_cursor % len(idle)])
            self._idle_cursor += 1
        return urgent

    def reconcile(self, *, full: bool = True) -> None:
        with self.lock:
            targets = self._reconcile_targets(full)
        for target in targets:
            with self.lock:
                try:
                    self._sync_target(
                        target["controller"], target["model_uuid"], target["juju_user"]
                    )
                except (JujuError, ConflictError, ValueError) as exc:
                    # A conflict stays until an operator reviews it, even through outages.
                    if isinstance(exc, JujuError) and target["state"] != "conflict":
                        self.store.put_target(
                            target["controller"],
                            target["model_uuid"],
                            target["model_name"],
                            target["juju_user"],
                            target["expected_role"],
                            "unavailable",
                        )
                    self.store.audit(
                        "reconcile_failed",
                        detail={
                            "controller": target["controller"],
                            "model_uuid": target["model_uuid"],
                            "juju_user": target["juju_user"],
                            "error": str(exc)[:300],
                        },
                    )

    def unhealthy_targets(self) -> int:
        now = time.time()
        count = 0
        for target in self.store.all_targets():
            leases = self.store.leases_for_target(
                target["controller"], target["model_uuid"], target["juju_user"]
            )
            if target["state"] != "managed" or any(
                lease["state"] != "active"
                or (lease["expires_at"] is not None and lease["expires_at"] <= now)
                for lease in leases
            ):
                count += 1
        return count

    def diagnostics(
        self, subject: str, controller: str | None = None, model_name: str | None = None
    ) -> dict[str, Any]:
        """Report scoped controller access, lease health and optional model access."""
        policy = self.config.subjects.get(subject)
        if policy is None or (controller is not None and controller not in policy.controllers):
            raise PermissionError("Controller is outside requester policy")
        if model_name is not None and controller is None:
            raise ValueError("controller is required when checking a model")
        unhealthy = self.unhealthy_targets()
        log_ready = self.store.audit_log.is_file() and os.access(self.store.audit_log, os.W_OK)
        result: dict[str, Any] = {
            "status": "ok" if unhealthy == 0 and log_ready else "degraded",
            "targets": {"total": len(self.store.all_targets()), "unhealthy": unhealthy},
            "leases": self.store.lease_counts(subject),
            "policy": {
                "controllers": sorted(policy.controllers),
                "roles": sorted(policy.roles, key=RANK.__getitem__),
                "min_ttl_seconds": 1,
                "max_ttl_seconds": policy.max_ttl_seconds,
                "max_ttl": format_ttl(policy.max_ttl_seconds),
                "allow_forever": policy.allow_forever,
            },
            "audit": {
                "latest_sequence": self.store.latest_audit_sequence(),
                "log_path": str(self.store.audit_log),
                "log_writable": log_ready,
            },
            "controllers": [],
            "policy_defaults": [
                item
                for item in self.config.missing_controller_denies
                if item.split(":", 1)[0] in policy.controllers
            ],
        }
        for name in sorted((controller,) if controller else policy.controllers):
            login = self.config.controllers[name].login_user
            entry: dict[str, Any] = {"name": name, "broker_user": login}
            try:
                access = self.juju.controller_access(name, login)
                entry["controller_access"] = access or "none"
                if access != "superuser":
                    result["status"] = "degraded"
                if model_name is not None:
                    model = self.juju.resolve_model(name, model_name)
                    if not policy.permits_model(f"{name}:{model.name}"):
                        raise PermissionError("Model is outside requester policy")
                    entry["model"] = {
                        "name": model.name,
                        "uuid": model.uuid,
                        "broker_access": self.juju.current_access(model, login),
                        "protected": model.is_controller
                        or model.uuid in self.config.blacklist_uuids
                        or any(
                            fnmatch.fnmatchcase(f"{name}:{model.name}", pattern)
                            for pattern in self.config.blacklist_names
                        ),
                    }
            except (JujuError, ValueError) as exc:
                entry["error"] = str(exc)[:200]
                result["status"] = "degraded"
            result["controllers"].append(entry)
        return result

    def _owned_lease(self, subject: str, lease_id: str) -> Any:
        lease = self.store.get_lease(lease_id)
        if lease is None or lease["subject"] != subject:
            raise PermissionError("Lease does not belong to this requester")
        return lease

    def _conflict(self, target: Any, observed: str) -> None:
        if target["state"] != "conflict":
            self.store.put_target(
                target["controller"],
                target["model_uuid"],
                target["model_name"],
                target["juju_user"],
                target["expected_role"],
                "conflict",
            )
            self.store.audit(
                "permission_conflict",
                detail={
                    "controller": target["controller"],
                    "model_uuid": target["model_uuid"],
                    "juju_user": target["juju_user"],
                    "expected": target["expected_role"],
                    "observed": observed,
                },
            )

    def _sync_target(self, controller: str, model_uuid: str, juju_user: str) -> None:
        target = self.store.get_target(controller, model_uuid, juju_user)
        if target is None:
            return
        if self.config.protected_user(controller, juju_user):
            raise ConflictError("Broker and admin users cannot be reconciled")
        if controller not in self.config.controllers:
            self._retire_unconfigured_target(target)
            return
        try:
            model = self.juju.resolve_model(controller, target["model_name"])
        except ValueError:
            if self._close_if_model_removed(target):
                return
            self._conflict(target, "model_renamed")
            raise ConflictError("Model name changed while its UUID still exists") from None
        if model.uuid != model_uuid:
            if self._close_if_model_removed(target):
                return
            self._conflict(target, "model_identity_changed")
            raise ConflictError("Model identity changed")
        leases = self.store.leases_for_target(controller, model_uuid, juju_user)
        now = time.time()
        protected = model.is_controller or model_uuid in self.config.blacklist_uuids
        protected |= any(
            fnmatch.fnmatchcase(f"{controller}:{model.name}", pattern)
            for pattern in self.config.blacklist_names
        )
        try:
            self.juju.require_registered_user(controller, juju_user)
        except PermissionError:
            protected = True
        for lease in leases:
            expired = lease["expires_at"] is not None and lease["expires_at"] <= now
            policy_withdrawn = False
            try:
                self.config.authorize(
                    lease["subject"],
                    controller,
                    juju_user,
                    model.name,
                    model.uuid,
                    model.is_controller,
                    lease["role"],
                    # Check the time still left: renewal moves expires_at but not issued_at.
                    None
                    if lease["expires_at"] is None
                    else max(1, math.ceil(lease["expires_at"] - now)),
                )
            except PermissionError:
                policy_withdrawn = True
            if lease["state"] != "release_pending" and (expired or protected or policy_withdrawn):
                self.store.set_lease_state(lease["lease_id"], "release_pending")
                event = (
                    "lease_expired"
                    if expired
                    else ("lease_protected" if protected else "lease_policy_withdrawn")
                )
                self.store.audit(event, lease_id=lease["lease_id"])
        leases = self.store.leases_for_target(controller, model_uuid, juju_user)
        desired = max(
            (lease["role"] for lease in leases if lease["state"] in {"active", "requested"}),
            key=RANK.__getitem__,
            default="none",
        )
        observed = self.juju.current_access(model, juju_user)
        expected = target["expected_role"]
        if target["state"] == "conflict" and observed != expected:
            raise ConflictError("Out-of-band Juju access change needs review")
        if observed not in {expected, desired}:
            self._conflict(target, observed)
            raise ConflictError("Juju access differs from broker's last verified state")
        if target["state"] == "conflict" and observed == expected:
            self.store.put_target(controller, model_uuid, model.name, juju_user, expected)
        if observed == expected and desired != expected:
            self.juju.change_access(model, juju_user, expected, desired)
            observed = desired
        if observed != desired:
            raise JujuError("Juju access has not reached desired role")
        self.store.put_target(controller, model_uuid, model.name, juju_user, desired)
        for lease in leases:
            if lease["state"] == "requested":
                self.store.set_lease_state(lease["lease_id"], "active")
                self.store.audit(
                    "grant_verified",
                    subject=lease["subject"],
                    key_id=lease["key_id"],
                    lease_id=lease["lease_id"],
                    detail={
                        "controller": controller,
                        "model_uuid": model_uuid,
                        "model_name": lease["model_name"],
                        "juju_user": juju_user,
                        "requested_role": lease["role"],
                        "role": desired,
                        "reason": lease["reason"],
                        "expires_at": lease["expires_at"],
                    },
                )
            elif lease["state"] == "release_pending":
                self.store.set_lease_state(lease["lease_id"], "closed")
                self.store.audit(
                    "release_verified",
                    subject=lease["subject"],
                    key_id=lease["key_id"],
                    lease_id=lease["lease_id"],
                    detail={"role": desired},
                )

    def _retire_unconfigured_target(self, target: Any) -> None:
        """Forget an idle target whose controller left the config; keep any open grant visible."""
        key = (target["controller"], target["model_uuid"], target["juju_user"])
        if target["expected_role"] != "none" or self.store.leases_for_target(*key):
            raise JujuError("Controller is not configured; its broker grants cannot be revoked")
        self.store.delete_target(*key)
        self.store.audit(
            "target_controller_removed",
            detail={
                "controller": target["controller"],
                "model_uuid": target["model_uuid"],
                "model_name": target["model_name"],
                "juju_user": target["juju_user"],
                "previous_state": target["state"],
            },
        )

    def _close_if_model_removed(self, target: Any) -> bool:
        """Retire a target only when the controller confirms its UUID is absent."""
        controller = target["controller"]
        model_uuid = target["model_uuid"]
        if self.juju.model_by_uuid(controller, model_uuid) is not None:
            return False
        detail = {
            "controller": controller,
            "model_uuid": model_uuid,
            "model_name": target["model_name"],
            "juju_user": target["juju_user"],
            "previous_role": target["expected_role"],
        }
        for lease in self.store.leases_for_target(controller, model_uuid, target["juju_user"]):
            self.store.set_lease_state(lease["lease_id"], "closed")
            self.store.audit(
                "lease_closed_model_removed",
                subject=lease["subject"],
                key_id=lease["key_id"],
                lease_id=lease["lease_id"],
                detail=detail,
            )
        self.store.delete_target(controller, model_uuid, target["juju_user"])
        self.store.audit("target_model_removed", detail=detail)
        return True

    @staticmethod
    def _summary(lease: Any) -> dict[str, Any]:
        return {
            key: lease[key]
            for key in (
                "lease_id",
                "controller",
                "model_name",
                "model_uuid",
                "juju_user",
                "role",
                "expires_at",
                "state",
            )
        }
