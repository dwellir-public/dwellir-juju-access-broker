"""Narrow Juju CLI adapter. No caller-supplied command strings are executed."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import threading
from dataclasses import dataclass

from .config import MODEL, Config


class JujuError(RuntimeError):
    pass


class AccessVerificationUnavailable(JujuError):
    """The broker could not read a recipient's current model role."""


JUJU_COMMAND_TIMEOUT = 20


@dataclass(frozen=True)
class ModelRef:
    controller: str
    name: str
    uuid: str
    is_controller: bool


class JujuClient:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.locks = {name: threading.RLock() for name in config.controllers}

    def _run(self, controller: str, *args: str) -> str:
        client = self.config.controllers[controller]
        env = os.environ.copy()
        env["JUJU_DATA"] = str(client.juju_data)
        for attempt in range(2):
            result = self._execute(controller, env, *args)
            if result.returncode == 0:
                return result.stdout
            needs_login = any(
                marker in result.stderr.lower()
                for marker in ("unauthorized access", "please enter password for")
            )
            if attempt == 0 and client.password_file and needs_login:
                self._refresh_login(controller, env)
                continue
            raise JujuError(
                f"Juju command failed for {controller} (exit {result.returncode}): "
                f"{result.stderr.strip()[:300]}"
            )
        raise JujuError("Juju login retry did not complete")

    def _execute(
        self, controller: str, env: dict[str, str], *args: str, input_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [str(self.config.juju_bin), *args],
                env=env,
                stdin=subprocess.DEVNULL if input_text is None else None,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=JUJU_COMMAND_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise JujuError(
                f"Juju {args[0]} timed out for {controller} after {JUJU_COMMAND_TIMEOUT}s"
            ) from exc
        except OSError as exc:
            raise JujuError(
                f"Juju {args[0]} failed for {controller}: {type(exc).__name__}"
            ) from exc

    def _refresh_login(self, controller: str, env: dict[str, str]) -> None:
        client = self.config.controllers[controller]
        path = client.password_file
        if path is None:
            raise JujuError("No login refresh credential is configured")
        # An OSError would escape the per-target handling and end the sweep for every controller.
        try:
            metadata = path.stat()
            if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) & 0o077:
                raise JujuError("Juju password file must be owned by the service user and private")
            password = path.read_text().rstrip("\r\n")
        except OSError as exc:
            raise JujuError(
                f"Could not read the Juju password file for {controller}: {type(exc).__name__}"
            ) from exc
        if not password:
            raise JujuError("Juju password file is empty")
        result = self._execute(
            controller,
            env,
            "login",
            "-c",
            controller,
            "-u",
            client.login_user,
            "--no-prompt",
            input_text=password + "\n",
        )
        if result.returncode:
            raise JujuError(f"Juju login refresh failed for {controller}")

    def resolve_model(self, controller: str, model_name: str) -> ModelRef:
        if controller not in self.config.controllers or not MODEL.fullmatch(model_name):
            raise ValueError("An exact owner/model on a configured controller is required")
        matches = [model for model in self._models(controller) if model.name == model_name]
        if len(matches) != 1:
            raise ValueError("Model was not found uniquely on this controller")
        return matches[0]

    def model_by_uuid(self, controller: str, model_uuid: str) -> ModelRef | None:
        """Find a model in the controller's complete inventory, including renamed models."""
        matches = [model for model in self._models(controller) if model.uuid == model_uuid]
        if len(matches) > 1:
            raise JujuError("Model UUID was not unique on this controller")
        return matches[0] if matches else None

    def _models(self, controller: str) -> list[ModelRef]:
        with self.locks[controller]:
            raw = self._run(
                controller, "models", "-c", controller, "--all", "--uuid", "--format=json"
            )
        try:
            entries = json.loads(raw)["models"]
            if not isinstance(entries, list):
                raise TypeError("Invalid model inventory")
            return [
                ModelRef(
                    controller,
                    item["name"],
                    item["model-uuid"],
                    item.get("is-controller") is True,
                )
                for item in entries
            ]
        except (AttributeError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise JujuError("Could not parse Juju model inventory") from exc

    def current_access(self, model: ModelRef, juju_user: str) -> str:
        """Read a recipient's model role through the controller superuser API.

        `juju models --user` omits access levels for external users. A controller
        superuser can inspect grants with `show-model` without a model grant.
        """
        try:
            with self.locks[model.controller]:
                raw = self._run(
                    model.controller,
                    "show-model",
                    f"{model.controller}:{model.name}",
                    "--format=json",
                )
        except JujuError as exc:
            raise AccessVerificationUnavailable(str(exc)) from exc
        try:
            entries = json.loads(raw)
            if not isinstance(entries, dict) or len(entries) != 1:
                raise JujuError("Model was not found uniquely for recipient")
            entry = next(iter(entries.values()))
            if entry.get("name") != model.name or entry.get("model-uuid") != model.uuid:
                raise JujuError("Model identity changed")
            users = entry["users"]
            if not isinstance(users, dict):
                raise JujuError("Could not parse Juju model users")
            access = users.get(juju_user, {}).get("access", "none")
            if access not in {"none", "read", "write", "admin"}:
                raise JujuError("Unexpected Juju access level")
            return access
        except (KeyError, AttributeError, TypeError, json.JSONDecodeError) as exc:
            raise JujuError("Could not parse Juju model access") from exc

    def require_registered_user(self, controller: str, juju_user: str) -> None:
        """Require an exact, enabled controller user with login access or higher."""
        if self.controller_access(controller, juju_user) not in {"login", "superuser"}:
            raise PermissionError("Juju user is not registered with controller login access")

    def controller_access(self, controller: str, juju_user: str) -> str:
        """Return an exact user's controller role, including external users."""
        with self.locks[controller]:
            raw = self._run(controller, "show-user", "-c", controller, juju_user, "--format=json")
        try:
            user = json.loads(raw)
            if not isinstance(user, dict):
                raise ValueError("Invalid controller user record")
            return user.get("access", "") if user.get("user-name") == juju_user else ""
        except (ValueError, TypeError) as exc:
            raise JujuError("Could not parse Juju controller user") from exc

    def change_access(self, model: ModelRef, juju_user: str, before: str, desired: str) -> None:
        if self.config.protected_user(model.controller, juju_user):
            raise JujuError("Broker and admin users cannot be changed")
        if before == desired:
            return
        if before not in {"none", "read", "write", "admin"} or desired not in {
            "none",
            "read",
            "write",
            "admin",
        }:
            raise JujuError("Invalid model access level")
        if desired == "none":
            command = ("revoke", juju_user, "read", model.name)
        elif desired == "read" and before in {"write", "admin"}:
            command = ("revoke", juju_user, "write", model.name)
        elif desired == "write" and before == "admin":
            command = ("revoke", juju_user, "admin", model.name)
        else:
            command = ("grant", juju_user, desired, model.name)
        with self.locks[model.controller]:
            self._run(model.controller, command[0], "-c", model.controller, *command[1:])
            observed = self.current_access(model, juju_user)
        if observed != desired:
            raise JujuError(f"Juju access verification failed: expected {desired}, saw {observed}")
