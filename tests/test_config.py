"""Recipient policy parsing and protected Juju identity checks."""

from pathlib import Path

import pytest

from dwellir_juju_access_broker.config import load_config


def config_file(tmp_path: Path, subject_fields: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
[server]
database = "{tmp_path / "broker.db"}"

[controllers.example-controller]
juju_data = "{tmp_path / "juju"}"
login_user = "access-broker"

[[subjects]]
name = "operator"
controllers = ["example-controller"]
model_patterns = ["example-controller:operator/*"]
roles = ["read"]
max_ttl_seconds = 300
{subject_fields}
"""
    )
    return path


def test_default_wildcard_and_exact_deny(tmp_path: Path) -> None:
    config = load_config(config_file(tmp_path, 'deny_users = ["break-glass"]'))
    assert config.subjects["operator"].allow_users == frozenset({"*"})
    assert "example-controller:admin/controller" in config.blacklist_names
    assert "*:admin/*" in config.blacklist_names
    config.authorize(
        "operator",
        "example-controller",
        "second-user",
        "operator/example-model",
        "uuid",
        False,
        "read",
        30,
    )
    with pytest.raises(PermissionError, match="outside requester policy"):
        config.authorize(
            "operator",
            "example-controller",
            "break-glass",
            "operator/example-model",
            "uuid",
            False,
            "read",
            30,
        )


def test_missing_controller_deny_warns_but_remains_protected(tmp_path: Path, caplog) -> None:
    config = load_config(config_file(tmp_path, 'allow_users = ["*"]'))
    assert "missing from blacklist" in caplog.text
    assert config.missing_controller_denies == ("example-controller:admin/controller",)
    with pytest.raises(PermissionError, match="Model is protected"):
        config.authorize(
            "operator",
            "example-controller",
            "second-user",
            "admin/controller",
            "uuid",
            False,
            "read",
            30,
        )


def test_admin_owned_models_are_protected_by_default(tmp_path: Path) -> None:
    path = config_file(tmp_path, 'allow_users = ["*"]')
    path.write_text(
        path.read_text().replace(
            'model_patterns = ["example-controller:operator/*"]',
            'model_patterns = ["example-controller:*"]',
        )
    )
    config = load_config(path)
    with pytest.raises(PermissionError, match="Model is protected"):
        config.authorize(
            "operator",
            "example-controller",
            "second-user",
            "admin/workload",
            "uuid",
            False,
            "read",
            30,
        )


def test_subject_model_deny_does_not_restrict_other_subjects(tmp_path: Path) -> None:
    path = config_file(
        tmp_path,
        'deny_model_patterns = ["example-controller:operator/monitoring-*"]',
    )
    path.write_text(
        path.read_text().replace(
            'model_patterns = ["example-controller:operator/*"]',
            'model_patterns = ["example-controller:*"]',
        )
        + '\n[[subjects]]\nname = "other"\ncontrollers = ["example-controller"]\n'
        + 'model_patterns = ["example-controller:*"]\nroles = ["read"]\n'
        + "max_ttl_seconds = 300\n"
    )
    config = load_config(path)
    for model in ("operator/workload", "new-owner/new-workload"):
        config.authorize(
            "operator", "example-controller", "reader", model, "uuid", False, "read", 30
        )
    with pytest.raises(PermissionError, match="Model is outside requester policy"):
        config.authorize(
            "operator",
            "example-controller",
            "reader",
            "operator/monitoring-prod",
            "uuid",
            False,
            "read",
            30,
        )
    config.authorize(
        "other",
        "example-controller",
        "reader",
        "operator/monitoring-prod",
        "uuid",
        False,
        "read",
        30,
    )


def test_subject_model_deny_requires_controller_prefix(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Denied model patterns must include"):
        load_config(config_file(tmp_path, 'deny_model_patterns = ["monitoring-*"]'))


@pytest.mark.parametrize(
    "user", ["admin", "admin@local", "access-broker", "access-broker@local", "everyone@external"]
)
def test_admin_and_broker_identity_cannot_be_authorized(tmp_path: Path, user: str) -> None:
    config = load_config(config_file(tmp_path, 'allow_users = ["*"]'))
    with pytest.raises(PermissionError, match="protected"):
        config.authorize(
            "operator",
            "example-controller",
            user,
            "operator/example-model",
            "uuid",
            False,
            "read",
            30,
        )


@pytest.mark.parametrize(
    "fields",
    [
        'juju_user = "second-user"',
        'allow_users = ["*", "second-user"]',
        'allow_users = ["second-user*"]',
        'deny_users = ["*"]',
    ],
)
def test_invalid_recipient_policy_is_rejected(tmp_path: Path, fields: str) -> None:
    with pytest.raises(ValueError):
        load_config(config_file(tmp_path, fields))


def test_unknown_policy_field_is_rejected_instead_of_widening_access(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unknown subject field: deny_user"):
        load_config(config_file(tmp_path, 'deny_user = ["blocked-user"]'))


@pytest.mark.parametrize(
    "url",
    [
        "http://public.example/mcp",
        "https://broker.example/mcp?token=secret",
        "https://user:password@broker.example/mcp",
    ],
)
def test_resource_url_requires_safe_endpoint(tmp_path: Path, url: str) -> None:
    path = config_file(tmp_path, 'allow_users = ["example-user"]')
    text = path.read_text().replace("[server]", f'[server]\nresource_url = "{url}"')
    path.write_text(text)
    with pytest.raises(ValueError, match="resource_url must"):
        load_config(path)
