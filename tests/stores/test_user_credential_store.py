"""Tests for the per-user harness credential store ("bring your own key")."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine

from omnigent.db.db_models import OmnigentBase
from omnigent.stores.user_credential_store import (
    CREDENTIALS_KEK_ENV_VAR,
    CredentialEncryptionUnavailable,
    UserCredentialStore,
    credentials_encryption_available,
)

_ALICE = "alice@example.com"
_BOB = "bob@example.com"


@pytest.fixture
def store(tmp_path, monkeypatch) -> UserCredentialStore:
    """A store on a throwaway SQLite database with a usable KEK."""
    monkeypatch.setenv(CREDENTIALS_KEK_ENV_VAR, "unit-test-key-material")
    engine = create_engine(f"sqlite:///{tmp_path}/creds.db")
    OmnigentBase.metadata.create_all(engine)
    return UserCredentialStore(engine=engine)


def test_put_then_resolve_round_trips_the_plaintext(store: UserCredentialStore) -> None:
    """A stored credential decrypts back to exactly what went in."""
    store.put(_ALICE, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-secret")
    assert store.resolve_env(_ALICE) == {"CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-oat-secret"}


def test_value_is_not_stored_in_the_clear(store: UserCredentialStore, tmp_path) -> None:
    """The plaintext never appears in the database file.

    The whole point of encrypting at rest: a dump, replica or backup must not
    hand over live model credentials.
    """
    secret = "sk-ant-oat-do-not-leak"
    store.put(_ALICE, "CLAUDE_CODE_OAUTH_TOKEN", secret)
    raw = (tmp_path / "creds.db").read_bytes()
    assert secret.encode() not in raw


def test_list_exposes_a_hint_but_never_the_value(store: UserCredentialStore) -> None:
    """The API-facing read path returns names and hints only."""
    store.put(_ALICE, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-abcd")
    (row,) = store.list_for_user(_ALICE)
    assert row.name == "CLAUDE_CODE_OAUTH_TOKEN"
    assert row.hint == "abcd"
    assert "sk-ant-oat-abcd" not in repr(row)


def test_credentials_are_scoped_to_their_owner(store: UserCredentialStore) -> None:
    """One user's credential is invisible to another — the isolation guarantee."""
    store.put(_ALICE, "CLAUDE_CODE_OAUTH_TOKEN", "alice-key")
    store.put(_BOB, "CLAUDE_CODE_OAUTH_TOKEN", "bob-key")
    assert store.resolve_env(_ALICE) == {"CLAUDE_CODE_OAUTH_TOKEN": "alice-key"}
    assert store.resolve_env(_BOB) == {"CLAUDE_CODE_OAUTH_TOKEN": "bob-key"}


def test_put_overwrites_in_place(store: UserCredentialStore) -> None:
    """Re-storing the same name replaces the value rather than duplicating a row."""
    store.put(_ALICE, "ANTHROPIC_API_KEY", "old")
    store.put(_ALICE, "ANTHROPIC_API_KEY", "new")
    assert len(store.list_for_user(_ALICE)) == 1
    assert store.resolve_env(_ALICE) == {"ANTHROPIC_API_KEY": "new"}


def test_delete_removes_the_credential(store: UserCredentialStore) -> None:
    """Delete reports whether a row went away and clears the resolved env."""
    store.put(_ALICE, "ANTHROPIC_API_KEY", "k")
    assert store.delete(_ALICE, "ANTHROPIC_API_KEY") is True
    assert store.delete(_ALICE, "ANTHROPIC_API_KEY") is False
    assert store.resolve_env(_ALICE) == {}


def test_resolve_degrades_to_empty_when_the_key_rotates(
    store: UserCredentialStore, monkeypatch
) -> None:
    """A KEK rotation loses the credential without failing the launch.

    Falling back to the deployment credential is the intended degradation; a
    hard failure here would take every managed session down with it.
    """
    store.put(_ALICE, "ANTHROPIC_API_KEY", "k")
    monkeypatch.setenv(CREDENTIALS_KEK_ENV_VAR, "a-completely-different-key")
    assert store.resolve_env(_ALICE) == {}


def test_writes_fail_closed_without_a_kek(store: UserCredentialStore, monkeypatch) -> None:
    """With no KEK the store refuses to write rather than storing plaintext."""
    monkeypatch.delenv(CREDENTIALS_KEK_ENV_VAR, raising=False)
    assert credentials_encryption_available() is False
    with pytest.raises(CredentialEncryptionUnavailable):
        store.put(_ALICE, "ANTHROPIC_API_KEY", "k")


def test_resolve_is_empty_without_a_kek(store: UserCredentialStore, monkeypatch) -> None:
    """Launches on a KEK-less server fall back instead of raising."""
    store.put(_ALICE, "ANTHROPIC_API_KEY", "k")
    monkeypatch.delenv(CREDENTIALS_KEK_ENV_VAR, raising=False)
    assert store.resolve_env(_ALICE) == {}


def test_empty_value_is_rejected(store: UserCredentialStore) -> None:
    """An empty credential is a mistake, not a way to clear one — use delete."""
    with pytest.raises(ValueError):
        store.put(_ALICE, "ANTHROPIC_API_KEY", "")
