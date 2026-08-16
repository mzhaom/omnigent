"""
Persistent store for per-user harness credentials ("bring your own key").

A managed session runs in a sandbox the server creates, so the agent inside
it has whatever credential the *deployment* injected — one key shared by
every user. This store holds each user's own credential instead, so their
sandboxes authenticate as them: their subscription, their rate limits, their
billing.

Values are encrypted at rest with Fernet (AES-128-CBC + HMAC) under a key
supplied out of band in ``OMNIGENT_CREDENTIALS_KEK``, so a database dump does
not hand over live model credentials. The key is deliberately NOT stored in
the database or derived from anything in it.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from dataclasses import dataclass
from typing import cast

from sqlalchemy import Engine, select
from sqlalchemy import delete as sql_delete
from sqlalchemy.engine import CursorResult

from omnigent.db.db_models import SqlUserHarnessCredential, current_workspace_id
from omnigent.db.utils import (
    get_or_create_engine,
    make_named_managed_session_maker,
    now_epoch,
)

_logger = logging.getLogger(__name__)

#: Env var naming the Fernet key credentials are encrypted under. A urlsafe
#: base64 32-byte key (``Fernet.generate_key()``); any other 32-byte secret is
#: accepted too and hashed into one, so an operator can reuse an existing
#: random hex string without minting a second secret.
CREDENTIALS_KEK_ENV_VAR = "OMNIGENT_CREDENTIALS_KEK"


class CredentialEncryptionUnavailable(RuntimeError):
    """Raised when the KEK is absent, so credentials cannot be read or written.

    Fail closed rather than falling back to plaintext: a deployment that
    silently stored unencrypted credentials would look identical to a working
    one right up until the database leaked.
    """


@dataclass(frozen=True)
class CredentialSummary:
    """
    A stored credential, without its value.

    What the settings UI lists. The plaintext is never returned by the read
    path that backs the API — only :meth:`UserCredentialStore.resolve_env`
    (the launch path) decrypts, and it returns values to the launcher, never
    to a user-facing response.

    :param name: The credential's environment-variable name, e.g.
        ``"CLAUDE_CODE_OAUTH_TOKEN"``.
    :param hint: Last four characters of the plaintext, e.g. ``"a1b2"``.
    :param updated_at: Unix epoch seconds of the last write.
    """

    name: str
    hint: str
    updated_at: int


def _fernet():
    """
    Build the Fernet cipher from the configured key.

    ``cryptography`` is guaranteed present (``PyJWT[crypto]`` is a direct
    dependency) but imported lazily so a deployment that never stores a
    per-user credential pays nothing for it.

    A key that is already a valid Fernet key is used as-is; anything else is
    SHA-256'd into 32 bytes so operators can point this at an existing random
    secret rather than minting a Fernet-shaped one.

    :returns: A ``Fernet`` instance.
    :raises CredentialEncryptionUnavailable: When the KEK is unset or empty.
    """
    from cryptography.fernet import Fernet

    raw = (os.environ.get(CREDENTIALS_KEK_ENV_VAR) or "").strip()
    if not raw:
        raise CredentialEncryptionUnavailable(
            f"{CREDENTIALS_KEK_ENV_VAR} is not set — per-user harness credentials "
            "cannot be encrypted or decrypted. Generate one with "
            '`python -c "from cryptography.fernet import Fernet; '
            'print(Fernet.generate_key().decode())"` and set it on the server.'
        )
    try:
        return Fernet(raw.encode())
    except (ValueError, TypeError):
        return Fernet(base64.urlsafe_b64encode(hashlib.sha256(raw.encode()).digest()))


def credentials_encryption_available() -> bool:
    """
    Report whether credentials can be stored, without raising.

    Lets the API answer "this deployment does not offer per-user credentials"
    with a clear 503 instead of a 500 traceback.

    :returns: ``True`` when a usable KEK is configured.
    """
    try:
        _fernet()
    except CredentialEncryptionUnavailable:
        return False
    except Exception:  # pragma: no cover - defensive: malformed key material
        _logger.exception("harness credential KEK is set but unusable")
        return False
    return True


class UserCredentialStore:
    """Per-user harness credentials, encrypted at rest."""

    def __init__(
        self, storage_location: str | None = None, *, engine: Engine | None = None
    ) -> None:
        """
        :param storage_location: SQLAlchemy database URI, e.g.
            ``"sqlite:///omnigent.db"``. Matches the other stores'
            constructor shape.
        :param engine: Pre-built engine, used instead of *storage_location*.
            For tests against a throwaway database.
        """
        if engine is None:
            if storage_location is None:
                raise ValueError("UserCredentialStore needs a storage_location or an engine")
            engine = get_or_create_engine(storage_location)
        self._engine = engine
        self._session = make_named_managed_session_maker(
            self._engine, query_name_prefix="omnigent.user_credential_store"
        )

    def list_for_user(self, user_id: str) -> list[CredentialSummary]:
        """
        List a user's stored credentials without decrypting them.

        :param user_id: The owning user, e.g. ``"alice@example.com"``.
        :returns: Summaries ordered by name.
        """
        with self._session("list_user_harness_credentials") as session:
            rows = session.scalars(
                select(SqlUserHarnessCredential)
                .where(
                    SqlUserHarnessCredential.workspace_id == current_workspace_id(),
                    SqlUserHarnessCredential.user_id == user_id,
                )
                .order_by(SqlUserHarnessCredential.name)
            ).all()
            return [
                CredentialSummary(name=r.name, hint=r.hint, updated_at=r.updated_at) for r in rows
            ]

    def put(self, user_id: str, name: str, value: str) -> CredentialSummary:
        """
        Store (or overwrite) one credential.

        :param user_id: The owning user.
        :param name: Environment-variable name, e.g.
            ``"CLAUDE_CODE_OAUTH_TOKEN"``. Callers must validate this against
            the harness allow-list before calling.
        :param value: The plaintext secret.
        :returns: The stored credential's summary.
        :raises CredentialEncryptionUnavailable: When no KEK is configured.
        :raises ValueError: When *value* is empty.
        """
        if not value:
            raise ValueError("credential value must not be empty")
        ciphertext = _fernet().encrypt(value.encode()).decode()
        hint = value[-4:]
        now = now_epoch()
        with self._session("put_user_harness_credential") as session:
            row = session.get(
                SqlUserHarnessCredential,
                {
                    "workspace_id": current_workspace_id(),
                    "user_id": user_id,
                    "name": name,
                },
            )
            if row is None:
                session.add(
                    SqlUserHarnessCredential(
                        user_id=user_id,
                        name=name,
                        ciphertext=ciphertext,
                        hint=hint,
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                row.ciphertext = ciphertext
                row.hint = hint
                row.updated_at = now
        return CredentialSummary(name=name, hint=hint, updated_at=now)

    def delete(self, user_id: str, name: str) -> bool:
        """
        Delete one credential.

        :param user_id: The owning user.
        :param name: Environment-variable name.
        :returns: ``True`` when a row was removed.
        """
        with self._session("delete_user_harness_credential") as session:
            result = cast(
                CursorResult[tuple[object]],
                session.execute(
                    sql_delete(SqlUserHarnessCredential).where(
                        SqlUserHarnessCredential.workspace_id == current_workspace_id(),
                        SqlUserHarnessCredential.user_id == user_id,
                        SqlUserHarnessCredential.name == name,
                    )
                ),
            )
            return bool(result.rowcount)

    def resolve_env(self, user_id: str) -> dict[str, str]:
        """
        Decrypt every credential for *user_id* as an env mapping.

        The launch path — the only caller that sees plaintext. A row that
        fails to decrypt is skipped with a warning rather than failing the
        launch: a rotated KEK must degrade to "this user's key is gone, fall
        back to the deployment credential", not "nobody can start a session".

        :param user_id: The user whose managed sandbox is starting.
        :returns: ``{env_var_name: plaintext}``; empty when the user has
            stored nothing or encryption is unavailable.
        """
        try:
            cipher = _fernet()
        except CredentialEncryptionUnavailable:
            return {}
        with self._session("resolve_user_harness_credentials") as session:
            rows = session.scalars(
                select(SqlUserHarnessCredential).where(
                    SqlUserHarnessCredential.workspace_id == current_workspace_id(),
                    SqlUserHarnessCredential.user_id == user_id,
                )
            ).all()
            resolved: dict[str, str] = {}
            for row in rows:
                try:
                    resolved[row.name] = cipher.decrypt(row.ciphertext.encode()).decode()
                except Exception:  # noqa: BLE001 - see below
                    # Broad on purpose. Anything a rotated key, a truncated
                    # column or a corrupt row can raise must degrade to "this
                    # credential is gone, use the deployment's" — narrowing it
                    # would turn one bad row into a failed launch.
                    _logger.warning(
                        "could not decrypt harness credential %s for user %s "
                        "(KEK rotated?); falling back to the deployment credential",
                        row.name,
                        user_id,
                    )
            return resolved
