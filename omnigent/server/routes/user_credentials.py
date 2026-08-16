"""API routes for per-user harness credentials ("bring your own key").

Lets a user store their own Claude / Codex / model credential so the managed
sandbox their sessions run in authenticates as them, instead of everyone
sharing the one key the deployment injected. Values are write-only over this
API: they go in, and only the sandbox launch path ever reads them back.
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from omnigent.errors import ErrorCode, OmnigentError
from omnigent.host.connect import HARNESS_CREDENTIAL_ENV_VARS
from omnigent.server.auth import AuthProvider
from omnigent.server.routes._auth_helpers import require_user
from omnigent.stores.user_credential_store import (
    UserCredentialStore,
    credentials_encryption_available,
)


class HarnessCredentialSummary(BaseModel):
    """
    One stored credential, without its value.

    :param name: The credential's environment-variable name, e.g.
        ``"CLAUDE_CODE_OAUTH_TOKEN"``.
    :param hint: Last four characters of the stored value, e.g. ``"a1b2"``,
        so the UI can distinguish two keys without revealing either.
    :param updated_at: Unix epoch seconds of the last write.
    """

    name: str
    hint: str
    updated_at: int


class HarnessCredentialList(BaseModel):
    """
    The caller's stored credentials plus what this deployment accepts.

    :param data: The caller's stored credentials.
    :param supported: Every credential name the runners forward, so the UI
        offers exactly the set that can actually take effect rather than a
        hardcoded copy that drifts from the harness list.
    """

    data: list[HarnessCredentialSummary]
    supported: list[str]


class HarnessCredentialPutRequest(BaseModel):
    """
    Body of ``PUT /v1/me/harness-credentials/{name}``.

    :param value: The plaintext credential, e.g. a
        ``claude setup-token`` result.
    """

    value: str = Field(min_length=1, max_length=8192)


def _validate_name(name: str) -> str:
    """
    Reject a credential name the runners would never forward.

    Validated against :data:`HARNESS_CREDENTIAL_ENV_VARS` — the exact set the
    host forwards host→runner — rather than a second hand-maintained list. A
    name outside it would store successfully and then silently never reach the
    agent, which is worse than a clear rejection.

    :param name: Candidate environment-variable name.
    :returns: The validated name.
    :raises OmnigentError: 400 when the name is not forwarded to runners.
    """
    if name not in HARNESS_CREDENTIAL_ENV_VARS:
        raise OmnigentError(
            f"{name!r} is not a harness credential this server forwards to "
            "runners; supported names: " + ", ".join(sorted(HARNESS_CREDENTIAL_ENV_VARS)),
            code=ErrorCode.INVALID_INPUT,
        )
    return name


def _require_encryption() -> None:
    """
    Refuse the write path when no encryption key is configured.

    :raises OmnigentError: 400 when the deployment has no KEK, so credentials
        would otherwise be stored in the clear.
    """
    if not credentials_encryption_available():
        raise OmnigentError(
            "this server is not configured to store per-user credentials "
            "(OMNIGENT_CREDENTIALS_KEK is unset)",
            code=ErrorCode.INVALID_INPUT,
        )


def _require_identity(user_id: str | None) -> str:
    """
    Reject a caller with no user identity to hang credentials on.

    A deployment running without auth has exactly one identity — the
    deployment's own credential — so there is nothing per-user to store.

    :param user_id: Identity resolved from the request, or ``None``.
    :returns: The identity.
    :raises OmnigentError: 400 when the server runs without auth.
    """
    if user_id is None:
        raise OmnigentError(
            "per-user credentials require a signed-in user; this server runs without auth",
            code=ErrorCode.INVALID_INPUT,
        )
    return user_id


def create_user_credentials_router(
    *,
    auth_provider: AuthProvider | None = None,
    storage_location: str | None = None,
    store: UserCredentialStore | None = None,
) -> APIRouter:
    """
    Create the per-user harness-credential router.

    :param auth_provider: Auth provider for user identity. ``None`` disables
        auth (single-user / local mode).
    :param storage_location: SQLAlchemy database URI the store binds to.
    :param store: Pre-built store, used instead of *storage_location* (tests).
    :returns: The configured router (mounted under ``/v1``).
    """
    router = APIRouter()
    # Built on first use rather than at construction so a server whose
    # database predates the table still boots and serves everything else.
    _store: list[UserCredentialStore | None] = [store]

    def _resolve_store() -> UserCredentialStore:
        if _store[0] is None:
            if storage_location is None:
                raise OmnigentError(
                    "per-user credentials are unavailable on this server (no database configured)",
                    code=ErrorCode.INVALID_INPUT,
                )
            _store[0] = UserCredentialStore(storage_location)
        return _store[0]

    @router.get("/me/harness-credentials", response_model=HarnessCredentialList)
    async def list_credentials(request: Request) -> HarnessCredentialList:
        """
        List the calling user's stored credentials (names and hints only).

        :param request: The incoming request, carrying the caller's identity.
        :returns: The caller's credentials and the supported name set.
        """
        user_id = _require_identity(require_user(request, auth_provider))
        rows = await asyncio.to_thread(_resolve_store().list_for_user, user_id)
        return HarnessCredentialList(
            data=[
                HarnessCredentialSummary(name=r.name, hint=r.hint, updated_at=r.updated_at)
                for r in rows
            ],
            supported=sorted(HARNESS_CREDENTIAL_ENV_VARS),
        )

    @router.put("/me/harness-credentials/{name}", response_model=HarnessCredentialSummary)
    async def put_credential(
        request: Request, name: str, body: HarnessCredentialPutRequest
    ) -> HarnessCredentialSummary:
        """
        Store or replace one of the calling user's credentials.

        Takes effect on the NEXT managed launch: credentials are baked into a
        runner Pod's Secret at creation, so a session already running keeps the
        credential it started with.

        :param request: The incoming request, carrying the caller's identity.
        :param name: Environment-variable name, e.g.
            ``"CLAUDE_CODE_OAUTH_TOKEN"``.
        :param body: The plaintext value.
        :returns: The stored credential's summary.
        """
        user_id = _require_identity(require_user(request, auth_provider))
        _require_encryption()
        _validate_name(name)
        value = body.value.strip()
        if not value:
            raise OmnigentError("credential value must not be empty", code=ErrorCode.INVALID_INPUT)
        summary = await asyncio.to_thread(_resolve_store().put, user_id, name, value)
        return HarnessCredentialSummary(
            name=summary.name, hint=summary.hint, updated_at=summary.updated_at
        )

    @router.delete("/me/harness-credentials/{name}")
    async def delete_credential(request: Request, name: str) -> dict[str, bool]:
        """
        Delete one of the calling user's credentials.

        :param request: The incoming request, carrying the caller's identity.
        :param name: Environment-variable name to remove.
        :returns: ``{"deleted": <bool>}``.
        """
        user_id = _require_identity(require_user(request, auth_provider))
        deleted = await asyncio.to_thread(_resolve_store().delete, user_id, name)
        return {"deleted": deleted}

    return router
