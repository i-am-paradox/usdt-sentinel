from typing import TYPE_CHECKING, Any

from guardian.security.invariants import (
    ANTI_FRAUD_EVIDENCE_POLICY,
    FORBIDDEN_SECRET_KEYWORDS,
    ZERO_PRIVATE_KEY_POLICY,
    SecurityInvariantError,
    assert_no_private_keys,
)

if TYPE_CHECKING:
    from guardian.security.callback_service import (
        CallbackAlreadyUsedError,
        CallbackError,
        CallbackExpiredError,
        CallbackNotFoundError,
        CallbackTokenService,
        CallbackUnauthorizedError,
    )
    from guardian.security.telegram_auth import (
        ACCESS_DENIED_MESSAGE,
        PRIVATE_CHAT_ONLY_MESSAGE,
        ROLE_PERMISSIONS,
        PermissionDeniedError,
        TelegramAuthError,
        TelegramAuthService,
        UnauthorizedError,
    )

__all__ = [
    "ACCESS_DENIED_MESSAGE",
    "ANTI_FRAUD_EVIDENCE_POLICY",
    "CallbackAlreadyUsedError",
    "CallbackError",
    "CallbackExpiredError",
    "CallbackNotFoundError",
    "CallbackTokenService",
    "CallbackUnauthorizedError",
    "FORBIDDEN_SECRET_KEYWORDS",
    "PRIVATE_CHAT_ONLY_MESSAGE",
    "ROLE_PERMISSIONS",
    "PermissionDeniedError",
    "SecurityInvariantError",
    "TelegramAuthError",
    "TelegramAuthService",
    "UnauthorizedError",
    "ZERO_PRIVATE_KEY_POLICY",
    "assert_no_private_keys",
    "check_address_lookalike",
    "get_address_poisoning_warning",
    "is_dust_or_zero_transfer",
]


def __getattr__(name: str) -> Any:
    if name in {
        "CallbackAlreadyUsedError",
        "CallbackError",
        "CallbackExpiredError",
        "CallbackNotFoundError",
        "CallbackTokenService",
        "CallbackUnauthorizedError",
    }:
        import guardian.security.callback_service as cs

        return getattr(cs, name)

    if name in {
        "ACCESS_DENIED_MESSAGE",
        "PRIVATE_CHAT_ONLY_MESSAGE",
        "ROLE_PERMISSIONS",
        "PermissionDeniedError",
        "TelegramAuthError",
        "TelegramAuthService",
        "UnauthorizedError",
    }:
        import guardian.security.telegram_auth as ta

        return getattr(ta, name)
    if name in {
        "check_address_lookalike",
        "is_dust_or_zero_transfer",
        "get_address_poisoning_warning",
    }:
        import guardian.security.address_poisoning as ap

        return getattr(ap, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
