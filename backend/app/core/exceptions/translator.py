"""Exception translators for Sentinel SIEM.

Provides translation between technical error messages and
user-friendly messages. Supports localization extension points
for future internationalization.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import SentinelException


class MessageTranslator:
    """Translates technical error messages to user-friendly messages.

    Provides a clean separation between internal error messages
    (for developers) and external messages (for users).

    Supports localization extension points for future i18n.

    Example:
        translator = MessageTranslator()
        user_msg = translator.translate(my_exception)
    """

    def __init__(self, locale: str = "en") -> None:
        """Initialize the translator.

        Args:
            locale: The target locale (default: "en").
        """
        self._locale = locale
        self._overrides: dict[str, dict[str, str]] = {}

    def translate(
        self,
        exc: SentinelException,
        locale: str | None = None,
    ) -> str:
        """Translate an exception to a user-friendly message.

        Args:
            exc: The enterprise exception to translate.
            locale: Override the default locale.

        Returns:
            The user-friendly message.
        """
        target_locale = locale or self._locale

        # Check for locale-specific override
        overrides = self._overrides.get(target_locale, {})
        if exc.error_code and exc.error_code in overrides:
            return overrides[exc.error_code]

        # Fall back to the exception's user_message
        return exc.user_message

    def translate_field_errors(
        self,
        exc: SentinelException,
        locale: str | None = None,
    ) -> dict[str, str]:
        """Translate field-level validation errors.

        Args:
            exc: The validation exception.
            locale: Override the default locale.

        Returns:
            Dictionary mapping field names to user-friendly messages.
        """
        if not hasattr(exc, "errors"):
            return {}

        result: dict[str, str] = {}
        for field_error in exc.errors:
            result[field_error.field] = self.translate_field_message(
                field_error, locale
            )
        return result

    def translate_field_message(
        self,
        field_error: Any,
        locale: str | None = None,
    ) -> str:
        """Translate a single field error to a user-friendly message.

        Args:
            field_error: The field error object.
            locale: Override the default locale.

        Returns:
            The user-friendly field error message.
        """
        # Default translations for common validation codes
        translations: dict[str, dict[str, str]] = {
            "en": {
                "required": "This field is required.",
                "invalid_format": "The value is not in the correct format.",
                "out_of_range": "The value is outside the allowed range.",
                "too_long": "The value is too long.",
                "too_short": "The value is too short.",
                "duplicate": "This value already exists.",
                "invalid_enum": "The value is not one of the allowed options.",
                "invalid_reference": "The referenced item does not exist.",
            },
        }

        target_locale = locale or self._locale
        locale_translations = translations.get(target_locale, translations["en"])
        return locale_translations.get(
            field_error.code, field_error.message
        )

    def add_override(
        self,
        locale: str,
        error_code: str,
        message: str,
    ) -> None:
        """Add a locale-specific message override.

        Args:
            locale: The locale code (e.g., "en", "es", "fr").
            error_code: The error code to override.
            message: The translated message.
        """
        if locale not in self._overrides:
            self._overrides[locale] = {}
        self._overrides[locale][error_code] = message

    @property
    def locale(self) -> str:
        """Return the current locale."""
        return self._locale


# ── Pre-built translators ────────────────────────────────

class DeveloperTranslator(MessageTranslator):
    """Translator for developer-facing messages.

    Returns technical messages suitable for API responses
    consumed by other developers.
    """

    def __init__(self) -> None:
        super().__init__(locale="en")

    def translate(self, exc: SentinelException, locale: str | None = None) -> str:
        """Return the technical error message."""
        return exc.message


class UserTranslator(MessageTranslator):
    """Translator for end-user messages.

    Returns human-friendly messages suitable for UI display.
    """

    def __init__(self) -> None:
        super().__init__(locale="en")

    def translate(self, exc: SentinelException, locale: str | None = None) -> str:
        """Return the user-friendly message."""
        return exc.user_message


# ── Module-level convenience ──────────────────────────────

_default_translator: MessageTranslator | None = None
_developer_translator: DeveloperTranslator | None = None
_user_translator: UserTranslator | None = None


def get_translator() -> MessageTranslator:
    """Get the default message translator."""
    global _default_translator  # noqa: PLW0603
    if _default_translator is None:
        _default_translator = MessageTranslator()
    return _default_translator


def get_developer_translator() -> DeveloperTranslator:
    """Get the developer message translator."""
    global _developer_translator  # noqa: PLW0603
    if _developer_translator is None:
        _developer_translator = DeveloperTranslator()
    return _developer_translator


def get_user_translator() -> UserTranslator:
    """Get the user message translator."""
    global _user_translator  # noqa: PLW0603
    if _user_translator is None:
        _user_translator = UserTranslator()
    return _user_translator
