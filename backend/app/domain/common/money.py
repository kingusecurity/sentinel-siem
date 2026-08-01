"""Money value object for Sentinel SIEM.

Future-safe placeholder for financial calculations.
Currently used for licensing and subscription tracking.

Example:
    price = Money(amount=Decimal("99.99"), currency="USD")
    total = price + price
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError


@dataclass(frozen=True)
class Money(ValueObject):
    """Represents a monetary value with currency.

    Attributes:
        amount: The monetary amount as Decimal.
        currency: The ISO 4217 currency code.
    """

    amount: Decimal
    currency: str

    def __post_init__(self) -> None:
        """Validate the money value."""
        if not isinstance(self.amount, Decimal):
            raise ValidationError("Money.amount", "Must be a Decimal")
        if self.amount < 0:
            raise ValidationError("Money.amount", "Cannot be negative")
        if len(self.currency) != 3:
            raise ValidationError("Money.currency", "Must be a 3-letter ISO code")

    def __add__(self, other: Money) -> Money:
        """Add two money values.

        Args:
            other: The other money value.

        Returns:
            A new Money instance with the sum.

        Raises:
            ValidationError: If currencies don't match.
        """
        if self.currency != other.currency:
            raise ValidationError(
                "Money",
                f"Cannot add different currencies: {self.currency} and {other.currency}"
            )
        return Money(amount=self.amount + other.amount, currency=self.currency)

    def __sub__(self, other: Money) -> Money:
        """Subtract two money values.

        Args:
            other: The other money value.

        Returns:
            A new Money instance with the difference.

        Raises:
            ValidationError: If currencies don't match.
        """
        if self.currency != other.currency:
            raise ValidationError(
                "Money",
                f"Cannot subtract different currencies: {self.currency} and {other.currency}"
            )
        return Money(amount=self.amount - other.amount, currency=self.currency)

    def __mul__(self, factor: int | float | Decimal) -> Money:
        """Multiply money by a factor.

        Args:
            factor: The multiplication factor.

        Returns:
            A new Money instance with the product.
        """
        return Money(amount=self.amount * Decimal(str(factor)), currency=self.currency)

    def __gt__(self, other: Money) -> bool:
        """Check if this money is greater than other."""
        if self.currency != other.currency:
            raise ValidationError(
                "Money",
                f"Cannot compare different currencies: {self.currency} and {other.currency}"
            )
        return self.amount > other.amount

    def __lt__(self, other: Money) -> bool:
        """Check if this money is less than other."""
        if self.currency != other.currency:
            raise ValidationError(
                "Money",
                f"Cannot compare different currencies: {self.currency} and {other.currency}"
            )
        return self.amount < other.amount

    def __eq__(self, other: object) -> bool:
        """Check equality."""
        if not isinstance(other, Money):
            return NotImplemented
        return self.amount == other.amount and self.currency == other.currency

    def __hash__(self) -> int:
        """Generate hash."""
        return hash((self.amount, self.currency))

    def __str__(self) -> str:
        """Human-readable string representation."""
        return f"{self.amount} {self.currency}"

    @classmethod
    def zero(cls, currency: str = "USD") -> Money:
        """Create a zero money value.

        Args:
            currency: The currency code.

        Returns:
            A Money instance with zero amount.
        """
        return cls(amount=Decimal("0.00"), currency=currency)

    @classmethod
    def from_cents(cls, cents: int, currency: str = "USD") -> Money:
        """Create money from cents.

        Args:
            cents: The amount in cents.
            currency: The currency code.

        Returns:
            A Money instance.
        """
        return cls(amount=Decimal(str(cents)) / Decimal("100"), currency=currency)

    @property
    def cents(self) -> int:
        """Get the amount in cents."""
        return int(self.amount * Decimal("100"))
