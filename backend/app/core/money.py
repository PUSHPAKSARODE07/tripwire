from __future__ import annotations

from decimal import Decimal


def inr(amount: Decimal) -> str:
    """Indian digit grouping: 485000 becomes 'INR 4,85,000.00'."""
    whole, paise = f"{abs(Decimal(amount)):.2f}".split(".")
    head, tail = whole[:-3], whole[-3:]
    groups = []
    while head:
        groups.insert(0, head[-2:])
        head = head[:-2]
    return f"INR {'-' if amount < 0 else ''}{','.join([*groups, tail])}.{paise}"
