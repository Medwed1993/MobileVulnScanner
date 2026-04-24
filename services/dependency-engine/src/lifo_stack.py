"""LIFO stack for dynamic test execution — formulas (3-7), Chapter 3."""
from typing import List, Optional


class LIFOStack:
    """L = (vi, vi-1, ..., v0) — LIFO stack over DynamicGraph nodes."""

    def __init__(self) -> None:
        self._stack: List[str] = []

    def push(self, v: str) -> None:
        """push(vi+1): L = (vi+1, vi, ..., v0) — formula (4)."""
        self._stack.append(v)

    def pop(self) -> Optional[str]:
        """pop(vi): L = (vi-1, ..., v0) — formula (5)."""
        return self._stack.pop() if self._stack else None

    def peek(self) -> Optional[str]:
        return self._stack[-1] if self._stack else None

    def is_empty(self) -> bool:
        return len(self._stack) == 0

    def __len__(self) -> int:
        return len(self._stack)

    def __repr__(self) -> str:
        return f"LIFOStack({list(reversed(self._stack))})"
