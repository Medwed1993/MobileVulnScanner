"""Test set formation via Euler-Venn diagrams — Chapter 2."""
from typing import Set


class EulerVennBuilder:
    """Builds test case sets K using Euler-Venn diagram logic."""

    def __init__(self) -> None:
        self.sets: dict[str, Set[str]] = {}

    def add_criterion(self, name: str, tests: Set[str]) -> None:
        self.sets[name] = tests

    def union(self, *names: str) -> Set[str]:
        result: Set[str] = set()
        for name in names:
            result |= self.sets.get(name, set())
        return result

    def intersection(self, *names: str) -> Set[str]:
        sets = [self.sets.get(n, set()) for n in names]
        if not sets:
            return set()
        result = sets[0]
        for s in sets[1:]:
            result = result & s
        return result

    def difference(self, a: str, b: str) -> Set[str]:
        return self.sets.get(a, set()) - self.sets.get(b, set())
