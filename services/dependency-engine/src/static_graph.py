"""Static dependency graph G = (V, T) — formula (1), Chapter 2."""
from typing import Set, Tuple


class StaticGraph:
    """G = (V, T), V = {v0, v1, ..., vn-1}, T ⊆ V × V."""

    def __init__(self) -> None:
        self.vertices: Set[str] = set()
        self.edges: Set[Tuple[str, str]] = set()

    def add_vertex(self, v: str) -> None:
        self.vertices.add(v)

    def add_edge(self, src: str, dst: str) -> None:
        self.vertices.update([src, dst])
        self.edges.add((src, dst))

    def remove_edge(self, src: str, dst: str) -> None:
        self.edges.discard((src, dst))

    def neighbors(self, v: str) -> Set[str]:
        return {dst for src, dst in self.edges if src == v}
