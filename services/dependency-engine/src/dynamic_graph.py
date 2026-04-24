"""Dynamic dependency graph GD(ti) — formula (2), Chapter 3."""
from dataclasses import dataclass, field
from typing import List
from .static_graph import StaticGraph


@dataclass
class Snapshot:
    ti: int
    vertices: set
    edges: set


class DynamicGraph(StaticGraph):
    """GD(ti) = G(ti-1), O → S(i-1), ti, 0 ≤ ti ≤ tn-1."""

    def __init__(self) -> None:
        super().__init__()
        self.ti: int = 0
        self.history: List[Snapshot] = []

    def _snapshot(self) -> None:
        self.history.append(Snapshot(self.ti, self.vertices.copy(), self.edges.copy()))

    def add_node(self, v: str) -> None:
        self._snapshot()
        self.add_vertex(v)
        self.ti += 1

    def remove_node(self, v: str) -> None:
        self._snapshot()
        self.vertices.discard(v)
        self.edges = {e for e in self.edges if v not in e}
        self.ti += 1

    def add_edge_timed(self, src: str, dst: str) -> None:
        self._snapshot()
        self.add_edge(src, dst)
        self.ti += 1

    def remove_edge_timed(self, src: str, dst: str) -> None:
        self._snapshot()
        self.remove_edge(src, dst)
        self.ti += 1
