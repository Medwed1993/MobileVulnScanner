"""BFS, DFS, Dijkstra, topological sort — Chapter 2."""
from collections import deque
from typing import Dict, List, Optional
from .static_graph import StaticGraph


def bfs(graph: StaticGraph, start: str) -> List[str]:
    visited, queue, order = {start}, deque([start]), []
    while queue:
        node = queue.popleft()
        order.append(node)
        for nb in graph.neighbors(node) - visited:
            visited.add(nb)
            queue.append(nb)
    return order


def dfs(graph: StaticGraph, start: str) -> List[str]:
    visited, stack, order = set(), [start], []
    while stack:
        node = stack.pop()
        if node in visited:
            continue
        visited.add(node)
        order.append(node)
        stack.extend(graph.neighbors(node) - visited)
    return order


def topological_sort(graph: StaticGraph) -> List[str]:
    in_degree: Dict[str, int] = {v: 0 for v in graph.vertices}
    for _, dst in graph.edges:
        in_degree[dst] += 1
    queue = deque(v for v, d in in_degree.items() if d == 0)
    result = []
    while queue:
        node = queue.popleft()
        result.append(node)
        for nb in graph.neighbors(node):
            in_degree[nb] -= 1
            if in_degree[nb] == 0:
                queue.append(nb)
    return result
