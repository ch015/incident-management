"""Minimum-cost assignment (Hungarian algorithm, O(n^3)) for timeline matching (DESIGN.md §6.3).

``max_matching_min_cost(cost)`` takes a rectangular matrix whose entries are
an integer cost or ``None`` (pair not allowed) and returns the pairs of a
maximum-cardinality matching with the least total cost among those. It pads to
a square matrix and gives forbidden pairs a cost larger than any sum of
allowed costs, so cardinality comes first.
"""

from __future__ import annotations


def _hungarian(a: list[list[int]]) -> list[int]:
    """Square matrix, returns column assigned to each row (e-maxx formulation)."""
    n = len(a)
    inf = float("inf")
    u = [0] * (n + 1)
    v = [0] * (n + 1)
    p = [0] * (n + 1)
    way = [0] * (n + 1)
    for i in range(1, n + 1):
        p[0] = i
        j0 = 0
        minv = [inf] * (n + 1)
        used = [False] * (n + 1)
        while True:
            used[j0] = True
            i0 = p[j0]
            delta = inf
            j1 = 0
            for j in range(1, n + 1):
                if not used[j]:
                    cur = a[i0 - 1][j - 1] - u[i0] - v[j]
                    if cur < minv[j]:
                        minv[j] = cur
                        way[j] = j0
                    if minv[j] < delta:
                        delta = minv[j]
                        j1 = j
            for j in range(n + 1):
                if used[j]:
                    u[p[j]] += delta
                    v[j] -= delta
                else:
                    minv[j] -= delta
            j0 = j1
            if p[j0] == 0:
                break
        while True:
            j1 = way[j0]
            p[j0] = p[j1]
            j0 = j1
            if j0 == 0:
                break
    result = [0] * n
    for j in range(1, n + 1):
        if p[j]:
            result[p[j] - 1] = j - 1
    return result


def max_matching_min_cost(cost: list[list[int | None]]) -> list[tuple[int, int]]:
    rows = len(cost)
    cols = len(cost[0]) if rows else 0
    if rows == 0 or cols == 0:
        return []
    allowed = [c for row in cost for c in row if c is not None]
    if not allowed:
        return []
    big = sum(allowed) + 1
    n = max(rows, cols)
    square = [[big] * n for _ in range(n)]
    for i in range(rows):
        for j in range(cols):
            if cost[i][j] is not None:
                square[i][j] = cost[i][j]  # type: ignore[assignment]
    assignment = _hungarian(square)
    return [(i, j) for i, j in enumerate(assignment) if i < rows and j < cols and cost[i][j] is not None]
