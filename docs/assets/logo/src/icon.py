"""Small-size icon: the same phoenix with few, big cells and no fine detail."""
import mark
from mark import YELLOW, ORANGE, RED, DX, DY

# Right half and center, flat-top grid (odd columns are half a row lower).
# (column, row): color
HALF = {
    (0, -2): YELLOW,                                              # head
    (0, -1): YELLOW, (0, 0): YELLOW, (0, 1): ORANGE, (0, 2): ORANGE, (0, 3): RED,
    (1, -0.5): YELLOW, (1, 0.5): ORANGE, (1, 1.5): ORANGE, (1, 2.5): RED,
    (2, -1): YELLOW, (2, 0): ORANGE, (2, 1): RED,
    (3, -2.5): YELLOW, (3, -1.5): ORANGE, (3, -0.5): RED,
    (4, -4): YELLOW, (4, -3): ORANGE,
}


def cells():
    out = []
    for (q, y), c in HALF.items():
        out.append((q * DX, y * DY, c, 1.0))
        if q:
            out.append((-q * DX, y * DY, c, 1.0))
    return out
