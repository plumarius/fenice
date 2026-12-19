"""Small-size icon: the logo's phoenix with about a quarter of the cells.

The cells are placed by hand on the same flat-top grid as the logo (odd
columns are half a row lower). The wings rise at the logo's angle, with a
yellow top edge, orange inside and red feathers under them; the body, the
red tail and the head with beak and crest match the logo.
"""
from mark import YELLOW, ORANGE, RED, DX, DY

# Right half and center column; columns q > 0 are mirrored.
# (column, row): color
HALF = {
    (0, 0): YELLOW, (0, 1): ORANGE, (0, 2): RED, (0, 3): RED,
    (1, -0.5): YELLOW, (1, 0.5): ORANGE, (1, 1.5): ORANGE, (1, 2.5): RED,
    (2, -1): YELLOW, (2, 0): ORANGE, (2, 1): RED,
    (3, -2.5): YELLOW, (3, -1.5): ORANGE, (3, -0.5): ORANGE, (3, 0.5): RED,
    (4, -3): YELLOW, (4, -2): ORANGE, (4, -1): RED,
    (5, -4.5): YELLOW, (5, -3.5): RED,
}
SCALE = {YELLOW: 1.0, ORANGE: 1.0, RED: 0.8}

# Not mirrored: (column, row, color, scale)
HEAD = [
    (0, -1.05, YELLOW, 0.9),     # head
    (0.66, -0.95, YELLOW, 0.45), # beak
    (-0.62, -1.4, YELLOW, 0.5),  # crest
]


def cells():
    out = []
    for (q, y), c in HALF.items():
        for side in ((q, -q) if q else (q,)):
            out.append((side * DX, y * DY, c, SCALE[c]))
    for q, y, c, k in HEAD:
        out.append((q * DX, y * DY, c, k))
    return out
