"""Generate the fenice hexagon phoenix mark as SVG.

Cells sit on a flat-top hexagon grid. Column q, row r; odd columns are
shifted down by half a row. Shape is defined for the right half (q >= 0)
and mirrored, so the mark is exactly symmetric.
"""
import math
import sys

S = 10.0                    # hexagon radius (center to corner)
DX = 1.5 * S                # column spacing
DY = math.sqrt(3) * S       # row spacing
GAP = 0.84                  # drawn radius / grid radius

YELLOW = "#F7A21B"
ORANGE = "#F2611D"
RED = "#D7192A"

TAIL = "tail"
SCALE = {YELLOW: 1.0, ORANGE: 1.0, RED: 0.72, TAIL: 0.86}


def color_at(a, y):
    """a = |column|, y = row position (half rows for odd columns)."""
    # Body: three columns wide, yellow chest, orange belly.
    if a <= 1 and -0.5 <= y <= 1.5:
        return YELLOW
    if a <= 1 and 1.5 < y <= 3.5:
        return ORANGE
    if a == 0 and 3.5 < y <= 4.0:
        return ORANGE
    # Tail: red diamond under the body.
    if 3.5 < y <= 6.0 and a <= 1 and not (a == 0 and y <= 4.0):
        return TAIL
    if a == 0 and 6.0 < y <= 7.0:
        return TAIL
    if 5.0 <= y <= 6.0 and a == 2:
        return TAIL
    # Wings: rise steeply from the shoulder to the tip.
    if 2 <= a <= TIP:
        top = -SLOPE * (a - 1.5)
        thick = 4.5 - (a - 2) * (3.0 / (TIP - 2))
        d = y - top
        if y > WING_FLOOR - 0.25 * (a - 2):
            return None
        if 0 <= d < 1.5:
            return YELLOW
        if 1.5 <= d < thick:
            return ORANGE
        if a >= 4 and thick <= d < thick + 2.1:
            return RED
    return None


TIP = 8
WING_FLOOR = 3.0
SLOPE = 0.9

# Head: not mirrored. (column, row, color, scale)
HEAD = [
    (0, -1.0, YELLOW, 1.0),     # neck
    (0, -2.0, YELLOW, 1.0),     # head
    (0.98, -1.72, YELLOW, 0.58),# beak
    (-0.92, -2.55, YELLOW, 0.6),# crest
    (-1.68, -3.1, YELLOW, 0.44),# crest tip
]


def hexagon(cx, cy, r):
    pts = []
    for i in range(6):
        ang = math.radians(60 * i)
        pts.append(f"{cx + r * math.cos(ang):.2f},{cy + r * math.sin(ang):.2f}")
    return " ".join(pts)


def cells():
    out = []
    for q in range(-13, 14):
        for r in range(-8, 10):
            y = r + (0.5 if q % 2 else 0.0)
            c = color_at(abs(q), y)
            if c:
                out.append((q * DX, y * DY, c, SCALE[c]))
    for q, y, c, k in HEAD:
        out.append((q * DX, y * DY, c, k))
    return out


def svg(cs, pad=12):
    xs = [x for x, _, _, _ in cs]
    ys = [y for _, y, _, _ in cs]
    x0, x1 = min(xs) - S - pad, max(xs) + S + pad
    y0, y1 = min(ys) - S - pad, max(ys) + S + pad
    w, h = x1 - x0, y1 - y0
    lines = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{x0:.1f} {y0:.1f} {w:.1f} {h:.1f}" width="{w:.0f}" height="{h:.0f}">']
    for col in (YELLOW, ORANGE, RED, TAIL):
        pts = [hexagon(x, y, S * GAP * k) for x, y, c, k in cs if c == col]
        lines.append(f'  <g fill="{RED if col == TAIL else col}">')
        lines += [f'    <polygon points="{p}"/>' for p in pts]
        lines.append("  </g>")
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(svg(cells()))
