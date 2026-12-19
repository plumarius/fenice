import sys
import icon, mark
from lockup import mark_group, bounds, write

cs = icon.cells()
x0, y0, x1, y1 = bounds(cs)
w, h = x1 - x0, y1 - y0
side = max(w, h) * 1.12
ox, oy = (side - w) / 2 - x0, (side - h) / 2 - y0
out = sys.argv[1]
write(f"{out}/fenice-icon.svg", side, side, mark_group(cs, ox, oy))
write(f"{out}/fenice-avatar.svg", side, side, mark_group(cs, ox, oy), bg="#18181B")
