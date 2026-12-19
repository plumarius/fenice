"""GitHub social preview, 1280x640, dark: mark on the left, name and slogan on the right."""
import sys
import mark
from lockup import mark_group, bounds, write, text_path, load, INK_DARK, GRAY_DARK, BG_DARK

font = sys.argv[1]; out = sys.argv[2]
cs = mark.cells()
x0, y0, x1, y1 = bounds(cs)
mw, mh = x1 - x0, y1 - y0
W, H = 1280, 640
k = 380 / mh
name_d, name_w = text_path(load(font, 500), "fenice", 150, tracking=-0.01)
slog_d, slog_w = text_path(load(font, 400), "One project, one VM.", 46)
gap = 70
total = mw * k + gap + max(name_w, slog_w)
left = (W - total) / 2
tx = left + mw * k + gap
body = (mark_group(cs, left - x0 * k, (H - mh * k) / 2 - y0 * k, k)
        + f'<path fill="{INK_DARK}" transform="translate({tx:.1f} {H/2 + 20:.1f})" d="{name_d}"/>'
        + f'<path fill="{GRAY_DARK}" transform="translate({tx + 6:.1f} {H/2 + 95:.1f})" d="{slog_d}"/>')
write(f"{out}/fenice-social.svg", W, H, body, bg=BG_DARK)
