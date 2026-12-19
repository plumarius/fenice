"""Build the fenice logo files: the mark, plus the name and slogan as paths.

usage: lockup.py FONT.ttf OUTDIR
"""
import os
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

import mark

INK = "#1F1F24"
GRAY = "#8A8F9C"
INK_DARK = "#F4F4F5"
GRAY_DARK = "#A1A6B3"
BG_DARK = "#18181B"


def load(path, weight):
    f = TTFont(path)
    return instantiateVariableFont(f, {"wght": weight})


def text_path(font, text, size, tracking=0.0):
    """Return (svg path d, width, cap height) for text at baseline y=0."""
    gs = font.getGlyphSet()
    cmap = font.getBestCmap()
    upm = font["head"].unitsPerEm
    k = size / upm
    pen = SVGPathPen(gs)
    x = 0.0
    for ch in text:
        name = cmap[ord(ch)]
        g = gs[name]
        tp = TransformPen(pen, (k, 0, 0, -k, x, 0))
        g.draw(tp)
        x += g.width * k + tracking * size
    x -= tracking * size
    return pen.getCommands(), x


def mark_group(cs, ox, oy, k=1.0):
    out = [f'<g transform="translate({ox:.2f} {oy:.2f}) scale({k})">']
    for col in (mark.YELLOW, mark.ORANGE, mark.RED, mark.TAIL):
        pts = [mark.hexagon(x, y, mark.S * mark.GAP * k) for x, y, c, k in cs if c == col]
        fill = mark.RED if col == mark.TAIL else col
        out.append(f'<g fill="{fill}">' + "".join(f'<polygon points="{p}"/>' for p in pts) + "</g>")
    out.append("</g>")
    return "".join(out)


def bounds(cs):
    xs = [x for x, _, _, _ in cs]
    ys = [y for _, y, _, _ in cs]
    r = mark.S
    return min(xs) - r, min(ys) - r, max(xs) + r, max(ys) + r


def write(path, w, h, body, bg=None):
    rect = f'<rect width="{w:.0f}" height="{h:.0f}" fill="{bg}"/>' if bg else ""
    with open(path, "w") as f:
        f.write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {h:.0f}" width="{w:.0f}" height="{h:.0f}">{rect}{body}</svg>\n')


def main(font_path, outdir):
    os.makedirs(outdir, exist_ok=True)
    name_font = load(font_path, 500)
    slogan_font = load(font_path, 400)
    cs = mark.cells()
    x0, y0, x1, y1 = bounds(cs)
    mw, mh = x1 - x0, y1 - y0

    # Mark only, transparent, with a small margin.
    pad = 8
    write(f"{outdir}/fenice-mark.svg", mw + 2 * pad, mh + 2 * pad,
          mark_group(cs, pad - x0, pad - y0))

    # Vertical lockup: mark, name, slogan.
    name_d, name_w = text_path(name_font, "fenice", 96, tracking=-0.01)
    slog_d, slog_w = text_path(slogan_font, "One project, one VM.", 34, tracking=0.0)
    MK = 1.7
    W = max(mw * MK, name_w, slog_w) + 2 * 40
    top = 40
    name_base = top + mh * MK + 40 + 70
    slog_base = name_base + 62
    H = slog_base + 40

    def lockup(ink, gray):
        return (mark_group(cs, (W - mw * MK) / 2 - x0 * MK, top - y0 * MK, MK)
                + f'<path fill="{ink}" transform="translate({(W - name_w) / 2:.2f} {name_base:.2f})" d="{name_d}"/>'
                + f'<path fill="{gray}" transform="translate({(W - slog_w) / 2:.2f} {slog_base:.2f})" d="{slog_d}"/>')

    write(f"{outdir}/fenice-logo.svg", W, H, lockup(INK, GRAY))
    # Transparent, for dark pages such as GitHub in dark mode.
    write(f"{outdir}/fenice-logo-dark.svg", W, H, lockup(INK_DARK, GRAY_DARK))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
