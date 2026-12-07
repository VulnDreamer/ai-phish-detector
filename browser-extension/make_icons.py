"""Generate the extension icons (Klein blue shield + fish hook).

Standard library only — a tiny rasterizer plus a PNG writer, so the
icons can be regenerated anywhere Python runs:

    python browser-extension/make_icons.py

Why a script instead of committed PNGs? The repository is pushed
through a UTF-8-only channel that cannot carry binary files, so the
PNGs are generated from this text source instead. Run it once after
cloning, before loading the extension in Developer mode.
"""

import math
import os
import struct
import sys
import zlib

KLEIN = (0, 47, 167, 255)      # #002FA7
WHITE = (255, 255, 255, 255)
BLACK = (0, 0, 0, 255)
CLEAR = (0, 0, 0, 0)

# Shield outlines in a 512x512 design space.
OUTER = [(256, 20), (438, 88), (438, 252), (256, 492), (74, 252), (74, 88)]
MIDDLE = [(256, 40), (418, 100), (418, 246), (256, 466), (94, 246), (94, 100)]
INNER = [(256, 78), (384, 128), (384, 240), (256, 424), (128, 240), (128, 128)]


def _in_polygon(x, y, poly):
    inside = False
    n = len(poly)
    for i in range(n):
        x1, y1 = poly[i]
        x2, y2 = poly[(i + 1) % n]
        if (y1 > y) != (y2 > y):
            if x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
                inside = not inside
    return inside


def _dist_segment(x, y, x1, y1, x2, y2):
    dx, dy = x2 - x1, y2 - y1
    length_sq = dx * dx + dy * dy
    t = 0 if length_sq == 0 else max(
        0, min(1, ((x - x1) * dx + (y - y1) * dy) / length_sq))
    px, py = x1 + t * dx, y1 + t * dy
    return math.hypot(x - px, y - py)


def _hook_segments():
    """Fish-hook stroke as a polyline: shank, bend, point (a J)."""
    pts = [(300, 150), (300, 300)]
    # Semicircular bend, centre (228, 300), radius 72, bottom half.
    for deg in range(0, 181, 10):
        rad = math.radians(deg)
        pts.append((228 + 72 * math.cos(rad), 300 + 72 * math.sin(rad)))
    pts.append((156, 258))
    return list(zip(pts, pts[1:]))


HOOK = _hook_segments()


def _pixel(x, y):
    """Colour at design-space point (x, y)."""
    if not _in_polygon(x, y, OUTER):
        return CLEAR
    if not _in_polygon(x, y, MIDDLE):
        return BLACK
    if not _in_polygon(x, y, INNER):
        return KLEIN
    # Bait dot.
    dist_dot = math.hypot(x - 300, y - 128)
    if dist_dot <= 30:
        return KLEIN
    if dist_dot <= 40:
        return BLACK
    # Hook stroke.
    if min(_dist_segment(x, y, seg[0][0], seg[0][1], seg[1][0], seg[1][1])
           for seg in HOOK) <= 17:
        return BLACK
    return WHITE


def render(size, supersample=4):
    """RGBA pixel rows for a size x size icon (box-downsampled)."""
    rows = []
    step = 512 / (size * supersample)
    for row in range(size):
        pixels = []
        for col in range(size):
            totals = [0, 0, 0, 0]
            for sy in range(supersample):
                for sx in range(supersample):
                    x = (col * supersample + sx + 0.5) * step
                    y = (row * supersample + sy + 0.5) * step
                    colour = _pixel(x, y)
                    # Premultiply by alpha so edges blend cleanly.
                    alpha = colour[3] / 255
                    totals[0] += colour[0] * alpha
                    totals[1] += colour[1] * alpha
                    totals[2] += colour[2] * alpha
                    totals[3] += colour[3]
            count = supersample * supersample
            alpha = totals[3] / count
            if alpha == 0:
                pixels.append(CLEAR)
            else:
                scale = 255 / alpha
                pixels.append((
                    min(255, round(totals[0] / count * scale)),
                    min(255, round(totals[1] / count * scale)),
                    min(255, round(totals[2] / count * scale)),
                    round(alpha),
                ))
        rows.append(pixels)
    return rows


def write_png(path, rows):
    height = len(rows)
    width = len(rows[0])
    raw = b"".join(
        b"\x00" + b"".join(struct.pack("4B", *px) for px in row)
        for row in rows
    )

    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(png)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    out_dir = argv[0] if argv else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "icons")
    os.makedirs(out_dir, exist_ok=True)
    for size in (16, 32, 48, 128):
        path = os.path.join(out_dir, f"icon{size}.png")
        write_png(path, render(size))
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
