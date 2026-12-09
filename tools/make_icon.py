"""Draws the plugin icon (shield + check) as a PNG without third-party libraries."""

import zlib
import struct
import sys
import math

W = H = 128
SS = 4  # supersampling


def inside_poly(x, y, pts):
    c = False
    j = len(pts) - 1
    for i in range(len(pts)):
        xi, yi = pts[i]
        xj, yj = pts[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            c = not c
        j = i
    return c


def shield(t):  # outline points, scale t
    pts = []
    top, bot, left, r = 10, 120, 18, 110
    pts += [(64, top - 2), (r, top + 14), (r, 62)]
    for k in range(21):  # curved bottom right -> tip -> left
        a = k / 20
        pts.append((r - (r - 64) * a, 62 + (bot - 62) * math.sin(a * math.pi / 2)))
    for k in range(21):
        a = k / 20
        pts.append((64 - (64 - left) * a, bot - (bot - 62) * (1 - math.cos(a * math.pi / 2))))
    pts += [(left, 62), (left, top + 14)]
    cx, cy = 64, 64
    return [(cx + (x - cx) * t, cy + (y - cy) * t) for x, y in pts]


outer, inner = shield(1.0), shield(0.84)


def seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - ax - t * dx, py - ay - t * dy)


check = [(44, 66), (58, 80), (86, 50)]

rows = []
for y in range(H):
    row = bytearray([0])
    for x in range(W):
        acc = [0, 0, 0, 0]
        for sy in range(SS):
            for sx in range(SS):
                px, py = x + (sx + 0.5) / SS, y + (sy + 0.5) / SS
                if inside_poly(px, py, outer):
                    if inside_poly(px, py, inner):
                        g = py / H
                        col = (int(30 + 20 * g), int(170 - 50 * g), int(110 - 30 * g))
                    else:
                        col = (16, 110, 70)
                    if min(seg_dist(px, py, *check[0], *check[1]), seg_dist(px, py, *check[1], *check[2])) < 7:
                        col = (255, 255, 255)
                    acc[0] += col[0]
                    acc[1] += col[1]
                    acc[2] += col[2]
                    acc[3] += 255
        n = SS * SS
        a = acc[3] // n
        if a:
            row += bytes([acc[0] * 255 // acc[3], acc[1] * 255 // acc[3], acc[2] * 255 // acc[3], a])
        else:
            row += bytes([0, 0, 0, 0])
    rows.append(bytes(row))


def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)


png = (
    b"\x89PNG\r\n\x1a\n"
    + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0))
    + chunk(b"IDAT", zlib.compress(b"".join(rows), 9))
    + chunk(b"IEND", b"")
)
with open(sys.argv[1], "wb") as out:
    out.write(png)
