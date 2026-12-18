# -*- coding: utf-8 -*-
"""Generate the feather application icon.

Requires Pillow. Development tool only; generated assets are committed.
Usage: py tools/make_icon.py
"""

import math
import pathlib

from PIL import Image, ImageDraw

SIZE = 512
STEPS = 160
TOP = 30.0
BOTTOM = 486.0
CX = SIZE / 2.0

RESAMPLE = getattr(Image, "Resampling", Image)
OUT = pathlib.Path(__file__).resolve().parent.parent / "phishing_metadata_tool" / "assets"


def width_at(t):
    if t >= 0.90:
        return 4.0
    tt = t / 0.90
    return 120.0 * (math.sin(math.pi * tt) ** 0.78)


def side_width(t, side):
    w = width_at(t)
    if side > 0:
        if 0.40 < t < 0.50:
            w *= 0.45
        elif 0.50 <= t < 0.56:
            w *= 0.82
    else:
        if 0.64 < t < 0.68:
            w *= 0.80
    return w


def build():
    left, right = [], []
    for i in range(STEPS + 1):
        t = i / STEPS
        y = TOP + (BOTTOM - TOP) * t
        left.append((CX - side_width(t, -1), y))
        right.append((CX + side_width(t, 1), y))
    outline = left + list(reversed(right))

    mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(mask).polygon(outline, fill=255)

    gradient = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(gradient)
    top_color = (125, 211, 252)
    bottom_color = (3, 105, 161)
    for y in range(SIZE):
        f = y / (SIZE - 1)
        colour = tuple(
            int(top_color[i] + (bottom_color[i] - top_color[i]) * f) for i in range(3)
        ) + (255,)
        gdraw.line([(0, y), (SIZE, y)], fill=colour)

    feather = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    feather.paste(gradient, (0, 0), mask)

    texture = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    tdraw = ImageDraw.Draw(texture)
    for side in (-1, 1):
        for i in range(5, int(STEPS * 0.90), 3):
            t = i / STEPS
            w = side_width(t, side)
            if w < 7:
                continue
            y = TOP + (BOTTOM - TOP) * t
            tdraw.line(
                [(CX, y), (CX + side * w * 0.95, y - w * 0.33)],
                fill=(3, 105, 161, 110),
                width=2,
            )
    tdraw.line([(CX, TOP + 2), (CX, BOTTOM - 6)], fill=(240, 249, 255, 255), width=5)
    tdraw.line([(CX, BOTTOM - 90), (CX, BOTTOM - 6)], fill=(224, 242, 254, 255), width=6)

    feather = Image.alpha_composite(feather, texture)
    feather = feather.rotate(-38, resample=RESAMPLE.BICUBIC)

    bbox = feather.getbbox()
    if bbox:
        feather = feather.crop(bbox)

    w, h = feather.size
    side_len = max(w, h)
    pad = int(side_len * 0.07)
    canvas = Image.new("RGBA", (side_len + 2 * pad, side_len + 2 * pad), (0, 0, 0, 0))
    canvas.paste(feather, ((canvas.width - w) // 2, (canvas.height - h) // 2), feather)
    return canvas.resize((256, 256), RESAMPLE.LANCZOS)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    final = build()
    final.save(OUT / "feather.png")
    final.save(
        OUT / "feather.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128)],
    )
    print("written:", OUT / "feather.ico")
    print("written:", OUT / "feather.png")


if __name__ == "__main__":
    main()
