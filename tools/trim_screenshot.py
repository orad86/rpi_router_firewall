#!/usr/bin/env python3
"""Crop the empty page background off the bottom of a screenshot and shrink it.

    python3 tools/trim_screenshot.py docs/images/status-phone.png [...]

Optional helper for tools/screenshots.sh: needs Pillow (`pip install pillow`),
and quietly does nothing without it. The screenshots are taken in a tall window
because a page's height is not known up front.
"""
import sys

try:
    from PIL import Image, ImageChops
except ImportError:  # no Pillow: keep the full-height image
    sys.exit(0)

MARGIN = 48  # device pixels of breathing room left under the content

for path in sys.argv[1:]:
    img = Image.open(path).convert("RGB")
    bg = Image.new("RGB", img.size, img.getpixel((2, img.height - 2)))
    box = ImageChops.difference(img, bg).getbbox()
    if box:
        img = img.crop((0, 0, img.width, min(img.height, box[3] + MARGIN)))
    # The theme is flat colour: a 256-colour palette is visually identical and
    # several times smaller.
    img.quantize(256, dither=Image.Dither.NONE).save(path, optimize=True)
