"""Generate the brand icons: a generic wall switch with a padlock (not TP-Link's logo).

Usage: python scripts/make_icon.py
Writes custom_components/kasa_tpap/brand/icon.png (256) and icon@2x.png (512).
"""

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "custom_components" / "kasa_tpap" / "brand"


def draw(size: int) -> Image.Image:
    s = size / 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def box(x0, y0, x1, y1):
        return [round(x0 * s), round(y0 * s), round(x1 * s), round(y1 * s)]

    # Wall plate
    d.rounded_rectangle(box(48, 16, 208, 240), radius=round(28 * s), fill=(55, 120, 200, 255))
    d.rounded_rectangle(box(60, 28, 196, 228), radius=round(20 * s), fill=(235, 241, 248, 255))
    # Rocker (top half pressed = on)
    d.rounded_rectangle(box(92, 56, 164, 200), radius=round(14 * s), fill=(200, 212, 226, 255))
    d.rounded_rectangle(box(92, 56, 164, 128), radius=round(14 * s), fill=(255, 255, 255, 255))
    d.ellipse(box(120, 82, 136, 98), fill=(80, 190, 110, 255))  # on LED
    # Padlock badge, bottom right
    d.ellipse(box(150, 150, 240, 240), fill=(30, 40, 60, 255))
    d.arc(
        box(176, 162, 214, 204),
        start=180,
        end=360,
        fill=(255, 255, 255, 255),
        width=max(2, round(7 * s)),
    )
    d.rounded_rectangle(box(170, 182, 220, 222), radius=round(6 * s), fill=(255, 255, 255, 255))
    d.ellipse(box(190, 194, 200, 204), fill=(30, 40, 60, 255))
    return img


OUT.mkdir(parents=True, exist_ok=True)
draw(256).save(OUT / "icon.png", optimize=True)
draw(512).save(OUT / "icon@2x.png", optimize=True)
print("wrote", sorted(p.name for p in OUT.iterdir()))
