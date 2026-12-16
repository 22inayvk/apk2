"""Generate the glowing cyan NOIR22 desktop application icon (.ico and .png)."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw


def generate_noir22_icon(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    size = 256
    img = Image.new("RGBA", (size, size), (6, 8, 12, 255))
    draw = ImageDraw.Draw(img)

    # Outer holographic ring
    draw.ellipse((16, 16, size - 16, size - 16), outline=(0, 229, 255, 255), width=10)
    # Inner blue ring
    draw.ellipse((44, 44, size - 44, size - 44), outline=(59, 130, 246, 220), width=6)
    # Core cyan orb
    draw.ellipse((78, 78, size - 78, size - 78), fill=(0, 229, 255, 235))
    draw.ellipse((98, 98, size - 98, size - 98), fill=(10, 18, 30, 255))
    draw.ellipse((114, 114, size - 114, size - 114), fill=(0, 229, 255, 255))

    png_path = out_dir / "noir22_icon.png"
    ico_path = out_dir / "noir22.ico"
    img.save(png_path, format="PNG")
    img.save(ico_path, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    generate_noir22_icon(root / "noir22_ui")
    print("Generated noir22.ico and noir22_icon.png")
