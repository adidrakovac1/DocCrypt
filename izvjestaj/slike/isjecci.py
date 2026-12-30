"""Cut the application screenshots into the panels used in the paper.

Run from anywhere: python slike/isjecci.py (needs Pillow).
"""

from pathlib import Path

from PIL import Image

HERE = Path(__file__).parent

# output name: (screenshot, (left, top, right, bottom) in pixels)
CROPS = {
    "home-nacin": ("app-home", (40, 290, 800, 486)),
    "home-prozori": ("app-home", (50, 1348, 1040, 1526)),
    "alice-uredjaji": ("app-alice", (108, 458, 1172, 602)),
    "alice-veza": ("app-alice", (1292, 384, 2250, 784)),
    "alice-ishodi": ("app-alice", (676, 1132, 2314, 1302)),
    "eve-uredjaji": ("app-eve", (46, 318, 1180, 454)),
    "eve-zamka": ("app-eve", (1236, 318, 2196, 584)),
    "eve-paketi": ("app-eve", (326, 956, 1700, 1126)),
    "eve-dugmad-1": ("app-eve", (46, 1246, 1240, 1374)),
    "eve-dugmad-2": ("app-eve", (1240, 1246, 2314, 1374)),
    "eve-detalji": ("app-eve", (64, 1436, 1760, 1646)),
}

if __name__ == "__main__":
    for name, (source, box) in CROPS.items():
        with Image.open(HERE / f"{source}.png") as image:
            image.convert("RGB").crop(box).save(HERE / f"{name}.png", optimize=True)
