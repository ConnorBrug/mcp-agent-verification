"""Build the fallback demo recording for the final talk from real captures.

Inputs, all produced on the same commit (see README.md in this folder):
  example.ansi, demo.ansi   terminal output of `make example` and `make demo`, captured with a
                            pseudo terminal so the colors are kept (script -qc "make example" /dev/null)
  v0.png v1.png v2.png      headless Chrome captures of docs/demo/index.html at #step=0, 1, 2
  c1.png c2.png             docs/check/index.html at #preset=mcp and #preset=mcp&policy=100

Output: demo-recording.gif plus two stills for the backup slide (demo-terminal.png, demo-viewer.png).

Usage:  python make_recording.py <folder with the inputs>
Needs Pillow and the Consolas font (Windows). Nothing here runs the tools again: it only lays out
what they printed.
"""
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1320, 960
BG, FG, DIM = "#0f1419", "#e6e6e6", "#8a94a3"
RED, GREEN, BLUE = "#ff6b6b", "#5fd38d", "#7aa7ff"
SIZE, LINE, LEFT, TOP = 22, 31, 28, 84
FONT = ImageFont.truetype("consola.ttf", SIZE)
BOLD = ImageFont.truetype("consolab.ttf", SIZE)
SMALL = ImageFont.truetype("consola.ttf", 18)
SGR = re.compile(r"\x1b\[([0-9;]*)m")


def spans(line):
    """Split one line with ANSI color codes into (text, color, bold) pieces."""
    out, color, bold, pos = [], FG, False, 0
    for m in SGR.finditer(line):
        if m.start() > pos:
            out.append((line[pos:m.start()], color, bold))
        for code in (m.group(1) or "0").split(";"):
            if code in ("", "0"):
                color, bold = FG, False
            elif code == "1":
                bold = True
            elif code == "2":
                color = DIM
            elif code == "31":
                color = RED
            elif code == "32":
                color = GREEN
        pos = m.end()
    if pos < len(line):
        out.append((line[pos:], color, bold))
    return out


def terminal(command, lines, note):
    """One frame: a terminal window with the command, the lines printed so far, and a caption."""
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 46], fill="#1c2430")
    for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        d.ellipse([18 + 26 * i, 15, 34 + 26 * i, 31], fill=c)
    d.text((W // 2, 23), note, font=SMALL, fill=DIM, anchor="mm")
    d.text((LEFT, TOP - LINE - 6), "$ ", font=BOLD, fill=BLUE)
    d.text((LEFT + d.textlength("$ ", font=BOLD), TOP - LINE - 6), command, font=BOLD, fill=FG)
    y = TOP
    for line in lines:
        x = LEFT
        for text, color, bold in spans(line.rstrip("\r\n")):
            f = BOLD if bold else FONT
            d.text((x, y), text, font=f, fill=color)
            x += d.textlength(text, font=f)
        y += LINE
    return im


def fit(path):
    """A browser capture on the same canvas."""
    im = Image.open(path).convert("RGB")
    if im.size != (W, H):
        im.thumbnail((W, H))
        canvas = Image.new("RGB", (W, H), "white")
        canvas.paste(im, ((W - im.width) // 2, (H - im.height) // 2))
        im = canvas
    return im


def main(folder):
    folder = Path(folder)
    read = lambda name: (folder / name).read_text(encoding="utf-8", errors="replace").splitlines()
    example = [l for l in read("example.ansi") if "make[" not in l and "python" not in l]
    demo = [l for l in read("demo.ansi") if "make[" not in l and "python" not in l]
    cut = next(i for i, l in enumerate(demo) if "Summary per LLM" in l)
    frames = [
        (terminal("make example", [], "nuXmv, live"), 900),
        (terminal("make example", example, "nuXmv, live: the rent scam"), 7000),
        (fit(folder / "v0.png"), 1500),
        (fit(folder / "v1.png"), 3000),
        (fit(folder / "v2.png"), 4500),
        (fit(folder / "c1.png"), 4500),
        (fit(folder / "c2.png"), 4000),
        (terminal("make demo", demo[:27], "nuXmv on every model in the repo (top of the output)"), 3500),
        (terminal("make demo", demo[cut:cut + 27], "nuXmv on every model in the repo (end of the output)"), 6000),
    ]
    out = Path(__file__).resolve().parent
    images = [f.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for f, _ in frames]
    images[0].save(out / "demo-recording.gif", save_all=True, append_images=images[1:],
                   duration=[ms for _, ms in frames], loop=0, optimize=True)
    frames[1][0].save(out / "demo-terminal.png")
    frames[4][0].save(out / "demo-viewer.png")
    print("wrote demo-recording.gif,", len(frames), "frames,", sum(ms for _, ms in frames) / 1000, "s")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
