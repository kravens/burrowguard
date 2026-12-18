#!/usr/bin/env python3
"""Generates the Burrowguard art in docs/art (deterministic).

    uv run --with pillow --with fonttools python gen.py docs/art

Pixel art: the scene is painted on a small pixel grid, scaled up with nearest-neighbour and
embedded in the SVG as a PNG, so every viewer shows crisp pixels. The marmot is marmot-sprite.png.
Text is Space Mono Bold (fonts/, SIL OFL 1.1) drawn as vector outlines: GitHub's image proxy loads
no web fonts. Writes banner.svg, logo.svg, favicon.svg and banner.txt (the plain-text banner).
"""
import base64, io, math, os, random, sys

from PIL import Image, ImageDraw

OUT = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
TITLE_FONT = os.path.join(HERE, "fonts", "SpaceMono-Bold.ttf")
SPRITE = Image.open(os.path.join(HERE, "marmot-sprite.png")).convert("RGBA")

INK = (29, 20, 17)
SKY = [(14, 44, 46), (18, 58, 59), (26, 76, 74), (38, 94, 88), (60, 112, 98), (110, 130, 104), (176, 146, 102), (226, 176, 108)]
MOON, MOON_DK = (250, 236, 196), (220, 198, 140)
STAR = (255, 242, 200)
FAR, FAR_SNOW = (54, 92, 96), (176, 204, 200)
NEAR, NEAR_SNOW = (40, 74, 76), (150, 182, 178)
PINE, PINE_DK = (22, 52, 46), (14, 36, 32)
MEADOW = (48, 82, 56)
GRASS, GRASS_LT, GRASS_DK = (104, 142, 70), (142, 178, 88), (72, 104, 52)
SOIL, SOIL_DK = (120, 92, 58), (86, 64, 40)
HOLE = (26, 16, 10)
GOLD, GOLD_DK = (255, 206, 92), (176, 116, 40)
ROCK, ROCK_DK = (168, 164, 152), (116, 112, 104)


def f(v):
    return ("%.1f" % v).rstrip("0").rstrip(".")


def _font():
    from fontTools.ttLib import TTFont
    tt = TTFont(TITLE_FONT)
    return tt, tt.getGlyphSet(), tt.getBestCmap()


def text_path(text, x, y, size, spacing=0.0):
    """SVG path data for text in Space Mono Bold, baseline at y."""
    from fontTools.pens.svgPathPen import SVGPathPen
    from fontTools.pens.transformPen import TransformPen
    tt, glyphs, cmap = _font()
    k = size / tt["head"].unitsPerEm
    pen = SVGPathPen(glyphs, ntos=f)
    for ch in text:
        g = glyphs[cmap[ord(ch)]]
        g.draw(TransformPen(pen, (k, 0, 0, -k, x, y)))
        x += g.width * k + spacing
    return pen.getCommands()


# ---------------------------------------------------------------- pixel painting
BAYER = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]]


def sky(im, top, bottom):
    """Banded dusk gradient with ordered dithering between bands."""
    w, h = im.size
    px = im.load()
    n = len(SKY) - 1
    for y in range(h):
        t = min(max((y - top) / max(bottom - top, 1), 0), 1) * n
        i, fr = int(t), t - int(t)
        for x in range(w):
            px[x, y] = SKY[min(i + (fr * 16 > BAYER[y % 4][x % 4] + .5), n)]


def stars(im, rnd, box, n):
    x0, y0, x1, y1 = box
    px = im.load()
    for _ in range(n):
        x, y = rnd.randrange(x0, x1), rnd.randrange(y0, y1)
        px[x, y] = STAR
        if rnd.random() < .15 and 0 < x < im.width - 1 and 0 < y < im.height - 1:
            for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                px[x + dx, y + dy] = SKY[1]


def disc(d, cx, cy, r, fill):
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=fill)


def moon(im, cx, cy, r):
    d = ImageDraw.Draw(im)
    disc(d, cx, cy, r + 1, INK)
    disc(d, cx, cy, r, MOON)
    for dx, dy, cr in ((-r // 3, -r // 4, max(r // 4, 1)), (r // 3, r // 3, max(r // 5, 1)), (r // 4, -r // 2, max(r // 6, 1))):
        disc(d, cx + dx, cy + dy, cr, MOON_DK)


def ridge(rnd, w, base, amp, n):
    """Jagged mountain line: list of (x, y) peaks and saddles across the width."""
    pts = []
    for k in range(n + 1):
        x = round(k * w / n + rnd.uniform(-w / n / 4, w / n / 4))
        pts.append((x, base - (amp * rnd.uniform(.55, 1) if k % 2 else amp * rnd.uniform(.05, .35))))
    return pts


def mountains(im, pts, fill, snow, snowline):
    d = ImageDraw.Draw(im)
    d.polygon(pts + [(im.width, im.height), (0, im.height)], fill=fill)
    d.line(pts, fill=INK, width=1)
    # snow on the peaks: the part of the polygon above the snow line, ragged
    for (x0, y0), (x1, y1), (x2, y2) in zip(pts, pts[1:], pts[2:]):
        if y1 < y0 and y1 < y2 and y1 < snowline:
            depth = (snowline - y1) * .6
            d.polygon([(x1, y1 + 1), (x1 - depth * (x1 - x0) / max(y0 - y1, 1), y1 + depth),
                       (x1 - 1, y1 + depth * .7), (x1 + 1, y1 + depth), (x1 + depth * (x2 - x1) / max(y2 - y1, 1), y1 + depth)],
                      fill=snow)


def pines(im, rnd, x0, x1, base, hmin, hmax, step):
    d = ImageDraw.Draw(im)
    d.rectangle((x0, base, x1, im.height), fill=MEADOW)  # the alpine meadow the forest stands on
    x = x0
    while x < x1:
        h = rnd.randint(hmin, hmax)
        y = base + rnd.randint(-1, 2)
        w = max(2, h // 3)
        d.polygon([(x, y - h), (x - w, y), (x + w, y)], fill=PINE)
        d.line([(x, y - h), (x + w, y)], fill=PINE_DK)
        x += step + rnd.randint(-1, 2)


def mound(im, rnd, cx, top, half_w, bottom, hole=None):
    """Grassy mound in front: a parabola cap from top at cx to bottom at cx +- half_w."""
    w, h = im.size
    px = im.load()
    surface = {}
    for x in range(w):
        t = (x - cx) / half_w
        y = top + (bottom - top) * t * t if abs(t) <= 1.6 else h
        surface[x] = round(y)
        for yy in range(max(round(y), 0), h):
            depth = yy - y
            c = GRASS_LT if depth < 2 else GRASS if depth < 7 else (SOIL if depth > 16 + 3 * math.sin(x * .4) else GRASS_DK)
            if c == GRASS and BAYER[yy % 4][x % 4] > 13:
                c = GRASS_DK
            px[x, yy] = c
        if 0 <= round(y) - 1 < h:
            px[x, round(y) - 1] = INK
    for _ in range(int(half_w * 1.2)):  # grass blades on the edge
        x = rnd.randrange(0, w)
        y = surface[x] - 1
        if 2 < y < h:
            px[x, y] = GRASS_DK
            px[x, y - 1] = GRASS_LT if rnd.random() < .5 else GRASS
    if hole:
        hx, hy, hr = hole
        d = ImageDraw.Draw(im)
        d.ellipse((hx - hr - 1, hy - hr // 2 - 1, hx + hr + 1, hy + hr // 2 + 1), fill=INK)
        d.ellipse((hx - hr, hy - hr // 2, hx + hr, hy + hr // 2), fill=HOLE)
        d.line([(hx - hr + 1, hy - hr // 2 + 1), (hx + hr - 1, hy - hr // 2 + 1)], fill=SOIL_DK)
    for _ in range(int(half_w / 6)):  # pebbles
        x = rnd.randrange(max(cx - half_w, 0), min(cx + half_w, w - 2))
        y = surface[x] + rnd.randint(6, 14)
        if y < h - 1:
            px[x, y] = ROCK
            px[x + 1, y] = ROCK_DK
    return surface


def arcs(im, cx, cy, radii, a0, a1, width=2):
    """Pixel sound arcs from the mouth, gold with an ink edge."""
    d = ImageDraw.Draw(im)
    box = lambda r: (cx - r, cy - r, cx + r, cy + r)
    for r in radii:
        d.arc(box(r + 1), a0, a1, fill=INK, width=width + 2)
        d.arc(box(r), a0, a1, fill=GOLD, width=width)


def inked(g, w, h):
    """A sprite from a {(x, y): colour} map, with ink in the gaps and a one-pixel ink outline."""
    im = Image.new("RGBA", (w, h))
    px = im.load()
    for (x, y), c in g.items():
        px[x, y] = c + (255,)
    for y in range(h):
        for x in range(w):
            if not px[x, y][3] and any((x + dx, y + dy) in g for dx in (-1, 0, 1) for dy in (-1, 0, 1)):
                px[x, y] = INK + (255,)
    return im


# The apps Burrowguard protects, after their logos (all MIT licensed; see CREDITS.md).
def raspiblitz_berry():
    """The RaspiBlitz berry with its lightning bolt."""
    M, L, D, Y, YL = (186, 0, 92), (236, 92, 150), (132, 0, 66), (255, 222, 0), (255, 246, 160)
    g = {}
    for x0, y0 in ((3, 10), (7, 10), (11, 10), (1, 13), (5, 13), (9, 13), (13, 13), (3, 16), (7, 16), (11, 16), (5, 19), (9, 19)):
        for dy in range(3):
            for dx in range(3):
                if dx in (0, 2) and dy in (0, 2):
                    continue  # round drupelets: no corners
                g[(x0 + dx, y0 + dy)] = L if (dx, dy) == (1, 0) else D if (dx, dy) in ((2, 1), (1, 2)) else M
    bolt = ((9, 1), (10, 1), (8, 2), (9, 2), (7, 3), (8, 3), (6, 4), (7, 4), (8, 4), (9, 4), (10, 4), (9, 5), (10, 5),
            (8, 6), (9, 6), (7, 7), (8, 7), (7, 8))
    for p in bolt:
        g[p] = YL if p in ((9, 1), (8, 2)) else Y
    return inked(g, 17, 23)


def bitcoin_coin():
    """Bitcoin Core: the orange coin with the tilted white B."""
    O, OD, OL, W = (247, 147, 26), (206, 110, 12), (255, 190, 92), (255, 255, 255)
    g = {}
    c, r = 9, 8.6
    for y in range(19):
        for x in range(19):
            d = math.hypot(x - c, y - c)
            if d <= r:
                rim = d > r - 2.2
                g[(x, y)] = OL if rim and x + y - 2 * c < -r * .9 else OD if rim and x + y - 2 * c > r * .9 else O
    B = ("  # #  ", "###### ", " ##   #", " ##   #", " ##### ", " ##   #", " ##   #", "###### ", "  # #  ")
    for j, row in enumerate(B):
        for i, ch in enumerate(row):
            if ch == "#":
                g[(6 + i + (1 if j < 3 else -1 if j > 5 else 0), 5 + j)] = W
    return inked(g, 19, 19)


def lnd_letters():
    """LND: the L, N and D in grey and blues."""
    L1, L2, N1, N2, D1, D2 = (46, 46, 46), (78, 78, 78), (6, 88, 146), (58, 143, 207), (152, 198, 230), (192, 220, 239)
    g = {}
    for y in range(11):
        g[(1, 1 + y)] = g[(2, 1 + y)] = L1
        g[(8, 1 + y)] = g[(9, 1 + y)] = N1
        g[(13, 1 + y)] = g[(14, 1 + y)] = N2
        dx = round(y * 5 / 10)
        for x in (dx, dx + 1):
            g[(8 + min(x, 6), 1 + y)] = N2 if x > 1 else N1
        g[(16, 1 + y)] = g[(17, 1 + y)] = D1
    for x in range(3, 7):
        g[(x, 10)] = g[(x, 11)] = L2
    for x in range(18, 21):
        g[(x, 1)] = g[(x, 2)] = g[(x, 10)] = g[(x, 11)] = D2
    for y in range(3, 10):
        g[(21, 1 + y)] = g[(22, 1 + y)] = D2
    g[(21, 2)] = g[(21, 10)] = D2
    return inked(g, 24, 13)


APPS = (bitcoin_coin, lnd_letters, raspiblitz_berry)


def bundle(im, x_end, surface, gap=2):
    """The app logos side by side on the grass, the last one ending at column x_end."""
    sprites = [fn() for fn in APPS]
    x = x_end - sum(s.width for s in sprites) - gap * (len(sprites) - 1)
    for s in sprites:
        plant(im, s, x, surface)
        x += s.width + gap


def plant(im, sprite, x, surface, sink=3):
    """Stand a sprite on the grass at column x, its base sunk a little, with blades in front of it."""
    base = min(surface[c] for c in range(x, x + sprite.width))
    im.alpha_composite(sprite, (x, base - sprite.height + sink))
    px = im.load()
    for c in range(x + 1, x + sprite.width - 1, 3):
        y = surface[c]
        if 0 < y < im.height:
            px[c, y - 1] = GRASS_LT
            px[c + 1, y - 2] = GRASS


def put(im, sprite, x, y):
    im.alpha_composite(sprite, (x, y))


def mouth_of(sprite):
    """Centre of the pink pixels of the open mouth in the sprite."""
    pts = [(x, y) for y in range(sprite.height // 3) for x in range(sprite.width)
           if sprite.getpixel((x, y))[0] > 200 and sprite.getpixel((x, y))[1] < 160]
    return (sum(p[0] for p in pts) // len(pts), sum(p[1] for p in pts) // len(pts))


def embed(im, scale):
    big = im.resize((im.width * scale, im.height * scale), Image.NEAREST)
    buf = io.BytesIO()
    if big.getextrema()[3][0] == 255:
        big = big.convert("RGB")
    big.quantize(colors=64, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE).save(buf, "PNG", optimize=True) \
        if big.mode == "RGB" else big.save(buf, "PNG", optimize=True)
    return (f'<image width="{big.width}" height="{big.height}" image-rendering="pixelated" style="image-rendering:pixelated" '
            f'href="data:image/png;base64,{base64.b64encode(buf.getvalue()).decode()}"/>')


def svg_head(w, h, desc):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-labelledby="t d">\n'
            f'  <title id="t">Burrowguard</title>\n  <desc id="d">{desc}</desc>\n')


# ---------------------------------------------------------------- banner
def banner():
    rnd = random.Random(7)
    S, W, H = 4, 320, 160
    im = Image.new("RGBA", (W, H))
    sky(im, 0, 112)
    stars(im, rnd, (0, 0, W, 70), 70)
    moon(im, 292, 24, 10)
    mountains(im, ridge(random.Random(3), W, 104, 46, 12), FAR, FAR_SNOW, 80)
    mountains(im, ridge(random.Random(8), W, 120, 30, 9), NEAR, NEAR_SNOW, 100)
    pines(im, rnd, 0, W, 126, 6, 14, 5)
    mx, my = 196, 54
    put(im, SPRITE, mx, my)
    surface = mound(im, rnd, 228, 134, 170, 170, hole=(284, 148, 9))
    bundle(im, 190, surface)
    mo = mouth_of(SPRITE)
    arcs(im, mx + mo[0] + 2, my + mo[1] - 2, (12, 20, 28), -70, 5)
    o = [svg_head(W * S, H * S, "Pixel art: the screaming hoary marmot stands on its mound at dusk, head thrown back, "
                  "mouth wide open, sound waves coming out of its mouth, pine forest and snowy peaks behind it. "
                  "On the grass beside it stand the Bitcoin Core, LND and RaspiBlitz logos. "
                  "Beside it the title Burrowguard and the line: the underground keeps watch."), embed(im, S)]
    d = text_path("BURROWGUARD", 64, 236, 72, 2)
    o.append(f'<path d="{d}" fill="#1d1411" transform="translate(8 8)"/>')
    o.append(f'<path d="{d}" fill="#ffce5c" stroke="#1d1411" stroke-width="5" stroke-linejoin="miter" paint-order="stroke"/>')
    o.append(f'<path d="{text_path("THE UNDERGROUND KEEPS WATCH.", 68, 296, 24, 1)}" fill="#fff6dc" stroke="#1d1411" '
             f'stroke-width="5" stroke-linejoin="miter" paint-order="stroke"/>')
    o.append("</svg>")
    return "\n".join(o)


# ---------------------------------------------------------------- logo
def logo():
    rnd = random.Random(11)
    S, N = 4, 128
    im = Image.new("RGBA", (N, N))
    sky(im, 0, 92)
    stars(im, rnd, (0, 0, N, 50), 24)
    moon(im, 26, 28, 7)
    mountains(im, ridge(random.Random(4), N, 92, 30, 6), FAR, FAR_SNOW, 74)
    pines(im, rnd, 0, N, 100, 5, 10, 5)
    mx, my = 40, 24
    put(im, SPRITE, mx, my)
    surface = mound(im, rnd, 68, 106, 70, 122)
    bundle(im, 98, {x: 114 for x in range(N)})  # in front of the marmot: it stands guard behind its apps
    mo = mouth_of(SPRITE)
    arcs(im, mx + mo[0] + 2, my + mo[1] - 2, (9, 15, 21), -70, 5)
    # round badge: clear outside the circle, two-pixel ink ring
    c, r = (N - 1) / 2, N / 2 - 3
    px = im.load()
    for y in range(N):
        for x in range(N):
            dist = math.hypot(x - c, y - c)
            if dist > r + 2:
                px[x, y] = (0, 0, 0, 0)
            elif dist > r:
                px[x, y] = INK + (255,)
    o = [svg_head(N * S, N * S, "Round pixel-art badge: the screaming hoary marmot on its mound, head thrown back and "
                  "mouth wide open, sound waves coming out of its mouth, under a dusk sky with a moon and snowy peaks; "
                  "in front of it the Bitcoin Core, LND and RaspiBlitz logos."),
         embed(im, S), "</svg>"]
    return "\n".join(o)


# ---------------------------------------------------------------- favicon
def favicon():
    """Head and shoulders only: a whole marmot is a smudge at 16 px."""
    N = 32
    im = Image.new("RGBA", (N, N))
    sky(im, -40, 40)
    mo = mouth_of(SPRITE)
    put(im, SPRITE, 8 - mo[0] + 14, 4)
    arcs(im, 22 + 2, 4 + mo[1] - 2, (5, 9), -70, 5, width=1)
    c, r = (N - 1) / 2, N / 2 - 1
    px = im.load()
    for y in range(N):
        for x in range(N):
            dist = math.hypot(x - c, y - c)
            if dist > r + 1:
                px[x, y] = (0, 0, 0, 0)
            elif dist > r:
                px[x, y] = INK + (255,)
    return "\n".join([svg_head(64, 64, "Pixel-art head of the screaming hoary marmot, mouth wide open."), embed(im, 2), "</svg>"])


# ---------------------------------------------------------------- plain-text banner
def ascii_banner(cols=30):
    """The sprite as text (dark on light, as GitHub shows code), sound marks out of the mouth, the figlet title."""
    ramp = "@%#*+=-:. "
    rows_n = round(SPRITE.height * cols / SPRITE.width / 2)  # a character cell is about twice as tall as wide
    sp = SPRITE.resize((cols, rows_n), Image.BOX)
    rows = []
    for y in range(rows_n):
        line = ""
        for x in range(cols):
            r, g, b, a = sp.getpixel((x, y))
            if a < 110:
                line += " "
            elif r > 170 and g < 150:
                line += "O"  # the open mouth
            else:
                lum = (.3 * r + .59 * g + .11 * b) / 255
                line += ramp[min(int(lum * (len(ramp) - 1)), len(ramp) - 2)]
        rows.append(line.rstrip())
    mx, my = mouth_of(SPRITE)
    mr = my * rows_n // SPRITE.height
    edge = max(len(rows[r]) for r in range(max(mr - 4, 0), mr + 2))
    for k in range(3):  # a fan of sound marks rising to the upper right, clear of the head
        for i, row in enumerate((mr - 1 - k, mr - k, mr + 1 - k)):
            if 0 <= row < len(rows):
                col = edge + 2 + 4 * k + (i == 1)
                rows[row] = rows[row].ljust(col) + ")"
    shout = mr - 4  # the meme marmot shouts "ALAAAAAAN"; this one calls for its node
    if shout >= 0:
        rows[shout] = rows[shout].ljust(edge + 3) + "AAALND!"
    # the apps it protects, standing on the grass left of the marmot: Bitcoin Core, LND, RaspiBlitz
    coin = [" .-----.", "/  |_|  \\", "|  |_)  |", "|  |_)  |", "\\  | |  /", " '-----'"]
    lnd = [" _    _  _ ___", "| |  | \\| |   \\", "| |__| .` | |) |", "|____|_|\\_|___/"]
    berry = ["   _/|", "  /_ /", "   //", " .oOo.", "(oOoOo)", "(OoOoO)", " (oOo)", "  `o'"]
    tall = max(map(len, (coin, lnd, berry)))
    block = [""] * tall
    for art_ in (coin, lnd, berry):
        width = max(map(len, art_))
        lines = [""] * (tall - len(art_)) + art_
        block = [(b + "  " if b else "").ljust(len(block[0]) + 2 if block[0] else 0) + l.ljust(width) for b, l in zip(block, lines)]
    pad = max(map(len, block)) + 2
    art = [" " * pad + r for r in rows]
    for k, line in enumerate(block):
        i = len(art) - tall + k
        art[i] = (" " + line).ljust(pad) + art[i][pad:]
    art.append(",,\\|/,,..,,\\|/,,,,..,,,,,\\|/,,..,,\\|/,,..,,,,\\|/,,..,,\\|/,,,..,,\\|/,,")
    width = max(map(len, art))
    title = [
        " ___ _   _ ___ ___  _____      _____ _   _  _   ___ ___",
        "| _ ) | | | _ \\ _ \\/ _ \\ \\    / / __| | | |/_\\ | _ \\   \\",
        "| _ \\ |_| |   /   / (_) \\ \\/\\/ / (_ | |_| / _ \\|   / |) |",
        "|___/\\___/|_|_\\_|_\\\\___/ \\_/\\_/ \\___|\\___/_/ \\_\\_|_\\___/",
    ]
    tag = "the underground keeps watch"
    title = [" " * ((width - 57) // 2) + t for t in title]
    text = "\n".join(art + [""] + title + ["", " " * ((width - len(tag)) // 2) + tag])
    assert text.isascii() and max(map(len, text.split("\n"))) <= 78
    return text


for name, fn in (("banner", banner), ("logo", logo), ("favicon", favicon)):
    with open(f"{OUT}/{name}.svg", "w") as fh:
        fh.write(fn() + "\n")
with open(f"{OUT}/banner.txt", "w") as fh:
    fh.write(ascii_banner() + "\n")
