"""Regenerates the AfterQ logo, mark and icon SVGs in docs/brand/.

Not part of the build: run it by hand when the branding changes.

Requirements (not project dependencies):
  - Python 3 with fontTools (`python3 -m pip install fonttools`)
  - IBM Plex Mono SemiBold (SIL OFL 1.1), e.g. from
    https://github.com/IBM/plex/blob/v6.4.0/IBM-Plex-Mono/fonts/complete/ttf/IBMPlexMono-SemiBold.ttf

Usage, from the repository root:
  python3 -I docs/brand/tools/gen_brand.py docs/brand path/to/IBMPlexMono-SemiBold.ttf

The 512 px PNG icon is a rendering of afterq-icon.svg; see docs/brand/README.md.

Geometry: triangle side s, row height s*sqrt(3)/2. A triangle is (strip j, kind, apex x):
strip j lies between rows j and j+1 of the lattice, measured from the hexagon centre;
'A' points up (apex on row j), 'V' points down (apex on row j+1). The facet colours were
sampled from the original artwork.
"""
import math, sys, os
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.boundsPen import BoundsPen

if len(sys.argv) != 3:
    sys.exit('usage: gen_brand.py OUT_DIR IBMPlexMono-SemiBold.ttf')
OUT, FONT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
H = math.sqrt(3) / 2
# (strip j, kind, apex x, dark-bg colour, light-bg colour), sampled from the supplied art.
TRIS = [
 (-2,'A',-1.0,'#40d9d0','#0b8f88'), (-2,'V',-0.5,'#44d0d6','#118993'), (-2,'A',0.0,'#45cfd6','#118893'),
 (-2,'V',0.5,'#4dbce1','#1c7ca9'), (-2,'A',1.0,'#4dbbe2','#1d7ca9'),
 (-1,'A',-1.5,'#40d9d0','#0b8f88'), (-1,'V',-1.0,'#44d0d6','#118993'), (-1,'V',1.0,'#5e95f9','#3463d5'),
 (-1,'A',1.5,'#56a8ee','#296fbf'),
 (0,'V',-1.5,'#4dbce1','#1c7ca9'), (0,'A',-1.0,'#45cfd6','#118893'), (0,'A',1.0,'#5f94f9','#3462d5'),
 (0,'V',1.5,'#638bff','#3a5ce0'),
 (1,'V',-1.0,'#56a9ed','#286fbf'), (1,'A',-0.5,'#56a8ee','#296fbf'), (1,'V',0.0,'#5e95f9','#3463d5'),
 (1,'A',0.5,'#5f94f9','#3462d5'), (1,'V',1.0,'#638bff','#3a5ce0'), (1,'A',1.5,'#5f94f9','#3462d5'),
 (2,'A',1.0,'#5f94f9','#3462d5'), (2,'V',1.5,'#638bff','#3a5ce0'),
]
THEMES = {
  'dark':  dict(text='#e7f0fa', accent='#40d9d0', bg='#101827', tile='#1a2436'),
  'light': dict(text='#101827', accent='#0b7f79', bg='#e7f0fa', tile='#e7f0fa'),
}
def f(v): return ('%.2f' % v).rstrip('0').rstrip('.')

def mark(theme, s, ox, oy):
    """Mark with the hexagon centre at (ox, oy); triangle side s. Bounds: x ±2s, y -2h..+3h."""
    idx = 3 if theme == 'dark' else 4
    out = []
    for j, kind, x, *cols in TRIS:
        top, bot = j * H, (j + 1) * H
        pts = [(x, top), (x - .5, bot), (x + .5, bot)] if kind == 'A' else [(x - .5, top), (x + .5, top), (x, bot)]
        d = 'M' + 'L'.join(f(ox + px * s) + ' ' + f(oy + py * s) for px, py in pts) + 'Z'
        # a hairline stroke in the fill colour closes anti-aliasing seams between facets
        out.append(f'<path d="{d}" fill="{cols[idx-3]}" stroke="{cols[idx-3]}" stroke-width="{f(s*0.012)}" stroke-linejoin="round"/>')
    return '\n  '.join(out)

font = TTFont(FONT); gs = font.getGlyphSet(); cmap = font.getBestCmap(); upm = font['head'].unitsPerEm
def word(theme, x0, top, bottom):
    """'afterq' outlines; f-top at `top`, q-bottom at `bottom`."""
    names = [cmap[ord(c)] for c in 'afterq']
    bp = BoundsPen(gs); gs[names[1]].draw(bp); ftop = bp.bounds[3]
    bp = BoundsPen(gs); gs[names[5]].draw(bp); qbot = bp.bounds[1]
    k = (bottom - top) / (ftop - qbot); base = top + ftop * k
    bp = BoundsPen(gs); gs[names[0]].draw(bp); lsb = bp.bounds[0]
    out, x, end = [], x0 - lsb * k, 0
    for i, n in enumerate(names):
        pen = SVGPathPen(gs, ntos=lambda v: ('%.1f' % v).rstrip('0').rstrip('.'))
        gs[n].draw(TransformPen(pen, (k, 0, 0, -k, x, base)))
        out.append((pen.getCommands(), THEMES[theme]['accent' if i == 5 else 'text']))
        bp = BoundsPen(gs); gs[n].draw(bp); end = x + bp.bounds[2] * k
        x += gs[n].width * k
    return out, end

def svg(w, h, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {f(w)} {f(h)}" width="{f(w)}" height="{f(h)}" role="img" aria-label="{title}">\n'
            f'  <title>{title}</title>\n  {body}\n</svg>\n')

S = 40; k = S / 17  # the supplied lockup was drawn with a 17 px triangle side
for theme in THEMES:
    # mark alone: bounds x ±2s, y -2h..3h
    w, h = 4 * S, 5 * H * S
    open(f'{OUT}/afterq-mark-{theme}.svg', 'w').write(svg(w, h, mark(theme, S, 2 * S, 2 * H * S), 'AfterQ'))
    # lockup, proportions taken from the supplied art (mark centre x 296, text 391..641, text y 72..138)
    mx0 = 296 - 2 * 17  # mark left edge in source px
    my0 = 102.4 - 2 * H * 17
    def X(v): return (v - mx0) * k
    def Y(v): return (v - my0) * k
    glyphs, end = word(theme, X(391), Y(72), Y(138))
    body = mark(theme, S, X(296), Y(102.4)) + '\n  ' + '\n  '.join(f'<path d="{d}" fill="{c}"/>' for d, c in glyphs)
    open(f'{OUT}/afterq-logo-{theme}.svg', 'w').write(svg(math.ceil(end) + 1, math.ceil(max(Y(145), Y(138))) + 1, body, 'AfterQ'))
# app icon: rounded tile, mark centred on its bounding box
T = 512; s = 56
cy = T / 2 - 0.5 * H * s  # bbox centre of mark is at +0.5h from the hex centre
tile = f'<rect width="{T}" height="{T}" rx="{T*0.22:.0f}" fill="{THEMES["dark"]["bg"]}"/>\n  '
open(f'{OUT}/afterq-icon.svg', 'w').write(svg(T, T, tile + mark('dark', s, T / 2, cy), 'AfterQ'))
