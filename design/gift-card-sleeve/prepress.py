"""Turns the RGB PDF from build.js into the two files UPrinting's upload page asks for.

    python3 prepress.py

Reads out/sleeve.rgb.pdf (page 1 outside, page 2 inside) and writes:
    out/moretag-sleeve-outside.pdf   upload to "Outside Artwork"
    out/moretag-sleeve-inside.pdf    upload to "Inside Artwork"

Each is one 4.25 x 6.25 in page (0.125 in bleed on every side), in CMYK, with all text turned into outlines,
so the printer needs no fonts and does no colour conversion of its own.

build.js draws the artwork larger than life (see ZOOM there), so Ghostscript first scales it down to size. It also
converts the colours through its default profiles. Then the brand colours that matter most are replaced with
hand-picked CMYK builds (see BUILDS). The dark text colours lean on black ink, so small type stays sharp even if
the press is slightly out of register.

Needs Ghostscript (gs) and pypdf.
"""
import os
import re
import subprocess
import sys
import tempfile

from pypdf import PdfReader, PdfWriter

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'out')
SRC = os.path.join(OUT, 'sleeve.rgb.pdf')
PAGES = {1: 'moretag-sleeve-outside.pdf', 2: 'moretag-sleeve-inside.pdf'}

# Ghostscript's automatic CMYK for a brand colour -> the build we print instead.
# Each build was picked by rendering candidates through the same profile and keeping the closest (Delta E in brackets).
BUILDS = [
    # ink #22170f, headlines and labels: was 61/68/73/80 (282% ink) [1.2]
    ((0.612, 0.682, 0.733, 0.796), (0.20, 0.30, 0.40, 0.95)),  # [1.1], 185% ink, mostly black
    # soft brown #6d5b4d, small copy: was 49/55/66/29 [0.9], four inks of similar weight
    ((0.494, 0.553, 0.655, 0.286), (0.00, 0.20, 0.30, 0.70)),  # [0.6], no cyan, mostly black
    # dark orange #b8430f, small capitals: was 20/86/100/10 [9.2]
    ((0.196, 0.855, 1.000, 0.102), (0.00, 0.80, 1.00, 0.25)),  # [2.3], no cyan
    # brand orange #ff6b35: was 0/72/85/0 [7.0]; this orange is at the edge of what CMYK can print
    ((0.000, 0.725, 0.847, 0.000), (0.00, 0.75, 0.90, 0.00)),  # [4.2]
]
COLOR = re.compile(rb'(?<![\d.])(\d*\.?\d+) (\d*\.?\d+) (\d*\.?\d+) (\d*\.?\d+) ([kK])(?![\w])')


def gs(*args):
    subprocess.run(['gs', '-q', '-dNOPAUSE', '-dBATCH', '-dSAFER', *args], check=True)


def remap(data, counts):
    def sub(m):
        v = tuple(float(x) for x in m.groups()[:4])
        for i, (auto, build) in enumerate(BUILDS):
            if all(abs(a - b) < 0.004 for a, b in zip(v, auto)):
                counts[i] += 1
                return ('%g %g %g %g ' % build).encode() + m.group(5)
        return m.group(0)
    return COLOR.sub(sub, data)


def streams(writer):
    """Every content stream: page contents, and the forms and patterns they draw."""
    seen = set()

    def walk(res):
        res = res.get_object() if res is not None else {}
        for key in ('/XObject', '/Pattern'):
            for ref in res.get(key, {}).values():
                obj = ref.get_object()
                if id(obj) in seen:
                    continue
                seen.add(id(obj))
                if hasattr(obj, 'get_data'):
                    yield obj
                yield from walk(obj.get('/Resources'))

    for page in writer.pages:
        contents = page['/Contents'].get_object()
        for c in (contents if isinstance(contents, list) else [contents]):
            yield c.get_object()
        yield from walk(page.get('/Resources'))


def check(path):
    """What a print shop's preflight would look at."""
    r = PdfReader(path)
    assert len(r.pages) == 1, 'expected one page'
    box = r.pages[0].mediabox
    size = (round(float(box.width) / 72, 3), round(float(box.height) / 72, 3))
    assert size == (4.25, 6.25), f'page is {size} in'
    problems, inks = [], []

    def walk(res):
        res = res.get_object() if res is not None else {}
        if res.get('/Font'):
            problems.append('fonts')
        for gs_ in res.get('/ExtGState', {}).values():
            g = gs_.get_object()
            if float(g.get('/CA', 1)) < 1 or float(g.get('/ca', 1)) < 1 or g.get('/SMask', '/None') != '/None':
                problems.append('transparency')
        for key in ('/XObject', '/Pattern'):
            for ref in res.get(key, {}).values():
                obj = ref.get_object()
                if obj.get('/Subtype') == '/Image':
                    problems.append('image')
                if hasattr(obj, 'get_data'):
                    scan(obj.get_data())
                walk(obj.get('/Resources'))

    def scan(data):
        if re.search(rb'(?<![\w.])(\d*\.?\d+ ){3}(rg|RG)(?![\w])', data):
            problems.append('RGB colour')
        inks.extend(sum(float(x) for x in m.groups()[:4]) for m in COLOR.finditer(data))

    page = r.pages[0]
    contents = page['/Contents'].get_object()
    for c in (contents if isinstance(contents, list) else [contents]):
        scan(c.get_object().get_data())
    walk(page.get('/Resources'))
    if problems:
        raise SystemExit(f'{os.path.basename(path)}: ' + ', '.join(sorted(set(problems))))
    return size, max(inks) * 100


def main():
    if not os.path.exists(SRC):
        sys.exit('Run node build.js first: out/sleeve.rgb.pdf is missing.')
    with tempfile.TemporaryDirectory() as tmp:
        for page, name in PAGES.items():
            raw, mapped, final = (os.path.join(tmp, f'{page}-{s}.pdf') for s in ('raw', 'mapped', 'final'))
            # 1. Actual size, CMYK, text as outlines, streams left uncompressed so the colours can be edited.
            gs('-sDEVICE=pdfwrite', '-sColorConversionStrategy=CMYK', '-dProcessColorModel=/DeviceCMYK',
               '-dNoOutputFonts', '-dAutoRotatePages=/None', '-dCompressPages=false', '-dDEVICEWIDTHPOINTS=306', '-dDEVICEHEIGHTPOINTS=450',
               '-dFIXEDMEDIA', '-dPDFFitPage', f'-dFirstPage={page}', f'-dLastPage={page}',
               f'-sOutputFile={raw}', SRC)
            # 2. Brand colours to their hand-picked builds.
            w = PdfWriter(clone_from=raw)
            counts = [0] * len(BUILDS)
            for s in streams(w):
                data = s.get_data()
                new = remap(data, counts)
                if new != data:
                    s.set_data(new)
            w.write(mapped)
            # 3. Compressed final file, colours left exactly as they are.
            gs('-sDEVICE=pdfwrite', '-sColorConversionStrategy=LeaveColorUnchanged', '-dAutoRotatePages=/None',
               f'-sOutputFile={final}', mapped)
            size, max_ink = check(final)
            os.replace(final, os.path.join(OUT, name))
            print(f'{name}: {size[0]} x {size[1]} in, CMYK, text outlined, no images or transparency, '
                  f'max ink {max_ink:.0f}%, brand colours replaced {counts}')


if __name__ == '__main__':
    main()
