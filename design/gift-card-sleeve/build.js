// Builds the print files for the moreTag gift card sleeve.
//
//   node build.js
//
// Writes to ./out:
//   moretag-sleeve-outside.pdf    upload to UPrinting's "Outside Artwork"  (CMYK, text outlined, 4.25 x 6.25 in with bleed)
//   moretag-sleeve-inside.pdf     upload to "Inside Artwork"
//   moretag-sleeve-proof.png      annotated preview with trim, fold and safe lines (not for print)
//
// Chromium draws the artwork as an RGB PDF (out/sleeve.rgb.pdf); prepress.py then makes the CMYK files from it.
// Needs Playwright with Chromium, internet access for the Google Fonts (Montserrat and Inter),
// and for prepress.py, Ghostscript and the pypdf Python package.

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');

const OUT = path.join(__dirname, 'out');

// Chromium rounds the edges of boxes and SVGs to whole CSS pixels (1/96 in), even in a PDF. At actual size that is
// enough to squash the small flavor dots and clip the tip of the logo. So the artwork is laid out ZOOM times larger,
// where the same rounding is invisible, and prepress.py scales the PDF back down to 4.25 x 6.25 in.
const ZOOM = 8;
fs.mkdirSync(OUT, { recursive: true });

async function main() {
  const card = fs.readFileSync(path.join(__dirname, 'assets', 'card-orange-cream-soda.webp')).toString('base64');
  const html = fs.readFileSync(path.join(__dirname, 'sleeve.html'), 'utf8')
    .replace('{{CARD_IMG}}', 'data:image/webp;base64,' + card);
  const built = path.join(OUT, 'sleeve.built.html');
  fs.writeFileSync(built, html);
  const fileUrl = 'file://' + built;

  const browser = await chromium.launch();
  const open = async (mode, { zoom = ZOOM, scale = 1, width = 408, height = 600 } = {}) => {
    const page = await browser.newPage({ viewport: { width: width * zoom, height: height * zoom }, deviceScaleFactor: scale });
    await page.goto(fileUrl + '?mode=' + mode);
    await page.addStyleTag({ content: `html{zoom:${zoom}} @page{size:${4.25 * zoom}in ${6.25 * zoom}in;margin:0}` });
    const fonts = await page.evaluate(async () => {
      const faces = ['400 12px Montserrat', '700 12px Montserrat', '800 12px Montserrat', '400 12px Inter', '500 12px Inter', '600 12px Inter', '700 12px Inter'];
      await Promise.all(faces.map(f => document.fonts.load(f)));
      await document.fonts.ready;
      return faces.filter(f => !document.fonts.check(f));
    });
    if (fonts.length) throw new Error('Brand fonts did not load: ' + fonts.join(', '));
    return page;
  };

  // RGB PDF, vector, both sheets at ZOOM times size: page 1 outside, page 2 inside. prepress.py turns it into the upload files.
  const printPage = await open('print');
  await printPage.pdf({ path: path.join(OUT, 'sleeve.rgb.pdf'), width: `${4.25 * ZOOM}in`, height: `${6.25 * ZOOM}in`, printBackground: true, preferCSSPageSize: true });
  await printPage.close();

  // The card slits cut through the back cover, and the card's corners poke through them there.
  // Stop if the back's label or wordmark comes within 0.12 in of a slit or a corner.
  const outsidePage = await open('outside');
  const clearance = await outsidePage.evaluate(zoom => {
    const inch = 96 * zoom;
    const sheet = document.querySelector('[data-sheet="outside"]').getBoundingClientRect();
    const rects = ['.back .label', '.back .wordmark'].map(sel => {
      const r = document.querySelector(sel).getBoundingClientRect(), pad = zoom;  // the label's 0.75 pt ring
      return [(r.left - pad - sheet.left) / inch, (r.top - pad - sheet.top) / inch, (r.right + pad - sheet.left) / inch, (r.bottom + pad - sheet.top) / inch];
    });
    const polys = slitGeometry(true).flatMap(s => [s.band, s.tip]);
    const segDist = (p, a, b) => {
      const dx = b[0] - a[0], dy = b[1] - a[1];
      const t = Math.max(0, Math.min(1, ((p[0] - a[0]) * dx + (p[1] - a[1]) * dy) / (dx * dx + dy * dy)));
      return Math.hypot(p[0] - a[0] - t * dx, p[1] - a[1] - t * dy);
    };
    const inPoly = (p, poly) => poly.reduce((inside, a, i) => {
      const b = poly[(i + 1) % poly.length];
      return ((a[1] > p[1]) !== (b[1] > p[1])) && p[0] < a[0] + (p[1] - a[1]) * (b[0] - a[0]) / (b[1] - a[1]) ? !inside : inside;
    }, false);
    const polyDist = (p, poly) => inPoly(p, poly) ? 0 : Math.min(...poly.map((a, i) => segDist(p, a, poly[(i + 1) % poly.length])));
    const inRect = (p, [x0, y0, x1, y1]) => p[0] >= x0 && p[0] <= x1 && p[1] >= y0 && p[1] <= y1;
    let min = Infinity;
    for (const [x0, y0, x1, y1] of rects) {
      const edge = [];
      for (let t = 0; t <= 1; t += 0.002) edge.push([x0 + t * (x1 - x0), y0], [x0 + t * (x1 - x0), y1], [x0, y0 + t * (y1 - y0)], [x1, y0 + t * (y1 - y0)]);
      for (const poly of polys) {
        if (poly.some(p => inRect(p, [x0, y0, x1, y1]))) return 0;
        for (const p of edge) min = Math.min(min, polyDist(p, poly));
      }
    }
    return min;
  }, ZOOM);
  await outsidePage.close();
  if (clearance < 0.12) throw new Error(`The back cover's label comes within ${clearance.toFixed(3)} in of a card slit or corner (needs 0.12 in).`);
  console.log(`Back cover clears the card slits and corners by ${clearance.toFixed(2)} in.`);

  // Proof sheet.
  const proof = await open('proof', { scale: 2 / ZOOM, width: 1500, height: 900 });
  await proof.screenshot({ path: path.join(OUT, 'moretag-sleeve-proof.png'), fullPage: true });
  await proof.close();
  await browser.close();

  execFileSync('python3', [path.join(__dirname, 'prepress.py')], { stdio: 'inherit' });
  console.log('Wrote', ['moretag-sleeve-outside.pdf', 'moretag-sleeve-inside.pdf', 'moretag-sleeve-proof.png'].join(', '));
}

main().catch(e => { console.error(e); process.exit(1); });
