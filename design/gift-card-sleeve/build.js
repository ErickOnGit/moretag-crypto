// Builds the print files for the moreTag gift card sleeve.
//
//   node build.js https://your-domain.com/get     final files, QR code opens that link
//   node build.js                                 sample files, QR code marked SAMPLE
//
// Writes to ./out:
//   moretag-sleeve-print.pdf      2 pages (outside, inside), 4.25 x 6.25 in with bleed: upload this
//   moretag-sleeve-outside.png    300 dpi, for printers that want images
//   moretag-sleeve-inside.png     300 dpi
//   moretag-sleeve-proof.png      annotated preview with trim, fold and safe lines (not for print)

const fs = require('fs');
const path = require('path');
const QRCode = require('qrcode');
const jsQR = require('jsqr');
const { PNG } = require('pngjs');
const { chromium } = require('playwright');

const SAMPLE_URL = 'https://example.com/get-moretag';
const url = process.argv[2] || process.env.SLEEVE_URL || '';
const isSample = !url;
const target = url || SAMPLE_URL;

const OUT = path.join(__dirname, 'out');
fs.mkdirSync(OUT, { recursive: true });

// QR code with round-cornered modules, rounded finder eyes and the moreTag mark in the middle.
// Error correction H: the code still reads with the centre covered.
function qrSvg(text) {
  const qr = QRCode.create(text, { errorCorrectionLevel: 'H' });
  const n = qr.modules.size;
  const dark = (r, c) => qr.modules.get(r, c);
  const inEye = (r, c) => (r < 7 && c < 7) || (r < 7 && c >= n - 7) || (r >= n - 7 && c < 7);
  const hole = Math.ceil(n * 0.24) | 1; // odd, so it centres on a module
  const h0 = (n - hole) / 2;
  const inHole = (r, c) => r >= h0 - 0.5 && r < h0 + hole && c >= h0 - 0.5 && c < h0 + hole;
  const ink = '#22170f';
  let s = '';
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (!dark(r, c) || inEye(r, c) || inHole(r, c)) continue;
      s += `<rect x="${c + 0.06}" y="${r + 0.06}" width="0.88" height="0.88" rx="0.28"/>`;
    }
  }
  const eye = (x, y) =>
    `<rect x="${x + 0.5}" y="${y + 0.5}" width="6" height="6" rx="1.7" fill="none" stroke="${ink}" stroke-width="1"/>` +
    `<rect x="${x + 2}" y="${y + 2}" width="3" height="3" rx="0.9" fill="${ink}"/>`;
  const tile = hole - 0.6;
  const t0 = (n - tile) / 2;
  const markH = tile * 0.72;
  const markW = markH * (190 / 296);
  return (
    `<svg viewBox="0 0 ${n} ${n}" xmlns="http://www.w3.org/2000/svg" shape-rendering="geometricPrecision" role="img" aria-label="QR code: ${text}">` +
    `<g fill="${ink}">${s}</g>` +
    eye(0, 0) + eye(n - 7, 0) + eye(0, n - 7) +
    `<rect x="${t0}" y="${t0}" width="${tile}" height="${tile}" rx="${tile * 0.24}" fill="#ffffff"/>` +
    `<svg x="${(n - markW) / 2}" y="${(n - markH) / 2}" width="${markW}" height="${markH}" viewBox="0 0 190 296" style="--mark-ink:${ink}"><use href="#mt-mark" width="190" height="296"/></svg>` +
    `</svg>`
  );
}

async function main() {
  const template = fs.readFileSync(path.join(__dirname, 'sleeve.html'), 'utf8');
  const html = template
    .replace('{{QR_SVG}}', qrSvg(target))
    .replace('{{SAMPLE}}', isSample ? '<span class="sample">Sample code: set your link</span>' : '');
  const built = path.join(OUT, 'sleeve.built.html');
  fs.writeFileSync(built, html);
  const fileUrl = 'file://' + built;

  const browser = await chromium.launch();
  const open = async (mode, scale) => {
    const page = await browser.newPage({ viewport: { width: 408, height: 600 }, deviceScaleFactor: scale });
    await page.goto(fileUrl + '?mode=' + mode);
    const fonts = await page.evaluate(async () => {
      const faces = ['800 12px Montserrat', '700 12px Montserrat', '400 12px Inter', '500 12px Inter', '600 12px Inter', '700 12px Inter'];
      await Promise.all(faces.map(f => document.fonts.load(f)));
      await document.fonts.ready;
      return faces.map(f => document.fonts.check(f));
    });
    if (fonts.includes(false)) throw new Error('A brand font did not load: ' + fonts);
    return page;
  };

  // Print PDF: vector, fonts embedded, both sheets.
  const printPage = await open('print', 1);
  await printPage.pdf({ path: path.join(OUT, 'moretag-sleeve-print.pdf'), width: '4.25in', height: '6.25in', printBackground: true, preferCSSPageSize: true });
  await printPage.close();

  // 300 dpi images of each side: 4.25 x 6.25 in = 1275 x 1875 px.
  for (const side of ['outside', 'inside']) {
    const page = await open(side, 300 / 96);
    await page.screenshot({ path: path.join(OUT, `moretag-sleeve-${side}.png`), clip: { x: 0, y: 0, width: 408, height: 600 } });
    await page.close();
  }

  // Proof sheet.
  const proof = await open('proof', 2);
  await proof.setViewportSize({ width: 1500, height: 900 });
  await proof.screenshot({ path: path.join(OUT, 'moretag-sleeve-proof.png'), fullPage: true });
  await proof.close();
  await browser.close();

  // Check the printed QR code reads back as the link.
  const img = PNG.sync.read(fs.readFileSync(path.join(OUT, 'moretag-sleeve-inside.png')));
  const read = jsQR(new Uint8ClampedArray(img.data), img.width, img.height);
  if (!read || read.data !== target) throw new Error('QR check failed: read ' + (read && read.data));
  console.log(`QR reads back: ${read.data}${isSample ? '  (SAMPLE: pass your link to build the final files)' : ''}`);
  console.log('Wrote', fs.readdirSync(OUT).filter(f => !f.endsWith('.html')).join(', '));
}

main().catch(e => { console.error(e); process.exit(1); });
