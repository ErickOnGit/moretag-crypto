// Builds the print files for the moreTag gift card sleeve.
//
//   node build.js
//
// Writes to ./out:
//   moretag-sleeve-print.pdf      2 pages (outside, inside), 4.25 x 6.25 in with bleed: upload this
//   moretag-sleeve-outside.png    300 dpi, for printers that want images
//   moretag-sleeve-inside.png     300 dpi
//   moretag-sleeve-proof.png      annotated preview with trim, fold and safe lines (not for print)
//
// Needs Playwright with Chromium, and internet access for the Google Fonts (Montserrat and Inter).

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const OUT = path.join(__dirname, 'out');
fs.mkdirSync(OUT, { recursive: true });

async function main() {
  const card = fs.readFileSync(path.join(__dirname, 'assets', 'card-orange-cream-soda.webp')).toString('base64');
  const html = fs.readFileSync(path.join(__dirname, 'sleeve.html'), 'utf8')
    .replace('{{CARD_IMG}}', 'data:image/webp;base64,' + card);
  const built = path.join(OUT, 'sleeve.built.html');
  fs.writeFileSync(built, html);
  const fileUrl = 'file://' + built;

  const browser = await chromium.launch();
  const open = async (mode, scale) => {
    const page = await browser.newPage({ viewport: { width: 408, height: 600 }, deviceScaleFactor: scale });
    await page.goto(fileUrl + '?mode=' + mode);
    const fonts = await page.evaluate(async () => {
      const faces = ['400 12px Montserrat', '700 12px Montserrat', '800 12px Montserrat', '400 12px Inter', '500 12px Inter', '600 12px Inter', '700 12px Inter'];
      await Promise.all(faces.map(f => document.fonts.load(f)));
      await document.fonts.ready;
      return faces.filter(f => !document.fonts.check(f));
    });
    if (fonts.length) throw new Error('Brand fonts did not load: ' + fonts.join(', '));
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

  console.log('Wrote', fs.readdirSync(OUT).filter(f => !f.endsWith('.html')).join(', '));
}

main().catch(e => { console.error(e); process.exit(1); });
