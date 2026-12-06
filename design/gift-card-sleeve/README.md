# moreTag gift card sleeve

One sleeve for all three cards, for the UPrinting gift card holder (4 × 6 in flat, folds to 4 × 3 in).

- **Front:** the moreTag mark in the "ink" style from the business cards (white and orange on espresso), with "Say hello with a tap."
- **Back:** a light flavor label with three boxes: Orange Cream Soda, Espresso, Strawberry. Mark one with an X while packing.
- **Inside, top:** three setup steps and a QR code to get the app.
- **Inside, bottom:** a plain panel for the card to sit on.

![Proof](out/moretag-sleeve-proof.png)

## Build the final files

The QR code should open a link you own, such as `https://your-domain.com/get`. That page then sends people on to the App Store, Google Play or the web app. You can change where it sends people after the sleeves are printed.

```sh
npm install
node build.js https://your-domain.com/get
```

If you run it without a link, the code is a sample and the files say **Sample code: set your link** under it. The build checks that the printed code reads back as your link and stops if it doesn't.

Output in `out/`:

| File | Use |
| --- | --- |
| `moretag-sleeve-print.pdf` | Upload this. Page 1 is the outside, page 2 the inside. 4.25 × 6.25 in, 0.125 in bleed on every side. |
| `moretag-sleeve-outside.png`, `moretag-sleeve-inside.png` | The same at 300 dpi, if the uploader wants images or its file check flags the PDF's fonts. |
| `moretag-sleeve-proof.png` | Preview with trim, fold and safe lines. Not for print. |

## Before you order

UPrinting's site can't be reached from where this was built, so check these against [their template](https://www.uprinting.com/print-templates/gift-card-holder/):

1. **Bleed.** These files assume 0.125 in on every side, so 4.25 × 6.25 in.
2. **Fold and orientation.** The back is printed upside down above the front, so it reads upright when the closed holder is turned over. If their template shows the back the other way up, remove `upside-down` from the back panel in `sleeve.html` and rebuild.
3. **Card slits.** The card is assumed to sit on the inside bottom panel. That panel has no text, so the slits can go anywhere on it.
4. **Inside page.** The top half of the inside backs the front cover.

**Stock:** choose matte or uncoated so the X marks don't smear. A fine permanent marker works on either.

**Color:** the files are RGB. Bright orange can come out a little duller in CMYK printing, so a printed proof is worth it if you're ordering many.
