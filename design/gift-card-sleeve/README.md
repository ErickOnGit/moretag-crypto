# moreTag gift card sleeve

One sleeve for all three cards, for the UPrinting gift card holder (4 × 6 in flat, folds to 4 × 3 in). It uses the light Orange Cream Soda colours: cream, brand orange and espresso ink.

The card does the onboarding: its NFC tag and QR code are how a new owner gets started. The sleeve just points them to it.

- **Front:** the MORETAG wordmark, "Say hello with a tap. Your moreTag is inside." and the moreTag mark with its tap waves spreading off the edge.
- **Back:** a flavor label with three boxes: Orange Cream Soda, Espresso, Strawberry. Mark one with an X while packing.
- **Inside, top:** "Tap your tag with your phone." "No tap? Scan the QR with your phone instead." There are tips for where to hold an iPhone and an Android phone, and a flat drawing in a peach tile: a moreTag card seen from above, drawn like the real one (wordmark, QR code with the orange centre and rings), and a phone below it bringing its top edge to the code, with tap waves in between. The drawn code is made up, so it doesn't scan.
- **Inside, bottom:** where the card sits, on a soft peach liner patterned with small, tone-on-tone moreTag marks. The pattern doesn't care where the slits are cut. For a bolder brand-orange version, change `data-liner="peach"` to `data-liner="orange"` on that panel in `sleeve.html` and rebuild.

![Proof](out/moretag-sleeve-proof.png)

## Build

```sh
node build.js
```

It needs Playwright with Chromium, and internet access for Montserrat and Inter from Google Fonts. It stops if a font fails to load.

Output in `out/`:

| File | Use |
| --- | --- |
| `moretag-sleeve-print.pdf` | Upload this. Page 1 is the outside, page 2 the inside. 4.25 × 6.25 in, 0.125 in bleed on every side. |
| `moretag-sleeve-outside.png`, `moretag-sleeve-inside.png` | The same at 300 dpi, if the uploader wants images or its file check flags the PDF's fonts. |
| `moretag-sleeve-proof.png` | Preview with trim, fold and safe lines, and an Orange Cream Soda card in place. Not for print. |

`assets/card-orange-cream-soda.webp` is only used in the proof.

## Before you order

UPrinting's site can't be reached from where this was built, so check these against [their template](https://www.uprinting.com/print-templates/gift-card-holder/):

1. **Bleed.** These files assume 0.125 in on every side, so 4.25 × 6.25 in.
2. **Fold and orientation.** The back is printed upside down above the front, so it reads upright when the closed holder is turned over. If their template shows the back the other way up, remove `upside-down` from the back panel in `sleeve.html` and rebuild.
3. **Card slits.** The card is assumed to sit on the inside bottom panel. That panel has no text, so the slits can go anywhere on it.
4. **Inside page.** The top half of the inside backs the front cover.

**Stock:** choose matte or uncoated so the X marks don't smear. A fine permanent marker works on either.

**Color:** the files are RGB. Bright orange can come out a little duller in CMYK printing, so a printed proof is worth it if you're ordering many.
