# moreTag gift card sleeve

One sleeve for all three cards, for the UPrinting gift card holder (4 × 6 in flat, folds to 4 × 3 in). It uses the light Orange Cream Soda colours: cream, brand orange and espresso ink.

The card does the onboarding: its NFC tag and QR code are how a new owner gets started. The sleeve just points them to it.

- **Front:** the MORETAG wordmark, "Say hello with a tap. Your moreTag is inside." and the moreTag mark with its tap waves spreading off the edge.
- **Back:** a flavor label with four boxes: Orange Cream Soda, Espresso, Strawberry, and a blank line to write on, so the same holders still work when a new flavor comes out. Mark one with an X while packing. The label sits clear of the two card slits, which cut through the back near its top-right and bottom-left corners.
- **Inside, top:** "Tap your tag with your phone." "No tap? Scan the QR with your phone instead." There are tips for where to hold an iPhone and an Android phone, and a flat drawing in a peach tile: a moreTag card seen from above, drawn like the real one (wordmark, QR code with the orange centre and rings), and a phone below it bringing its top edge to the code, with tap waves in between. The drawn code is made up, so it doesn't scan.
- **Inside, bottom:** where the card sits, on a soft peach liner patterned with small, tone-on-tone moreTag marks. The pattern doesn't care where the slits cut through it. For a bolder brand-orange version, change `data-liner="peach"` to `data-liner="orange"` on that panel in `sleeve.html` and rebuild.

![Proof](out/moretag-sleeve-proof.png)

## Upload to UPrinting

| Upload box | File |
| --- | --- |
| Outside Artwork | `out/moretag-sleeve-outside.pdf` |
| Inside Artwork | `out/moretag-sleeve-inside.pdf` |

Both follow UPrinting's gift card holder template and their file requirements:

- **Size:** 4.25 × 6.25 in, which is the 4 × 6 in holder plus 0.125 in bleed on every side. Backgrounds run to the edge.
- **Layout:**
  - **Outside:** the front cover is on top, printed upside down because the template puts its top edge at the fold. The back cover is below the fold, upright.
  - **Inside:** the instructions are on the top panel and the card on the bottom panel.
- **Safe zone:** text stays 0.1875 in inside the trim and away from the fold. The template asks for 0.125 in.
- **Card slits:** two diagonal die cuts hold the card by its top-left and bottom-right corners. Their positions were measured from the template and are in `SLITS` in `sleeve.html`. They also cut through the back cover, mirrored, and the card's corners poke through there. `build.js` stops if the back's label or wordmark comes within 0.12 in of a slit or a corner. The slits are not drawn in the print files: UPrinting cuts them.
- **Color:** CMYK. UPrinting converts RGB files itself, "and minor color shifts may occur", so the files are converted here and the main colours are set by hand. Dark text leans on black ink, so small type stays sharp even if the press is slightly out of register:

  | Colour | Screen | CMYK |
  | --- | --- | --- |
  | Ink: headlines, labels | `#22170f` | 20 / 30 / 40 / 95 |
  | Soft brown: small copy | `#6d5b4d` | 0 / 20 / 30 / 70 |
  | Dark orange: small capitals | `#b8430f` | 0 / 80 / 100 / 25 |
  | Brand orange | `#ff6b35` | 0 / 75 / 90 / 0 |

  Everything else uses Ghostscript's standard conversion. Maximum ink coverage is under 290%.
- **Resolution:** all vector, with no images, so the 300 dpi minimum doesn't apply.
- **Fonts:** all text is converted to outlines, so there are no fonts to embed or substitute. There is no transparency either.

**On the proof, check:**
1. The front cover reads upright when the holder is closed, with the fold at the top.
2. The flavor label on the back clears the slits.
3. The bright orange holds up. It is at the edge of what CMYK can print, so it will look a touch less vivid than on screen.

**Stock:** choose matte or uncoated so the X marks and handwritten flavor names don't smear. A fine permanent marker works on either.

## Build

```sh
node build.js
```

It needs:
- Playwright with Chromium.
- Internet access for Montserrat and Inter from Google Fonts. The build stops if a font fails to load.
- Ghostscript and the pypdf Python package, for `prepress.py`. On Ubuntu: `apt-get install ghostscript` and `pip install pypdf`.

Chromium draws the artwork as an RGB PDF at 8 times size (`out/sleeve.rgb.pdf`, not kept in git), because it rounds shapes to 1/96 in, which at actual size squashes the flavor dots and clips the logo. `prepress.py` then scales it down and splits it into the two upload files: CMYK, text outlined, brand colours set by hand, and checked for page size, RGB, fonts, images and transparency.

Output in `out/`:

| File | Use |
| --- | --- |
| `moretag-sleeve-outside.pdf` | Upload to Outside Artwork. |
| `moretag-sleeve-inside.pdf` | Upload to Inside Artwork. |
| `moretag-sleeve-proof.png` | Preview, not for print. It shows trim, fold, safe area and the card slits, the holder opened with a card tucked into its slits, and the back with the card's corners showing through. |

`assets/card-orange-cream-soda.webp` is only used in the proof.
