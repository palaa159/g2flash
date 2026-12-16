# Vendored Thai font patch set

`thai_patches.json` is the even-g2-thai patch set for stock G2 2.5.0.14
(palaa159/even-g2-thai at `dc0b535`, output SHA-256 `a14798f2…d317`), the build
flashed and verified on both temples through the Case-USB route. It carries the
Thai fallback code and a bitmap rendering of Maitree ExtraLight.

`patches/thai_underlay.py` uses it as an underlay for the combined Faceclaw + Thai
build. It keeps the Thai code bytes exactly as tested and only drops the
compressed font bitmaps that the native-A1 renderer never reads.

Licenses: `LICENSE-even-g2-thai.txt` (MIT) covers the patch set; the glyph data
derives from Maitree, under `OFL-Maitree.txt` (SIL Open Font License 1.1).
