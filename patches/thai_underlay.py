#!/usr/bin/env python3
"""Thai font underlay for the combined Faceclaw + Thai build.

The even-g2-thai build (patches/thai/thai_patches.json, verified on hardware)
appends four regions after the stock 2.5.0.14 main app:

    code (Thai fallback, hooks land here)
    compact font: header, 8 size records, 8 x 138 glyph records, then a
                  palette and compressed bitmaps
    A1 atlas (the bitmaps the stock A1 callback draws)
    8 x (native font descriptor + native glyph table)

Its native-A1 renderer reads only the compact font's header, size records and
glyph records (glyph_record() in even-g2-thai's thai_font.c); the palette and
compressed bitmaps after them are never read. Dropping them saves ~20 KB, which
the combined image needs to fit below the OTA flag.

This keeps the Thai code bytes exactly as tested. Only the atlas and the native
tables move down; the absolute pointers to them (eight descriptor addresses in
the code, two pointers per descriptor) are relocated, and every other word in
the code is checked not to point into the moved range.
"""
import hashlib, json, os, struct
from dataclasses import dataclass

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
THAI_SPEC_PATH = os.path.join(SCRIPT_DIR, "thai", "thai_patches.json")

STOCK_SHA256 = "f6a55cd1826634830cf054897c9e8dbfa56705054db7e71bafaef1af608b652e"
THAI_OUTPUT_SHA256 = "a14798f2a58f731aa34c47aab49fc4849f1539a2559218b6ba90dcfe6d61d317"

# even-g2-thai Format 5 pixel font header (tools/pixel_font.py, generate_patch.py):
# magic 'THAI', version 5, 8 sizes, 138 glyphs, 6-byte records starting at 80.
FONT_HEADER = struct.Struct("<IHHHHI")
FONT_HEADER_EXPECTED = (0x49414854, 5, 8, 138, 6, 80)
FONT_PALETTE_OFFSET_FIELD = 22     # u16: where the palette starts == end of records
NATIVE_DESCRIPTOR = struct.Struct("<4I2H")   # even-g2-thai tools/native_a1_atlas.py
NATIVE_SIZES = 8

APP_LOAD_ADDR = 0x00438000
APP_PREAMBLE = 0x20
HEADER_DESCS = ("main-app",)       # size/CRC fixups; the combined build redoes them


def mram_addr(payload_off):
    return APP_LOAD_ADDR + payload_off - APP_PREAMBLE


@dataclass
class ThaiUnderlay:
    inplace: list          # [(file_offset, old_bytes, new_bytes, desc)] relative to stock
    append: bytes          # bytes appended right after the stock main-app payload
    settings_wrapper: int  # Thai's settings READ wrapper (even address)
    settings_site: int     # file offset of the settings bl both builds hook
    shift: int             # bytes dropped from the compact font


def _hex_addr(value):
    return int(value, 16) if isinstance(value, str) else int(value)


def load(stock, slim=True, spec_path=THAI_SPEC_PATH):
    if hashlib.sha256(stock).hexdigest() != STOCK_SHA256:
        raise ValueError("Thai underlay needs the exact stock G2 2.5.0.14 image")
    spec = json.load(open(spec_path))
    if spec["base_sha256"] != STOCK_SHA256 or spec["output_sha256"] != THAI_OUTPUT_SHA256:
        raise ValueError("vendored Thai patch set is not the verified a14798f2 build")
    meta = spec["metadata"]
    if meta.get("bitmap_backend") != "native-a1":
        raise ValueError("Thai underlay expects the native-A1 build")

    appends = [p for p in spec["patches"] if not p["old"]]
    if len(appends) != 1 or appends[0]["offset"] != len(stock):
        raise ValueError("Thai patch set must append exactly once at the end of stock")
    append = bytearray.fromhex(appends[0]["new"])
    inplace = []
    settings_site = None
    for p in spec["patches"]:
        if not p["old"] or p["desc"].startswith(HEADER_DESCS):
            continue
        off = p["offset"]
        old, new = bytes.fromhex(p["old"]), bytes.fromhex(p["new"])
        if stock[off:off + len(old)] != old:
            raise ValueError(f"Thai hook {off:#x}: stock bytes differ")
        inplace.append((off, old, new, "Thai: " + p["desc"]))
        if p["desc"].startswith("settings READ reply"):
            settings_site = off
    if settings_site is None:
        raise ValueError("Thai patch set has no settings READ hook")

    code_len = meta["code_bytes"]
    font_off = meta["font_blob_offset_in_append"]
    font_len = meta["font_blob_bytes"]
    atlas_len = meta["native_a1"]["atlas"]
    tables_len = meta["native_a1"]["native_tables"]
    if font_off != code_len or font_off + font_len + atlas_len + tables_len != len(append):
        raise ValueError("Thai append layout differs from code|font|atlas|tables")
    font = bytes(append[font_off:font_off + font_len])
    if hashlib.sha256(font).hexdigest() != meta["font_blob_sha256"]:
        raise ValueError("Thai font blob hash mismatch")
    if FONT_HEADER.unpack_from(font) != FONT_HEADER_EXPECTED:
        raise ValueError("unexpected Thai font header")
    records_end = FONT_HEADER_EXPECTED[5] + NATIVE_SIZES * FONT_HEADER_EXPECTED[3] * FONT_HEADER_EXPECTED[4]
    if struct.unpack_from("<H", font, FONT_PALETTE_OFFSET_FIELD)[0] != records_end:
        raise ValueError("Thai font palette does not follow the glyph records")

    old_ps = len(stock) - _main_payload_offset(stock)
    font_end_old = mram_addr(old_ps + font_off + font_len)
    if font_end_old != _hex_addr(meta["native_a1"]["atlas_address"]):
        raise ValueError("Thai atlas address differs from the append layout")
    slot = (tables_len) // NATIVE_SIZES
    if slot * NATIVE_SIZES != tables_len or slot <= NATIVE_DESCRIPTOR.size:
        raise ValueError("Thai native tables are not eight descriptor+table slots")

    keep = records_end if slim else font_len
    shift = font_len - keep
    if shift % 4:
        raise ValueError("slimmed Thai font must keep word alignment")

    code = bytearray(append[:code_len])
    extra = bytearray(append[font_off + font_len:])
    moved_lo, moved_hi = font_end_old, font_end_old + len(extra)
    words = lambda: [(k, struct.unpack_from("<I", code, k)[0]) for k in range(0, len(code) - 3, 2)]
    into_moved = {k for k, v in words() if moved_lo <= v < moved_hi}
    relocated = set()
    for i in range(NATIVE_SIZES):
        rel = atlas_len + i * slot
        desc_addr = font_end_old + rel
        atlas_ptr, table_ptr, z0, z1, z2, flags = NATIVE_DESCRIPTOR.unpack_from(extra, rel)
        if atlas_ptr != font_end_old or table_ptr != desc_addr + NATIVE_DESCRIPTOR.size or (z0, z1, z2) != (0, 0, 0):
            raise ValueError(f"Thai native descriptor {i} has unexpected pointers")
        NATIVE_DESCRIPTOR.pack_into(extra, rel, atlas_ptr - shift, table_ptr - shift, 0, 0, 0, flags)
        hits = [k for k, v in words() if v == desc_addr]
        if len(hits) != 1:
            raise ValueError(f"Thai descriptor {i} address appears {len(hits)} times in the code")
        struct.pack_into("<I", code, hits[0], desc_addr - shift)
        relocated.add(hits[0])
    # Every code word that pointed into the moved atlas/tables must be one we relocated.
    if into_moved != relocated:
        raise ValueError(f"Thai code has other pointers into the moved tables: {sorted(into_moved - relocated)}")

    new_append = bytes(code) + font[:keep] + bytes(extra)
    if not slim and new_append != bytes(append):
        raise AssertionError("unslimmed Thai underlay must reproduce the verified append")
    return ThaiUnderlay(inplace, new_append, _hex_addr(meta["settings_wrapper_address"]),
                        settings_site, shift)


def _main_payload_offset(img):
    n = struct.unpack_from("<I", img, 8)[0]
    for i in range(n):
        _, off, _, _ = struct.unpack_from("<IIII", img, 0x40 + i * 16)
        name = bytes(img[off + 48:off + 128]).split(b"\0")[0].decode("latin1")
        if name.endswith("s200_firmware_ota.bin"):
            return off + 128
    raise ValueError("no main-app component")


if __name__ == "__main__":
    import sys
    stock = open(sys.argv[1] if len(sys.argv) > 1 else "g2_2.5.0.14.bin", "rb").read()
    full = load(stock, slim=False)
    slim = load(stock)
    print(f"Thai underlay: {len(full.append)} B verified; slim {len(slim.append)} B "
          f"(-{slim.shift} B), settings wrapper 0x{slim.settings_wrapper:08x}, "
          f"ends at 0x{mram_addr(len(stock) - _main_payload_offset(stock) + len(slim.append)):08x}")
