#!/usr/bin/env python3
"""Derive a diagnostic patch set: stock 2.5.0.14 plus Faceclaw's appended blob,
with none of the hooks that would call it.

The 2.5.0.14 CFW is refused at the pogo-OTA FINISH readback while the Thai
build passes the same route. This image keeps only the append and the size,
preamble and checksum fixups from cfw_patches.json, so the firmware behaves as
stock (nothing branches into the blob). If it passes FINISH, the cause is in the
hooked stock sites; if it fails, the cause is in the appended bytes.

--pad N appends N zero bytes after the blob (sizes and checksums follow). The
unpadded image failed FINISH too, while Thai passes; padding gives the main
component the same tail shape as the Thai build (see TAIL_SHAPE_NOTE).

Usage: make_inert_blob_patches.py <stock.bin> <cfw_patches.json> <out.json> [--pad N]
"""
import hashlib, json, struct, sys, zlib, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from patch_compress import crc32c_msb

KEEP = ("append injected blobs", "main-app subheader payload size",
        "main-app TOC entry size", "main-app preamble length")
SIZE_FIELDS = KEEP[1:]  # little-endian u32 sizes that grow with any padding

# Stock 2.5.0.14 pogo-OTA DATA handler (~0x490d28) buffers 1000-byte records
# into 6000-byte blocks for ota.service. Thai (passes) ends with a 152-byte final
# record and a 4152-byte final block; every refused Faceclaw image ends shorter.
TAIL_SHAPE_NOTE = "pad so main length = 3,880,152 B (Thai-shaped tail)"

def main():
    base_path, spec_path, out_path = sys.argv[1:4]
    pad = int(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[4] == '--pad' else 0
    base = open(base_path, 'rb').read()
    spec = json.load(open(spec_path))
    assert hashlib.sha256(base).hexdigest() == spec['base_sha256']
    kept = [dict(p) for p in spec['patches'] if p['desc'].startswith(KEEP)]
    assert len(kept) == len(KEEP), [p['desc'] for p in kept]
    for p in kept:
        if p['desc'].startswith(KEEP[0]):
            p['new'] += '00' * pad
        elif p['desc'].startswith(SIZE_FIELDS):
            # The preamble length shares its word with a type byte; adding to
            # the whole word only touches the low 24 bits for small pads.
            v = struct.unpack('<I', bytes.fromhex(p['new']))[0] + pad
            p['new'] = struct.pack('<I', v).hex()
    data = bytearray(base)
    for p in kept:
        new = bytes.fromhex(p['new']); off = p['offset']
        if not p['old']:
            assert off == len(data); data += new
        else:
            data[off:off + len(new)] = new
    ops = [dict(p) for p in kept]
    n = struct.unpack_from('<I', data, 8)[0]
    for i in range(n):
        _, off, _, _ = struct.unpack_from('<IIII', data, 0x40 + i * 16)
        name = bytes(data[off + 48:off + 128]).split(b'\0')[0].decode('latin1')
        if not name.endswith('s200_firmware_ota.bin'):
            continue
        ps = struct.unpack_from('<I', data, off + 8)[0]
        pre = zlib.crc32(bytes(data[off + 128 + 8:off + 128 + ps])) & 0xffffffff
        for o, v, d in ((off + 128 + 4, pre, 'preamble crc32'),):
            ops.append({'offset': o, 'old': data[o:o + 4].hex(), 'new': struct.pack('<I', v).hex(), 'desc': d})
            data[o:o + 4] = struct.pack('<I', v)
        crc = crc32c_msb(bytes(data[off + 128:off + 128 + ps]))
        for o, d in ((0x40 + i * 16 + 12, 'component crc32c (TOC)'), (off + 12, 'component crc32c (subheader)')):
            ops.append({'offset': o, 'old': data[o:o + 4].hex(), 'new': struct.pack('<I', crc).hex(), 'desc': d})
            data[o:o + 4] = struct.pack('<I', crc)
    # apply_patches checks `old` against the stock image, so take it from there.
    for op in ops:
        if op['old']:
            op['old'] = base[op['offset']:op['offset'] + len(op['old']) // 2].hex()
    out = {'base': spec['base'], 'base_sha256': spec['base_sha256'],
           'output_sha256': hashlib.sha256(bytes(data)).hexdigest(), 'patches': ops}
    json.dump(out, open(out_path, 'w'), indent=2)
    print('output', out['output_sha256'], len(data))

main()
