#!/usr/bin/env python3
"""Run the bundled zlib inflater (patches/zlib_inflate.c) as Thumb code.

    python3 patches/host/zlib_inflate_emulator_test.py

Builds zlib_inflate_test.c with build.py (same flags and mini-linker as the
CFW blob, including its size-optimized literal pools), loads the blob into
Unicorn at two different addresses (one of them the 2.5.0.14 append address),
and feeds it one persistent stream of SYNC_FLUSH records made by Python's zlib,
the way the phone's deflater does: text, back-references into the previous
record, and incompressible (stored) records. Then a corrupt record must be
rejected. Needs `pip install unicorn` and the cross clang build.py uses.
"""
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import zlib

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, \
    UC_ARM_REG_SP, UC_ARM_REG_LR

HERE = Path(__file__).resolve().parent
LOAD_ADDRESSES = (0x00400000, 0x007d9b54)   # arbitrary, and the 2.5.0.14 append address
PAGE = 0x1000
CODE_SPAN = 0x100000
RAM, RAM_SPAN = 0x20000000, 0x400000
STATE, HEAP, HEAP_CAP = 0x20000000, 0x20001000, 0x20000
IN, OUT, RET, STACK = 0x20100000, 0x20200000, 0x20300000, 0x203f0000
MESSAGE_MAX = 0x10000        # CFW_MESSAGE_MAX; the transport adds one overflow byte
Z_DATA_ERROR = -3
SYNC_FLUSH_TAIL = b"\x00\x00\xff\xff"
ARG_REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def build():
    out = subprocess.run([sys.executable, str(HERE.parent / "build.py"),
                          str(HERE / "zlib_inflate_test.c"), "--json"],
                         check=True, capture_output=True, text=True).stdout
    blob = json.loads(out)
    return bytes.fromhex(blob["text"]), {f["name"]: f["offset"] for f in blob["functions"]}


def call(mu, entry, *args):
    mu.mem_write(RET, b"\x00\xbf\x00\xbf")
    for reg, value in zip(ARG_REGS, args):
        mu.reg_write(reg, value)
    sp = STACK
    if len(args) > len(ARG_REGS):
        extra = args[len(ARG_REGS):]
        sp = (sp - 4 * len(extra)) & ~7
        mu.mem_write(sp, b"".join(struct.pack("<I", x) for x in extra))
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_LR, RET | 1)
    mu.emu_start(entry | 1, RET)
    return struct.unpack("<i", struct.pack("<I", mu.reg_read(UC_ARM_REG_R0)))[0]


def messages():
    rng = random.Random(1)
    words = [bytes(rng.choice(b"abcdefgh") for _ in range(rng.randint(2, 9))) for _ in range(40)]
    out = []
    for i in range(30):
        n = rng.choice([10, 200, 3000, 20000])
        m = b" ".join(rng.choice(words) for _ in range(n // 5))[:n]
        if i % 5 == 3 and out:
            m = out[-1][:n]                       # back-references across records
        if i % 7 == 6:
            m = bytes(rng.getrandbits(8) for _ in range(n))   # stored blocks
        out.append(m)
    return out


def main():
    blob, fn = build()
    msgs = messages()
    for base in LOAD_ADDRESSES:
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(base & ~(PAGE - 1), CODE_SPAN)
        mu.mem_write(base, blob)
        mu.mem_map(RAM, RAM_SPAN)
        assert call(mu, base + fn["zt_init"], STATE, HEAP, HEAP_CAP) == 0, "inflateInit2"
        deflater = zlib.compressobj(6, zlib.DEFLATED, 15)
        for i, m in enumerate(msgs):
            record = deflater.compress(m) + deflater.flush(zlib.Z_SYNC_FLUSH)
            assert record.endswith(SYNC_FLUSH_TAIL)
            mu.mem_write(IN, record)
            n = call(mu, base + fn["zt_msg"], STATE, IN, len(record), OUT, MESSAGE_MAX + 1)
            got = bytes(mu.mem_read(OUT, max(n, 0)))
            assert n == len(m) and got == m, f"record {i} at {base:#x}: {n} vs {len(m)}"
        mu.mem_write(IN, b"\xff" * 64)
        assert call(mu, base + fn["zt_msg"], STATE, IN, 64, OUT, MESSAGE_MAX + 1) == Z_DATA_ERROR
        assert call(mu, base + fn["zt_end"], STATE) == 0
        print(f"ok: {len(msgs)} records inflated at {base:#010x}; corrupt record rejected")


if __name__ == "__main__":
    main()
