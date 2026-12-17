#!/usr/bin/env python3
"""
Build a CFW image for g2_2.5.0.14 with:
  (1) private SID-f0 message reconstruction and ACKs, and
  (2) custom image/control dispatch (zlib+RLE, keepalive kick + buzzer), and
  (3) a CFW capability-advertisement field (protobuf field 100) plus a private,
      fail-open Faceclaw wake-ownership lease on sid=0x09,
  (4) conditional idle-double-tap dashboard deferral and conditional stock
      Even-AI suppression while that lease is valid, and
  (5) Faceclaw-lease-gated source-qualified long-press, release, and 2.2.9
      tap-then-long-press forwarding, and
  (6) full-panel 640x480 packed-4bpp frames composed directly in the physical
      framebuffer, and
  (7) stock wear-state notifications outside onboarding plus a current-state query, and
  (8) Faceclaw compass heading + sample diagnostics from the sensor hub while
      image-handler mode 10 is enabled, with magnetic calibration retained
      across IMU reconfiguration under the framebuffer lease, and
  (9) a lease-scoped 320 KiB resource cache plus cached-image/cached-string drawing
      through image-handler modes 18, 19, and 20,
      and built-in-font mode 15; the cache and the screen buffer sit at fixed
      addresses between the LVGL and EvenHub heaps (RAM LAYOUT below), and
  (10) a phone-controlled microphone configuration + multi-channel audio streaming
      channel (settings fields 103/104 + the 'SM' stream frame) riding the
      already-hooked sid-0x09 settings seams -- no new patch sites; see
      mic_control.c for the contract and its hardware validation gate, and
  (11) LE 2M support, a 7.5 ms / latency-0 fast connection profile, and persistent
      fast-mode requests so the stock 60-second slow-mode timer cannot throttle
      custom image traffic; the "already fast" test only accepts a live link of
      <= 11.25 ms with latency 0 (ble_link.c), so 15/30 ms links get the request.

REBASED 2.3.0.24 -> 2.5.0.14 (2026-12-14). See docs/firmware-rebase-2.5.0.md
and stock_abi_250.json for the site inventory and behavior review. (Earlier:
2.2.9.22 -> 2.3.0.24, docs/firmware-rebase-2.3.0.md.)
Every executable absolute dependency and assembly continuation was audited.
Two things to remember for future rebases:
  * a patch site's offset within its host function is NOT stable -- Even inserts code, so
    sites were located using instruction windows and manual control-flow review,
    including decoding displaced `bl` targets and reviewing their calling conventions;
  * hardcoded RAM addresses moved with several DIFFERENT deltas, and some old
    addresses still exist in the new image as unrelated variables. They were re-derived
    through the instructions that load them; witnesses are in stock_abi_250.json.

PLACEMENT MODEL — APPEND, don't overwrite. The injected code blobs
(zlib glue, settings wrapper, gesture_fwd) are APPENDED to
the tail of the main-app component (ota/s200_firmware_ota.bin) rather than being
squeezed into a reclaimed dead function. The bootloader XIP-programs the whole
main-app payload to 0x00438000, so a byte at payload offset K lands at MRAM
0x438000 + K - 0x20; appended blobs therefore load into MRAM immediately after the
current app image (0x007d9b54 on 2.5.0.14), with bounded headroom before the
OTA flag at 0x007fe000. This removes the old ~2 KB dead-region ceiling.

Appending changes the image size, so this script fixes up every size/offset field
the container + bootloader read: the component's subheader payload size (ps), its
TOC entry size (ps + 128), the main-app preamble length field (preamble[0] low
24 bits — what the bootloader actually erases/programs), and then the checksums
(component CRC32C in the TOC + subheader echo, and the preamble zlib-CRC32). The
main app is the LAST component so appending shifts no downstream offsets.

Every `bl` that targets injected code is computed from (call-site, appended
address) so redirects can never drift; the injected code itself is fully position-
independent (see build.py) and needs no load address at build time, so it compiles
in a single pass. A hard MRAM-ceiling check (duplicating g2flash.py's
check_mainapp_fits_mram) refuses an oversized image.
"""
import sys, os, struct, zlib, json, subprocess, hashlib
from audit_stock import validate_stock, validate_footprint

DELTA = 0x378D13  # file_off = ghidra_addr - DELTA  (OTA mainApp component, 2.5.0.14)
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

def g2f(addr):
    return addr - DELTA

# ---- main-app MRAM placement (mirrors g2flash.py check_mainapp_fits_mram) ----
MAINAPP       = "ota/s200_firmware_ota.bin"
APP_LOAD_ADDR = 0x00438000   # bootloader XIP-programs the main app here
APP_PREAMBLE  = 0x20         # it programs payload[0x20:], so payload[k] -> 0x438000 + k - 0x20
OTA_FLAG_ADDR = 0x007FE000   # OTA magic word (last 8 KB of MRAM)
MRAM_END      = 0x00800000
# Ceiling for the programmed main app. Stock 2.5.0.14 main code addresses only two
# MRAM words above its own end: the OTA flag (0x7fe000, 3 sites) and the settings
# page (0x7ff000, 14 sites); a literal and movw/movt scan of 0x7f0000..0x7fdfff
# finds nothing. Its KV and NV databases are on external NOR (FAL partitions
# "kvdb" and "NVdb" at norflash 0x1fc0000 / 0x1ff8000, table at 0x6ea79c), not in
# MRAM. The even-g2-thai build uses OTA_FLAG_ADDR as its ceiling. Keep an 8 KB
# guard below the flag. See docs/firmware-rebase-2.5.0.md. Keep in sync with
# g2flash.py APP_MAX_END.
APP_MAX_END   = 0x007FC000
BLOB_ALIGN    = 4            # 4-byte-align each appended blob (Thumb literal pools)

# Case-USB (pogo-OTA 0x52..0x55) tail shape. Stock 2.5.0.14's DATA handler
# (_pt_ota_transmit_file_locked, ~0x490d28) gathers the 1,000-byte 0x54 records
# into 6,000-byte blocks for ota.service. Images whose main payload ended on a
# 3,684- or 372-byte final block were refused at FINISH (status 1, staged-file
# readback mismatch), even with no hooks applied; the same bytes padded to end on
# a 4,152-byte block passed, as does the Thai build. Pad the payload to that
# proven tail. Keep in sync with even-g2-thai's WebFlasher record size
# (third_party/evenRealities-webflasher/src/lib/pogoFlashBridge.js, 0x54 records).
POGO_OTA_BLOCK_BYTES      = 6000
POGO_OTA_FINAL_BLOCK_BYTES = 4152

# BLE policy was hardware-tested on 2.2.9 with sustained 2,000-byte/window-3
# transfers (~41 KiB/s) and a day of battery use. 2.3.0 and 2.5.0 need hardware
# validation. These are Apollo host changes, not EM9305 ROM edits.
# Startup Set Local Feature (vendor opcode 0xfff2): byte 1 bit 0 is LE 2M.
BLE_2M_SITE = (0x4dfac0, "7c205070")  # movs r0,#0x7c; strb r0,[r2,#1]
# Fast profile min/max intervals (1.25 ms units), then latency/timeout/retries.
BLE_FAST_INTERVAL_SITE = (0x7c8674, "0c0018000000580205000000")
# _connReqExec (2.3.0.24: _connectParamReq_impl) saves mode in r5; 2.5.0.14
# adds a third argument, so the generation moved from r7 to r6 (r7 = new arg).
# Force 0xa3 (fast), including when the delayed 0xa4 (slow) request arrives.
# Keep the normal connection validation and deferral logic.
# This intentionally applies while idle too; Android can still negotiate another
# interval, and the phone must request 2M PHY to use the newly exposed feature.
BLE_FORCE_FAST_SITE = (0x472f92, "05000e00")  # movs r5,r0; movs r6,r1
# The fast branch's "already fast" test (stock: interval < 31.25 ms and latency
# 0) ends the request without sending it, so a 15/30 ms link was never asked for
# 7.5 ms. ble_link.c's classifier only accepts <= 11.25 ms with latency 0.
# 2.5.0.14 adds a path that forces a request for intervals < 200; it only sends
# more requests, never fewer.
BLE_CLASSIFY_BL_SITE = (0x473404, "fff718fb")  # bl 0x472a38 link classifier

# Reserve the final 1 KiB of the stock primary TLSF arena for CFW-owned fixed
# state. Stock initializes [0x20297ae0,0x202c4ae0) with size 0x2d000 at
# 0x0049b0e0. 0x2cc00 is the closest smaller value encodable by the existing
# four-byte Thumb modified-immediate instruction, leaving
# [0x202c46e0,0x202c4ae0) outside the allocator. CFW_CTX_SLOT in cfw_context.h
# uses the first reserved word.
PRIMARY_TLSF_SIZE_SITE = (0x49b0e0, "5ff43432")  # movs.w r2,#0x2d000
PRIMARY_TLSF_CFW_SIZE  = "5f f4 33 32"              # movs.w r2,#0x2cc00
PRIMARY_TLSF_ARENA     = 0x20297ae0
PRIMARY_TLSF_STOCK_LEN = 0x2d000
PRIMARY_TLSF_CFW_LEN   = 0x2cc00
CFW_RESERVED_BASE      = PRIMARY_TLSF_ARENA + PRIMARY_TLSF_CFW_LEN
CFW_RESERVED_END       = PRIMARY_TLSF_ARENA + PRIMARY_TLSF_STOCK_LEN

# RAM LAYOUT. The screen buffer and resource cache used to be EvenHub-heap
# allocations, which a fragmented heap could refuse. They now have fixed
# addresses in a gap opened between the LVGL and EvenHub arenas; ram_layout.h
# has the map and repeats these numbers for the C side. Stock 2.5.0.14 code:
#   0x49b0de  creates the primary and LVGL heaps (size immediates, base literals)
#   0x613638  clears and creates the EvenHub heap. Unlike 2.3.0.24 its base and
#             size are literal-pool words (0x613698, 0x613694); the one size
#             literal is both the memset length and the pool size
#   0x5b3e0c  loads the EvenHub heap's size again (literal 0x5b4800), as the
#             total in a usage log line
#   MPU setup: region 6 (limit word 0x7b44c0, base word 8 bytes before it)
#             makes exactly the LVGL arena non-cacheable, because the GPU
#             reads and writes it
# The LVGL arena keeps its base and loses its top; the EvenHub arena keeps its
# end and loses its bottom. Region 6 must end with the LVGL arena: the buffers
# in the gap are only touched by the CPU and belong in cached RAM, and no part
# of the GPU pool may become cached. The HAL masks a region's base and limit to
# 32 bytes; the shrunk LVGL top is already 32-byte aligned.
# No stock code loads a pointer into the gap or the reserved tail other than the
# three arena bases: every pc-relative literal load in the 2.5.0.14 app was
# checked (two hits are data, not code: 0x614720 is inside a literal pool and
# 0x619e22 is the second half of an mvn).
LVGL_ARENA            = 0x2010f2e0
LVGL_STOCK_LEN        = 0xcd000
LVGL_CFW_LEN          = 0x86000
SCREEN_BUFFER_ADDR    = 0x201952e0
SCREEN_BUFFER_LEN     = 0x25800
RESOURCE_CACHE_ADDR   = 0x201baae0
RESOURCE_CACHE_LEN    = 0x50800
EVENHUB_STOCK_ARENA   = 0x201dc2e0
EVENHUB_STOCK_LEN     = 0xbb800
EVENHUB_CFW_ARENA     = 0x2020bae0
EVENHUB_CFW_LEN       = 0x8c000
MPU_REGION_ALIGN      = 32
LVGL_SIZE_SITE        = (0x49b0ee, "5ff44d22")   # movs.w r2,#0xcd000
EVENHUB_BASE_SITE     = (0x613698, "e0c21d20")   # literal 0x201dc2e0
EVENHUB_SIZE_SITES    = (
    (0x613694, "00b80b00", "EvenHub arena clear length and TLSF pool size"),  # literal 0xbb800
    (0x5b4800, "00b80b00", "EvenHub heap total in the stock usage log"),      # literal 0xbb800
)
MPU_LVGL_LIMIT_SITE   = (0x7b44c0, "dfc21d20")   # region 6 limit, 0x201dc2df

# A bytewise scan for absolute pointers into the reserved tail also interprets
# every four bytes of code and data as a little-endian integer. In 2.5.0.14 these
# reviewed sites happen to spell values in [CFW_RESERVED_BASE, CFW_RESERVED_END):
# 0x4a7dea spans ldr r2,[pc,#0x270] / movs r0,#0x2c; the rest are ASCII text
# ("GH, ", "NG, ", "UI, ", "SI, ", "AI, ", "4H, "), including two in components
# before the main app. Keep the conservative every-alignment scan, but exempt
# only these exact bytes/sites.
TAIL_REF_FALSE_POSITIVES = {
    0x38e25c: "47482c20",
    0x40f5b4: "4e472c20",
    0x4a7dea: "9c4a2c20",
    0x6da762: "34482c20",
    0x71763f: "4e472c20",
    0x72be40: "55492c20",
    0x739883: "4e472c20",
    0x742bad: "4e472c20",
    0x75466d: "4e472c20",
    0x75a3a4: "55492c20",
    0x760bd4: "55492c20",
    0x761bf5: "53492c20",
    0x76b7fa: "4e472c20",
    0x76b82a: "4e472c20",
    0x76c634: "41492c20",
    0x77d905: "4e472c20",
    0x7833c9: "55492c20",
    0x7866b7: "4e472c20",
    0x78a6dd: "53492c20",
    0x7a2b14: "41492c20",
}

def mram_addr(payload_off):
    """MRAM XIP address of the byte at this main-app payload offset, once flashed."""
    return APP_LOAD_ADDR + payload_off - APP_PREAMBLE

def align_up(x, a):
    return (x + a - 1) & ~(a - 1)

# ---- call-site redirects (ghidra addr -> stock bytes we expect there) --------
# ATT write callbacks, before any TPL reconstruction or SID dispatch.
# r0=pipe(0), r1=borrowed ATT value, r2=uint16 length; r0 returns status.
# 2.5.0.14 has a second caller of TPL_ReceivePacket (0x4e1ac0) for handle 0x8c2
# with the same arguments; hook both so private packets are probed whichever
# characteristic carries them.
MESSAGE_RX_BL_SITES = (
    (0x4e6ea0, "faf70efe"),  # fff2 callback (handle 0x847): bl TPL_ReceivePacket
    (0x4e8090, "f9f716fd"),  # handle 0x8c2 callback: bl TPL_ReceivePacket
)
MESSAGE_BRIDGE_BL_SITES = (
    (0x4672de, "fff717f8"),
    (0x46743a, "fef769ff"),
    (0x4694a8, "fcf732ff"),
)

# All 2.5.0.14 addresses. Sites were ported from 2.3.0.24 by function matching
# (structural and by __func__ name strings), normalized instruction-window
# match (unique across the image), and then confirmed by decoding the
# `bl` at the new address and checking it lands on the expected callee -- the bytes below
# are the stock encodings read straight out of the image, so apply_patches' old-byte
# check is a third, independent guard.
#
SETTINGS_BL_SITE       = (0x4b68d2, "ccf7edfa")  # bl FUN_00482eb0 (aa21 send) -> wrapper
# nanopb decode in pb_service_setting's inbound parser. The wrapper scans raw
# unknown field 101 before the stock decoder discards it, then tail-calls decode.
SETTINGS_DECODE_BL_SITE = (0x4b5fa4, "f0f79afb") # bl FUN_004a66dc (pb_decode) -> settings_decode_wrapper
# The two REQUEST_DISPLAY_START_UP(1) sites in the display thread's idle touch
# policy: sub-event 1 (double tap) and sub-event 6 (IMU head-up). Both must defer
# or the peer lens can still flash; each reports its own field-102 event code.
DISPLAY_START_BL_SITES = {
    0x46816a: ("02f098fd", "faceclaw_display_start"),
    0x46822a: ("02f038fd", "faceclaw_display_start_headup"),
}
# The stock idle gate call in that same touch branch: SVC_Settings_AppLaunchCheck,
# which fails only for OTA, silent mode or product test. Wrap it: the stock
# result is passed through unchanged, and when it returns 1 idle tap /
# long-press / release are forwarded (2.3.0 removed the separate idle-mode
# call). Head-tilt records only reach this dispatcher with no page up; with a
# page up they go through the UI dispatcher (GESTURE_RING_PRESS_SITE below),
# which forwards head up / head down as sys events 12 / 15 (Faceclaw/38).
HEADUP_GATE_BL_SITE = (0x4680f6, "08f0c0fc")  # bl FUN_00470a7a -> headup_gate
# Menu remains tap-then-long-press. Plain subtype 3 posts UI event 8;
# subtype 0xe posts release event 0x4a; subtype 0x11 starts at 0x44498a.
# r6 holds the raw input record at all three sites. Hook the state getter before
# the press/release menu-off guards, preserving the complete stock path when
# unowned and exiting through the stock early return when owned. On 2.5.0.14
# plain press calls the getter inside helper 0x444122(source, ctx), so the press
# hook replaces that call instead and returns the helper's "suppress" result.
GESTURE_PRESS_SITE      = (0x44495e, "fff7e0fb") # bl 0x444122 press helper -> gesture_press
GESTURE_SHORT_LONG_SITE = (0x44498a, "20f056f9") # bl FUN_00464c3a -> gesture_short_long
GESTURE_RELEASE_SITE    = (0x444cf6, "1ff0a0ff") # menu state getter -> gesture_release
GESTURE_RING_PRESS_SITE = (0x4448a8, "18f0f1ff") # mode lookup, r6=input -> ring press observer
# Wakeword ("Hey Even") capture. The old patch unconditionally changed the
# op==START branch in even_ai_display_ctrl, which also broke the official Even
# app. Replace the first four bytes with a B.W trampoline: the injected entry
# reproduces the overwritten push.w and suppresses START only under Faceclaw's
# volatile lease; with no lease it resumes at 0x4ae09c byte-for-byte stock.
EVENAI_ENTRY_SITE      = (0x4ae098, "2de9f847")
# The display task copies the composed 576x288 A4 buffer into the physical
# 640x480 framebuffer at two switch cases. Redirect both calls through
# display_copy_hook: ordinary refreshes pass through, while a pending Faceclaw
# present is drawn into the framebuffer there instead, immediately before panel
# refresh, in place of the stock compositor copy.
DISPLAY_COPY_BL_SITES = {
    0x47fff6: "f2f78ff8",   # queue message type 3 -> bl FUN_00472118
    0x48013a: "f1f7edff",   # queue message type 6 -> bl FUN_00472118
}
# The stock wear handler calls its onboarding-only transmitter in both branches.
# Redirect those calls to our lifecycle-independent sender instead.
WEAR_NOTIFY_BL_SITES = {
    0x4b9f28: "daf77fff",  # ON_HEAD:  bl 0x494e2a
    0x4b9f86: "daf750ff",  # OFF_HEAD: bl 0x494e2a
}
# Capture the selected GAF source before the parser clears it, then attach the
# matching record diagnostics at the sensor-hub heading report call.
COMPASS_DECODE_BL_SITE = (0x4c6d52, "97f04bf9")  # bl GAF decode, before output is cleared
COMPASS_REPORT_BL_SITE = (0x4c674e, "fff7c9fb")  # bl DRV_IMUSendUIEvent(9,heading)
# Inline accuracy reset immediately before the stock cached-mag-bias setter.
# The helper returns the accuracy pointer in r0; the following ldrb supplies r2.
COMPASS_ACCURACY_RESET_SITE = (0x4c4c2a, "00210170")

def enc_bl(pc, target):
    """Encode a Thumb-2 BL (T1) from instruction address `pc` to `target`."""
    off = target - (pc + 4)
    assert off % 2 == 0, f"BL target {target:#x} not halfword-aligned from {pc:#x}"
    assert -(1 << 24) <= off < (1 << 24), f"BL {pc:#x}->{target:#x} out of +-16MB range"
    imm = (off >> 1) & 0xFFFFFF
    S = (imm >> 23) & 1
    i1 = (imm >> 22) & 1
    i2 = (imm >> 21) & 1
    imm10 = (imm >> 11) & 0x3FF
    imm11 = imm & 0x7FF
    j1 = (~(i1 ^ S)) & 1
    j2 = (~(i2 ^ S)) & 1
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    return bytes([hw1 & 0xFF, hw1 >> 8, hw2 & 0xFF, hw2 >> 8]).hex()

def enc_movs_imm(stock, value):
    """Re-encode a stock `movs.w rd,#imm` (Thumb-2 modified immediate) with a
    new constant, keeping the register. Only an 8-bit value shifted left is
    representable; anything else is an error rather than a rounded size."""
    hw1, hw2 = struct.unpack("<HH", bytes.fromhex(stock))
    if hw1 & 0xfbff != 0xf05f or hw2 & 0x8000:
        raise ValueError(f"{stock} is not movs.w rd,#imm")
    shift = value.bit_length() - 8
    if value <= 0xff or value >> shift << shift != value:
        raise ValueError(f"{value:#x} is not an 8-bit value shifted left")
    imm12 = ((32 - shift) << 7) | ((value >> shift) & 0x7f)
    hw1 = (hw1 & ~0x0400) | ((imm12 >> 11) << 10)
    hw2 = (hw2 & 0x0f00) | (((imm12 >> 8) & 7) << 12) | (imm12 & 0xff)
    return struct.pack("<HH", hw1, hw2).hex()

def ram_layout_patches():
    """In-place edits that open the gap for the fixed CFW buffers. Refuses a
    layout whose pieces overlap, leave the stock block, or put a CFW buffer
    inside the MPU's non-cacheable region."""
    lvgl_end = LVGL_ARENA + LVGL_CFW_LEN
    uncached_end = align_up(lvgl_end, MPU_REGION_ALIGN)   # what the MPU really covers
    evenhub_end = EVENHUB_STOCK_ARENA + EVENHUB_STOCK_LEN
    if any(bytes.fromhex(old) != struct.pack("<I", EVENHUB_STOCK_LEN)
           for _, old, _ in EVENHUB_SIZE_SITES) or \
            bytes.fromhex(EVENHUB_BASE_SITE[1]) != struct.pack("<I", EVENHUB_STOCK_ARENA):
        raise ValueError("EvenHub heap literals disagree with the stock layout")
    if not (LVGL_ARENA + LVGL_STOCK_LEN == EVENHUB_STOCK_ARENA
            and evenhub_end == PRIMARY_TLSF_ARENA
            and EVENHUB_CFW_ARENA + EVENHUB_CFW_LEN == evenhub_end
            and EVENHUB_CFW_ARENA % 4 == 0
            and uncached_end <= SCREEN_BUFFER_ADDR
            and SCREEN_BUFFER_ADDR % MPU_REGION_ALIGN == 0
            and SCREEN_BUFFER_ADDR + SCREEN_BUFFER_LEN <= RESOURCE_CACHE_ADDR
            and RESOURCE_CACHE_ADDR + RESOURCE_CACHE_LEN <= EVENHUB_CFW_ARENA):
        raise ValueError("inconsistent CFW RAM layout")
    return [
        (g2f(LVGL_SIZE_SITE[0]), LVGL_SIZE_SITE[1],
         enc_movs_imm(LVGL_SIZE_SITE[1], LVGL_CFW_LEN),
         "LVGL arena size 0xcd000 -> 0x86000 (fixed CFW buffers follow it)"),
        (g2f(EVENHUB_BASE_SITE[0]), EVENHUB_BASE_SITE[1],
         struct.pack("<I", EVENHUB_CFW_ARENA).hex(),
         f"EvenHub arena base {EVENHUB_STOCK_ARENA:#x} -> {EVENHUB_CFW_ARENA:#x}"),
        *[(g2f(site), old, struct.pack("<I", EVENHUB_CFW_LEN).hex(),
           f"{what} {EVENHUB_STOCK_LEN:#x} -> {EVENHUB_CFW_LEN:#x}")
          for site, old, what in EVENHUB_SIZE_SITES],
        (g2f(MPU_LVGL_LIMIT_SITE[0]), MPU_LVGL_LIMIT_SITE[1],
         struct.pack("<I", lvgl_end - 1).hex(),
         "MPU region 6 (non-cacheable) ends with the shrunk LVGL arena"),
    ]

def enc_bw(pc, target):
    """Encode an unconditional Thumb-2 B.W (T4)."""
    off = target - (pc + 4)
    assert off % 2 == 0, f"B.W target {target:#x} not halfword-aligned from {pc:#x}"
    assert -(1 << 24) <= off < (1 << 24), f"B.W {pc:#x}->{target:#x} out of +-16MB range"
    imm = (off >> 1) & 0xFFFFFF
    S = (imm >> 23) & 1
    i1 = (imm >> 22) & 1
    i2 = (imm >> 21) & 1
    imm10 = (imm >> 11) & 0x3FF
    imm11 = imm & 0x7FF
    j1 = (~(i1 ^ S)) & 1
    j2 = (~(i2 ^ S)) & 1
    hw1 = 0xF000 | (S << 10) | imm10
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | imm11
    return bytes([hw1 & 0xFF, hw1 >> 8, hw2 & 0xFF, hw2 >> 8]).hex()

def build_blob(src, defines=()):
    """Compile patches/<src> via build.py --json and return the parsed dict
    ({text, text_len, functions:[{name,offset,size,bytes}]}). `defines` are
    extra -D flags."""
    cmd = ["python3", os.path.join(SCRIPT_DIR, "build.py"),
           os.path.join(SCRIPT_DIR, src), *defines, "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"build.py failed for {src}:\n{r.stderr or r.stdout}")
    return json.loads(r.stdout)

def _fn(blob, name):
    for f in blob["functions"]:
        if f["name"] == name:
            return f
    raise SystemExit(f"{blob.get('src', '?')}: function {name!r} not found")

def find_mainapp(img):
    """Return (index, component_off, ps) for the ota/s200_firmware_ota.bin component."""
    n = struct.unpack_from('<I', img, 8)[0]
    for i in range(n):
        _eid, off, _size, _crc = struct.unpack_from('<IIII', img, 0x40 + i * 16)
        name = bytes(img[off + 48:off + 128]).split(b'\0')[0].decode('latin1')
        if name.endswith('s200_firmware_ota.bin'):
            ps = struct.unpack_from('<I', img, off + 8)[0]
            return i, off, ps
    raise SystemExit("main-app component (ota/s200_firmware_ota.bin) not found")

def validate_ring_battery_stock(img):
    """Pin the read-only stock ABI used by ring_battery.c (2.5.0.14 only)."""
    for address, expected, description in (
        (0x553774, "0200d2b2652a00db6420384a1070c9b2002901d0012000e0002050707047334890f90000c0b27047304840787047", "cache setter and accessors"),
        (0x553860, "c48b0720", "cache address literal"),
        (0x48467c, "80b53ef03bfc002808d0fff77eff002801d0012000e00020c0b207e0fff77bff002801d0012000e00020c0b202bd", "dashboard connection predicate"),
        (0x484586, "1a480078c0f30010c0b2704717480078c0f34010c0b27047", "connection-bit getters"),
        (0x4845f0, "b88d0720", "connection-bit address literal"),
        (0x4b7558, "80b59cf01af902bd", "dashboard battery getter"),
    ):
        expected = bytes.fromhex(expected)
        if bytes(img[g2f(address):g2f(address) + len(expected)]) != expected:
            raise ValueError(f"ring battery stock ABI mismatch: {description} at {address:#x}")

def validate_message_transport_stock(img):
    """Pin ingress/bridge call sites, fallback entries and copying TX APIs."""
    for address, expected in (
        (0x4e6e3a, "1fb5040040f6470089b2814227d156f7effb"),
        (0x4e1ac0, "2de9f04385b007000d00002d"),
        (0x4672d2, "a388e28814f10801bfb23800fff717f8"),
        (0x46742e, "a388e28814f10801bfb23800fef769ff"),
        (0x46949a, "2569a96848888b88ca88083180b2fcf732ff"),
        (0x466310, "2de9f04385b006000f001500984628001bf0a9fd"),
        (0x46ae8c, "2de9f84388b005000e0090461f00dff800452068002823d1"),
        (0x46b03c, "039988681ffa88f810f10805424631002800cef7c9fd0120"),
        (0x482dc4, "feb504000d0016001f00c8f7b9f9002823d0"),
        (0x482e1e, "bfb2019700962b00dbb22200d2b200210020fff720fe"),
        (0x482be6, "04980772049880f80980049880f80a90049810f10b051ffa8bfb5a4621002800b6f7edff"),
        (0x46614c, "dff8100c00787047"),
        (0x442e6e, "70b505000026fff713fc0028"),
        (0x442f08, "f8b506000c0075086d0016f0"),
        (0x442f6e, "70b505006c08640015f00105"),
        (0x442fc0, "38b5040064086400fff769fb"),

    ):
        expected = bytes.fromhex(expected)
        if bytes(img[g2f(address):g2f(address) + len(expected)]) != expected:
            raise ValueError(f"message transport stock ABI mismatch at {address:#x}")


def validate_compass_calibration_stock(img):
    """Pin the inline hook ABI, cached bias/accuracy, and vendor restore code."""
    for address, expected in (
        # Prologue saves LR and keeps SP 8-byte aligned at the injected call.
        (0x4c440c, "2de9f04fcdb0"),
        (0x4c4c26, "dff8080b002101700278dff8001b280098f07afe04430df18d03"),
        (0x4c5730, "f28c0720ec780720"),
    ):
        expected = bytes.fromhex(expected)
        if bytes(img[g2f(address):g2f(address) + len(expected)]) != expected:
            raise ValueError(f"compass calibration stock ABI mismatch at {address:#x}")
    # The complete vendor setter restores bias, accuracy, covariance, and
    # scaled internal bias. The FIFO block updates the cached bias/accuracy
    # together and still owns anomaly/ready handling. Neither is patched.
    for address, size, digest in (
        (0x55d92e, 190, "ddcdc7b2c82e92c65bc200de218dfea0fb94bd5398f3b34353c957d6fd331428"),
        (0x4c6d68, 110, "26273062b0e2c82a848eb295423d9cee632c9d652385966954078d8f69ff863c"),
    ):
        if hashlib.sha256(img[g2f(address):g2f(address) + size]).hexdigest() != digest:
            raise ValueError(f"compass calibration stock ABI mismatch at {address:#x}")


def layout(img, underlay=None, lite=False):
    """Compile the single injected code blob (patches_main.c, which #includes every
    patch source) and append it at the tail of the main-app payload. Returns
    (append_bytes, in_place_patches, mainapp=(idx,off,old_ps)). Enforces the MRAM
    ceiling (duplicate of g2flash.check_mainapp_fits_mram).

    With `underlay` (thai_underlay.ThaiUnderlay), the Thai build goes first, at
    the addresses it was tested at: its bytes right after stock, its hooks in
    place. The Faceclaw blob follows it, and the settings reply runs Faceclaw's
    wrapper, then Thai's, then stock's.

    `lite` builds with CFW_LITE (lite_stubs.c): no keyboard, R1 ring relay,
    ANCS, mic control, ALS or compass, and none of their stock hooks."""
    audit = validate_stock(img)
    validate_ring_battery_stock(img)
    validate_message_transport_stock(img)
    validate_compass_calibration_stock(img)
    idx, comp_off, old_ps = find_mainapp(img)
    if APP_LOAD_ADDR - (comp_off + 128 + APP_PREAMBLE) != DELTA:
        raise ValueError("main-app file-to-MRAM mapping differs from audited layout")

    # This reservation is safe only if the stock image has no absolute pointer
    # into the removed tail. Scan every byte alignment because the OTA container's
    # file-to-MRAM bias is not word-aligned. The allocator's original exclusive
    # end (0x2029f99c) is intentionally outside the rejected interval and is the
    # base of the next stock object.
    tail_refs = []
    false_hits = set()
    for off in range(len(img) - 3):
        if not CFW_RESERVED_BASE <= struct.unpack_from('<I', img, off)[0] < CFW_RESERVED_END:
            continue
        site = off + DELTA
        expected = TAIL_REF_FALSE_POSITIVES.get(site)
        if expected is not None and bytes(img[off:off + 4]) == bytes.fromhex(expected):
            false_hits.add(site)
        else:
            tail_refs.append(off)
    if false_hits != set(TAIL_REF_FALSE_POSITIVES):
        raise ValueError("reviewed TLSF-tail false-positive instruction set changed")
    if tail_refs:
        raise ValueError("stock image references the proposed CFW-reserved TLSF tail: "
                         f"{[hex(off) for off in tail_refs]}")

    # Single combined blob: patches_main.c #includes all four patch sources, so build.py
    # emits ONE relocatable blob (its mini-linker resolves cross-file calls) that we
    # append once at the tail of the main-app payload. The blob needs no knowledge of its
    # own load address: injected code that takes the address of its own functions (the
    # z_stream zalloc/zfree pair, the seq_tick osTimer callback) does so with plain `&fn`,
    # which -fropi compiles to a PC-relative, relocation-free sequence. So we compile once
    # and each entry address here is just base + the function's offset in the one blob.
    under = underlay.append if underlay else b""
    blob_off = align_up(old_ps + len(under), BLOB_ALIGN)
    base = mram_addr(blob_off)
    defines = ("-DCFW_LITE",) if lite else ()
    if underlay:
        defines += (f"-DSETTINGS_NEXT_SEND=0x{underlay.settings_wrapper | 1:08x}u",)
        print(f"  Thai underlay @ MRAM 0x{mram_addr(old_ps):08x}  +{len(under)} B; "
              f"settings reply -> Thai 0x{underlay.settings_wrapper:08x} -> stock")
    built = build_blob("patches_main.c", defines)
    blob = bytes.fromhex(built["text"])

    # injected entry points, resolved from the single blob's function table. These are all
    # `bl` targets, so they stay even -- a bl keeps the core in Thumb state and needs no
    # Thumb bit (unlike a fn-ptr consumed by blx, which the C code forms via `&fn`).
    message_rx_addr = base + _fn(built, "cfw_receive_packet")["offset"]
    message_bridge_addr = base + _fn(built, "faceclaw_input_bridge_received")["offset"]
    settings_addr  = base + _fn(built, "settings_send_wrapper")["offset"]
    settings_decode_addr = base + _fn(built, "settings_decode_wrapper")["offset"]
    display_start_addrs = {name: base + _fn(built, name)["offset"]
                           for _, name in DISPLAY_START_BL_SITES.values()}
    headup_gate_addr = base + _fn(built, "headup_gate")["offset"]
    evenai_entry_addr = base + _fn(built, "faceclaw_evenai_display_entry")["offset"]
    press_addr     = base + _fn(built, "gesture_press")["offset"]
    short_long_addr = base + _fn(built, "gesture_short_long")["offset"]
    release_addr   = base + _fn(built, "gesture_release")["offset"]
    ring_press_addr = base + _fn(built, "gesture_ring_press_mode")["offset"]
    display_copy_addr = base + _fn(built, "display_copy_hook")["offset"]
    wear_notify_addr = base + _fn(built, "faceclaw_send_wear_event")["offset"]

    # --- assemble the appended payload bytes (old_ps .. end) ---
    pad = blob_off - old_ps                     # underlay + alignment gap before the blob
    # Read-only constants can end on an odd byte. Keep the programmed main-app
    # payload word-aligned, just like the donor, with explicit zero padding.
    end_off = align_up(blob_off + len(blob), BLOB_ALIGN)
    end_off += (POGO_OTA_FINAL_BLOCK_BYTES - end_off) % POGO_OTA_BLOCK_BYTES
    append = bytearray(end_off - old_ps)
    append[:len(under)] = under
    append[pad:pad + len(blob)] = blob

    # --- MRAM ceiling check (duplicate of g2flash.check_mainapp_fits_mram) ---
    prog_end = mram_addr(end_off)   # exclusive MRAM end once flashed
    rodata = built.get("rodata_len", 0)
    print(f"  combined blob @ MRAM 0x{base:08x}  +{len(blob)} B "
          f"(.text {built['text_len'] - rodata} + rodata {rodata})")
    if prog_end > APP_MAX_END:
        over = prog_end - APP_MAX_END
        raise SystemExit(
            f"appended image is too large: programmed region ends at 0x{prog_end:08x}, "
            f"{over} B ({over / 1024:.1f} KB) past the safe ceiling 0x{APP_MAX_END:08x}. "
            f"MRAM app window is 0x{APP_LOAD_ADDR:08x}..0x{OTA_FLAG_ADDR:08x} (OTA flag); "
            f"end of MRAM is 0x{MRAM_END:08x}. The bootloader does NOT bounds-check this, "
            "so flashing would risk clobbering the OTA flag / NV or bricking the lens "
            "(SWD-only recovery). Reduce the injected code.")
    print(f"    appended {len(append)} B -> payload end MRAM 0x{prog_end:08x} "
          f"({(APP_MAX_END - prog_end) // 1024} KB under 0x{APP_MAX_END:08x})")

    # --- in-place live-code edits + bl retargets (targets are the appended addrs) ---
    in_place = [] if lite else full_only_front_hooks(built, base)
    in_place += [
        *[(g2f(site), old, enc_bl(site, message_bridge_addr),
           "bl faceclaw_input_bridge_received (ring relay and ordered private transport before worker pool)")
          for site, old in MESSAGE_BRIDGE_BL_SITES],
        *[(g2f(site), old, enc_bl(site, message_rx_addr),
           "bl cfw_receive_packet (private SID-f0 probe before TPL reassembly)")
          for site, old in MESSAGE_RX_BL_SITES],
        (g2f(BLE_2M_SITE[0]), BLE_2M_SITE[1], "7d 20",
         "Set Local Feature: enable LE 2M bit 8"),
        (g2f(BLE_FAST_INTERVAL_SITE[0]), BLE_FAST_INTERVAL_SITE[1], "06 00 06 00",
         "fast connection interval min=max=7.5 ms; latency remains 0"),
        (g2f(BLE_FORCE_FAST_SITE[0]), BLE_FORCE_FAST_SITE[1], "a3 25",
         "_connectParamReq_impl: force requested mode to fast (0xa3); disables idle slow requests"),
        (g2f(BLE_CLASSIFY_BL_SITE[0]), BLE_CLASSIFY_BL_SITE[1],
         enc_bl(BLE_CLASSIFY_BL_SITE[0], base + _fn(built, "ble_classify_link")["offset"]),
         "bl ble_classify_link (only a <= 11.25 ms / latency-0 link is 'already fast')"),
        (g2f(PRIMARY_TLSF_SIZE_SITE[0]), PRIMARY_TLSF_SIZE_SITE[1],
         PRIMARY_TLSF_CFW_SIZE,
         "reserve final 1 KiB of primary TLSF arena for CFW context anchor"),
        *ram_layout_patches(),
        # redirect the settings responder send -> settings_send_wrapper (caps field 100)
        (g2f(SETTINGS_BL_SITE[0]), SETTINGS_BL_SITE[1], enc_bl(SETTINGS_BL_SITE[0], settings_addr),
         "bl settings_send_wrapper (append caps field 100)"),
        (g2f(SETTINGS_DECODE_BL_SITE[0]), SETTINGS_DECODE_BL_SITE[1],
         enc_bl(SETTINGS_DECODE_BL_SITE[0], settings_decode_addr),
         "bl settings_decode_wrapper (Faceclaw lease field 101)"),
        *[(g2f(site), orig, enc_bl(site, display_start_addrs[name]),
           f"bl {name} @ {site:#x} (fail-open wake takeover)")
          for site, (orig, name) in DISPLAY_START_BL_SITES.items()],
        (g2f(HEADUP_GATE_BL_SITE[0]), HEADUP_GATE_BL_SITE[1],
         enc_bl(HEADUP_GATE_BL_SITE[0], headup_gate_addr),
         "bl headup_gate (idle input gate: tap/long/release -> field-102 events, stock result kept)"),
        # Source-qualified long-press, tap-then-long-press, and release forwarding.
        (g2f(GESTURE_RING_PRESS_SITE[0]), GESTURE_RING_PRESS_SITE[1],
         enc_bl(GESTURE_RING_PRESS_SITE[0], ring_press_addr),
         "bl gesture_ring_press_mode (ring touch-down 14, head up 12 / down 15; stock dispatch preserved)"),
        (g2f(GESTURE_PRESS_SITE[0]), GESTURE_PRESS_SITE[1],
         enc_bl(GESTURE_PRESS_SITE[0], press_addr),
         "bl gesture_press (owned event 9 before stock menu gate)"),
        (g2f(GESTURE_SHORT_LONG_SITE[0]), GESTURE_SHORT_LONG_SITE[1],
         enc_bl(GESTURE_SHORT_LONG_SITE[0], short_long_addr),
         "bl gesture_short_long (Faceclaw lease gates event 11 vs stock Menu path)"),
        (g2f(GESTURE_RELEASE_SITE[0]), GESTURE_RELEASE_SITE[1],
         enc_bl(GESTURE_RELEASE_SITE[0], release_addr),
         "bl gesture_release (owned event 10 before stock menu gate)"),
        (g2f(EVENAI_ENTRY_SITE[0]), EVENAI_ENTRY_SITE[1],
         enc_bw(EVENAI_ENTRY_SITE[0], evenai_entry_addr),
         "even_ai_display_ctrl entry -> conditional Faceclaw lease trampoline"),
        *[(g2f(site), orig, enc_bl(site, display_copy_addr),
           f"bl display_copy_hook @ {site:#x} (640x480 direct framebuffer)")
          for site, orig in DISPLAY_COPY_BL_SITES.items()],
        *[(g2f(site), orig, enc_bl(site, wear_notify_addr),
           f"bl faceclaw_send_wear_event @ {site:#x} (outside onboarding)")
          for site, orig in WEAR_NOTIFY_BL_SITES.items()],
    ]
    if not lite:
        in_place += full_only_compass_hooks(built, base)
    validate_footprint(img, in_place, lite_audit(audit) if lite else audit)
    if underlay:
        in_place += thai_in_place(img, underlay, in_place)
    return bytes(append), in_place, (idx, comp_off, old_ps)

def full_only_front_hooks(built, base):
    """Keyboard, R1 ring and ANCS hooks: left out of a CFW_LITE build."""
    return [
        (g2f(0x4d7918), "02f029fb",
         enc_bl(0x4d7918, base + _fn(built, "keyboard_dm_alloc_entry")["offset"]),
         "DM callback allocation: retain keyboard lifecycle on queue exhaustion"),
        (g2f(0x4d7968), "02f001fb",
         enc_bl(0x4d7968, base + _fn(built, "keyboard_att_alloc_entry")["offset"]),
         "ATT callback allocation: expose lost keyboard events as relay gaps"),
        *[(g2f(site), "0a681279", enc_bl(site, base + _fn(built, "keyboard_io_cap_entry")["offset"]),
           "SMP Pairing I/O capability: KeyboardDisplay only for owned keyboard")
          for site in (0x607b0e, 0x608468)],
        (g2f(0x4d9134), "38b584b0",
         enc_bw(0x4d9134, base + _fn(built, "keyboard_dispatch_entry")["offset"]),
         "BLE app dispatcher: isolate explicitly enabled keyboard connection"),
        (g2f(0x4f2790), "38b584b0",
         enc_bw(0x4f2790, base + _fn(built, "faceclaw_ring_receive")["offset"]),
         "ring receiver entry: timestamped unfiltered reports under framebuffer lease"),
        # Stock profile_ancc_process_msg branches both WRITE_RSP (9) and
        # WRITE_CMD_RSP (10) to 0x4e9a02, which formerly skipped the gate.
        # Redirect that two-byte branch to the existing r0=event / BL gate path.
        (g2f(0x4e9a02), "15e0", "fae7", "route ANCS write completions through relay event hook"),
        *[(g2f(site), old, enc_bl(site, base + _fn(built, name)["offset"]), name)
          for site, old, name in [
            (0x4e99fc, "fef788ff", "cfw_ancs_event"),
            (0x4e9a18, "fef7e8fb", "cfw_ancs_open"),
            (0x4e9a2a, "fef7e7fb", "cfw_ancs_close")]],
        (g2f(0x4d9ad8), "3b6e4e00",
         struct.pack("<I", base + _fn(built, "cfw_ancs_write")["offset"] + 1).hex(),
         "connection-bound ANCS EUS write callback"),
    ]

def full_only_compass_hooks(built, base):
    """Compass diagnostics hooks: left out of a CFW_LITE build."""
    compass_decode_addr = base + _fn(built, "compass_decode_capture")["offset"]
    compass_report_addr = base + _fn(built, "compass_report_event")["offset"]
    compass_accuracy_addr = base + _fn(built, "compass_preserve_accuracy")["offset"]
    return [
        (g2f(COMPASS_DECODE_BL_SITE[0]), COMPASS_DECODE_BL_SITE[1],
         enc_bl(COMPASS_DECODE_BL_SITE[0], compass_decode_addr),
         "bl compass_decode_capture (sample-matched GAF diagnostics)"),
        (g2f(COMPASS_REPORT_BL_SITE[0]), COMPASS_REPORT_BL_SITE[1],
         enc_bl(COMPASS_REPORT_BL_SITE[0], compass_report_addr),
         "bl compass_report_event (stock UI + heading with diagnostics over BLE)"),
        (g2f(COMPASS_ACCURACY_RESET_SITE[0]), COMPASS_ACCURACY_RESET_SITE[1],
         enc_bl(COMPASS_ACCURACY_RESET_SITE[0], compass_accuracy_addr),
         "bl compass_preserve_accuracy (retain magnetic calibration under Faceclaw framebuffer lease)"),
    ]

# Stock sites (MRAM addresses) that only the full build patches.
LITE_DROPPED_SITES = {0x4d7918, 0x4d7968, 0x607b0e, 0x608468, 0x4d9134, 0x4f2790,
                      0x4e9a02, 0x4e99fc, 0x4e9a18, 0x4e9a2a, 0x4d9ad8,
                      COMPASS_DECODE_BL_SITE[0], COMPASS_REPORT_BL_SITE[0],
                      COMPASS_ACCURACY_RESET_SITE[0]}

def lite_audit(audit):
    """The audited footprint minus the hooks a lite build leaves out."""
    sites = [p for p in audit["patch_sites"] if int(p["address"], 16) not in LITE_DROPPED_SITES]
    if len(audit["patch_sites"]) - len(sites) != len(LITE_DROPPED_SITES):
        raise ValueError("a lite-dropped hook is missing from stock_abi_250.json")
    return {**audit, "patch_sites": sites}

def thai_in_place(img, underlay, faceclaw_in_place):
    """Thai's hooks, minus the settings bl that Faceclaw's chained wrapper owns.
    Each must keep its stock bytes and stay clear of every Faceclaw write."""
    sites = {off for off, *_ in faceclaw_in_place}
    if underlay.settings_site not in sites:
        raise ValueError("Faceclaw no longer hooks the settings bl Thai hooks")
    spans = sorted((off, off + len(hx(new))) for off, _old, new, _ in faceclaw_in_place)
    ops = []
    for off, old, new, desc in underlay.inplace:
        if off == underlay.settings_site:
            continue
        if bytes(img[off:off + len(old)]) != old:
            raise ValueError(f"stock bytes differ: {desc}")
        if any(lo < off + len(new) and off < hi for lo, hi in spans):
            raise ValueError(f"Thai hook overlaps a Faceclaw patch: {desc}")
        ops.append((off, old.hex(), new.hex(), desc))
    return ops

def hx(s):
    return bytes.fromhex(s.replace(" ", ""))

def crc32c_msb(buf, _t=[]):
    if not _t:
        for b in range(256):
            c = b << 24
            for _ in range(8):
                c = ((c << 1) ^ 0x1edc6f41) & 0xffffffff if c & 0x80000000 else (c << 1) & 0xffffffff
            _t.append(c)
    crc = 0
    for byte in buf:
        crc = ((crc << 8) & 0xffffffff) ^ _t[((crc >> 24) ^ byte) & 0xff]
    return crc

def build_patch_ops(img, underlay=None, lite=False):
    """Compile the injected blobs (needs clang) and return (patched_data, ops).

    `ops` is the clang-free description of the whole transform: a list of
    {offset, old (hex), new (hex), desc} entries that, applied to the stock
    image, reproduce `patched_data` byte-for-byte. `old` records the stock bytes
    at each site (empty for the tail append) so the applier can sanity-check it
    is operating on the right base. This list is what gen_patches.py serializes
    to patches/cfw_patches.json for apply_patches.py to consume without clang.

    Only offsets whose bytes actually change are recorded, so the per-component
    checksum fixups collapse to just the (changed) main-app component."""
    # ANCS uses fixed stock SRAM and Cordio ABIs as well as patched call sites.
    # Authenticate the complete base, not just four-byte hook instructions.
    if hashlib.sha256(img).hexdigest() != "f6a55cd1826634830cf054897c9e8dbfa56705054db7e71bafaef1af608b652e":
        raise ValueError("ANCS relay requires the exact audited G2 2.5.0.14 image")
    append, in_place, (idx, comp_off, old_ps) = layout(img, underlay, lite)

    data = bytearray(img)
    ops = []

    def record(off, newb, desc):
        """Stage a write of `newb` at `off`, recording the ORIGINAL bytes as the
        expected-old. Skips no-op writes (new == already-there) so unchanged
        checksums don't clutter the patch set. All recorded sites live in the
        image header/code, untouched by the append, so img[off] == data[off]."""
        newb = bytes(newb)
        old = bytes(img[off:off + len(newb)])
        if newb == old:
            return
        ops.append({"offset": off, "old": old.hex(), "new": newb.hex(), "desc": desc})
        data[off:off + len(newb)] = newb

    # 1) live-code edits + bl retargets. `orig` is a stock-bytes sanity prefix.
    print("applying in-place edits:")
    for off, orig, new, desc in in_place:
        o, n = hx(orig), hx(new)
        cur = bytes(data[off:off + len(o)])
        if cur != o:
            raise ValueError(f"{off:#x} ({desc}): expected {o.hex()} got {cur.hex()}")
        record(off, n, desc)
        print(f"  {off:#x}: {desc} ({len(n)} B)")

    # 2) append the injected blobs to the main-app payload. The main app is the
    #    last component, so its payload ends at EOF and appending shifts nothing.
    payload_end = comp_off + 128 + old_ps
    if payload_end != len(data):
        raise ValueError("main-app must be the last component and end exactly at EOF")
    ops.append({"offset": payload_end, "old": "", "new": bytes(append).hex(),
                "desc": "append injected blobs to main-app payload"})
    data.extend(append)
    new_ps = old_ps + len(append)

    # 3) fix up the size/offset metadata the container + bootloader read
    record(comp_off + 8, struct.pack('<I', new_ps), "main-app subheader payload size (ps)")
    record(0x40 + idx * 16 + 8, struct.pack('<I', new_ps + 128), "main-app TOC entry size (ps + 128)")
    pre0 = struct.unpack_from('<I', data, comp_off + 128)[0]
    record(comp_off + 128,                                             # preamble length (low 24 bits)
           struct.pack('<I', (pre0 & 0xff000000) | (new_ps & 0xffffff)),
           "main-app preamble length (low 24 bits)")
    print(f"  appended {len(append)} B: ps {old_ps} -> {new_ps}, "
          f"preamble len -> 0x{new_ps & 0xffffff:x}, load addr 0x{APP_LOAD_ADDR:08x}")

    # 4) recompute checksums over the new payload (preamble crc32 first, then crc32c)
    print("recomputing checksums:")
    n = struct.unpack_from('<I', data, 8)[0]
    for i in range(n):
        eid, off, size, _ = struct.unpack_from('<IIII', data, 0x40 + i * 16)
        ps = struct.unpack_from('<I', data, off + 8)[0]
        name = bytes(data[off + 48:off + 128]).split(b'\0')[0].decode('latin1')
        pre = None
        if name.endswith('s200_firmware_ota.bin'):
            pre = zlib.crc32(bytes(data[off + 128 + 8:off + 128 + ps])) & 0xffffffff
            record(off + 128 + 4, struct.pack('<I', pre), f"[{i}] {name} preamble crc32")
        crc = crc32c_msb(bytes(data[off + 128:off + 128 + ps]))
        record(0x40 + i * 16 + 12, struct.pack('<I', crc), f"[{i}] {name} component crc32c (TOC)")
        record(off + 12, struct.pack('<I', crc), f"[{i}] {name} component crc32c (subheader)")
        if pre is not None or crc32c_msb(bytes(img[off + 128:off + 128 + ps])) != crc:
            extra = f", preamble crc32={pre:08x}" if pre is not None else ""
            print(f"  [{i}] {name}: component crc32c={crc:08x}{extra}")

    return bytes(data), ops

def load_underlay(img, with_thai, lite=False):
    if not with_thai:
        return None
    import thai_underlay
    if lite:
        return thai_underlay.load(img, sizes=thai_underlay.LITE_SIZES)
    return thai_underlay.load(img)

LITE_FLAG = "--with-thai-lite"   # Faceclaw lite + Thai 16/20/24 px

def main():
    flags = {"--with-thai", LITE_FLAG}
    args = [a for a in sys.argv[1:] if a not in flags]
    lite = LITE_FLAG in sys.argv[1:]
    with_thai = lite or "--with-thai" in sys.argv[1:]
    src = args[0] if len(args) > 0 else "g2_2.5.0.14.bin"
    dst = args[1] if len(args) > 1 else "g2_2.5.0.14_cfw.bin"
    print("compiling injected blobs (build.py):")
    img = open(src, "rb").read()
    data, ops = build_patch_ops(img, load_underlay(img, with_thai, lite), lite)

    # Prove the clang-free op list reproduces the compiled image exactly, so the
    # patches/cfw_patches.json that gen_patches.py emits from `ops` is faithful.
    from apply_patches import apply_ops
    assert apply_ops(img, ops) == data, "op list does not reproduce the compiled image"

    open(dst, "wb").write(data)
    print(f"wrote {dst} ({len(data)} bytes)")

if __name__ == "__main__":
    sys.path.insert(0, SCRIPT_DIR)
    main()
