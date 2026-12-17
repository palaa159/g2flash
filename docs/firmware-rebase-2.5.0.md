# Rebase 2.3.0.24 -> 2.5.0.14 (Faceclaw/45)

This moves the Faceclaw/45 feature set from stock G2 **2.3.0.24** to
stock **2.5.0.14**, the base the Thai font firmware (palaa159/even-g2-thai) and
Even's current app use. No feature was added or dropped.

The revision stays 45 because the contract the app sees did not change, and
the G1 and RayNeo firmware report the same revision to the same app check.
Faceclaw tells a 2.3.0.24-based install from this one by the stock version the
arms report, and offers the update when it is older than the base.

| | 2.3.0.24 | 2.5.0.14 |
| --- | --- | --- |
| Stock image SHA-256 | `187ccf2b…0979` | `f6a55cd1…652e` |
| Download | `cdn.evenreal.co/firmware/1dbdf37b….bin` | `cdn.evenreal.co/firmware/c012331bc3a6f6842c0a999cf7df27c5.bin` |
| Main-app file offset | `addr - 0x379bf5` | `addr - 0x378d13` |
| Stock main-app end | `0x7cda60` | `0x7d9b54` |
| CFW blob | 71,056 B | 71,568 B (adds zlib inflate; control-plane modules built `minsize`) |
| CFW programmed end | — | `0x7eb2e4`, 19 KiB under the `0x7f0000` ceiling |
| Apollo main payload | 3,800 KB | 3,880,152 B (padded to the proven Case-USB tail; see below) |
| CFW output SHA-256 | `69da9e2b…6b6d` | `54537311…9ce6` |

## How the addresses were ported

Every absolute address the C sources and `patch_compress.py` use (the
`source_literals` inventory plus every live patch site and pinned stock window,
283 addresses in all) was re-derived against 2.5.0.14. No address was copied
across unchecked.

1. Both main-app slices were disassembled with Ghidra 11.4.2 (headless) and the
   functions matched structurally (call graph, literal pools, instruction
   sequences).
2. Matches were overridden by `__func__`/log-string names wherever the firmware
   names its functions. This caught twin functions the structural pass swapped
   (`HUB_Open`/`HUB_Close`).
3. Sites inside functions were placed by instruction alignment within the
   matched function, then confirmed with a masked byte-pattern search (branch
   and literal bytes masked) that had to be unique in the image.
4. Every `bl` site was confirmed by decoding the 2.5 instruction and checking it
   calls the mapped callee. Every literal was confirmed by following the
   instruction that loads it.
5. RAM addresses were mapped through aligned literal-pool pairs (the same
   loader in both images loading old and new values). Several RAM blocks moved
   with different deltas, as on the last rebase.
6. Each pinned window was compared instruction by instruction, with branch
   targets and literals mapped. Remaining differences are recorded under
   `differences` on the guard in `patches/stock_abi_250.json` (mostly log line
   numbers and string addresses). The ones that change behaviour are below.

`patches/stock_abi_250.json` replaces `stock_abi_230.json`. Each dependency and
guard records where it came from in 2.3.0.24 (`ported_from`) and how it was
matched (`evidence`). The 2.3.0.24 patch footprint is kept as
`previous_patch_sites`.

## What changed in stock, and what the port does about it

- **zlib inflate is gone.** 2.3.0.24 linked zlib 1.1.4 and the transport called
  `inflateInit2_`/`inflate`/`inflateEnd` by address. 2.5.0.14 has no inflater at
  all (no tables, no messages). The CFW now carries zlib 1.3.1's inflater
  (`patches/zlib/`, unmodified apart from include guards; `zlib_inflate.c`),
  built `Z_SOLO` and for size. The `z_stream` is the same 0x38-byte layout, so
  the wire format and the phone side do not change. To build it for size,
  `build.py` now also resolves `R_ARM_REL32` words in `.text` literal pools
  (position-independent, like the movw/movt pairs). Tested in
  `patches/host/zlib_inflate_emulator_test.py`.
- **Plain press moved into a helper.** The UI dispatcher (`0x444868`, now an
  88-byte frame) calls a new helper `0x444122(source, ctx)` for subtype 3. It
  returns 0 = post, 1 = return from the dispatcher, else stock policy. The press
  hook now replaces `bl 0x444122` at `0x44495e`: when Faceclaw owns the event it
  returns 1, otherwise it tail-calls the helper with its arguments intact.
  Release (`0x444cf6`) and tap-long (`0x44498a`) still call the getter directly.
  The shared early return is `0x445166`.
- **Idle gate frame moved.** At `0x4680f6` the message is at `[sp,#0x14]`
  (was `#0xc`), so `headup_gate` reads `[sp,#0x1c]` after its push.
- **`even_ai_display_ctrl` has a new signature** (`0x4ae098`,
  `(id, action, data, len)`): the action is in r1, START is 0, and the entry is a
  4-byte `push.w {r3-r10,lr}`. The trampoline checks `uxtb r1`, replays the
  `push.w`, and resumes at `0x4ae09c`. Callers ignore the result.
- **`DRV_ALSReadData` takes a second out-parameter** (`u8 *`, head-pitch filter
  state, written on success). `als_sensor.c` passes a local. The 5-sample ring
  peak (`0x4d1cf4`) no longer returns early below five samples.
- **A second ATT ingress.** 2.5.0.14 calls `TPL_ReceivePacket` from a second
  write callback (handle `0x8c2`, `0x4e8090`) with the same arguments. Both
  calls now go through `cfw_receive_packet`, which passes anything that is not a
  private SID-f0 packet straight to stock.
- **BLE.** `_connReqExec` (`0x472f8c`, was `_connectParamReq_impl`) gained a
  third argument; the mode is still saved by `movs r5,r0` at `0x472f92`, which is
  the 2-byte patch. 2.5.0.14 also forces a request for intervals below 200. That
  only adds requests.
- **EvenHub heap.** Stock 2.5.0.14 grew it from 0x70800 to 0xbb800, and its base
  and size are now literal-pool words (`0x613698`, `0x613694`, plus the usage-log
  literal `0x5b4800`) instead of `movs.w` immediates.

Unchanged in behaviour (byte-identical or equivalent after mapping): the R1
ring receiver, keyboard dispatcher, ANCS branch block, compass hooks, settings
send/decode, display start/copy, wear notify, ring battery cache, panel and
brightness ABIs, PCM tap and `service_algo_process` (2.5.0.14 adds null checks
and returns -1 on failure).

## RAM layout

See `patches/ram_layout.h`. LVGL keeps its base and shrinks to 0x86000 (as on
2.3.0.24). The screen buffer and resource cache follow at fixed, 32-byte-aligned
addresses. EvenHub keeps its end and 0x8c000 of stock's 0xbb800, which is more
than the 0x41000 the 2.3.0.24 CFW had. The primary TLSF arena still gives up its
last 1 KiB for the CFW context slot (`0x202c46e0`). Every pc-relative literal
load in the 2.5.0.14 app was checked: none points into the gap or the reserved
tail except the three arena bases. The TLSF-tail false positives were
re-reviewed for 2.5.0.14 (ASCII text and one instruction pair).

## Things to know before flashing

- **Not tested on glasses.** The image builds reproducibly and every hook was
  verified by disassembly. The inflater runs in an emulator. It has not booted on
  hardware. `patches/host/emulator_boot_check.py` (g2-firmware-emulator) has not
  been run against it.
- **Rollback.** The CFW leaves the stock pogo-UART OTA handlers (commands
  0x52-0x55) untouched and still reports version 2.5.0.14. That is what Case-USB
  recovery needs to write stock 2.5.0.14 back, and nothing on 2.3.0.24 gave that.
- **Thai font: use the combined build.** `./build_cfw.sh --with-thai`
  (`patches/cfw_thai_patches.json`, output `088f096d…3c38`) layers this CFW over
  the even-g2-thai build, so stock screens keep Thai while Faceclaw runs. See
  "Faceclaw + Thai" below. The plain build has no Thai on stock screens; the
  phone still renders Faceclaw's own Thai text either way.
- **The main payload must end on the Case-USB tail that is proven to pass.**
  Stock 2.5.0.14's pogo-OTA DATA handler (`_pt_ota_transmit_file_locked`,
  around `0x490d28`) gathers the WebFlasher's 1,000-byte `0x54` records into
  6,000-byte blocks for `ota.service`. On FINISH (`0x55`) the temple reads the
  staged file back and returns status 1 if its size or CRC32C differs from the
  header (`ota.service` around `0x448bec`). Hardware results on the left temple,
  2026-12-14, all at pacing level 4:

  | Image | Main payload | Final block | FINISH |
  | --- | --- | --- | --- |
  | CFW, first build | 3,894,372 B | 372 B | refused |
  | CFW, `minsize` build | 3,879,684 B | 3,684 B | refused |
  | Stock + CFW blob, no hooks | 3,879,684 B | 3,684 B | refused |
  | Stock + CFW blob, no hooks, padded | 3,880,152 B | 4,152 B | passed |
  | even-g2-thai | 3,886,152 B | 4,152 B | passed |

  Size and the hooks were ruled out: the hook-free image failed, and the same
  bytes padded with 468 zeros passed. So `patch_compress.py` now pads the
  payload until it ends on a 4,152-byte block (`POGO_OTA_FINAL_BLOCK_BYTES`).
  Why shorter tails fail is not known; the padding keeps every build on the one
  shape proven to pass. The `minsize` build of the control-plane modules stays,
  since it costs nothing and leaves headroom.

## Faceclaw + Thai (`--with-thai`)

`patches/thai_underlay.py` takes the vendored even-g2-thai patch set
(`patches/thai/`, the `a14798f2` image flashed on both temples) and keeps its
code exactly as tested, at the same addresses. Only the compact font's palette
and compressed bitmaps are dropped (20,600 B): the native-A1 renderer reads the
header, size records and glyph records only. The atlas and native glyph tables
move down by that much, and their ten absolute pointers (eight descriptor
addresses in the code, two per descriptor) are relocated. Every other code word
is checked not to point into the moved range.

| Region | MRAM | Size |
| --- | --- | --- |
| stock main app | `0x438000`..`0x7d9b54` | 3,808,116 B payload |
| Thai code + font records + atlas + native tables | `0x7d9b54`..`0x7e7bb0` | 57,436 B |
| Faceclaw blob | `0x7e7bb0`.. | 71,568 B |
| zero padding to the 4,152-B Case-USB tail | ..`0x7f9f18` | |

Main payload 3,940,152 B. Five Thai hooks go in as tested. The sixth, the
settings READ `bl` at `0x4b68d2`, is Faceclaw's: its wrapper is built with
`-DSETTINGS_NEXT_SEND=0x007da4ddu` and calls Thai's wrapper, which calls the
stock send. The reply carries field 100 twice, `Faceclaw/45` then `g2-thai/1`,
plus Thai's field 120 self-test. Faceclaw's app reads the first field 100;
even-g2-thai's `read_thai_info.py` keeps the last. The only byte difference in
the Faceclaw blob from the plain build is that one literal.

Checked offline:
- the plain build still reproduces `54537311…9ce6` exactly;
- in the combined image, the Thai region and hooks equal the slim Thai image
  byte for byte, apart from the shared settings `bl`;
- even-g2-thai's unicorn device-path tests pass on the combined image (16 tests,
  including all 1,104 canonical and 680 contextual glyph checks), with the atlas
  address moved by the 20,600 B;
- an emulated settings READ walks Faceclaw's wrapper, then Thai's, then the
  stock send, and Thai's self-test reports all five checks passing.

### MRAM ceiling

`APP_MAX_END` is `0x7fc000` (8 KB below the OTA flag) in both
`patch_compress.py` and `g2flash.py`. Evidence that `0x7f0000..0x7fdfff` is free
on 2.5.0.14: a scan of the stock main app for literal-pool words and movw/movt
pairs finds references only to `0x7fe000` (OTA flag, 3 sites) and `0x7ff000`
(settings page, 14 sites). The KV and NV databases live on external NOR (FAL
table at `0x6ea79c`: "kvdb" at norflash `0x1fc0000`, "NVdb" at `0x1ff8000`), not
in MRAM. even-g2-thai already uses `0x7fe000` as its ceiling. Nothing has yet
been programmed above `0x7ecc28` on hardware, so the first combined flash is
also the first test of this band.

Under the CFW, LVGL's heap is 0x86000 instead of 0xcd000 (see RAM layout). Thai
allocates its per-size runtime fonts there with `lv_malloc`; if that ever fails,
Thai falls back to the stock fonts.

### Case-USB refused the combined image

The left temple accepted every DATA record of the combined image (3,940,152 B
main payload, 4,152-B tail) and then refused FINISH with status 1, on
2026-12-17. Every image that has passed FINISH has a main payload of at most
3,886,152 B; every larger one was refused. So FINISH probably has a size limit
between 3,886,152 and 3,940,152 B as well as the tail rule. That is not proven:
the staged file's readback (`_fileCaculateCRC`, `0x449c60`) has no size literal
in that range, and the limit may be free space in the temple's file system.

## Faceclaw lite + Thai 16/20/24 px (`--with-thai-lite`)

Built to fit exactly the main payload size proven to pass: 3,886,152 B, ending
at `0x7ecc28` like the even-g2-thai image. Nothing goes above that address.

Faceclaw is built with `-DCFW_LITE` (`patches/lite_stubs.c`). It leaves out
`keyboard.c`, `ancs_relay.c` (iPhone notifications), the R1 ring relay and
battery (`gesture_fwd.c`, `ring_battery.c`), `mic_control.c`, `als_sensor.c`
and `compass.c`, and the 14 stock hooks only they used (`LITE_DROPPED_SITES` in
`patch_compress.py`; `validate_footprint` checks the rest against
`stock_abi_250.json` as before). The head-up/down gesture hook stays. zlib's
API gets internal linkage so the unused entry points drop out. The settings
reply says `Faceclaw/45 lite`; the app still parses revision 45 and hides the
missing features. The blob is 59,438 B instead of 71,568 B.

Thai keeps its code byte for byte except two words in each of its five larger
font objects (28 to 48 px): the native descriptor and the size index now point
at the 24 px font, so text that would use a larger Thai size gets 24 px glyphs
on the stock font's baseline. The native build reads only the compact font's
header and size records, so the glyph records go too; the atlas is cut to the
glyphs of the three kept sizes and only their three native tables stay.

| Region | MRAM | Size |
| --- | --- | --- |
| stock main app | `0x438000`..`0x7d9b54` | 3,808,116 B payload |
| Thai code, font header, atlas, 3 native tables | `0x7d9b54`..`0x7dd8c4` | 15,728 B |
| Faceclaw lite blob | `0x7dd8c4`.. | 59,438 B |
| zero padding to the 4,152-B Case-USB tail | ..`0x7ecc28` | |

Image `f9296c1b…85c2`. Checked offline:
- the plain (`54537311…9ce6`) and `--with-thai` (`088f096d…3c38`) builds are
  unchanged;
- all eight Thai font objects, replayed through the stock native bitmap
  callback in unicorn, give the 16, 20 or 24 px glyph metrics and pixels for
  all 223 canonical and contextual code points each (1,784 checks);
- an emulated settings READ gives `Faceclaw/45 lite`, then `g2-thai/1`, and a
  Thai self-test with all five checks passing.
