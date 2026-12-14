#pragma once

/* RAM between the stock LVGL and primary heaps, firmware 2.5.0.14.
 *
 * Stock places three TLSF arenas back to back in one zero-initialized block:
 *
 *   LVGL / GPU pool  [0x2010f2e0, 0x201dc2e0)  0xcd000  not cached (MPU region 6)
 *   EvenHub          [0x201dc2e0, 0x20297ae0)  0xbb800
 *   primary          [0x20297ae0, 0x202c4ae0)  0x2d000
 *
 * patch_compress.py lowers the top of the LVGL arena and raises the bottom of
 * the EvenHub arena, and ends MPU region 6 at the new top of the LVGL arena.
 * The gap holds the two large CFW buffers, at fixed addresses, in cached RAM:
 *
 *   LVGL / GPU pool  [0x2010f2e0, 0x201952e0)  0x86000  not cached
 *   screen buffer    [0x201952e0, 0x201baae0)  0x25800
 *   resource cache   [0x201baae0, 0x2020b2e0)  0x50800
 *   (unused)         [0x2020b2e0, 0x2020bae0)  0x800
 *   EvenHub          [0x2020bae0, 0x20297ae0)  0x8c000
 *   primary          [0x20297ae0, 0x202c46e0)  0x2cc00
 *   CFW context slot [0x202c46e0, 0x202c4ae0)  see cfw_context.h
 *
 * The LVGL and primary sizes are instruction immediates with eight significant
 * bits, which is why they are round numbers. On 2.5.0.14 the EvenHub base and
 * size are literal-pool words; the size is kept round too, and 0x800 bytes are
 * left over. Stock 2.5.0.14 gave EvenHub 0xbb800 (2.3.0.24: 0x70800); the CFW
 * keeps 0x8c000 of it, more than the 0x41000 the 2.3.0.24 CFW had. The new LVGL
 * top is 32-byte aligned, so MPU region 6 ends exactly there. The stock startup
 * code zeroes the whole block on every boot.
 *
 * Every number here is repeated in patch_compress.py, which checks them against
 * the stock image. */
#define CFW_LVGL_ARENA           0x2010f2e0U
#define CFW_LVGL_ARENA_SIZE      0x00086000U
#define CFW_SCREEN_BUFFER_ADDR   0x201952e0U
#define CFW_SCREEN_BUFFER_SIZE   0x00025800U  /* 640 x 480, 4 bits per pixel */
#define CFW_RESOURCE_CACHE_ADDR  0x201baae0U
#define CFW_RESOURCE_CACHE_BYTES 0x00050800U  /* 2 KiB id table + 320 KiB data */
#define CFW_EVENHUB_ARENA        0x2020bae0U
#define CFW_EVENHUB_ARENA_SIZE   0x0008c000U
#define CFW_PRIMARY_ARENA        0x20297ae0U
#define CFW_PRIMARY_ARENA_SIZE   0x0002cc00U

_Static_assert(CFW_LVGL_ARENA + CFW_LVGL_ARENA_SIZE <= CFW_SCREEN_BUFFER_ADDR,
               "screen buffer overlaps the LVGL arena");
_Static_assert((CFW_SCREEN_BUFFER_ADDR & 31u) == 0 && (CFW_RESOURCE_CACHE_ADDR & 31u) == 0,
               "CFW buffers must start outside the uncached MPU region");
_Static_assert(CFW_SCREEN_BUFFER_ADDR + CFW_SCREEN_BUFFER_SIZE <= CFW_RESOURCE_CACHE_ADDR,
               "resource cache overlaps the screen buffer");
_Static_assert(CFW_RESOURCE_CACHE_ADDR + CFW_RESOURCE_CACHE_BYTES <= CFW_EVENHUB_ARENA,
               "EvenHub arena overlaps the resource cache");
_Static_assert(CFW_EVENHUB_ARENA + CFW_EVENHUB_ARENA_SIZE == CFW_PRIMARY_ARENA,
               "EvenHub arena must end where the primary arena starts");
