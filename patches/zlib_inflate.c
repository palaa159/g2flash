/* Persistent RFC1950 inflater for the private message transport.
 *
 * Stock 2.3.0.24 carried zlib 1.1.4 and the transport called its inflate entry
 * points by absolute address. Stock 2.5.0.14 no longer links zlib's inflater at
 * all (none of its tables or messages remain), so the CFW now carries its own:
 * zlib 1.3.1 inflate, built Z_SOLO (no libc, caller-supplied zalloc/zfree) and
 * without gzip support. Its z_stream layout on this 32-bit target is the same
 * 0x38-byte layout transport_compression.c already asserts.
 *
 * Sources are copies of zlib 1.3.1, unmodified except for include guards on
 * the four private headers (zlib/LICENSE, SHA-256 of the
 * release tarball 9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23).
 */
/* Built for size (minsize; about 5.7 KiB smaller than -O2): messages are small
 * and the main-app MRAM headroom on 2.5.0.14 is tight. */
#ifdef CFW_LITE
/* noinline: with internal linkage, inflate() would otherwise be inlined into
 * its one caller, which is not built for size. */
#pragma clang attribute push (__attribute__((minsize, noinline)), apply_to = function)
#else
#pragma clang attribute push (__attribute__((minsize)), apply_to = function)
#endif
#define Z_SOLO
#ifdef CFW_LITE
/* Give zlib's API internal linkage so the compiler drops the entry points the
 * transport never calls (inflateSync, inflateCopy, adler32_combine, ...). The
 * full build keeps them, so its image stays byte-identical. */
#define ZEXTERN static
#endif
#define NO_GZIP
#define NO_DUMMY_DECL
#include "zlib/adler32.c"
/* Z_SOLO declares zmemcpy instead of mapping it to memcpy (memory.c). */
void ZLIB_INTERNAL zmemcpy(Bytef *dest, const Bytef *source, uInt len) {
    memcpy(dest, source, len);
}
#include "zlib/inftrees.c"
#include "zlib/inffast.c"
#include "zlib/inflate.c"
#pragma clang attribute pop
/* zutil.h macros that would leak into later sources in this translation unit. */
#undef local
#undef Assert
#undef Trace
#undef Tracev
#undef Tracevv
#undef Tracec
#undef Tracecv
