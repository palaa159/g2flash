/* Test translation unit for zlib_inflate_emulator_test.py: the bundled
 * inflater, compiled by build.py exactly as patches_main.c compiles it, with a
 * bump allocator in caller-supplied memory instead of the firmware heap. */
#include <stdint.h>
#include <stddef.h>
void *memcpy(void *restrict d, const void *restrict s, size_t n) {
    unsigned char *a = d; const unsigned char *b = s;
    while (n--) *a++ = *b++;
    return d;
}
void *memset(void *d, int v, size_t n) {
    unsigned char *a = d;
    while (n--) *a++ = (unsigned char)v;
    return d;
}
#define CFW_ZWINDOW_BITS_TEST 15 /* = CFW_ZWINDOW_BITS in transport_compression.c */
#include "../zlib_inflate.c"

#define ZT_ALIGN 8u
#define ZT_NO_PROGRESS (-50)
#define ZT_UNEXPECTED_BASE (-100)
typedef struct { uint8_t *base; uint32_t used, cap; } zt_bump;

__attribute__((noinline)) voidpf zt_alloc(voidpf opaque, uInt items, uInt size) {
    zt_bump *b = opaque;
    uint32_t want = (items * size + ZT_ALIGN - 1u) & ~(ZT_ALIGN - 1u);
    if (b->used + want > b->cap) return 0;
    void *p = b->base + b->used;
    b->used += want;
    return p;
}
__attribute__((noinline)) void zt_free(voidpf opaque, voidpf ptr) { (void)opaque; (void)ptr; }

/* state = [z_stream][zt_bump]; window bits as in transport_compression.c. */
__attribute__((used, noinline)) int zt_init(uint8_t *state, uint8_t *heap, uint32_t cap) {
    z_stream *z = (z_stream *)state;
    zt_bump *b = (zt_bump *)(state + sizeof(z_stream));
    memset(z, 0, sizeof *z);
    b->base = heap; b->used = 0; b->cap = cap;
    z->zalloc = zt_alloc; z->zfree = zt_free; z->opaque = b;
    return inflateInit2(z, CFW_ZWINDOW_BITS_TEST);
}
/* One SYNC_FLUSH record, driven the way cfw_inflate_message drives it.
 * Returns the decoded length or a negative error. */
__attribute__((used, noinline)) int zt_msg(uint8_t *state, const uint8_t *in, uint32_t n,
                                           uint8_t *out, uint32_t cap) {
    z_stream *z = (z_stream *)state;
    z->next_in = (Bytef *)in; z->avail_in = n;
    z->next_out = out; z->avail_out = cap;
    while (z->avail_in) {
        uint32_t before = z->avail_in, space = z->avail_out;
        int r = inflate(z, Z_NO_FLUSH);
        if (r != Z_OK) return r < 0 ? r : ZT_UNEXPECTED_BASE - r;
        if (before == z->avail_in && space == z->avail_out) return ZT_NO_PROGRESS;
    }
    return (int)(cap - z->avail_out);
}
__attribute__((used, noinline)) int zt_end(uint8_t *state) { return inflateEnd((z_stream *)state); }
