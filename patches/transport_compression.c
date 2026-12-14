/* Persistent RFC1950 inflater, owned by an ingress stream, never by an image.
 * Stock 2.5.0.14 links no zlib inflater, so the CFW carries zlib 1.3.1's
 * (zlib_inflate.c). Its z_stream is the same 0x38-byte, 32-bit ABI that
 * stock 2.3.0.24's zlib 1.1.4 used, so the wire format and stream handling
 * are unchanged. */
#include "zlib_inflate.c"
_Static_assert(sizeof(z_stream) == 0x38, "zlib 32-bit z_stream ABI");
#define CFW_ZSTREAM z_stream
#define CFW_ZWINDOW_BITS 15 /* RFC1950, 32 KiB window; Faceclaw's deflater: g2protocol/CfwTransport.kt */
#define CFW_ZINIT(s) inflateInit2((s), CFW_ZWINDOW_BITS)
#define CFW_ZINFLATE(s) inflate((s), Z_NO_FLUSH)
#define CFW_ZEND(s) inflateEnd(s)

__attribute__((noinline)) voidpf cfw_zalloc(voidpf opaque, uInt items, uInt size) {
    (void)opaque;
    if (size && items > 0xffffffffu / size) return 0;
    return CFW_MESSAGE_MALLOC(items * size);
}
__attribute__((noinline)) void cfw_zfree(voidpf opaque, voidpf ptr) {
    (void)opaque;
    CFW_MESSAGE_FREE(ptr);
}
static void cfw_inflate_reset(cfw_message_stream *stream) {
    if (stream->inflater) {
        CFW_ZEND((CFW_ZSTREAM *)stream->inflater);
        CFW_MESSAGE_FREE(stream->inflater);
        stream->inflater = 0;
    }
}
static int cfw_inflate_message(cfw_message_stream *stream, uint8_t *output, uint32_t *size) {
    if (!stream->inflater) {
        CFW_ZSTREAM *z = CFW_MESSAGE_MALLOC(sizeof(*z));
        if (!z) return 0;
        for (uint32_t i = 0; i < sizeof(*z); ++i) ((uint8_t *)z)[i] = 0;
        z->zalloc = cfw_zalloc;
        z->zfree = cfw_zfree;
        if (CFW_ZINIT(z) != Z_OK) { CFW_MESSAGE_FREE(z); return 0; }
        stream->inflater = z;
    }
    CFW_ZSTREAM *z = stream->inflater;
    uint32_t n = stream->size;
    const uint8_t *input = stream->buffer;
    /* Every record must end in a complete SYNC_FLUSH, never Z_FINISH. */
    if (n < 4 || input[n-4] || input[n-3] || input[n-2] != 255 || input[n-1] != 255) return 0;
    z->next_in = (Bytef *)input;
    z->avail_in = n;
    z->next_out = output;
    z->avail_out = CFW_MESSAGE_MAX + 1u; /* one extra byte detects expansion overflow */
    while (z->avail_in) {
        uint32_t before = z->avail_in, space = z->avail_out;
        int result = CFW_ZINFLATE(z);
        if (result != Z_OK || !z->avail_out ||
                (before == z->avail_in && space == z->avail_out)) return 0;
    }
    *size = CFW_MESSAGE_MAX + 1u - z->avail_out;
    /* Do not retain borrowed input/output pointers between messages. */
    z->next_in = 0;
    z->next_out = 0;
    return *size <= CFW_MESSAGE_MAX;
}
