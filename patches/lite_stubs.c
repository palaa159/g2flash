/* Stand-ins for the modules a CFW_LITE build leaves out (see patches_main.c).
 *
 * The lite build makes room for the Thai font in the same main-app image
 * (patch_compress.py --with-thai): the 2.5.0.14 temple refuses a Case-USB image
 * whose main payload is larger than the proven 3,886,152 B. It drops the iPhone
 * notification relay (ancs_relay.c), the R1 ring relay and battery report
 * (gesture_fwd.c ring path, ring_battery.c), the BLE keyboard bridge
 * (keyboard.c), per-temple microphone capture (mic_control.c), the ambient
 * light sensor (als_sensor.c) and the compass report (compass.c), together
 * with their hooks. The settings reply says "lite" after the revision, so the
 * app knows these are missing. Requests for them fail or are ignored. */
#include <stdint.h>

static void mic_cleanup_session(void) {}
static void als_cleanup_session(void) {}
static __attribute__((noinline)) void mic_append_overlay(char *line, uint32_t maxlen) {
    (void)line; (void)maxlen;
}
int ring_battery_control(const uint8_t *src, uint32_t len) { (void)src; (void)len; return -1; }
int als_control(const uint8_t *src, uint32_t srclen) { (void)src; (void)srclen; return -1; }
void mic_apply_control(const uint8_t *data, uint32_t len) { (void)data; (void)len; }
void keyboard_apply_control(const uint8_t *data, uint32_t len) { (void)data; (void)len; }
unsigned mic_append_status(unsigned char *buf, unsigned len, unsigned capacity) {
    (void)buf; (void)capacity; return len;
}
unsigned ring_battery_append_status(unsigned char *buf, unsigned len, unsigned capacity) {
    (void)buf; (void)capacity; return len;
}
