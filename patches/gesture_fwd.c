/* Source-qualified gestures while Faceclaw owns the EvenHub framebuffer.
 * 2.5.0.14 dispatcher 0x444868 keeps source at r6[0], subtype at r6[2..5].
 * Its menu-off checks discard press/release BEFORE the UI poster. Hook each
 * first state getter (press: the helper that wraps it) instead: owned events
 * exit through the stock early return; unowned events replay the displaced
 * call and retain every stock guard and action. All three sites have a saved,
 * eight-byte-aligned stock frame.
 */
typedef int *(*gesture_modelookup_t)(void *g);
typedef int (*gesture_sysevt_t)(int, int, int, int, int, int);
#define GESTURE_FW_MODE ((gesture_modelookup_t)0x0045d88fu)
#define GESTURE_FW_SYSEVT ((gesture_sysevt_t)0x00512db5u)
#define GESTURE_UI_CTX (*(void *volatile *)0x20077f94u)
#define GESTURE_APP_EVENHUB 0xe0
#define GESTURE_ET_HEAD_UP 12   /* IMU sub-event 6 */
#define GESTURE_ET_RING_PRESS 14 /* 13 was used by an experimental temple edge */
#define GESTURE_ET_HEAD_DOWN 15 /* IMU sub-event 7, the head returning after a lift */
#define GESTURE_SUBTYPE_RING_PRESS 0x0du
#define GESTURE_SUBTYPE_HEAD_UP    6u
#define GESTURE_SUBTYPE_HEAD_DOWN  7u
typedef unsigned (*headup_switch_t)(void);
#define HEADUP_FW_SWITCH ((headup_switch_t)0x00467691u) /* FUN_00467690: settings->head_up_switch */

/* Wrap the dispatcher's mode lookup at 0x4448a8. r6 holds the full input
 * record: u16 source at +0, unaligned u32 subtype at +2. The return value is
 * still the original mode pointer, and stock dispatch continues.
 *
 * Ring touch-down (source 4, subtype 0x0d) goes out as event 14. It is
 * ring-specific: the stock SysEvent sender leaves its source 0 (unspecified),
 * so the phone derives ring provenance from the event ID.
 *
 * While an app owns the screen the IMU head-tilt records come through this
 * dispatcher, never through the display thread's idle policy (which only
 * sees them with no page up, where stock opens its own dashboard). A lift
 * (sub-event 6) goes out as event 12 and the head returning (7) as event 15,
 * gated by the stock head-up switch as the idle policy gates its own. */
int *gesture_ring_press_mode_impl(void *ctx, const unsigned char *event)
{
    int *mode = GESTURE_FW_MODE(ctx);
    if (!event || !mode || *mode != GESTURE_APP_EVENHUB || !cfw_fb_lease_active()) return mode;
    uint32_t subtype = (uint32_t)event[2] | ((uint32_t)event[3] << 8) |
                       ((uint32_t)event[4] << 16) | ((uint32_t)event[5] << 24);
    if (event[0] == 4 && event[1] == 0 && subtype == GESTURE_SUBTYPE_RING_PRESS) {
        GESTURE_FW_SYSEVT(0, 0, 0, GESTURE_ET_RING_PRESS, 0, 4);
    } else if ((subtype == GESTURE_SUBTYPE_HEAD_UP || subtype == GESTURE_SUBTYPE_HEAD_DOWN) &&
               HEADUP_FW_SWITCH() != 0) {
        GESTURE_FW_SYSEVT(0, 0, 0, subtype == GESTURE_SUBTYPE_HEAD_UP ? GESTURE_ET_HEAD_UP
                                                                       : GESTURE_ET_HEAD_DOWN, 0, 0);
    }
    return mode;
}

__attribute__((naked)) int *gesture_ring_press_mode(void *ctx __attribute__((unused)))
{
    __asm volatile("mov r1, r6\n\tb gesture_ring_press_mode_impl");
}

/* Keep this symbol out of line: the naked entry shims call it from assembly. */
__attribute__((used, noinline)) static int faceclaw_gesture_event(
    const unsigned char *event, int event_type)
{
    if (cfw_fb_lease_active() && event) {
        int *mode = GESTURE_FW_MODE(GESTURE_UI_CTX);
        if (mode && *mode == GESTURE_APP_EVENHUB) {
            GESTURE_FW_SYSEVT(0, 0, 0, event_type, 0, event[0]);
            return 1;
        }
    }
    return 0;
}

/* Owned events leave through the stock success epilogue at 0x445166
 * (`movs r0,#0; add sp,#0x44; pop {r4-r7,pc}`), which unwinds the caller's
 * 88-byte frame. r6 still holds the input record on 2.5.0.14. */
#define GESTURE_SUCCESS_EPILOGUE_LO "0x5167" /* 0x00445167 | Thumb */
#define GESTURE_SUCCESS_EPILOGUE_HI "0x0044"
#define GESTURE_GETTER_LO "0x4c3b"           /* 0x00464c3b | Thumb */
#define GESTURE_GETTER_HI "0x0046"

/* BL sites: release 0x444cf6, tap-long 0x44498a. Both call the no-argument
 * getter at 0x464c3a with r1/r2 dead. Preserve an aligned shim frame, and
 * restore it on either exit; the unchanged path replays the getter. */
#define GESTURE_ENTRY(name, event) \
__attribute__((naked)) int name(void) { \
    __asm volatile( \
        "push {r3, lr}\n\t" \
        "mov r0, r6\n\t" \
        "movs r1, #" event "\n\t" \
        "bl faceclaw_gesture_event\n\t" \
        "cmp r0, #0\n\t" \
        "beq 1f\n\t" \
        "add sp, #8\n\t" \
        "movw r0, #" GESTURE_SUCCESS_EPILOGUE_LO "\n\t" \
        "movt r0, #" GESTURE_SUCCESS_EPILOGUE_HI "\n\t" \
        "bx r0\n" \
        "1:\n\t" \
        "movw r3, #" GESTURE_GETTER_LO "\n\t" \
        "movt r3, #" GESTURE_GETTER_HI "\n\t" \
        "blx r3\n\t" \
        "pop {r3, pc}" \
        ::: "memory"); \
}
GESTURE_ENTRY(gesture_release, "10")
GESTURE_ENTRY(gesture_short_long, "11")
#undef GESTURE_ENTRY

/* Press: 2.5.0.14 moved the subtype-3 getter into the helper
 * 0x444122(source, ctx), called by `bl` at 0x44495e. Its result is
 * 0 = post, 1 = return 0 from the dispatcher (suppress), else stock policy.
 * The shim replaces that BL: owned events return 1, so the dispatcher takes
 * its own early exit; unowned events tail-call the helper with r0/r1 intact. */
#define GESTURE_PRESS_HELPER_LO "0x4123" /* 0x00444123 | Thumb */
#define GESTURE_PRESS_HELPER_HI "0x0044"
#define GESTURE_PRESS_SUPPRESS "1" /* helper result: dispatcher returns 0 */
__attribute__((naked)) int gesture_press(void)
{
    __asm volatile(
        "push {r0, r1, r2, lr}\n\t"
        "mov r0, r6\n\t"
        "movs r1, #9\n\t"
        "bl faceclaw_gesture_event\n\t"
        "cmp r0, #0\n\t"
        "beq 1f\n\t"
        "add sp, #12\n\t"
        "movs r0, #" GESTURE_PRESS_SUPPRESS "\n\t"
        "pop {pc}\n"
        "1:\n\t"
        "pop {r0, r1, r2, lr}\n\t"
        "movw r12, #" GESTURE_PRESS_HELPER_LO "\n\t"
        "movt r12, #" GESTURE_PRESS_HELPER_HI "\n\t"
        "bx r12"
        ::: "memory");
}

/* Idle-input forwarding at the display thread's type-7 input dispatcher: the
 * `bl SVC_Settings_AppLaunchCheck` at 0x4680f6 (FUN_00470a7a, which fails only
 * for OTA, silent mode or product test). The stock result passes through
 * unchanged; when it is 1 the record (u16 source at +2, u32 subtype at +4) is
 * handed to faceclaw_idle_input_forward before the stock idle policy acts on
 * it and frees it. Head-tilt records only reach this dispatcher with no page
 * up, where that policy opens the stock dashboard (faceclaw_display_start_headup
 * in settings_ext.c defers it to the phone under the wake lease); with a page
 * up they go through the UI dispatcher hook above instead. */

int headup_gate_impl(int stock_result, const unsigned char *message);

int headup_gate_impl(int stock_result, const unsigned char *message)
{
    if (message && stock_result == 1) {
        faceclaw_idle_input_forward(*(const unsigned char *const *)(message + 8));
    }
    return stock_result;
}

/* Replaces `bl FUN_00470a7a` at 0x4680f6. r4 is dead at the site but is
 * preserved anyway; after our two-word push the caller's message slot
 * ([sp, #0x14] at the BL on 2.5.0.14) sits at [sp, #0x1c]. */
__attribute__((naked)) int headup_gate(void)
{
    __asm volatile(
        "push {r4, lr}\n\t"
        "ldr r4, [sp, #0x1c]\n\t"
        "movw r0, #0x0a7b\n\t"
        "movt r0, #0x0047\n\t" /* 0x00470a7b: stock idle gate | Thumb */
        "blx r0\n\t"
        "mov r1, r4\n\t"
        "bl headup_gate_impl\n\t"
        "pop {r4, pc}"
        ::: "memory");
}

/* Faceclaw/19: preserve each complete R1 report BEFORE the stock 100-tick
 * suppression at 0x4f27b4. While the framebuffer lease is held, these reports
 * go to the phone once, through the right lens. Left ingress relays the raw
 * report across the existing ordered frame bridge before phone serialization.
 * No lease (including expiry), legacy reports and other packet families replay
 * the exact original receiver. Nothing changes before Faceclaw takes ownership.
 *
 * EvenHub SysEvent field 100 is a 12-byte private extension:
 *   "RI", version=1, flags=1, wireType, aux, speed, reserved=0, tick LE32.
 * Tick is the original ring clock, NOT a glasses/phone epoch. Unknown wire
 * types use SysEvent 127: visible to diagnostics and useful for reproducing
 * stock suppression, but never interpreted as a click or system exit.
 */
#define FACECLAW_BRIDGE_RING_REPORT 3u

#ifndef CFW_LITE
__attribute__((used, noinline)) static int faceclaw_ring_report(
    const unsigned char *report, unsigned length)
{
    if (!report || (uint16_t)length != 11 || report[0] != 0 ||
        report[1] != 9 || report[2] != 0x61 || report[3] != 0 ||
        !cfw_fb_lease_active()) return 0;
    /* The R1 may be connected to the LEFT lens. Stock INPM_EventSend uses
     * SendDataToBoth (service 0x108); bypassing it must retain that peer hop.
     * Only the right lens may use the phone protobuf notifier. The bridge
     * copies these bytes, and its local echo is ignored by the receiver below.
     * If enqueue fails, replay stock input rather than consuming the report. */
    unsigned side = FW_SIDE_ID();
    if (side == 2)
        return cfw_message_bridge_send(FACECLAW_BRIDGE_RING_REPORT,
                                      CFW_MESSAGE_LEFT, report, 11) == 0;
    if (side != 1) return 0;
    customCfwContext *ctx = faceclaw_context_if_valid();
    if (!ctx) return 0;
    unsigned event = 127;
    switch (report[4]) {
        case 0: event = 9; break;
        case 1: event = 0; break;
        case 2: event = 3; break;
        case 4: event = 1; break; /* ring swipe up -> scroll top */
        case 5: event = 2; break; /* ring swipe down -> scroll bottom */
        case 8: event = 10; break;
        case 9: event = 11; break;
        case 10: event = 14; break;
    }
    uint8_t *p = ctx->ring_notify_buf;
    p[0]=8; p[1]=2; p[2]=0x6a; p[3]=21; p[4]=0x1a; p[5]=19;
    p[6]=8; p[7]=event; p[8]=0x10; p[9]=2; /* explicit ring source */
    p[10]=0xa2; p[11]=6; p[12]=12;
    p[13]='R'; p[14]='I'; p[15]=1; p[16]=1;
    p[17]=report[4]; p[18]=report[5]; p[19]=report[6]; p[20]=0;
    for (unsigned i=0; i<4; ++i) p[21+i]=report[7+i];
    /* Match the stock SysEvent sender at 0x512ffa. FW_SEND creates a
     * reply (flag 0), which the phone correctly rejects as an input event. */
    ((send_fn)FW_NOTIFY_SEND)(1, 0xe0, p, 25);
    return 1;
}

/* B.W at receiver entry, before push {r3,r4,r5,lr}; sub sp,#16.
 * Preserve all argument registers for the stock path and callee-saved
 * registers on both paths. Six words keep the helper's stack aligned. */
__attribute__((naked)) int faceclaw_ring_receive(void)
{
    __asm volatile(
        "push {r0-r4, lr}\n\t"
        "bl faceclaw_ring_report\n\t"
        "cmp r0, #0\n\t"
        "beq 1f\n\t"
        "pop {r0-r4, lr}\n\t"
        "movs r0, #0\n\t"
        "bx lr\n"
        "1:\n\t"
        "pop {r0-r4, lr}\n\t"
        "push {r3,r4,r5,lr}\n\t"
        "sub sp, #16\n\t"
        "movw r3, #0x2795\n\t"
        "movt r3, #0x004f\n\t" /* 0x004f2795: original body | Thumb */
        "bx r3"
        ::: "memory");
}
#endif

/* Wrap the existing three ordered bridge-arrival hooks. Ring reports use a
 * new kind in the private SID-f0 envelope: [3, origin=LEFT, raw R1 bytes(11)].
 * Request/ACK traffic continues through the existing transport unchanged.
 * SendDataToBoth echoes locally: the left lens must neither send to the phone
 * nor enqueue again. The peer checks its own lease before notifying the phone,
 * so queued reports cannot outlive Faceclaw's ownership. */
uint32_t faceclaw_input_bridge_received(uint32_t app_id, const uint8_t *data,
                                        uint32_t length, uint16_t event)
{
#ifdef CFW_LITE
    return cfw_message_bridge_received(app_id, data, length, event);
#else
    if (app_id != CFW_MESSAGE_SID || !data || !length ||
        data[0] != FACECLAW_BRIDGE_RING_REPORT)
        return cfw_message_bridge_received(app_id, data, length, event);
    if (length != 13) return 0xbu;
    if (data[1] != CFW_MESSAGE_LEFT) return 0xau;
    if (FW_SIDE_ID() == 1) faceclaw_ring_report(data + 2, 11);
    return 0;
#endif
}
