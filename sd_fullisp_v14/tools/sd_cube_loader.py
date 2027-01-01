"""On-camera ARM32 SD /LUTS/*.cube scanner & streaming fixed-point trilinear parser.

Assembled into verified zero-filled IMG7 .text cave [0x03dd_81f0, 0x03dd_8f80) (3,472 B).
ASCII literals & keyword dispatch table live in SLOT_A (passed from r7_layout).
Pure Cortex-A7 integer code (0 NEON/VFP, 0 libc dependencies, 0 dynamic heap allocation).
"""
from __future__ import annotations

import r7_layout as r7

# Stock X-E4 v2.01 IMG5 RTOS / FS wrappers (verified from FWUP0026.DAT)
FS_GET_DRIVE_VA    = 0x0128_5B70  # r0=0 -> 'A' (0x41) or -1
FS_GET_STATUS_VA   = 0x0128_5560  # r0=drive -> 4 when mounted
FS_GET_TID_VA      = 0x0128_8634  # -> current task ID
FS_SLEEP_VA        = 0x0128_8644  # r0=ticks
FS_FINDFIRST_VA    = 0x0128_6298  # (drive, cb, finddata, dir_path, pattern)
FS_FINDNEXT_VA     = 0x0128_62F4  # (drive, cb, finddata)
FS_OPEN_VA         = 0x0128_6440  # (path, mode=0) -> handle or 0
FS_READ_VA         = 0x0128_6560  # (handle, len, buf) -> bytes_read
FS_CLOSE_VA        = 0x0128_653C  # (handle, 0, 0)
FS_TASK_TID_VA     = 0x00E8_2D85  # byte: Slot 3 FS task ID

# Scratch layout inside SD_SCRATCH_VA (0x00f1_0000..0x00f1_f000, 60 KiB)
SCRATCH_BASE       = r7.SD_SCRATCH_VA
SCRATCH_ACC        = SCRATCH_BASE + 0x0000  # 49,152 B: int32_t acc[4096][3]
SCRATCH_CHUNK      = SCRATCH_BASE + 0xC000  #  4,096 B: SD file read chunk buffer
SCRATCH_FINDDATA   = SCRATCH_BASE + 0xD000  #    128 B: FINDDATA (+0x00 name, +0x30 attr)
SCRATCH_CANDS      = SCRATCH_BASE + 0xD080  #  1,280 B: 32 * 40 B sorted filenames
SCRATCH_AXES       = SCRATCH_BASE + 0xD580  #    384 B: 3 * 16 * 8 B (u16 k, w0, w1, pad)  [r4 - 0x320]
SCRATCH_BOUNDS     = SCRATCH_BASE + 0xD700  #     32 B: lo[3], hi[3] (Q16.16)              [r4 - 0x1A0]
SCRATCH_LINE       = SCRATCH_BASE + 0xD720  #    256 B: current line buffer                [r4 - 0x180]
SCRATCH_PATH       = SCRATCH_BASE + 0xD820  #     64 B: "A:\\LUTS\\" + name               [r4 - 0x080]
SCRATCH_TITLE      = SCRATCH_BASE + 0xD860  #     64 B: captured TITLE "..."               [r4 - 0x040]
SCRATCH_STATE      = SCRATCH_BASE + 0xD8A0  #     64 B: parser state struct                [r4 + 0x000]
SCRATCH_BHITS      = SCRATCH_BASE + 0xD900  #     64 B: B hits (u16 ob_shift, u16 wb)      [r4 + 0x060]
SCRATCH_GHITS      = SCRATCH_BASE + 0xD940  #     64 B: G hits (u16 og_shift, u16 wg)      [r4 + 0x0A0]
SCRATCH_DESC       = SCRATCH_BASE + 0xD980  #     64 B: captured DESCRIPTION "..."          [r4 + 0x0E0]

MAX_CANDS   = 32
CAND_STRIDE = 40
CHUNK_SIZE  = 4096

# Control block offsets from r7.CTRL_BASE_VA (0x00e8_7fc0)
OFF_COUNT   = r7.CUSTOM_LUT_COUNT_VA - r7.CTRL_BASE_VA  # 0x0C
OFF_STATE   = r7.SD_LOAD_STATE_VA    - r7.CTRL_BASE_VA  # 0x10
OFF_CB_DONE = r7.SD_CB_DONE_VA       - r7.CTRL_BASE_VA  # 0x14
OFF_CB_STAT = r7.SD_CB_STATUS_VA     - r7.CTRL_BASE_VA  # 0x18


def _li(reg: str, val: int) -> str:
    val &= 0xFFFFFFFF
    if val == 0x7FFF_FFFE:
        return f"mvn {reg}, #0x80000001"
    for rot in range(0, 32, 2):
        # Rotate left by rot to see if value fits in 8-bit ARM rotated immediate
        imm = ((val << rot) | (val >> ((32 - rot) & 31))) & 0xFFFFFFFF
        if imm <= 0xFF:
            return f"mov {reg}, #{val:#x}"
    lo, hi = val & 0xFFFF, (val >> 16) & 0xFFFF
    return f"movw {reg}, #{lo:#x}" if hi == 0 else f"movw {reg}, #{lo:#x}\n    movt {reg}, #{hi:#x}"


def _call(va: int) -> str:
    return f"{_li('ip', va)}\n    blx ip"


def _emit_asm(
    menu_meta_va: int,
    str_base_va: int,
    sd_lit_va: int,
    sd_lit_offs: dict[str, int],
    sd_kw_tbl_va: int,
    utf8_helper_va: int,
) -> str:
    def _ladd(reg: str, name: str) -> str:
        off = sd_lit_offs[name]
        return f"mov {reg}, r11" if off == 0 else f"add {reg}, r11, #{off:#x}"

    return f"""
    @ =====================================================================
    @ Entry: maybe_load_sd_luts() at {r7.SD_LOADER_CAVE_VA:#x}
    @ Safe from UI/setting hooks; 4-insn fast exit once state != 0.
    @ =====================================================================
    maybe_load_sd_luts:
        {_li('r3', r7.SD_LOAD_STATE_VA)}
        ldr     r2, [r3]
        cmp     r2, #0
        bxne    lr

        push    {{r4-r11, lr}}
        sub     sp, sp, #8

        {_li('sl', r7.CTRL_BASE_VA)}
        {_li('r11', sd_lit_va)}

        @ Guard against tid==0 or FS task deadlock
        {_call(FS_GET_TID_VA)}
        cmp     r0, #0
        beq     ml_ret
        {_li('r3', FS_TASK_TID_VA)}
        ldrb    r3, [r3]
        cmp     r0, r3
        beq     ml_ret

        @ Check SD drive & mounted (4)
        mov     r0, #0
        {_call(FS_GET_DRIVE_VA)}
        cmp     r0, #0
        blt     ml_ret
        mov     r4, r0
        {_call(FS_GET_STATUS_VA)}
        cmp     r0, #4
        bne     ml_ret

        @ state = 1 (scanning), cand_cnt = 0, first = 1
        mov     r6, #1
        str     r6, [sl, #{OFF_STATE}]
        mov     r5, #0
        {_li('r8', SCRATCH_FINDDATA)}
        mov     r0, r8
        mov     r1, #128
        bl      memzero_bytes

    ml_find_loop:
        mov     r2, #0
        str     r2, [sl, #{OFF_CB_DONE}]
        mov     r2, #0xFF
        str     r2, [sl, #{OFF_CB_STAT}]

        adr     r1, sd_fs_cb
        mov     r2, r8
        mov     r0, r4
        cmp     r6, #0
        beq     ml_do_next
        mov     r6, #0
        {_ladd('r3', 'pat_all')}
        str     r3, [sp]
        {_ladd('r3', 'dir_luts')}
        {_call(FS_FINDFIRST_VA)}
        b       ml_wait_cb
    ml_do_next:
        {_call(FS_FINDNEXT_VA)}

    ml_wait_cb:
        movw    r7, #2000
    ml_poll:
        ldr     r2, [sl, #{OFF_CB_DONE}]
        cmp     r2, #0
        bne     ml_cb_ready
        mov     r0, #1
        {_call(FS_SLEEP_VA)}
        subs    r7, r7, #1
        bne     ml_poll
        b       ml_scan_done
    ml_cb_ready:
        ldr     r2, [sl, #{OFF_CB_STAT}]
        cmp     r2, #0
        bne     ml_scan_done

        ldrb    r2, [r8, #0x30]
        tst     r2, #0x1E
        bne     ml_find_loop
        mov     r0, r8
        mov     r1, r8
    ml_bn_l:
        ldrb    r2, [r1], #1
        cmp     r2, #0x5c                 @ '\\'
        cmpne   r2, #'/'
        moveq   r0, r1
        cmp     r2, #0
        bne     ml_bn_l
        ldrb    r2, [r0]
        cmp     r2, #0
        cmpne   r2, #'.'
        beq     ml_find_loop
        str     r0, [sp, #4]
        bl      strlen_u32
        sub     r1, r0, #5
        cmp     r1, #33
        bhi     ml_find_loop
        ldr     r2, [sp, #4]
        add     r9, r2, r0
        {_ladd('r7', 'ext_list')}
    ml_ext_l:
        ldrb    r6, [r7], #1
        cmp     r6, #0
        beq     ml_find_loop
        sub     r0, r9, r6
        mov     r1, r7
        mov     r2, #0
        bl      strcmp_ci
        add     r7, r7, r6
        add     r7, r7, #1
        cmp     r0, #0
        bne     ml_ext_l
        mov     r6, #0
    ml_ext_ok:
        ldr     r0, [sp, #4]
        mov     r1, r5
        bl      insert_candidate
        mov     r5, r0
        b       ml_find_loop

    ml_scan_done:
        mov     r6, #0                    @ loaded
        mov     r7, #0                    @ idx
        {_li('r8', SCRATCH_CANDS)}
    ml_load_loop:
        cmp     r7, r5
        cmplo   r6, #{r7.MAX_SD_LUTS}
        bhs     ml_finalize
        mov     r3, #{CAND_STRIDE}
        mla     r9, r7, r3, r8
        {_li('r0', SCRATCH_PATH)}
        mov     r4, r0
        {_ladd('r1', 'dir_prefix')}
        bl      strcpy_u8
        mov     r1, r9
        bl      strcpy_u8
        mov     r0, r4
    ml_open:
        mov     r1, #0
        {_call(FS_OPEN_VA)}
        cmp     r0, #0
        beq     ml_next_cand
        mov     r1, r6
        mov     r2, r9
        mov     r3, r11                   @ sd_lit_va
        bl      parse_cube_file
        add     r6, r6, r0
    ml_next_cand:
        add     r7, r7, #1
        b       ml_load_loop

    ml_finalize:
        str     r6, [sl, #{OFF_COUNT}]
        sub     r4, r11, #{sd_lit_va - menu_meta_va:#x}
        mov     r5, #7
    ml_menu_loop:
        ldmia   r4!, {{r0, r1, r2}}
        add     r0, r0, r1, lsl #3
        add     r0, r0, #16
        add     r2, r2, #2
        mov     r3, #0
    ml_key_loop:
        cmp     r3, r6
        bhs     ml_key_term
        add     ip, r2, r3
        str     ip, [r0], #4
        mov     ip, #0
        str     ip, [r0], #4
        add     r3, r3, #1
        b       ml_key_loop
    ml_key_term:
        {_li('ip', 0x7FFFFFFE)}
        str     ip, [r0], #4
        mov     ip, #0
        str     ip, [r0], #4
        subs    r5, r5, #1
        bne     ml_menu_loop
        dsb     sy
        mov     r2, #2
        str     r2, [sl, #{OFF_STATE}]
    ml_ret:
        add     sp, sp, #8
        pop     {{r4-r11, pc}}

    sd_fs_cb:
        {_li('r3', r7.SD_CB_DONE_VA)}
        str     r0, [r3, #4]
        dmb     sy
        mov     r2, #1
        str     r2, [r3]
        bx      lr

    @ =====================================================================
    @ parse_cube_file(r0=handle, r1=slot 0..9, r2=filename, r3=sd_lit_va) -> r0=1/0
    @ r4 = SCRATCH_STATE, r10 = SCRATCH_BASE, r11 = sd_lit_va
    @ =====================================================================
    parse_cube_file:
        push    {{r4-r11, lr}}
        sub     sp, sp, #16               @ [0..8]=R/G/B_q14, [12]=fname
        str     r2, [sp, #12]
        mov     r11, r3
        mov     r5, r0
        mov     r6, r1
        {_li('sl', SCRATCH_BASE)}
        {_li('r4', SCRATCH_STATE)}
        mov     r0, r4
        mov     r1, #64
        bl      memzero_bytes
        str     r5, [r4, #0x00]
        str     r6, [r4, #0x3C]
        sub     r3, r4, #0x1A0            @ SCRATCH_BOUNDS
        mov     r0, #0
        mov     r1, #0x10000
        str     r0, [r3, #0]
        str     r0, [r3, #4]
        str     r0, [r3, #8]
        str     r1, [r3, #12]
        str     r1, [r3, #16]
        str     r1, [r3, #20]
        strb    r0, [r4, #-0x40]          @ SCRATCH_TITLE[0] = 0
        strb    r0, [r4, #0xE0]           @ SCRATCH_DESC[0] = 0

    pc_line_loop:
        bl      read_line
        cmp     r0, #0
        blt     pc_eof
        sub     r0, r4, #0x180            @ SCRATCH_LINE
        bl      skip_ws_ptr
        mov     r5, r0
        ldrb    r0, [r5]
        cmp     r0, #0
        beq     pc_line_loop
        cmp     r0, #'-'
        cmpne   r0, #'+'
        cmpne   r0, #'.'
        beq     pc_data_line
        sub     r1, r0, #'0'
        cmp     r1, #9
        bls     pc_data_line

        @ 9-entry keyword table dispatch (kw_tbl @ {sd_kw_tbl_va:#x}, 6 B/entry)
        add     r6, r11, #{sd_kw_tbl_va - sd_lit_va:#x}
        mov     r7, #9
    pc_kw_scan:
        ldrh    r1, [r6]
        add     r1, r11, r1
        mov     r0, r5
        mov     r2, #1
        bl      strcmp_ci
        cmp     r0, #0
        bne     pc_kw_hit
        add     r6, r6, #6
        subs    r7, r7, #1
        bne     pc_kw_scan
        b       pc_line_loop

    pc_kw_hit:
        ldrb    r8, [r6, #2]              @ hid
        cmp     r8, #7
        bhs     pc_fail
        ldrb    r9, [r6, #3]              @ forbid_mask
        ldrb    r3, [r6, #4]              @ set_bit
        ldr     r2, [r4, #0x1C]
        tst     r2, r9
        bne     pc_fail
        orr     r2, r2, r3
        str     r2, [r4, #0x1C]
        tst     r8, #4
        bne     pc_kw_title
        cmp     r8, #0
        beq     pc_kw_size
        cmp     r8, #3
        beq     pc_kw_irange

        @ dmin (hid=1) / dmax (hid=2)
        sub     r1, r4, #0x1A0            @ SCRATCH_BOUNDS
        cmp     r8, #2
        addeq   r1, r1, #12
        mov     r2, #3
        bl      parse_n_q16
        cmp     r0, #0
        beq     pc_fail
        b       pc_line_loop

    pc_kw_title:
        bl      skip_ws_ptr
        ldrb    r6, [r0]
        cmp     r6, #'"'
        addeq   r0, r0, #1
        movne   r6, #0
        sub     r7, r4, #0x40             @ SCRATCH_TITLE
        cmp     r8, #6
        addeq   r7, r4, #0xE0             @ SCRATCH_DESC
        mov     r8, #0
    pc_tc:
        ldrb    r3, [r0], #1
        cmp     r8, #60
        cmplo   r3, #0
        beq     pc_te
        cmp     r3, r6
        beq     pc_te
        strb    r3, [r7, r8]
        add     r8, r8, #1
        b       pc_tc
    pc_te:
        mov     r3, #0
        strb    r3, [r7, r8]
        b       pc_line_loop

    pc_kw_size:
        mov     r1, sp
        mov     r2, #1
        bl      parse_n_q16
        cmp     r0, #0
        beq     pc_fail
        ldr     r1, [sp]
        lsls    r3, r1, #16
        bne     pc_fail
        lsr     r1, r1, #16
        sub     r3, r1, #2
        cmp     r3, #63
        bhi     pc_fail
        str     r1, [r4, #0x10]
        mul     r3, r1, r1
        mul     r3, r3, r1
        str     r3, [r4, #0x14]
        b       pc_line_loop

    pc_kw_irange:
        mov     r1, sp
        mov     r2, #2
        bl      parse_n_q16
        cmp     r0, #0
        beq     pc_fail
        ldm     sp, {{r6, r7}}
        sub     r0, r4, #0x1A0
        str     r6, [r0, #0]
        str     r6, [r0, #4]
        str     r6, [r0, #8]
        str     r7, [r0, #12]
        str     r7, [r0, #16]
        str     r7, [r0, #20]
        b       pc_line_loop

    pc_data_line:
        ldr     r2, [r4, #0x1C]
        tst     r2, #0x01
        beq     pc_fail
        tst     r2, #0x10
        bne     pc_triplet
        bl      build_axes_and_zero_acc
        cmp     r0, #0
        beq     pc_fail
        ldr     r2, [r4, #0x1C]
        orr     r2, r2, #0x10
        str     r2, [r4, #0x1C]

    pc_triplet:
        ldr     r6, [r4, #0x18]
        ldr     r7, [r4, #0x14]
        cmp     r6, r7
        bhs     pc_fail
        mov     r0, r5
        mov     r1, sp
        mov     r2, #3
        bl      parse_n_q16
        cmp     r0, #0
        beq     pc_fail
        @ clamp_to_q14 in-place for [sp+0], [sp+4], [sp+8]
        mov     r2, #0
        mov     r3, #0x40000
        rsb     ip, r3, #0
    pc_cl:
        ldr     r0, [sp, r2]
        cmp     r0, r3
        movgt   r0, r3
        cmp     r0, ip
        movlt   r0, ip
        add     r0, r0, #2
        asr     r0, r0, #2
        str     r0, [sp, r2]
        add     r2, r2, #4
        cmp     r2, #12
        blo     pc_cl

        mov     r0, #2
        mov     r1, #0
        mov     r2, #4096
        mov     r3, sp
        bl      accum_dim

    pc_step_idx:
        ldr     r3, [r4, #0x18]
        add     r3, r3, #1
        str     r3, [r4, #0x18]
        ldr     r0, [r4, #0x10]
        add     r2, r4, #0x28             @ r, g, b descending
        mov     r3, #3
    pc_inc_loop:
        ldr     r1, [r2]
        add     r1, r1, #1
        cmp     r1, r0
        movhs   r1, #0
        str     r1, [r2], #-4
        blo     pc_line_loop
        subs    r3, r3, #1
        bne     pc_inc_loop
        b       pc_line_loop

    pc_eof:
        mov     r5, #1                    @ reached EOF flag
        b       pc_close
    pc_fail:
        mov     r5, #0
    pc_close:
        ldr     r0, [r4, #0x00]
        mov     r1, #0
        mov     r2, #0
        {_call(FS_CLOSE_VA)}
        cmp     r5, #0
        beq     pc_ret0
        ldr     r2, [r4, #0x1C]
        tst     r2, #0x10
        beq     pc_ret0
        ldr     r0, [r4, #0x18]
        ldr     r1, [r4, #0x14]
        cmp     r0, r1
        bne     pc_ret0

        mov     r5, sl                    @ SCRATCH_ACC
        ldr     r6, [r4, #0x3C]
        {_li('r7', r7.SD_LUT_POOL_VA)}
        add     r7, r7, r6, lsl #15
        movw    r8, #4096
        movw    r9, #4095
    pc_out_loop:
        mov     r12, #3
    pc_ch_loop:
        ldr     r0, [r5], #4
        smull   r1, r2, r0, r9
        adds    r1, r1, #0x02000000
        adc     r2, r2, #0
        lsr     r1, r1, #26
        orr     r1, r1, r2, lsl #6
        cmp     r1, #0
        movlt   r1, #0
        cmp     r1, r9
        movgt   r1, r9
        strh    r1, [r7], #2
        subs    r12, r12, #1
        bne     pc_ch_loop
        strh    r12, [r7], #2
        subs    r8, r8, #1
        bne     pc_out_loop

        ldr     r5, [sp, #12]             @ bare basename from SCRATCH_CANDS
        sub     r1, r4, #0x40             @ SCRATCH_TITLE
        ldrb    r0, [r1]
        cmp     r0, #0
        moveq   r1, r5                    @ no TITLE -> filename stem
        moveq   r2, #1                    @ strip extension
        movne   r2, #0                    @ TITLE keeps dots
        {_li('r7', str_base_va)}
        add     r3, r6, #2
        add     r0, r7, r3, lsl #6
        bl      write_u16_stem

        add     r3, r6, #{r7.MAX_TOTAL_CUSTOM + 2}
        add     r0, r7, r3, lsl #6
        add     r1, r4, #0xE0             @ SCRATCH_DESC
        ldrb    r3, [r1]
        cmp     r3, #0
        bne     pc_desc_kw
        mov     r1, r5                    @ no DESCRIPTION -> SD /LUTS/<name>
        bl      write_u16_desc
        b       pc_desc_done
    pc_desc_kw:
        mov     r2, #0                    @ keep dots, max 28 UTF-16 units
        bl      write_u16_stem
    pc_desc_done:

        mov     r0, #1
        b       pc_epilogue
    pc_ret0:
        mov     r0, #0
    pc_epilogue:
        add     sp, sp, #16
        pop     {{r4-r11, pc}}

    @ =====================================================================
    @ parse_n_q16(r0=str, r1=dst, r2=count) -> r0=1 ok / 0 fail
    @ =====================================================================
    parse_n_q16:
        push    {{r4-r6, lr}}
        mov     r4, r1
        mov     r5, r2
    pnq_l:
        bl      parse_q16
        cmp     r2, #0
        beq     pnq_fail
        str     r1, [r4], #4
        subs    r5, r5, #1
        bne     pnq_l
        bl      skip_ws_ptr
        ldrb    r3, [r0]
        cmp     r3, #0
        bne     pnq_fail
        mov     r0, #1
        pop     {{r4-r6, pc}}
    pnq_fail:
        mov     r0, #0
        pop     {{r4-r6, pc}}

    @ =====================================================================
    @ build_axes_and_zero_acc() (r4=state, sl=SCRATCH_BASE) -> r0=1/0
    @ =====================================================================
    build_axes_and_zero_acc:
        push    {{r4-r10, lr}}
        sub     r6, r4, #0x1A0            @ SCRATCH_BOUNDS
        sub     r7, r4, #0x320            @ SCRATCH_AXES
        ldr     r8, [r4, #0x10]
        sub     r9, r8, #1
        mov     r5, #0
    ba_axis:
        ldr     r0, [r6, r5, lsl #2]
        add     r1, r6, #12
        ldr     r1, [r1, r5, lsl #2]
        subs    r4, r1, r0                @ span
        ble     ba_fail
        mov     ip, #0
    ba_out:
        lsl     r1, ip, #16
        add     r1, r1, #7
        mov     r2, #15
        udiv    r1, r1, r2
        subs    r1, r1, r0
        movlt   r1, #0
        cmp     r1, r4
        movgt   r1, r4
        lsl     r2, r9, #12
        push    {{r0, ip}}
        umull   r0, r3, r1, r2
        lsr     r2, r4, #1
        adds    r0, r0, r2
        adc     r3, r3, #0
        mov     r1, r3
        mov     r2, r4
        bl      div64_u32
        mov     r2, r0
        pop     {{r0, ip}}
        lsr     r3, r2, #12
        sub     r1, r8, #2
        cmp     r3, r1
        movhi   r3, r1
        sub     r2, r2, r3, lsl #12
        cmp     r2, #4096
        movhi   r2, #4096
        rsb     r1, r2, #4096
        strh    r3, [r7], #2
        strh    r1, [r7], #2
        strh    r2, [r7], #2
        mov     r1, #0
        strh    r1, [r7], #2
        add     ip, ip, #1
        cmp     ip, #16
        blo     ba_out
        add     r5, r5, #1
        cmp     r5, #3
        blo     ba_axis
        mov     r0, sl
        movw    r1, #0xC000
        bl      memzero_bytes
        mov     r0, #1
        pop     {{r4-r10, pc}}
    ba_fail:
        mov     r0, #0
        pop     {{r4-r10, pc}}

    @ =====================================================================
    @ accum_dim(r0=dim 2..0|-1, r1=out_idx, r2=w_cur, r3=&rgb_q14[0])
    @ Uses r4=SCRATCH_STATE, sl=SCRATCH_BASE (untouched across recursion).
    @ =====================================================================
    accum_dim:
        cmp     r0, #0
        bge     ad_rec
        push    {{r4, lr}}
        add     r1, r1, r1, lsl #1
        add     ip, sl, r1, lsl #2        @ &acc[out_idx][0]
        mov     r0, #0
    ad_acc:
        ldr     r1, [r3, r0]
        ldr     r4, [ip, r0]
        mla     r4, r2, r1, r4
        str     r4, [ip, r0]
        add     r0, r0, #4
        cmp     r0, #12
        blo     ad_acc
        pop     {{r4, pc}}
    ad_rec:
        push    {{r5-r11, lr}}
        mov     r5, r0
        mov     r6, r1
        mov     r7, r2
        rsb     r0, r5, #2
        add     r0, r4, r0, lsl #2
        ldr     r8, [r0, #0x20]           @ target_idx (b/g/r)
        sub     r9, r4, #0x320
        add     r9, r9, r5, lsl #7        @ SCRATCH_AXES[dim]
        mov     r11, #0
    ad_loop:
        ldrh    r0, [r9, #0]
        sub     r0, r8, r0
        cmp     r0, #1
        bhi     ad_next
        add     r0, r9, r0, lsl #1
        ldrh    r2, [r0, #2]
        cmp     r2, #0
        beq     ad_next
        mul     r2, r7, r2
        add     r2, r2, #2048
        lsr     r2, r2, #12
        sub     r0, r5, #1
        orr     r1, r11, r6, lsl #4
        bl      accum_dim
    ad_next:
        add     r9, r9, #8
        add     r11, r11, #1
        cmp     r11, #16
        blo     ad_loop
        pop     {{r5-r11, pc}}

    read_line:
        push    {{r5-r8, lr}}
        sub     r5, r4, #0x180            @ SCRATCH_LINE
        mov     r6, #0
        mov     r7, #0
    rl_loop:
        ldr     r0, [r4, #0x04]
        ldr     r1, [r4, #0x08]
        cmp     r0, r1
        blo     rl_byte
        ldr     r2, [r4, #0x1C]
        tst     r2, #0x40
        bne     rl_eof
        ldr     r0, [r4, #0x00]
        movw    r1, #{CHUNK_SIZE}
        add     r2, sl, #0xC000
        {_call(FS_READ_VA)}
        cmp     r0, #0
        beq     rl_set_eof
        str     r0, [r4, #0x08]
        mov     r0, #0
        str     r0, [r4, #0x04]
        ldr     r2, [r4, #0x1C]
        tst     r2, #0x80
        bne     rl_byte
        orr     r2, r2, #0x80
        str     r2, [r4, #0x1C]
        ldr     r1, [r4, #0x08]
        cmp     r1, #3
        blo     rl_byte
        add     r3, sl, #0xC000
        ldr     r1, [r3]
        bic     r1, r1, #0xFF000000
        movw    r2, #0xBBEF
        movt    r2, #0x00BF
        cmp     r1, r2
        moveq   r1, #3
        streq   r1, [r4, #0x04]
        b       rl_loop
    rl_byte:
        ldr     r0, [r4, #0x04]
        add     r3, sl, #0xC000
        ldrb    r8, [r3, r0]
        add     r0, r0, #1
        str     r0, [r4, #0x04]
        cmp     r8, #10
        beq     rl_done
        cmp     r8, #13
        beq     rl_loop
        cmp     r8, #'#'
        moveq   r7, #1
        cmp     r7, #0
        cmpeq   r6, #254
        strblo  r8, [r5, r6]
        addlo   r6, r6, #1
        b       rl_loop
    rl_set_eof:
        ldr     r2, [r4, #0x1C]
        orr     r2, r2, #0x40
        str     r2, [r4, #0x1C]
    rl_eof:
        cmp     r6, #0
        mvneq   r0, #0
        beq     rl_out
    rl_done:
        mov     r0, #0
        strb    r0, [r5, r6]
        mov     r0, r6
    rl_out:
        pop     {{r5-r8, pc}}

    parse_q16:
        push    {{r4-r9, lr}}
        bl      skip_ws_ptr
        mov     r4, r0
        mov     r5, #0
        ldrb    r3, [r4]
        cmp     r3, #'-'
        moveq   r5, #1
        cmpne   r3, #'+'
        addeq   r4, r4, #1
        mov     r6, #0                    @ mant
        mov     r7, #0                    @ scale_exp
        mov     r8, #0                    @ digits
        mov     r9, #0                    @ in_frac
        mov     ip, #0x00800000           @ 8,388,608 (~6.92 dec digits, 1-insn imm)
    pq_loop:
        ldrb    r3, [r4]
        cmp     r3, #'.'
        bne     pq_dig
        cmp     r9, #0
        bne     pq_fail
        mov     r9, #1
        add     r4, r4, #1
        b       pq_loop
    pq_dig:
        sub     r0, r3, #'0'
        cmp     r0, #9
        bhi     pq_exp
        add     r8, r8, #1
        add     r4, r4, #1
        cmp     r6, ip
        movlo   r1, #10
        mlalo   r6, r6, r1, r0
        addhs   r7, r7, #1
        sub     r7, r7, r9
        b       pq_loop
    pq_exp:
        cmp     r8, #0
        beq     pq_fail
        ldrb    r3, [r4]
        orr     r3, r3, #0x20
        cmp     r3, #'e'
        bne     pq_scale
        add     r4, r4, #1
        mov     r0, #0
        ldrb    r3, [r4]
        cmp     r3, #'-'
        moveq   r0, #1
        cmpne   r3, #'+'
        addeq   r4, r4, #1
        mov     r1, #0
        mov     r2, #0
    pq_el:
        ldrb    r3, [r4]
        sub     lr, r3, #'0'
        cmp     lr, #9
        bhi     pq_ed
        add     r4, r4, #1
        add     r2, r2, #1
        cmp     r1, #99
        movlo   r3, #10
        mlalo   r1, r1, r3, lr
        b       pq_el
    pq_ed:
        cmp     r2, #0
        beq     pq_fail
        cmp     r0, #0
        rsbne   r1, r1, #0
        add     r7, r7, r1
    pq_scale:
        ldrb    r3, [r4]
        cmp     r3, #0
        cmpne   r3, #' '
        cmpne   r3, #9
        bne     pq_fail
        lsr     r1, r6, #16
        lsl     r0, r6, #16
        mov     r8, #10
        cmp     r7, #0
        beq     pq_sgn
        bgt     pq_mul
    pq_div:
        cmp     r7, #-1
        addseq  r0, r0, #5
        adceq   r1, r1, #0
        mov     r2, #10
        bl      div64_u32
        adds    r7, r7, #1
        bne     pq_div
        b       pq_sgn
    pq_mul:
        umull   r2, r3, r0, r8
        mla     r3, r1, r8, r3
        mov     r0, r2
        mov     r1, r3
        cmp     r1, #0
        bne     pq_sat
        subs    r7, r7, #1
        bne     pq_mul
    pq_sgn:
        cmp     r1, #0
        cmpeq   r0, #0x7F000000
        bls     pq_ok
    pq_sat:
        mov     r0, #0x7F000000
    pq_ok:
        cmp     r5, #0
        rsbne   r0, r0, #0
        mov     r1, r0
        mov     r0, r4
        mov     r2, #1
        pop     {{r4-r9, pc}}
    pq_fail:
        mov     r0, r4
        mov     r1, #0
        mov     r2, #0
        pop     {{r4-r9, pc}}

    div64_u32:
        push    {{r4-r6}}
        mov     r4, #0
        mov     r5, #0
        mov     r6, #0
        mov     r3, #64
    d64_l:
        lsls    r0, r0, #1
        adcs    r1, r1, r1
        adc     r4, r4, r4
        lsls    r6, r6, #1
        adc     r5, r5, r5
        cmp     r4, r2
        subhs   r4, r4, r2
        orrhs   r6, r6, #1
        subs    r3, r3, #1
        bne     d64_l
        mov     r0, r6
        mov     r1, r5
        pop     {{r4-r6}}
        bx      lr

    memzero_bytes:
        mov     r2, #0
    mz_l:
        subs    r1, r1, #1
        strbhs  r2, [r0], #1
        bhs     mz_l
        bx      lr

    skip_ws_ptr:
        ldrb    r3, [r0]
        cmp     r3, #' '
        cmpne   r3, #9
        addeq   r0, r0, #1
        beq     skip_ws_ptr
        bx      lr

    strlen_u32:
        mov     r1, r0
    sl_l:
        ldrb    r2, [r1]
        cmp     r2, #0
        addne   r1, r1, #1
        bne     sl_l
        sub     r0, r1, r0
        bx      lr

    strcpy_u8:
    sc_l:
        ldrb    r2, [r1], #1
        strb    r2, [r0], #1
        cmp     r2, #0
        bne     sc_l
        sub     r0, r0, #1
        bx      lr

    strcmp_ci:
        @ (r0=a, r1=b, r2=0 exact / r2=1 kw prefix)
        @ Exact: returns 0 equal, (a-b) diff. KW: returns advanced r0 on match (ws/NUL), 0 on fail.
        push    {{r4, r5}}
    cm_l:
        ldrb    r3, [r0], #1
        ldrb    r4, [r1], #1
        cmp     r2, #0
        beq     cm_fold
        cmp     r4, #0
        bne     cm_fold
        sub     r0, r0, #1
        cmp     r3, #' '
        cmpne   r3, #9
        cmpne   r3, #0
        movne   r0, #0
        b       cm_ret
    cm_fold:
        sub     ip, r3, #'A'
        cmp     ip, #25
        orrls   r3, r3, #0x20
        sub     ip, r4, #'A'
        cmp     ip, #25
        orrls   r4, r4, #0x20
        subs    r5, r3, r4
        bne     cm_diff
        cmp     r4, #0
        bne     cm_l
    cm_diff:
        cmp     r2, #0
        moveq   r0, r5
        movne   r0, #0
    cm_ret:
        pop     {{r4, r5}}
        bx      lr

    insert_candidate:
        push    {{r4-r9, lr}}
        mov     r4, r0
        mov     r5, r1
        {_li('r6', SCRATCH_CANDS)}
        mov     r7, #0
        mov     r9, #{CAND_STRIDE}
    ic_f:
        cmp     r7, r5
        bhs     ic_p
        mla     r1, r7, r9, r6
        mov     r0, r4
        mov     r2, #0
        bl      strcmp_ci
        cmp     r0, #0
        blt     ic_p
        add     r7, r7, #1
        b       ic_f
    ic_p:
        cmp     r7, #{MAX_CANDS}
        bhs     ic_d
        cmp     r5, #{MAX_CANDS}
        addlo   r5, r5, #1
        sub     r8, r5, #1
    ic_s:
        cmp     r8, r7
        bls     ic_c
        mla     r0, r8, r9, r6
        sub     r1, r0, #40
        bl      strcpy_u8
        sub     r8, r8, #1
        b       ic_s
    ic_c:
        mla     r0, r7, r9, r6
        mov     r1, r4
        bl      strcpy_u8
    ic_d:
        mov     r0, r5
        pop     {{r4-r9, pc}}

    copy_u8_to_u16:
        @ (r0=dst_u16, r1=src_u8, r2=max_chars) -> r0=advanced dst_u16, r2=written
        mov     ip, #0
    cu_l:
        cmp     ip, r2
        bhs     cu_d
        ldrb    r3, [r1], #1
        cmp     r3, #0
        beq     cu_d
        strh    r3, [r0], #2
        add     ip, ip, #1
        b       cu_l
    cu_d:
        mov     r3, #0
        strh    r3, [r0]
        mov     r2, ip
        bx      lr

    write_u16_stem:
        push    {{r4-r6, lr}}
        mov     r4, r0
        mov     r5, r1
        mov     r6, r2
        mov     r0, r1
        bl      strlen_u32
        cmp     r6, #0
        mov     r6, r0
        beq     ws_c
        mov     r3, r6
    ws_dot:
        subs    r3, r3, #1
        bmi     ws_c
        ldrb    r2, [r5, r3]
        cmp     r2, #'.'
        moveq   r6, r3
        bne     ws_dot
    ws_c:
        cmp     r6, #28
        movhi   r6, #28
        mov     r0, r4
        mov     r1, r5
        mov     r2, r6
        {_call(utf8_helper_va)}           @ UTF-8 (ASCII fast path) -> UTF-16LE
        pop     {{r4-r6, pc}}

    write_u16_desc:
        push    {{r4, lr}}
        mov     r4, r1
        {_ladd('r1', 'desc_prefix')}
        mov     r2, #30
        bl      copy_u8_to_u16
        mov     r1, r4
        rsb     r2, r2, #30
        bl      copy_u8_to_u16
        pop     {{r4, pc}}
    """


def assemble_utf8_helper(va: int) -> bytes:
    """Position-independent UTF-8 -> UTF-16LE decoder with 28-unit cap and NUL tail.

    r0=dst_u16, r1=src_utf8, r2=max_units -> r0=units written.
    Supports ASCII, 2-byte and 3-byte BMP sequences (Chinese titles); bytes >= 0xF0
    or malformed leads become '?' (deploy tool rejects non-BMP titles anyway).
    Clobbers r0-r3, ip; preserves r4-r6/r7/r8/r9/r10/r11.
    """
    code = r7.asm("""
    utf8_to_utf16:
        push    {r4, lr}
        mov     r3, #0
    u_loop:
        cmp     r3, r2
        bhs     u_done
        ldrb    r4, [r1], #1
        cmp     r4, #0
        beq     u_done
        cmp     r4, #0x80
        blo     u_emit
        and     lr, r4, #0xE0
        cmp     lr, #0xC0
        bne     u_try3
        and     r4, r4, #0x1F
        mov     r4, r4, lsl #6
        ldrb    lr, [r1], #1
        and     lr, lr, #0x3F
        orr     r4, r4, lr
        b       u_emit
    u_try3:
        and     lr, r4, #0xF0
        cmp     lr, #0xE0
        bne     u_repl
        and     r4, r4, #0x0F
        mov     r4, r4, lsl #12
        ldrb    lr, [r1], #1
        and     lr, lr, #0x3F
        orr     r4, r4, lr, lsl #6
        ldrb    lr, [r1], #1
        and     lr, lr, #0x3F
        orr     r4, r4, lr
        b       u_emit
    u_repl:
        mov     r4, #0x3F
    u_emit:
        strh    r4, [r0], #2
        add     r3, r3, #1
        b       u_loop
    u_done:
        mov     r4, #0
        strh    r4, [r0]
        mov     r0, r3
        pop     {r4, pc}
    """, va)
    assert len(code) <= 160, len(code)
    return code


def assemble_sd_cube_loader(
    menu_meta_va: int,
    sd_lit_va: int,
    sd_lit_offs: dict[str, int],
    sd_kw_tbl_va: int,
    utf8_helper_va: int,
) -> tuple[bytes, dict[str, int]]:
    """Assemble code strictly inside [SD_LOADER_CAVE_VA, SD_LOADER_CAVE_END)."""
    base = r7.SD_LOADER_CAVE_VA
    str_base_va = r7.SLOT_A_BASE + r7.SLOT_A_STR_OFF
    code = r7.asm(
        _emit_asm(menu_meta_va, str_base_va, sd_lit_va, sd_lit_offs, sd_kw_tbl_va, utf8_helper_va),
        base,
    )
    limit = r7.SD_LOADER_CAVE_END - r7.SD_LOADER_CAVE_VA
    assert len(code) <= limit, f"sd_cube_loader too large: {len(code)} B > {limit} B"
    return code, {
        "sd_maybe_load": base,
        "sd_lit_pool": sd_lit_va,
        "sd_loader_bytes": len(code),
        "utf8_helper_va": utf8_helper_va,
    }
