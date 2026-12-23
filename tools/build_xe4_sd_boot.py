"""Build & verify X-E4 v2.01 Zero-Flash Fast SD-Boot smoke-test package (ffinit.bin + ffboot.bin).

Milestone 1A of Plan 1:
  - Uses X-E4 v2.01's own stock setup block (0x274..0x7e74) + stock stage-2 loader (0x20274..0x60274)
  - Uses open-source XP4 fast-read SD-boot assets (CMD18+SDMA with Boot ROM fallback)
  - Turns on X-E4's rear green LED immediately at ffinit entry (verified from OpenFugaku xe4-201 catalog)
  - Zero internal NOR flash writes; removing the SD card restores 100% stock boot immediately.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import xe4_packer as packer

STOCK_DAT = ROOT / "firmware" / "FWUP0026.DAT"
STOCK_SHA = "ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2"
ASSETS_DIR = ROOT / "tools" / "sd_assets"
OUT_DIR = ROOT / "output" / "XE4_SD_BOOT_TEST_v201"

# X-E4 v2.01 verified XP4 setup & Boot ROM constants
SETUP_DAT_OFFSET = 0x274
SETUP_ACTIVE_SIZE = 0x7C00
SETUP_CODE_OFFSET = 0x800
SETUP_CODE_SIZE = 0x1A60
SETUP_SLOT_SIZE = 0x20000
SETUP_FLASH_APERTURE = 0xF000_0000
SETUP_CONT_OFFSET = 0x7B00
SETUP_CONT_ADDRESS = 0xF000_7B00
SETUP_LINKED_SRAM_BASE = 0xFFF1_0000
FLASH_APERTURE_BYTES = 0x0800_0000

ROM_API_MOUNT = 0xFFF0_23D0
ROM_API_OPEN = 0xFFF0_2480
ROM_API_READ = 0xFFF0_25E4
ROM_API_CLOSE = 0xFFF0_27D8
ROM_API_LOAD_ADDR = 0xFFF1_0000
ROM_API_WORKSPACE = 0xFFF2_D800

TOPAZ_SD_HOST = 0xFFFC_4000
FAST_READ_OFFSET = 0x2000
FAST_READ_TEMPLATE = 0x4000
FAST_READ_SCRATCH_OFFSET = 0x1000
FAST_READ_SCRATCH_BYTES = 0x4000
FAST_READ_DDR_STACK = 0x400
FAST_READ_CONFIG_WORDS = 9

# X-E4 v2.01 verified rear green LED descriptor (IMG5 off 0x552a2c) & loader Port 14 record (0xa090)
XE4_LED_DESC_IMG5_OFF = 0x552A2C
XE4_GPIO_PORT14_OFF = 0x0000_A090
XE4_GPIO_BASE = 0xFFF4_1000


def crc32_u32(data: bytes | bytearray | memoryview) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def sha256_hex(data: bytes | bytearray) -> str:
    return hashlib.sha256(data).hexdigest()


def _u32(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _put_u32(buf: bytearray, off: int, val: int) -> None:
    struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)


def _arm_branch(pc: int, target: int, link: bool) -> int:
    delta = target - (pc + 8)
    assert (delta & 3) == 0 and -(1 << 25) <= delta < (1 << 25), (hex(pc), hex(target))
    return (0xEB00_0000 if link else 0xEA00_0000) | ((delta >> 2) & 0x00FF_FFFF)


def _decode_branch(code: bytes | bytearray, at: int, opcode_hi: int) -> int:
    w = _u32(code, at)
    assert (w >> 24) == opcode_hi, hex(w)
    raw = w & 0x00FF_FFFF
    if raw & 0x0080_0000:
        raw -= 0x0100_0000
    target = at + 8 + (raw << 2)
    assert 0 <= target < len(code), (hex(at), hex(target))
    return target


def _mov_half(word: int, reg: int, top: bool) -> int | None:
    expect = (0xE340_0000 if top else 0xE300_0000) | (reg << 12)
    if (word & 0xFFF0_F000) != expect:
        return None
    return ((word >> 4) & 0xF000) | (word & 0x0FFF)


def _replace_mov_imm16(word: int, value16: int) -> int:
    v = value16 & 0xFFFF
    return (word & ~0x000F_0FFF) | ((v & 0xF000) << 4) | (v & 0x0FFF)


def _load_asset_pair(stem: str) -> tuple[bytes, dict]:
    return (
        (ASSETS_DIR / f"{stem}.generated.bin").read_bytes(),
        json.loads((ASSETS_DIR / f"{stem}.generated.json").read_text(encoding="utf-8")),
    )


def verified_xe4_green_led_writes(img5: bytes, loader: bytes) -> tuple[list[tuple[int, int, int]], int]:
    """Verify X-E4 2.01 LED descriptors (IMG5) & Port 14 GPIO record (loader) and return 10 GPIO writes + green pin."""
    pads = []
    for idx in range(2):
        kind, pad_id, pol, z0, z1 = struct.unpack_from("<5I", img5, XE4_LED_DESC_IMG5_OFF + idx * 20)
        assert kind == 0 and z0 == 0 and z1 == 0 and pol <= 1, (idx, kind, pad_id, pol, z0, z1)
        pads.append((pad_id >> 16, pad_id & 0xFFFF, pol))
    print(f"  X-E4 LED descriptors verified: green=(P{pads[0][0]}.{pads[0][1]}, pol={pads[0][2]}), red=(P{pads[1][0]}.{pads[1][1]}, pol={pads[1][2]})")

    ext, mux0, mux1, ctrl, direction, data = struct.unpack_from("<6I", loader, XE4_GPIO_PORT14_OFF)
    print(f"  X-E4 loader Port {pads[0][0]} GPIO record @ 0x{XE4_GPIO_PORT14_OFF:x}: ext=0x{ext:08x} mux0=0x{mux0:08x} ctrl=0x{ctrl:08x} dir=0x{direction:08x} data=0x{data:08x}")

    writes: list[tuple[int, int, int]] = []
    for index in (1, 0):  # red off, green on
        port, pin, pol = pads[index]
        bit = 1 << pin
        mux_mask = 3 << (2 * (pin % 8))
        gpio = XE4_GPIO_BASE + port * 64
        high = pol if index == 0 else (1 - pol)
        writes.extend([
            (gpio + 24, 3 << (2 * pin), 0),
            (gpio + 12 + 4 * (pin // 8), 0, mux_mask << 16),
            (gpio + 8, 0, (bit << 16) | (ctrl & bit)),
            (gpio, 0, (bit << 16) | (high << pin)),
            (gpio + 4, 0, (bit << 16) | bit),
        ])
    green_pin = pads[0][1]
    return writes, green_pin


def _find_branch_site(image: bytearray, base: int, fn_start: int, fn_end: int, target: int, link: bool) -> int:
    op = 0x0B00_0000 if link else 0x0A00_0000
    sites = []
    addr = fn_start
    while addr < fn_end:
        at = addr - base
        w = _u32(image, at)
        if (w & 0xFF00_0000) == (0xE000_0000 | op):
            raw = w & 0x00FF_FFFF
            if raw & 0x0080_0000:
                raw -= 0x0100_0000
            if ((addr + 8 + (raw << 2)) & 0xFFFFFFFF) == target:
                sites.append(at)
        addr += 4
    assert len(sites) == 1, (hex(target), sites)
    return sites[0]


def build_xe4_ffinit(cdat: bytes, payload: bytes, led_writes: list[tuple[int, int, int]] | None, *, fast_read: bool = True) -> bytes:
    loader_blob, loader_meta = _load_asset_pair("sd-boot-v1-xp4-loader")
    ff = loader_meta["ffinit"]
    syms: dict[str, int] = ff["symbols"]
    text = loader_blob[ff["text"]["offset"] : ff["text"]["offset"] + ff["text"]["size"]]
    suffix_bytes = loader_blob[ff["suffix"]["offset"] : ff["suffix"]["offset"] + ff["suffix"]["size"]]

    prefix = cdat[SETUP_DAT_OFFSET : SETUP_DAT_OFFSET + SETUP_ACTIVE_SIZE]
    header_count = _u32(prefix, 0x14)
    assert header_count <= 0xFD
    update_end = SETUP_FLASH_APERTURE + min(len(cdat) - SETUP_DAT_OFFSET, FLASH_APERTURE_BYTES)

    def is_update_storage(val: int) -> bool:
        return SETUP_FLASH_APERTURE <= val < update_end

    for idx in range(header_count):
        encoded = _u32(prefix, 0x18 + idx * 8)
        assert not ((encoded & 3) != 3 and is_update_storage(encoded & ~3))

    code = prefix[SETUP_CODE_OFFSET : SETUP_CODE_OFFSET + SETUP_CODE_SIZE]
    data_start = SETUP_CODE_OFFSET + SETUP_CODE_SIZE
    original_data = prefix[data_start:SETUP_CONT_OFFSET]

    base = ROM_API_LOAD_ADDR
    stack = (base + (ROM_API_WORKSPACE - SETUP_LINKED_SRAM_BASE)) & ~0xFFF
    region = base + 0x4000
    data_address = region + syms["ffinit_setup_data"]
    source_data = SETUP_FLASH_APERTURE + data_start
    data_end = SETUP_FLASH_APERTURE + SETUP_CONT_OFFSET

    def relocate(val: int) -> int:
        assert source_data <= val < data_end, hex(val)
        return data_address + (val - source_data)

    data = bytearray(original_data)
    for at in range(0, len(data), 4):
        val = _u32(data, at)
        if not is_update_storage(val):
            continue
        relocated = relocate(val)
        count = _u32(data, at - 4)
        off = val - source_data
        assert 0 < count <= 0x400 and off + count * 8 <= len(data)
        for row in range(count):
            reg_addr = _u32(original_data, off + row * 8)
            assert 0xF000_0000 <= reg_addr < 0xFFFF_F000, hex(reg_addr)
        _put_u32(data, at, relocated)

    total_raw = 0x4000 + syms["ffinit_setup_data"] + len(data) + len(suffix_bytes)
    final_size = ((total_raw + 3) & ~3) + 16
    output = bytearray(final_size)
    assert base + len(output) <= stack - 0x1000

    output[: len(code)] = code
    output[0x4000 : 0x4000 + len(text)] = text

    target = memoryview(output)[0x4000:]
    crc_tbl_off = syms["ffinit_crc_table"]
    for idx in range(256):
        val = idx
        for _ in range(8):
            val = (val >> 1) ^ (0xEDB8_8320 if (val & 1) else 0)
        struct.pack_into("<I", target, crc_tbl_off + idx * 4, val)

    workspace = (len(payload) + 0xFFFF) & ~0xFFFF
    if fast_read:
        _, fast_meta = _load_asset_pair("sd-boot-v1-xp4-sd-card-fast-read")
        fast_read_addr = base + FAST_READ_OFFSET + int(fast_meta["symbols"]["sd_card_fast_read"])
    else:
        fast_read_addr = ROM_API_READ

    cfg_vals = (
        0,
        len(payload),
        crc32_u32(payload),
        workspace,
        ROM_API_MOUNT,
        ROM_API_OPEN,
        fast_read_addr,
        ROM_API_CLOSE,
        data_address,
    )
    struct.pack_into(f"<{len(cfg_vals)}I", target, syms["ffinit_config"], *cfg_vals)
    target[syms["ffinit_boot_header"] : syms["ffinit_boot_header"] + 0x800] = prefix[:0x800]
    sd_off = syms["ffinit_setup_data"]
    target[sd_off : sd_off + len(data)] = data
    target[sd_off + len(data) : sd_off + len(data) + len(suffix_bytes)] = suffix_bytes
    del target

    for at, kind, val in ff["fixups"]:
        if val == -1:
            addr = stack
        elif val == -2:
            addr = base + 4
        else:
            shifted = val + len(data) - 4 if val >= sd_off + 4 else val
            addr = region + shifted
        old_w = _u32(output, 0x4000 + at)
        if kind == 2:
            new_w = addr
        elif kind == 43:
            new_w = _replace_mov_imm16(old_w, addr & 0xFFFF)
        elif kind == 44:
            new_w = _replace_mov_imm16(old_w, (addr >> 16) & 0xFFFF)
        else:
            raise ValueError(kind)
        _put_u32(output, 0x4000 + at, new_w)

    refs = 0
    literals = []
    for at in range(0, len(code), 4):
        low = _u32(code, at)
        if SETUP_FLASH_APERTURE <= low < SETUP_FLASH_APERTURE + SETUP_SLOT_SIZE:
            literals.append((at, low))
        if at + 8 <= len(code):
            high = _u32(code, at + 4)
            if (low >> 28) == (high >> 28):
                reg = (low >> 12) & 0xF
                lo_h = _mov_half((low & 0x0FFF_FFFF) | 0xE000_0000, reg, False)
                hi_h = _mov_half((high & 0x0FFF_FFFF) | 0xE000_0000, reg, True)
                if lo_h is not None and hi_h is not None:
                    val = lo_h | (hi_h << 16)
                    if is_update_storage(val):
                        new_val = relocate(val)
                        _put_u32(output, at, _replace_mov_imm16(low, new_val & 0xFFFF))
                        _put_u32(output, at + 4, _replace_mov_imm16(high, (new_val >> 16) & 0xFFFF))
                        refs += 1

    assert refs > 0 and literals == [(0xA0, SETUP_CONT_ADDRESS)], (refs, literals)
    assert _u32(output, 0) == 0xF101_0000
    _put_u32(output, 0, _arm_branch(0, 0x4000 + syms["ffinit_entry"], False))
    _put_u32(output, 0xA0, region + syms["ffinit_dram_ready"])

    if fast_read:
        prog_bytes, meta = _load_asset_pair("sd-boot-v1-xp4-sd-card-fast-read")
        fsyms: dict[str, int] = meta["symbols"]
        placed = {k: base + FAST_READ_OFFSET + v for k, v in fsyms.items()}
        assert len(code) + FAST_READ_DDR_STACK <= FAST_READ_OFFSET
        assert not any(output[FAST_READ_OFFSET : FAST_READ_OFFSET + len(prog_bytes)])
        scratch = workspace + FAST_READ_SCRATCH_OFFSET
        program = bytearray(prog_bytes)
        for at in meta["fixups"]:
            _put_u32(program, at, _u32(program, at) + base + FAST_READ_OFFSET)
        cfg_off = fsyms["sd_card_fast_read_config"]
        for idx, val in enumerate((TOPAZ_SD_HOST, ROM_API_READ, scratch, region + syms["ffinit_crc_table"], region + syms["ffinit_config"] + 8)):
            _put_u32(program, cfg_off + idx * 4, val)

        def fn_range(name: str) -> tuple[int, int]:
            s = syms[name]
            e = min(v for v in syms.values() if v > s)
            return (region + s, region + e)

        ff_load = fn_range("ffinit_load")
        ff_dram = fn_range("ffinit_dram_ready")
        ff_enter = region + syms["ffinit_enter_ram"]
        _put_u32(program, fsyms["sd_card_fast_read_ffinit_load"], ff_load[0])
        _put_u32(program, fsyms["sd_card_fast_read_ffinit_enter_ram"], ff_enter)

        lb = _find_branch_site(output, base, ff_dram[0], ff_dram[1], ff_load[0], False)
        ec = _find_branch_site(output, base, ff_load[0], ff_load[1], ff_enter, True)
        output[FAST_READ_OFFSET : FAST_READ_OFFSET + len(program)] = program
        _put_u32(output, lb, _arm_branch(base + lb, placed["sd_card_fast_read_entry"], False))
        _put_u32(output, ec, _arm_branch(base + ec, placed["sd_card_fast_read_enter_ram"], True))
        crc_site = (region + syms["ffinit_crc32"]) - base
        _put_u32(output, crc_site, _arm_branch(region + syms["ffinit_crc32"], placed["sd_card_fast_read_crc32"], False))

    if led_writes:
        calls = [s for s in range(syms["ffinit_entry"], syms["ffinit_dram_ready"], 4)
                 if (_u32(text, s) >> 24) == 0xEA and _decode_branch(text, s, 0xEA) == syms["ffinit_prepare"]]
        assert len(calls) == 1
        entry = 0x4000 + calls[0]
        prog_bytes, layout = _load_asset_pair("early-led-arm")
        cfg, resume = int(layout["config"]), int(layout["resume"])
        at = (len(output) + 3) & ~3
        raw = _u32(output, entry) & 0x00FF_FFFF
        if raw & 0x0080_0000:
            raw -= 0x0100_0000
        target_va = (ROM_API_LOAD_ADDR + entry + 8 + (raw << 2)) & 0xFFFFFFFF
        led_prog = bytearray(prog_bytes)
        _put_u32(led_prog, cfg, len(led_writes))
        for i, (addr, clear, value) in enumerate(led_writes):
            struct.pack_into("<3I", led_prog, cfg + 4 + i * 12, addr, clear, value)
        _put_u32(led_prog, resume, 0xE1A0_0000)
        _put_u32(led_prog, resume + 8, target_va)
        _put_u32(led_prog, resume + 12, 0)
        output += bytes(at - len(output)) + led_prog
        _put_u32(output, entry, _arm_branch(entry, at, False))

    return bytes(output)


def main():
    raw = STOCK_DAT.read_bytes()
    assert sha256_hex(raw) == STOCK_SHA, "Stock FWUP0026.DAT SHA-256 mismatch"
    cdat = raw.translate(packer.COMPLEMENT)
    _, img5, _ = packer.extract_record(raw, 5)

    loader = bytearray(cdat[0x20274 : 0x60274])
    assert _u32(loader, 0xADB0) == 1, "Unexpected X-E4 mode_flag"
    led_writes, green_pin = verified_xe4_green_led_writes(img5, loader)

    # Preserve early green LED latch in loader GPIO Port 14 data word (+20)
    old_gpio_data = _u32(loader, XE4_GPIO_PORT14_OFF + 20)
    new_gpio_data = old_gpio_data | (1 << green_pin)
    _put_u32(loader, XE4_GPIO_PORT14_OFF + 20, new_gpio_data)
    print(f"  Loader Port 14 data word @ 0x{XE4_GPIO_PORT14_OFF+20:x}: 0x{old_gpio_data:08x} -> 0x{new_gpio_data:08x}")

    ffboot = bytes(loader)
    ffinit = build_xe4_ffinit(cdat, ffboot, led_writes, fast_read=True)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "ffinit.bin").write_bytes(ffinit)
    (OUT_DIR / "ffboot.bin").write_bytes(ffboot)

    report = {
        "milestone": "1A (Zero-Flash Fast SD-Boot Smoke Test for X-E4 v2.01)",
        "flash_writes": 0,
        "ffinit": {"bytes": len(ffinit), "crc32": hex(crc32_u32(ffinit)), "sha256": sha256_hex(ffinit)},
        "ffboot": {"bytes": len(ffboot), "crc32": hex(crc32_u32(ffboot)), "sha256": sha256_hex(ffboot)},
    }
    (OUT_DIR / "build_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
