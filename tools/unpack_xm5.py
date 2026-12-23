"""Unpack X-M5 donor firmware (FWUP0034_XM5.DAT) and locate NN/Reala Ace donor data."""
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DAT_PATH = ROOT / "firmware" / "FWUP0034_XM5.DAT"
OUT_DIR = ROOT / "unpacked_xm5"
COMPLEMENT = bytes(255 - x for x in range(256))


def u32(b, a): return struct.unpack_from("<I", b, a)[0]
def u64(b, a): return struct.unpack_from("<Q", b, a)[0]


def decode_lz_fast(record: bytes) -> bytes:
    size, total, pages, chunk, method = struct.unpack_from("<5I", record)
    assert total == len(record) and chunk == 0x4000 and method == 4
    out = bytearray()
    at = 20
    while at < total:
        token = record[at]; at += 1
        if 0 < token < 128:
            out.extend(record[at : at + token]); at += token
        else:
            second = record[at]; at += 1
            dist = ((token & 127) << 4) | (second >> 4)
            length = second & 15
            src = len(out) - dist
            out.extend(out[src : src + length])
    assert len(out) == size
    return bytes(out)


def main():
    raw = DAT_PATH.read_bytes()
    kind = u32(raw, 0)
    native = 0x2BC if kind == 8 else 0x274
    ver = struct.unpack_from("<2I", raw, 0x204 + (8 if kind == 8 else 0))
    print(f"X-M5 DAT: {len(raw)} bytes, type={kind}, ver={[hex(v) for v in ver]}, native={hex(native)}")
    data = raw.translate(COMPLEMENT)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # Save complemented bank region (first 0x1000000 bytes or look for 0x6602bc bank)
    # X-M5 descriptor table at native + 0x640000, 64-byte (8x u64) entries starting at +0x50
    table = native + 0x640000
    at = table + 0x50
    entries = []
    for _ in range(32):
        fields = [u64(data, at + i * 8) for i in range(8)]
        if fields[0] in (0xFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            break
        rec_start = native + fields[5]
        win = fields[6] & 0xFFFFFFFF
        e = {"id": fields[0], "load": hex(fields[1]), "size": hex(fields[2]),
             "flash": hex(fields[5]), "win": hex(win)}
        if rec_start + 20 <= len(data):
            sz, tot, pgs, chk, mth = struct.unpack_from("<5I", data, rec_start)
            if chk == 0x4000 and mth == 4 and 20 < tot <= win:
                e["lz"] = {"unpacked": sz, "packed": tot, "rec_dat": hex(rec_start)}
                if fields[0] in (6, 7):
                    dec = decode_lz_fast(data[rec_start : rec_start + tot])
                    out_p = OUT_DIR / f"xm5_slot{fields[0]}.bin"
                    out_p.write_bytes(dec[:fields[2]] if fields[2] and fields[2] <= len(dec) else dec)
                    e["lz"]["saved"] = str(out_p.name)
        entries.append(e)
        print(" ", e)
        at += 64
    (OUT_DIR / "manifest.json").write_text(json.dumps(entries, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
