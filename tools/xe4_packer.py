"""Fujifilm X-E4 v2.01 (FWUP0026.DAT) offline container packer and verifier."""
import argparse
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DAT_PATH = ROOT / "firmware" / "FWUP0026.DAT"
ENCODER = Path(__file__).with_name("fflz_encode.exe")
PINNED_SHA256 = "ce80e4a88f0fffff998d3144ef51411d8285d16c06e4791c89cd36823769f8c2"
PINNED_BYTES = 50136328
NATIVE = 0x274
COMPLEMENT = bytes(255 - x for x in range(256))

SLOTS = {
    1: {"flash": 0x1A00000, "capacity": 0x320000, "descriptor": 0x1402D8, "load": 0x01E0000},
    5: {"flash": 0x0260000, "capacity": 0x340000, "descriptor": 0x14038C, "load": 0x1021000},
    6: {"flash": 0x05A0000, "capacity": 0x500000, "descriptor": 0x1403B0, "load": 0x1D85000},
    7: {"flash": 0x0AA0000, "capacity": 0x460000, "descriptor": 0x1403D4, "load": 0x0000000},
}

RANGES = [
    ("main", 0x244, 0x20C, True),
    ("secondary1", 0x24C, 0x210, True),
    ("secondary2", 0x254, 0x214, True),
    ("restore1", 0x25C, 0x264, False),
    ("restore2", 0x268, 0x270, False),
    ("additional1", 0x220, 0x21C, True),
    ("additional2", 0x22C, 0x228, True),
]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond: bool, msg: str):
    if not cond:
        raise ValueError(msg)


def checksum(data: bytes, complemented: bool) -> int:
    total = sum(data)
    if complemented:
        total = len(data) * 255 - total
    return (~total) & 0xFFFFFFFF


def range_records(container: bytes):
    records = []
    for name, pair_at, check_at, complemented in RANGES:
        offset, size = struct.unpack_from("<2I", container, pair_at)
        if offset == 0xFFFFFFFF or size == 0:
            continue
        start = NATIVE + offset
        stop = start + size
        require(NATIVE <= start < stop <= len(container), f"{name}: range outside container")
        recorded = struct.unpack_from("<I", container, check_at)[0]
        calculated = checksum(container[start:stop], complemented)
        records.append({
            "name": name,
            "start": start,
            "end": stop,
            "checksum_field": check_at,
            "recorded": recorded,
            "calculated": calculated,
            "matches": recorded == calculated,
            "complemented": complemented,
        })
    ordered = sorted(records, key=lambda r: r["start"])
    require(ordered[0]["start"] == NATIVE and ordered[-1]["end"] == len(container),
            "declared ranges do not cover container")
    require(all(a["end"] == b["start"] for a, b in zip(ordered, ordered[1:])),
            "declared ranges overlap or have gaps")
    return records


def decode_record(record: bytes):
    require(len(record) >= 20, "record header truncated")
    size, total, pages, chunk, method = struct.unpack_from("<5I", record)
    require(size > 0 and total == len(record), "record length mismatch")
    require(chunk == 0x4000 and method == 4, "unsupported chunk/method")
    require(pages == (total + chunk - 1) // chunk, "page count mismatch")
    require(total % chunk != 0, "exact full final feed rejected")
    out = bytearray()
    at = 20
    boundary_ends = 0
    tokens = 0
    while at < total:
        begin = at
        require(chunk - at % chunk != 1, "token begins in final page byte")
        token = record[at]
        at += 1
        if 0 < token < 128:
            end = at + token
            require(end <= total, "truncated literal")
            require(begin // chunk == (end - 1) // chunk, "literal crosses page boundary")
            out.extend(record[at:end])
            at = end
        elif token >= 128:
            require(at < total, "truncated match")
            second = record[at]
            at += 1
            require(begin // chunk == (at - 1) // chunk, "match crosses page boundary")
            distance = ((token & 127) << 4) | (second >> 4)
            length = second & 15
            require(3 <= distance <= 2047 and 1 <= length <= min(15, distance),
                    "match outside stock domain")
            require(distance <= len(out), "match before start")
            source = len(out) - distance
            out.extend(out[source : source + length])
        else:
            raise ValueError("zero control token")
        require(len(out) <= size, "decoded output exceeds header")
        if at % chunk == 0:
            boundary_ends += 1
        tokens += 1
    require(len(out) == size, "decoded output length mismatch")
    require(boundary_ends == pages - 1, "missing token end at feed boundary")
    return bytes(out), {
        "decoded_bytes": size,
        "record_bytes": total,
        "pages": pages,
        "token_count": tokens,
        "interior_boundary_ends": boundary_ends,
    }


def validate_source(path: Path = DAT_PATH) -> bytes:
    data = path.read_bytes()
    require(len(data) == PINNED_BYTES and sha(data) == PINNED_SHA256,
            "source is not pinned X-E4 v2.01 FWUP0026.DAT")
    require(struct.unpack_from("<I", data)[0] == 6 and struct.unpack_from("<2I", data, 0x204) == (2, 1),
            "header identity mismatch")
    require(all(r["matches"] for r in range_records(data)), "source checksum mismatch")
    view = data.translate(COMPLEMENT)
    for slot, cfg in SLOTS.items():
        fields = struct.unpack_from("<9I", view, cfg["descriptor"])
        require(fields[0] == slot and fields[5] == cfg["flash"] and fields[6] == cfg["capacity"],
                f"slot {slot}: descriptor mismatch")
    return data


def extract_record(container: bytes, slot: int):
    require(slot in SLOTS, f"unsupported slot {slot}")
    cfg = SLOTS[slot]
    start = NATIVE + cfg["flash"]
    capacity = cfg["capacity"]
    header = container[start : start + 20].translate(COMPLEMENT)
    total = struct.unpack_from("<I", header, 4)[0]
    require(20 < total <= capacity, "record exceeds flash allocation")
    record = container[start : start + total].translate(COMPLEMENT)
    decoded, stats = decode_record(record)
    return record, decoded, stats


def encode_record(decoded: bytes, capacity: int):
    require(ENCODER.is_file(), "fflz_encode.exe missing")
    with tempfile.TemporaryDirectory(prefix="xe4_enc_") as td:
        td_path = Path(td)
        in_p = td_path / "in.bin"
        out_p = td_path / "out.lz"
        in_p.write_bytes(decoded)
        run = subprocess.run([str(ENCODER), str(in_p), str(out_p), str(capacity)],
                             capture_output=True, text=True, check=False)
        require(run.returncode == 0, f"encoder failed: {run.stderr.strip()}")
        record = out_p.read_bytes()
        require(len(record) <= capacity, "encoded output exceeds capacity")
        recovered, stats = decode_record(record)
        require(recovered == decoded, "decode mismatch after encode")
        return record, stats


def pack_slots(source: bytes, replacements: dict[int, bytes], version_minor: int | None = None):
    out = bytearray(source)
    slot_reports = {}
    for slot, rep in sorted(replacements.items()):
        old_rec, old_img, _ = extract_record(source, slot)
        require(len(rep) == len(old_img), f"slot {slot}: decoded length changed")
        if slot in (5, 6):
            require(rep[:32] == old_img[:32], f"slot {slot}: header prefix changed")
        rec, stats = encode_record(rep, SLOTS[slot]["capacity"])
        start = NATIVE + SLOTS[slot]["flash"]
        out[start : start + len(rec)] = rec.translate(COMPLEMENT)
        slot_reports[slot] = {
            "orig_record_bytes": len(old_rec),
            "new_record_bytes": len(rec),
            "capacity": SLOTS[slot]["capacity"],
            "spare_bytes": SLOTS[slot]["capacity"] - len(rec),
            "record_byte_identical": rec == old_rec,
            "stats": stats,
        }
    if version_minor is not None:
        struct.pack_into("<I", out, 0x208, version_minor)
    for entry in range_records(source):
        val = checksum(out[entry["start"] : entry["end"]], entry["complemented"])
        struct.pack_into("<I", out, entry["checksum_field"], val)
    rebuilt = bytes(out)
    after = range_records(rebuilt)
    require(all(r["matches"] for r in after), "rebuilt checksums failed")
    for slot, rep in sorted(replacements.items()):
        _, rec_img, _ = extract_record(rebuilt, slot)
        require(rec_img == rep, f"slot {slot}: roundtrip extract mismatch")
    return rebuilt, {
        "container_sha256": sha(rebuilt),
        "checksums_matched": f"{sum(r['matches'] for r in after)}/{len(after)}",
        "slots": slot_reports,
    }


def self_test():
    src = validate_source()
    print(f"Source verified: {DAT_PATH.name} ({len(src)} bytes, SHA256 {sha(src)[:16]}...)")
    all_exact = True
    for slot in sorted(SLOTS):
        old_rec, old_img, _ = extract_record(src, slot)
        new_rec, stats = encode_record(old_img, SLOTS[slot]["capacity"])
        exact = new_rec == old_rec
        all_exact &= exact
        print(f"  Slot {slot}: decoded={len(old_img):8d}B  packed={len(new_rec):7d}B  "
              f"spare={SLOTS[slot]['capacity'] - len(new_rec):6d}B  byte_exact={exact}")
    rebuilt, rep = pack_slots(src, {s: extract_record(src, s)[1] for s in SLOTS})
    dat_exact = rebuilt == src
    print(f"Full 4-slot DAT roundtrip byte-exact: {dat_exact} (checksums {rep['checksums_matched']})")
    require(all_exact and dat_exact, "roundtrip was not byte-exact!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
