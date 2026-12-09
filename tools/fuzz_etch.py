# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Hostile batch fuzz driver for pure-Goose `etch` container readers, writers, and strippers."""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import random
import struct
import subprocess
import tempfile
import time
import zlib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN_DIR = REPO_ROOT / "bin"
DEFAULT_BATCH_SIZE = 64
DEFAULT_TIMEOUT_S = 15.0
MAX_INPUT_BYTES = 16384

KIND_NAMES: dict[int, str] = {
    0: "detect_read",
    1: "read_write",
    2: "strip_privacy",
    3: "probe_session",
    4: "base64",
    5: "encoding",
    6: "compound",
    7: "tag_bag",
}


def std_crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def ogg_crc32(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if (crc & 0x80000000) else (crc << 1) & 0xFFFFFFFF
    return crc


def _synchsafe(n: int) -> bytes:
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def _box(tag: bytes, body: bytes) -> bytes:
    return struct.pack(">I", 8 + len(body)) + tag + body


def _png_chunk(tag: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", std_crc32(tag + body))


def _ogg_page(serial: int, seq: int, flag: int, gran: int, body: bytes) -> bytes:
    page = bytearray(struct.pack("<4sBBQIII", b"OggS", 0, flag, gran, serial, seq, 0))
    page += struct.pack("BB", 1, len(body)) + body
    struct.pack_into("<I", page, 22, ogg_crc32(bytes(page)))
    return bytes(page)


def make_seeds() -> list[tuple[int, bytes]]:
    f23 = (
        b"TIT2" + struct.pack(">IH", 11, 0) + b"\x01\xff\xfeT\x00e\x00s\x00t\x00"
        + b"TPE1" + struct.pack(">IH", 7, 0) + b"\x00Artist"
        + b"APIC" + struct.pack(">IH", 18, 0) + b"\x00image/jpeg\x00\x03\x00\xff\xd8\xff\xd9"
    )
    v1 = b"TAG" + b"Song".ljust(30, b"\x00") + b"Bot".ljust(60, b"\x00") + b"2026" + b"Note".ljust(28, b"\x00") + b"\x00\x02\x0c"
    id3v23 = b"ID3\x03\x00\x00" + _synchsafe(len(f23)) + f23 + b"\xff\xfb\x90\x00" + b"\x00" * 32 + v1
    f24 = b"TIT2" + _synchsafe(6) + b"\x00\x00\x03Etch!" + b"TDRC" + _synchsafe(5) + b"\x00\x00\x032026"
    ape_item = struct.pack("<II", 4, 0) + b"Title\x00Song"
    ape = (
        b"APETAGEX" + struct.pack("<IIIIQ", 2000, len(ape_item) + 32, 1, 0xA0000000, 0)
        + ape_item
        + b"APETAGEX" + struct.pack("<IIIIQ", 2000, len(ape_item) + 32, 1, 0x80000000, 0)
    )
    id3v24_ape = b"ID3\x04\x00\x00" + _synchsafe(len(f24)) + f24 + b"\xff\xfb\x90\x00" + b"\x00" * 24 + ape
    vc = struct.pack("<I", 4) + b"etch" + struct.pack("<II", 1, 10) + b"TITLE=Flac"
    pic = struct.pack(">II", 3, 10) + b"image/jpeg" + struct.pack(">IIIIII", 0, 1, 1, 24, 0, 4) + b"\xff\xd8\xff\xd9"
    flac = (
        b"fLaC\x00\x00\x00\x22" + b"\x10\x00\x10\x00\x00\x00\x01\x00\x00\x01\x0a\xc4\x42\xf0\x00\x00\x10\x00" + b"\x00" * 16
        + bytes([4]) + len(vc).to_bytes(3, "big") + vc
        + bytes([0x86]) + len(pic).to_bytes(3, "big") + pic + b"\xff\xf8\x69\x18\x00\x00"
    )
    ogg_opus = (
        _ogg_page(1, 0, 2, 0, b"OpusHead\x01\x02\x38\x01\x80\xbb\x00\x00\x00\x00\x00")
        + _ogg_page(1, 1, 0, 0, b"OpusTags" + vc)
        + _ogg_page(1, 2, 4, 960, b"\xfc\xff\xfe")
    )
    ogg_vorbis = _ogg_page(2, 0, 2, 0, b"\x01vorbis" + b"\x00" * 23) + _ogg_page(2, 1, 4, 0, b"\x03vorbis" + vc + b"\x01")
    ilst = _box(b"\xa9nam", _box(b"data", struct.pack(">II", 1, 0) + b"M4a")) + _box(b"covr", _box(b"data", struct.pack(">II", 13, 0) + b"\xff\xd8\xff\xd9"))
    meta = _box(b"meta", b"\x00\x00\x00\x00" + _box(b"hdlr", b"\x00" * 8 + b"mdirappl" + b"\x00" * 9) + _box(b"ilst", ilst))
    mp4 = _box(b"ftyp", b"M4A \x00\x00\x00\x00M4A isom") + _box(b"moov", _box(b"udta", meta)) + _box(b"mdat", b"\x00" * 8)
    stag = b"\x67\xc8\x92\x45\xa3\x85TITLE\x44\x87\x87WebmTag"
    webm = b"\x1a\x45\xdf\xa3\x87\x42\x82\x84webm\x18\x53\x80\x67\x9d\x12\x54\xc3\x67\x98\x73\x73\x95" + stag
    info = b"INFOINAM" + struct.pack("<I", 6) + b"WavOk\x00"
    fmt_d = b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 16000, 2, 16) + b"data\x04\x00\x00\x00\x00\x00\x00\x00"
    riff_b = fmt_d + b"LIST" + struct.pack("<I", len(info)) + info + b"id3 " + struct.pack("<I", len(id3v23)) + id3v23
    wav = b"RIFF" + struct.pack("<I", len(riff_b)) + riff_b
    tiff = (
        b"II\x2a\x00\x08\x00\x00\x00\x02\x00" + struct.pack("<HHII", 0x010E, 2, 5, 38) + struct.pack("<HHII", 0x8825, 4, 1, 44)
        + b"\x00\x00\x00\x00Etch\x00\x00\x01\x00" + struct.pack("<HHII", 1, 2, 2, ord("N")) + b"\x00\x00\x00\x00"
    )
    xmp_b = b"http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta><dc:title>J</dc:title></x:xmpmeta>"
    jpeg = b"\xff\xd8\xff\xe1" + struct.pack(">H", 8 + len(tiff)) + b"Exif\x00\x00" + tiff + b"\xff\xe1" + struct.pack(">H", 2 + len(xmp_b)) + xmp_b + b"\xff\xfe\x00\x06Note\xff\xd9"
    png = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + _png_chunk(b"eXIf", tiff) + _png_chunk(b"tEXt", b"Title\x00Png") + _png_chunk(b"iTXt", b"Author\x00\x00\x00\x00\x00Bot") + _png_chunk(b"IEND", b"")
    containers = (id3v23, id3v24_ape, flac, ogg_opus, ogg_vorbis, mp4, webm, wav, jpeg, png)
    seeds: list[tuple[int, bytes]] = [(k, c) for k in (0, 1, 2, 3, 6) for c in containers]
    seeds += [(4, b"SGVsbG8gRXRjaCE="), (4, b"YWJjZA==\r\nZWZnaA=="), (5, b"\xff\xfeE\x00t\x00c\x00h\x00"), (5, b"\xfe\xff\x04\x1f\x04\x40"), (5, "\u041f\u0440\u0438\u0432\u0435\u0442".encode("cp1251"))]
    seeds.append((7, b"\x00\x05\x04TITLESong\x00\x06\x03ARTISTBot\x01\x05\x00TITLE\x03\x03\x04PIC\xff\xd8\xff\xd9\x02\x06\x00ARTIST"))
    return seeds

TOKENS = (b"ID3\x04\x00", b"APETAGEX", b"fLaC", b"OggS", b"OpusTags", b"\x03vorbis", b"moov", b"ilst", b"covr", b"\xa9nam", b"\x1a\x45\xdf\xa3", b"RIFF", b"LIST", b"Exif\x00\x00", b"\xff\xe1", b"eXIf", b"iTXt", b"tEXt")
INTS = (0, 1, 2, 4, 8, 32, 127, 128, 255, 0x7FFF, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF)
RUN_ENV = {**os.environ, "GOOSE_CC": str(REPO_ROOT / "tools" / "gcc_noavx.cmd")} if os.name == "nt" and (REPO_ROOT / "tools" / "gcc_noavx.cmd").exists() else os.environ.copy()


def mutate_payload(rng: random.Random, kind: int, base: bytes, corpus: list[tuple[int, bytes]]) -> bytes:
    buf = bytearray(base) if base else bytearray([rng.randrange(256)])
    for _ in range(rng.randint(1, 5)):
        op = rng.randrange(5)
        if op == 0 and buf:
            buf[rng.randrange(len(buf))] ^= 1 << rng.randrange(8)
        elif op == 1 and len(buf) >= 4:
            off, val, m = rng.randrange(len(buf) - 3), rng.choice(INTS), rng.randrange(4)
            raw = _synchsafe(val & 0x0FFFFFFF) if m == 3 else struct.pack(("<I", ">I", ">H")[m], val & (0xFFFF if m == 2 else 0xFFFFFFFF))
            buf[off : off + len(raw)] = raw
        elif op == 2 and len(buf) > 2:
            lo = rng.randrange(len(buf))
            del buf[lo : lo + rng.randint(1, 48)]
        elif op == 3 and len(buf) < MAX_INPUT_BYTES - 32:
            pos = rng.randrange(len(buf) + 1)
            buf[pos:pos] = rng.choice(TOKENS) if kind != 4 and rng.randrange(2) == 0 else rng.randbytes(rng.randint(1, 24))
        elif op == 4 and len(buf) < MAX_INPUT_BYTES - 64:
            _, donor = rng.choice(corpus)
            lo, pos = rng.randrange(max(len(donor), 1)), rng.randrange(len(buf) + 1)
            buf[pos:pos] = donor[lo : lo + rng.randint(1, 64)]
    if b"OggS" in buf and rng.randrange(2) == 0:
        idx = buf.find(b"OggS")
        while 0 <= idx <= len(buf) - 27:
            nseg = buf[idx + 26]
            end = idx + 27 + nseg + sum(buf[idx + 27 : idx + 27 + nseg]) if idx + 27 + nseg <= len(buf) else len(buf) + 1
            if end <= len(buf):
                buf[idx + 22 : idx + 26] = b"\x00\x00\x00\x00"
                struct.pack_into("<I", buf, idx + 22, ogg_crc32(bytes(buf[idx:end])))
            idx = buf.find(b"OggS", idx + 4)
    return bytes(buf[:MAX_INPUT_BYTES])


def pack_batch(items: list[tuple[int, bytes]]) -> bytes:
    return struct.pack("<I", len(items)) + b"".join(struct.pack("<BI", k & 7, len(d)) + d for k, d in items)


def build_target(mode: str) -> pathlib.Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    target = BIN_DIR / f"fuzz_etch_target_{mode}{'.exe' if os.name == 'nt' else ''}"
    cmd = ["goose", "build", *(("--debug",) if mode == "debug" else ("-O2",)), "-o", target.relative_to(REPO_ROOT).as_posix(), "tools/fuzz_etch_target.goose"]
    print(f"[fuzz-build] {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=REPO_ROOT, env=RUN_ENV, check=True)
    return target


def run_batch(target: pathlib.Path, bp: pathlib.Path, items: list[tuple[int, bytes]], timeout_s: float) -> tuple[str, str]:
    bp.write_bytes(pack_batch(items))
    try:
        p = subprocess.run([str(target), str(bp)], check=False, cwd=REPO_ROOT, env=RUN_ENV, capture_output=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return "timeout", "batch timed out"
    return ("ok", "") if p.returncode == 0 else ("crash", f"rc={p.returncode} {(p.stderr or p.stdout).decode('utf-8', 'replace').strip()}")


def minimize_crash(target: pathlib.Path, bp: pathlib.Path, items: list[tuple[int, bytes]], timeout_s: float) -> tuple[str, tuple[int, bytes], str]:
    lo, hi, st, msg = 0, len(items), "crash", ""
    while hi - lo > 1:
        mid = (lo + hi) // 2
        r, m = run_batch(target, bp, items[lo:mid], timeout_s)
        lo, hi, st, msg = (lo, mid, r, m) if r != "ok" else (mid, hi, st, msg)
    kind, data = items[lo]
    r, m = run_batch(target, bp, [(kind, data)], timeout_s)
    st, msg = (r, m) if r != "ok" else (st, msg)
    for cut in (len(data) // 2, len(data) // 4, 16, 4, 1):
        while cut >= 1 and len(data) > cut:
            r, m = run_batch(target, bp, [(kind, data[:-cut])], timeout_s)
            if r == "ok":
                break
            data, st, msg = data[:-cut], r, m
    return st, (kind, data), msg


def main() -> int:
    ap = argparse.ArgumentParser(description="Hostile batch fuzzer for goose-etch.")
    ap.add_argument("--mode", choices=["debug", "release"], default="debug")
    ap.add_argument("--max-iters", type=int, default=0)
    ap.add_argument("--seed", type=int, default=20261209)
    ap.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    ap.add_argument("--crash-dir", type=pathlib.Path, default=pathlib.Path(os.environ.get("LAPTOP_CRASH_DIR", str(REPO_ROOT / "crashes"))))
    args = ap.parse_args()
    target, rng, corpus = build_target(args.mode), random.Random(args.seed), make_seeds()
    iters = crashes = timeouts = 0
    t0 = t_log = time.monotonic()
    print(f"[fuzz-start] mode={args.mode} seeds={len(corpus)} target={target}", flush=True)
    with tempfile.TemporaryDirectory() as td:
        bp = pathlib.Path(td) / "batch.bin"
        while args.max_iters == 0 or iters < args.max_iters:
            n = args.batch_size if args.max_iters == 0 else min(args.batch_size, args.max_iters - iters)
            items = [(k, b if rng.randrange(12) == 0 else mutate_payload(rng, k, b, corpus)) for k, b in (rng.choice(corpus) for _ in range(n))]
            if run_batch(target, bp, items, args.timeout)[0] != "ok":
                st, (fk, fdata), fmsg = minimize_crash(target, bp, items, args.timeout)
                timeouts, crashes = timeouts + int(st == "timeout"), crashes + int(st != "timeout")
                args.crash_dir.mkdir(parents=True, exist_ok=True)
                raw = bytes([fk & 7]) + fdata
                out = args.crash_dir / f"{st}-{KIND_NAMES.get(fk & 7, 'unk')}-{hashlib.sha256(raw).hexdigest()[:12]}.bin"
                out.write_bytes(raw)
                print(f"[!] {st} ({fmsg}) saved: {out}", flush=True)
            iters += n
            now = time.monotonic()
            if now - t_log >= 10.0 or (args.max_iters > 0 and iters >= args.max_iters):
                print(f"[fuzz] mode={args.mode} iters={iters} rate={iters / max(now - t0, 1e-6):.1f}/s crashes={crashes} timeouts={timeouts} elapsed={now - t0:.1f}s", flush=True)
                t_log = now
    return 0 if crashes == 0 and timeouts == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
