# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Differential metadata oracle comparing pure-Goose `etch` against `ffmpeg` / `ffprobe` (and optional `exiftool`)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN_DIR, CC_WIN = REPO_ROOT / "bin", REPO_ROOT / "tools" / "gcc_noavx.cmd"
RUN_ENV = (
    {**os.environ, "GOOSE_CC": str(CC_WIN)}
    if os.name == "nt" and CC_WIN.exists() and "GOOSE_CC" not in os.environ
    else os.environ.copy()
)


@dataclasses.dataclass(frozen=True)
class FixtureCase:
    name: str
    path: pathlib.Path
    container: str
    media: str
    can_write: bool = True
    expect_cover: int = 0
    expect_exif: bool = False
    expect_gps: bool = False
    expect_xmp: bool = False
    expect_comment: str = ""
    expect_width: int = 0
    expect_height: int = 0
    probe_head_len: int = 0
    test_strip_gps: bool = False
    strip_keeps_exif_header: bool = False
    strip_may_remove_container: bool = False
    ffprobe_checks_comment: bool = False
    compound_id3_title: str = ""


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        env=RUN_ENV,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=True,
    )


def ff(args: list[str]) -> None:
    run_cmd(["ffmpeg", "-y", "-v", "error", *args])


def build_runner(*, debug: bool = False) -> pathlib.Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    suffix = "_debug" if debug else ""
    exe = BIN_DIR / f"diff_oracle_runner{suffix}{'.exe' if os.name == 'nt' else ''}"
    opt_flag = "--debug" if debug else "-O2"
    cmd = ["goose", "build", opt_flag, "-o", exe.relative_to(REPO_ROOT).as_posix(), "tools/diff_oracle_runner.goose"]
    print(f"[oracle-build] {' '.join(cmd)}", flush=True)
    run_cmd(cmd)
    return exe


def _parse_kv(stdout: str) -> dict[str, str]:
    kv = dict(ln.split("=", 1) for ln in stdout.splitlines() if "=" in ln)
    for ek in ("status", "container", "media"):
        if ek in kv and "." in kv[ek]:
            kv[ek] = kv[ek].rsplit(".", 1)[-1]
    return kv


def etch_read(exe: pathlib.Path, path: pathlib.Path) -> dict[str, str]:
    return _parse_kv(run_cmd([str(exe), "read", str(path)]).stdout)


def etch_probe(exe: pathlib.Path, path: pathlib.Path, head_len: int) -> dict[str, str]:
    return _parse_kv(run_cmd([str(exe), "probe", str(path), str(head_len)]).stdout)


def ffprobe_inspect(path: pathlib.Path, *, show_frames: bool = False) -> dict[str, object]:
    extra = ["-show_frames"] if show_frames else []
    data = json.loads(
        run_cmd(
            ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", *extra, str(path)]
        ).stdout
    )
    tags = {k.lower(): str(v) for k, v in (data.get("format", {}).get("tags") or {}).items()}
    streams = data.get("streams") or []
    has_pic, pic_mime = False, ""
    width, height = 0, 0
    for st in streams:
        if (st.get("disposition") or {}).get("attached_pic") == 1:
            has_pic = True
            cn = st.get("codec_name", "")
            pic_mime = "image/png" if cn == "png" else ("image/jpeg" if cn == "mjpeg" else "")
        elif st.get("codec_type") == "audio":
            for k, v in (st.get("tags") or {}).items():
                tags.setdefault(k.lower(), str(v))
        elif st.get("codec_type") == "video" and width == 0:
            width = int(st.get("width") or 0)
            height = int(st.get("height") or 0)
    frames = data.get("frames") or []
    ftags = {k.lower(): str(v) for k, v in ((frames[0].get("tags") if frames else None) or {}).items()}
    return {
        "tags": tags,
        "streams": streams,
        "frames": frames,
        "frame_tags": ftags,
        "has_pic": has_pic,
        "pic_mime": pic_mime,
        "width": width,
        "height": height,
    }


def exiftool_inspect(exiftool_exe: str | None, path: pathlib.Path) -> dict[str, object] | None:
    if not exiftool_exe:
        return None
    raw = json.loads(run_cmd([exiftool_exe, "-j", "-G1", str(path)]).stdout)
    return raw[0] if raw else None


def parse_track_pair(tags: dict[str, str]) -> tuple[int, int]:
    raw = tags.get("track") or tags.get("tracknumber") or tags.get("part_number") or ""
    tot_raw = tags.get("totaltracks") or tags.get("tracktotal") or ""
    if "/" in raw:
        a, b = raw.split("/", 1)
        return (int(a) if a.isdigit() else 0, int(b) if b.isdigit() else 0)
    return (int(raw) if raw.isdigit() else 0, int(tot_raw) if tot_raw.isdigit() else 0)


def _synchsafe(n: int) -> bytes:
    return bytes([(n >> 21) & 0x7F, (n >> 14) & 0x7F, (n >> 7) & 0x7F, n & 0x7F])


def _png_chunk(tag: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)


def _riff_chunk(tag: bytes, body: bytes) -> bytes:
    pad = b"\x00" if (len(body) & 1) else b""
    return tag + struct.pack("<I", len(body)) + body + pad


def _exif_tiff_gps(artist: bytes = b"ExifA\x00") -> bytes:
    # IFD0: ImageDescription(0x010E), Artist(0x013B), GPSInfoIFDPointer(0x8825)
    ifd0_sz = 2 + 3 * 12 + 4
    data_off = 8 + ifd0_sz
    desc = b"ExifD\x00"
    desc_off = data_off
    data_off += len(desc)
    art_off = data_off
    data_off += len(artist)
    gps_off = data_off
    hdr = (
        b"II*\x00\x08\x00\x00\x00\x03\x00"
        + struct.pack("<HHII", 0x010E, 2, len(desc), desc_off)
        + struct.pack("<HHII", 0x013B, 2, len(artist), art_off)
        + struct.pack("<HHII", 0x8825, 4, 1, gps_off)
        + b"\x00\x00\x00\x00"
    )
    return hdr + desc + artist + b"\x01\x00" + struct.pack("<HHII", 1, 2, 2, ord("N")) + b"\x00\x00\x00\x00"


def _build_tiff_with_pixels(w: int = 4, h: int = 4) -> bytes:
    px = b"\x11\x22\x33" * (w * h)
    ifd0_off = 8
    n0 = 13
    exif_off = ifd0_off + 2 + n0 * 12 + 4
    exif_sz = 2 + 1 * 12 + 4
    gps_off = exif_off + exif_sz
    gps_sz = 2 + 1 * 12 + 4
    data_off = gps_off + gps_sz
    bps_off = data_off
    data_off += 6
    art = b"TiffArtist\x00"
    art_off = data_off
    data_off += len(art)
    dto = b"2026:01:02 03:04:05\x00"
    dto_off = data_off
    data_off += len(dto)
    xmp = b"<x:xmpmeta><dc:title>TifT</dc:title></x:xmpmeta>"
    xmp_off = data_off
    data_off += len(xmp)
    px_off = data_off
    entries = [
        (0x0100, 3, 1, w),
        (0x0101, 3, 1, h),
        (0x0102, 3, 3, bps_off),
        (0x0103, 3, 1, 1),
        (0x0106, 3, 1, 2),
        (0x0111, 4, 1, px_off),
        (0x0115, 3, 1, 3),
        (0x0116, 3, 1, h),
        (0x0117, 4, 1, len(px)),
        (0x013B, 2, len(art), art_off),
        (0x02BC, 1, len(xmp), xmp_off),
        (0x8769, 4, 1, exif_off),
        (0x8825, 4, 1, gps_off),
    ]
    buf = bytearray(b"II*\x00" + struct.pack("<IH", ifd0_off, n0))
    for t, tp, cnt, val in entries:
        buf += struct.pack("<HHII", t, tp, cnt, val)
    buf += struct.pack("<I", 0)
    buf += struct.pack("<H", 1) + struct.pack("<HHII", 0x9003, 2, len(dto), dto_off) + struct.pack("<I", 0)
    buf += struct.pack("<H", 1) + struct.pack("<HHII", 1, 2, 2, ord("N")) + struct.pack("<I", 0)
    buf += struct.pack("<HHH", 8, 8, 8) + art + dto + xmp + px
    return bytes(buf)


def generate_fixtures(td: pathlib.Path) -> list[FixtureCase]:
    encs = run_cmd(["ffmpeg", "-hide_banner", "-encoders"]).stdout
    cov, wav0 = td / "cov.png", td / "base.wav"
    ff(["-f", "lavfi", "-i", "color=c=teal:s=16x16:d=0.04", "-frames:v", "1", str(cov)])
    ff(["-f", "lavfi", "-i", "sine=f=440:r=48000:d=0.1", "-c:a", "pcm_s16le", str(wav0)])
    cov_len = len(cov.read_bytes())
    pic = ["-i", str(cov), "-map", "0:a", "-map", "1:v", "-c:v", "copy", "-disposition:v:0", "attached_pic"]

    wav = td / "sample.wav"
    ff([
        "-i", str(wav0), "-c:a", "pcm_s16le", "-write_id3v2", "1",
        "-metadata", "title=WavT", "-metadata", "artist=WavA", "-metadata", "album=WavAL",
        "-metadata", "genre=Rock", "-metadata", "date=2026", "-metadata", "track=3/10", str(wav),
    ])

    aiff = td / "sample.aiff"
    ff([
        "-i", str(wav0), "-c:a", "pcm_s16be", "-write_id3v2", "1",
        "-metadata", "title=AiffT", "-metadata", "artist=AiffA", "-metadata", "album=AiffAL",
        "-metadata", "genre=Rock", "-metadata", "date=2025", "-metadata", "track=2/5", str(aiff),
    ])

    wma = td / "sample.wma"
    ff([
        "-i", str(wav0), "-c:a", "wmav2",
        "-metadata", "title=AsfT", "-metadata", "artist=AsfA", "-metadata", "album=AsfAL",
        "-metadata", "album_artist=AsfAA", "-metadata", "genre=Pop", "-metadata", "WM/Year=2024",
        "-metadata", "track=3/8", str(wma),
    ])

    mp3_src, mp3_ac = (wav0, ["-c:a", "libmp3lame"]) if "libmp3lame" in encs else (td / "raw.mp3", ["-c:a", "copy"])
    raw_mp3_bytes = (b"\xff\xfb\x90\x04" + b"\x00" * 413) * 8
    if "libmp3lame" not in encs:
        mp3_src.write_bytes(raw_mp3_bytes)
    mp3_cases: list[FixtureCase] = []
    for ver, trk in (("3", "2/9"), ("4", "4/11")):
        mp3_p = td / f"sample_v2{ver}.mp3"
        ff([
            "-i", str(mp3_src), *pic, *mp3_ac, "-id3v2_version", ver,
            "-metadata", f"title=Mp3T{ver}", "-metadata", f"artist=Mp3A{ver}", "-metadata", f"album=Mp3AL{ver}",
            "-metadata", "album_artist=Mp3AA", "-metadata", "genre=Pop", "-metadata", "date=2025",
            "-metadata", f"track={trk}", str(mp3_p),
        ])
        mp3_cases.append(FixtureCase(f"mp3_id3v2{ver}", mp3_p, "Id3v2", "Audio", True, cov_len))

    id3v1 = td / "sample_v1.mp3"
    v1_ftr = (
        b"TAG"
        + b"V1Title".ljust(30, b"\x00")
        + b"V1Artist".ljust(30, b"\x00")
        + b"V1Album".ljust(30, b"\x00")
        + b"2025"
        + b"V1Note".ljust(28, b"\x00")
        + b"\x00\x04\x0c"
    )
    id3v1.write_bytes(raw_mp3_bytes + v1_ftr)

    id3v22 = td / "sample_v22.mp3"
    f22 = b"".join(
        fid + len(body).to_bytes(3, "big") + body
        for fid, body in (
            (b"TT2", b"\x00V22Title"),
            (b"TP1", b"\x00V22Artist"),
            (b"TAL", b"\x00V22Album"),
            (b"TCO", b"\x00Jazz"),
            (b"TYE", b"\x002021"),
            (b"TRK", b"\x003/7"),
        )
    )
    id3v22.write_bytes(b"ID3\x02\x00\x00" + _synchsafe(len(f22)) + f22 + raw_mp3_bytes)

    flac, opus, vorb, ogg_flac = td / "s.flac", td / "s.opus", td / "s.ogg", td / "s_flac.oga"
    m4a, m4a_tail, webm, mkv = td / "s.m4a", td / "s_tail.m4a", td / "s.webm", td / "s.mkv"
    ff([
        "-i", str(wav0), *pic, "-c:a", "flac",
        "-metadata", "TITLE=FlacT", "-metadata", "ARTIST=FlacA", "-metadata", "ALBUM=FlacAL",
        "-metadata", "ALBUMARTIST=FlacAA", "-metadata", "DATE=2024", "-metadata", "GENRE=Jazz",
        "-metadata", "TRACKNUMBER=5", "-metadata", "TOTALTRACKS=12", str(flac),
    ])
    ff([
        "-i", str(wav0), "-c:a", "libopus",
        "-metadata", "TITLE=OpusT", "-metadata", "ARTIST=OpusA", "-metadata", "ALBUM=OpusAL",
        "-metadata", "ALBUMARTIST=OpusAA", "-metadata", "DATE=2023", "-metadata", "GENRE=Synth",
        "-metadata", "TRACKNUMBER=6", "-metadata", "TOTALTRACKS=14", str(opus),
    ])
    vc_enc = ["-c:a", "libvorbis"] if "libvorbis" in encs else ["-strict", "-2", "-c:a", "vorbis"]
    ff([
        "-i", str(wav0), *vc_enc,
        "-metadata", "TITLE=VorbT", "-metadata", "ARTIST=VorbA", "-metadata", "ALBUM=VorbAL",
        "-metadata", "ALBUMARTIST=VorbAA", "-metadata", "DATE=2022", "-metadata", "GENRE=Folk",
        "-metadata", "TRACKNUMBER=7/15", str(vorb),
    ])
    ff([
        "-i", str(wav0), "-c:a", "flac", "-f", "ogg",
        "-metadata", "TITLE=OggFlacT", "-metadata", "ARTIST=OggFlacA", "-metadata", "ALBUM=OggFlacAL",
        "-metadata", "ALBUMARTIST=OggFlacAA", "-metadata", "DATE=2024", "-metadata", "GENRE=Ambient",
        "-metadata", "TRACKNUMBER=2", "-metadata", "TOTALTRACKS=9", str(ogg_flac),
    ])
    ff([
        "-i", str(wav0), *pic, "-c:a", "aac", "-movflags", "+faststart",
        "-metadata", "title=M4aT", "-metadata", "artist=M4aA", "-metadata", "album=M4aAL",
        "-metadata", "album_artist=M4aAA", "-metadata", "genre=Soul", "-metadata", "date=2026",
        "-metadata", "track=8/16", str(m4a),
    ])
    ff([
        "-i", str(wav0), *pic, "-c:a", "aac",
        "-metadata", "title=TailT", "-metadata", "artist=TailA", "-metadata", "album=TailAL",
        "-metadata", "album_artist=TailAA", "-metadata", "genre=House", "-metadata", "date=2026",
        "-metadata", "track=1/4", str(m4a_tail),
    ])
    ff([
        "-i", str(wav0), "-c:a", "libopus", "-f", "webm",
        "-metadata", "title=WebmT", "-metadata", "artist=WebmA", "-metadata", "album=WebmAL",
        "-metadata", "genre=Club", "-metadata", "date=2026", str(webm),
    ])
    ff([
        "-i", str(wav0), "-c:a", "libopus", "-f", "matroska",
        "-metadata", "title=MkvT", "-metadata", "artist=MkvA", "-metadata", "album=MkvAL",
        "-metadata", "album_artist=MkvAA", "-metadata", "genre=Ambient", "-metadata", "date=2026",
        "-metadata", "track=6/8", str(mkv),
    ])

    comp_flac = td / "compound_id3.flac"
    f_comp = b"TIT2" + _synchsafe(7) + b"\x00\x00\x03Id3Pri"
    comp_flac.write_bytes(b"ID3\x04\x00\x00" + _synchsafe(len(f_comp)) + f_comp + flac.read_bytes())

    wv = td / "sample.wv"
    ff([
        "-i", str(wav0), "-c:a", "wavpack",
        "-metadata", "TITLE=WvT", "-metadata", "ARTIST=WvA", "-metadata", "ALBUM=WvAL",
        "-metadata", "ALBUMARTIST=WvAA", "-metadata", "GENRE=Breakbeat", "-metadata", "DATE=2025",
        "-metadata", "TRACK=4/10", str(wv),
    ])

    raw_jpg, jpg, raw_png, png = td / "raw.jpg", td / "s.jpg", td / "raw.png", td / "s.png"
    raw_webp, webp, raw_gif, gif, tif = td / "raw.webp", td / "s.webp", td / "raw.gif", td / "s.gif", td / "s.tif"
    ff(["-f", "lavfi", "-i", "color=c=navy:s=24x16:d=0.04", "-frames:v", "1", "-flags:v", "+bitexact", str(raw_jpg)])
    ff(["-f", "lavfi", "-i", "color=c=plum:s=24x16:d=0.04", "-frames:v", "1", str(raw_png)])
    ff(["-f", "lavfi", "-i", "color=c=green:s=24x16:d=0.04", "-frames:v", "1", str(raw_webp)])
    ff(["-f", "lavfi", "-i", "color=c=red:s=24x16:d=0.04", "-frames:v", "1", str(raw_gif)])

    tiff_exif, jb, pb, wb, gb = (
        _exif_tiff_gps(),
        raw_jpg.read_bytes(),
        raw_png.read_bytes(),
        raw_webp.read_bytes(),
        raw_gif.read_bytes(),
    )
    jpeg_com = b"\xff\xfe" + struct.pack(">H", 2 + len(b"JpegNote")) + b"JpegNote"
    jpg.write_bytes(jb[:2] + jpeg_com + b"\xff\xe1" + struct.pack(">H", 8 + len(tiff_exif)) + b"Exif\x00\x00" + tiff_exif + jb[2:])
    png.write_bytes(
        pb[:-12] + _png_chunk(b"tEXt", b"Title\x00PngT") + _png_chunk(b"tEXt", b"Artist\x00PngA")
        + _png_chunk(b"eXIf", tiff_exif) + pb[-12:]
    )

    webp_tiff = _exif_tiff_gps(b"WebpA\x00")
    webp_xmp = b"<x:xmpmeta><dc:title>WebpT</dc:title></x:xmpmeta>"
    vp8x = struct.pack("<I", 0x08 | 0x04) + (24 - 1).to_bytes(3, "little") + (16 - 1).to_bytes(3, "little")
    webp_body = b"WEBP" + _riff_chunk(b"VP8X", vp8x) + wb[12:] + _riff_chunk(b"EXIF", webp_tiff) + _riff_chunk(b"XMP ", webp_xmp)
    webp.write_bytes(b"RIFF" + struct.pack("<I", len(webp_body)) + webp_body)

    tif.write_bytes(_build_tiff_with_pixels(4, 4))
    gif.write_bytes(gb[:-1] + b"\x21\xfe" + bytes([7]) + b"GifNote" + b"\x00\x3b")

    return [
        FixtureCase("wav_info_id3", wav, "Wav", "Audio"),
        FixtureCase("aiff_id3", aiff, "Aiff", "Audio"),
        FixtureCase("asf_wma", wma, "Asf", "Audio"),
        *mp3_cases,
        FixtureCase("id3v1", id3v1, "Id3v1", "Audio"),
        FixtureCase("id3v2_2", id3v22, "Id3v2", "Audio"),
        FixtureCase("flac_vorbis", flac, "Flac", "Audio", True, cov_len),
        FixtureCase("ogg_opus", opus, "Ogg", "Audio"),
        FixtureCase("ogg_vorbis", vorb, "Ogg", "Audio"),
        FixtureCase("ogg_flac", ogg_flac, "Ogg", "Audio"),
        FixtureCase("m4a_faststart", m4a, "Mp4", "Audio", True, cov_len),
        FixtureCase("probe_need_range", m4a_tail, "Mp4", "Audio", False, cov_len, probe_head_len=48),
        FixtureCase("compound_id3_flac", comp_flac, "Id3v2", "Audio", False, cov_len, compound_id3_title="Id3Pri"),
        FixtureCase("apev2_wv", wv, "Ape", "Audio", strip_may_remove_container=True),
        FixtureCase("webm_opus", webm, "Webm", "Audio"),
        FixtureCase("matroska_opus", mkv, "Webm", "Audio"),
        FixtureCase("jpeg_exif", jpg, "Jpeg", "Image", True, 0, True, True, False, "JpegNote", 24, 16),
        FixtureCase("png_exif", png, "Png", "Image", True, 0, True, True, False, "", 24, 16),
        FixtureCase("webp_exif", webp, "Webp", "Image", True, 0, True, True, True, "", 24, 16, test_strip_gps=True),
        FixtureCase("tiff_pixels", tif, "Tiff", "Image", False, 0, True, True, True, "", 4, 4, strip_keeps_exif_header=True),
        FixtureCase("gif_comment", gif, "Gif", "Image", False, 0, False, False, False, "GifNote", 24, 16, ffprobe_checks_comment=True),
    ]


def _verify_audio_tags(c: FixtureCase, kv: dict[str, str], fp: dict[str, object]) -> None:
    tags = fp["tags"]
    assert isinstance(tags, dict)
    tn, tt = parse_track_pair(tags)
    aa = tags.get("album_artist") or tags.get("albumartist") or ""
    exp_title = c.compound_id3_title if c.compound_id3_title else tags.get("title", "")
    ff_year = tags.get("date") or tags.get("wm/year") or ""
    assert (kv["title"], kv["artist"], kv["album"], kv["album_artist"], kv["genre"], kv["year"]) == (
        exp_title, tags.get("artist", ""), tags.get("album", ""), aa, tags.get("genre", ""), ff_year
    ), (c.name, kv, tags)
    assert (int(kv["track_num"]), int(kv["track_total"])) == (tn, tt), (c.name, kv, tn, tt)
    assert kv["has_picture"] == str(bool(fp["has_pic"])).lower() and kv["picture_mime"] == fp["pic_mime"], (c.name, kv, fp)
    assert int(kv["cover_len"]) == c.expect_cover, (c.name, kv["cover_len"], c.expect_cover)


def _has_ffprobe_gps(ft: dict[str, str]) -> bool:
    return any(k.startswith(("gpsinfo/", "gps")) for k in ft)


def _verify_image_read(c: FixtureCase, kv: dict[str, str], fp: dict[str, object], et: dict[str, object] | None) -> None:
    ft = fp["frame_tags"]
    assert isinstance(ft, dict)
    assert kv["has_exif"] == str(c.expect_exif).lower(), (c.name, kv)
    assert kv["has_gps"] == str(c.expect_gps).lower(), (c.name, kv)
    assert kv["has_xmp"] == str(c.expect_xmp).lower(), (c.name, kv)
    assert kv["comment"] == c.expect_comment, (c.name, kv)
    if c.expect_width > 0:
        assert (int(kv["width"]), int(kv["height"])) == (c.expect_width, c.expect_height), (c.name, kv)
        assert (fp["width"], fp["height"]) == (c.expect_width, c.expect_height), (c.name, fp)
    if not c.expect_gps:
        assert not _has_ffprobe_gps(ft), (c.name, ft)
    elif c.container == "Jpeg":
        assert _has_ffprobe_gps(ft), (c.name, ft)
    if c.ffprobe_checks_comment:
        tags = fp["tags"]
        assert isinstance(tags, dict) and tags.get("comment") == c.expect_comment, (c.name, tags)
    if et is not None and c.expect_gps:
        assert any(k.startswith("GPS:") for k in et), (c.name, et)


def verify_case(
    exe: pathlib.Path, td: pathlib.Path, c: FixtureCase, exiftool_exe: str | None
) -> tuple[int, int, int]:
    is_img = c.media == "Image"
    if c.probe_head_len > 0:
        kv = etch_probe(exe, c.path, c.probe_head_len)
        assert int(kv.get("need_ranges", "0")) >= 1, (c.name, kv)
    else:
        kv = etch_read(exe, c.path)
    fp = ffprobe_inspect(c.path, show_frames=is_img)
    et = exiftool_inspect(exiftool_exe, c.path) if is_img else None

    assert kv["status"] == "Ok" and kv["container"] == c.container and kv["media"] == c.media, (c.name, kv)
    if not is_img:
        _verify_audio_tags(c, kv, fp)
    else:
        _verify_image_read(c, kv, fp, et)

    wrote = 0
    if c.can_write:
        wt, wa, wal = f"UpdT_{c.name}", f"UpdA_{c.name}", f"UpdAL_{c.name}"
        wp = td / f"wrote_{c.path.name}"
        run_cmd([str(exe), "write", str(c.path), str(wp), wt, wa, wal])
        wkv, wfp = etch_read(exe, wp), ffprobe_inspect(wp, show_frames=is_img)
        assert wkv["status"] == "Ok" and wkv["title"] == wt and wkv["artist"] == wa, (c.name, wkv)
        if not is_img:
            assert wkv["album"] == wal, (c.name, wkv)
            if c.container != "Webm":
                wtags = wfp["tags"]
                assert isinstance(wtags, dict)
                assert (wtags.get("title"), wtags.get("artist"), wtags.get("album")) == (wt, wa, wal), (c.name, wtags)
        else:
            wft = wfp["frame_tags"]
            assert isinstance(wft, dict)
            if c.container == "Png":
                assert (wft.get("title"), wft.get("album")) == (wt, wal), (c.name, wft)
            else:
                assert wft.get("artist") == wa and wft.get("imagedescription") == wt, (c.name, wft)
        ff(["-i", str(wp), "-f", "null", "-"])
        wrote = 1

    if c.test_strip_gps:
        sgp = td / f"stripgps_{c.path.name}"
        run_cmd([str(exe), "strip_gps", str(c.path), str(sgp)])
        sgkv, sgfp = etch_read(exe, sgp), ffprobe_inspect(sgp, show_frames=True)
        assert sgkv["status"] == "Ok" and sgkv["has_gps"] == "false", (c.name, sgkv)
        assert sgkv["has_exif"] == "true" and sgkv["has_xmp"] == str(c.expect_xmp).lower(), (c.name, sgkv)
        sgft = sgfp["frame_tags"]
        assert isinstance(sgft, dict) and not _has_ffprobe_gps(sgft), (c.name, sgft)
        if exiftool_exe:
            sget = exiftool_inspect(exiftool_exe, sgp)
            assert sget is not None and not any(k.startswith("GPS:") for k in sget), (c.name, sget)
        orig_ft = fp["frame_tags"]
        if c.expect_xmp:
            assert b"<x:xmpmeta>" in sgp.read_bytes(), (c.name, "missing XMP payload after strip_gps")
            if isinstance(orig_ft, dict) and "xmp" in orig_ft:
                assert "xmp" in sgft, (c.name, sgft)
        ff(["-i", str(sgp), "-f", "null", "-"])

    sp = td / f"strip_{c.path.name}"
    run_cmd([str(exe), "strip", str(c.path), str(sp)])
    if c.compound_id3_title:
        sp_outer = td / f"strip_outer_{c.path.name}"
        sp.rename(sp_outer)
        outer_kv = etch_read(exe, sp_outer)
        assert outer_kv["status"] == "Ok" and outer_kv["container"] == "Flac", (c.name, outer_kv)
        run_cmd([str(exe), "strip", str(sp_outer), str(sp)])
    skv, sfp = etch_read(exe, sp), ffprobe_inspect(sp, show_frames=is_img)
    expected_strip_status = ("Ok", "InvalidFormat") if c.strip_may_remove_container else ("Ok",)
    expected_exif_after_strip = "true" if c.strip_keeps_exif_header else "false"
    assert skv["status"] in expected_strip_status and (skv["title"], skv["artist"], skv["album"], skv["comment"]) == ("", "", "", ""), (c.name, skv)
    assert (skv["has_picture"], skv["has_exif"], skv["has_gps"], skv["has_xmp"]) == ("false", expected_exif_after_strip, "false", "false"), (c.name, skv)
    stags, sft = sfp["tags"], sfp["frame_tags"]
    assert isinstance(stags, dict) and isinstance(sft, dict)
    assert not any(stags.get(k) for k in ("title", "artist", "album", "comment"))
    assert not _has_ffprobe_gps(sft) and not any(k.startswith("exififd/") for k in sft), (c.name, sft)
    if is_img:
        assert len(sfp["frames"]) >= 1, (c.name, sfp)
        if c.expect_width > 0:
            assert (sfp["width"], sfp["height"]) == (c.expect_width, c.expect_height), (c.name, sfp)
            assert (int(skv["width"]), int(skv["height"])) == (c.expect_width, c.expect_height), (c.name, skv)
    ff(["-i", str(sp), "-f", "null", "-"])
    return 1, wrote, 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Differential metadata oracle for goose-etch vs ffmpeg/ffprobe.")
    ap.add_argument("--filter", default="", help="Substring filter on fixture case name.")
    ap.add_argument("--debug", action="store_true", help="Compile diff_oracle_runner with `goose build --debug`.")
    ap.add_argument(
        "--allow-missing-exiftool",
        action="store_true",
        help="Opt in to running without exiftool on PATH (prints a warning instead of exiting non-zero).",
    )
    args = ap.parse_args()
    exiftool_exe = shutil.which("exiftool")
    if exiftool_exe is None:
        print(
            "[WARN] exiftool not found on PATH; GPS/EXIF cross-check cannot run.",
            file=sys.stderr,
            flush=True,
        )
        if not args.allow_missing_exiftool:
            print(
                "[FAIL] Refusing silent skip without --allow-missing-exiftool.",
                file=sys.stderr,
                flush=True,
            )
            return 1
    exe = build_runner(debug=args.debug)
    r_ok = w_ok = s_ok = fails = 0
    with tempfile.TemporaryDirectory() as td_raw:
        td = pathlib.Path(td_raw)
        cases = [c for c in generate_fixtures(td) if args.filter in c.name]
        for c in cases:
            try:
                r, w, s = verify_case(exe, td, c, exiftool_exe)
                r_ok, w_ok, s_ok = r_ok + r, w_ok + w, s_ok + s
                print(
                    f"[PASS] {c.name:18s} container={c.container:6s} media={c.media:5s} "
                    f"read=ok write={'ok' if w else 'skip':4s} strip=ok",
                    flush=True,
                )
            except (AssertionError, subprocess.CalledProcessError, OSError) as exc:
                fails += 1
                print(f"[FAIL] {c.name:18s} {type(exc).__name__}: {exc}", flush=True)
    mode = "debug" if args.debug else "release"
    et_status = "enabled" if exiftool_exe else "missing(allowed)"
    print(
        f"[oracle-summary] mode={mode} exiftool={et_status} cases={len(cases)} "
        f"read_pass={r_ok} write_pass={w_ok} strip_pass={s_ok} failures={fails}",
        flush=True,
    )
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
