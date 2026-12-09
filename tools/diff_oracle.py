# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Differential metadata oracle comparing pure-Goose `etch` against `ffmpeg` / `ffprobe`."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import struct
import subprocess
import tempfile
import zlib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN_DIR, CC_WIN = REPO_ROOT / "bin", REPO_ROOT / "tools" / "gcc_noavx.cmd"
RUN_ENV = {**os.environ, "GOOSE_CC": str(CC_WIN)} if os.name == "nt" and CC_WIN.exists() and "GOOSE_CC" not in os.environ else os.environ.copy()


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


def run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=REPO_ROOT, env=RUN_ENV, text=True, encoding="utf-8", errors="replace", capture_output=True, check=True)


def ff(args: list[str]) -> None:
    run_cmd(["ffmpeg", "-y", "-v", "error", *args])


def build_runner() -> pathlib.Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    exe = BIN_DIR / f"diff_oracle_runner{'.exe' if os.name == 'nt' else ''}"
    cmd = ["goose", "build", "-O2", "-o", exe.relative_to(REPO_ROOT).as_posix(), "tools/diff_oracle_runner.goose"]
    print(f"[oracle-build] {' '.join(cmd)}", flush=True)
    run_cmd(cmd)
    return exe


def etch_read(exe: pathlib.Path, path: pathlib.Path) -> dict[str, str]:
    kv = dict(ln.split("=", 1) for ln in run_cmd([str(exe), "read", str(path)]).stdout.splitlines() if "=" in ln)
    for ek in ("status", "container", "media"):
        if ek in kv and "." in kv[ek]:
            kv[ek] = kv[ek].rsplit(".", 1)[-1]
    return kv


def ffprobe_inspect(path: pathlib.Path, *, show_frames: bool = False) -> dict[str, object]:
    extra = ["-show_frames"] if show_frames else []
    data = json.loads(run_cmd(["ffprobe", "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", *extra, str(path)]).stdout)
    tags = {k.lower(): str(v) for k, v in (data.get("format", {}).get("tags") or {}).items()}
    streams = data.get("streams") or []
    has_pic, pic_mime = False, ""
    for st in streams:
        if (st.get("disposition") or {}).get("attached_pic") == 1:
            has_pic = True
            cn = st.get("codec_name", "")
            pic_mime = "image/png" if cn == "png" else ("image/jpeg" if cn == "mjpeg" else "")
        elif st.get("codec_type") == "audio":
            for k, v in (st.get("tags") or {}).items():
                tags.setdefault(k.lower(), str(v))
    frames = data.get("frames") or []
    ftags = {k.lower(): str(v) for k, v in ((frames[0].get("tags") if frames else None) or {}).items()}
    return {"tags": tags, "streams": streams, "frames": frames, "frame_tags": ftags, "has_pic": has_pic, "pic_mime": pic_mime}


def parse_track_pair(tags: dict[str, str]) -> tuple[int, int]:
    raw, tot_raw = tags.get("track") or tags.get("tracknumber") or "", tags.get("totaltracks") or tags.get("tracktotal") or ""
    if "/" in raw:
        a, b = raw.split("/", 1)
        return (int(a) if a.isdigit() else 0, int(b) if b.isdigit() else 0)
    return (int(raw) if raw.isdigit() else 0, int(tot_raw) if tot_raw.isdigit() else 0)


def _png_chunk(tag: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)


def _exif_tiff_gps() -> bytes:
    hdr = b"II*\x00\x08\x00\x00\x00\x03\x00" + struct.pack("<HHII", 0x010E, 2, 6, 50) + struct.pack("<HHII", 0x013B, 2, 6, 56)
    return hdr + struct.pack("<HHII", 0x8825, 4, 1, 62) + b"\x00\x00\x00\x00ExifD\x00ExifA\x00\x01\x00" + struct.pack("<HHII", 1, 2, 2, ord("N")) + b"\x00\x00\x00\x00"


def generate_fixtures(td: pathlib.Path) -> list[FixtureCase]:
    encs = run_cmd(["ffmpeg", "-hide_banner", "-encoders"]).stdout
    cov, wav0 = td / "cov.png", td / "base.wav"
    ff(["-f", "lavfi", "-i", "color=c=teal:s=16x16:d=0.04", "-frames:v", "1", str(cov)])
    ff(["-f", "lavfi", "-i", "sine=f=440:r=48000:d=0.1", "-c:a", "pcm_s16le", str(wav0)])
    cov_len, pic = len(cov.read_bytes()), ["-i", str(cov), "-map", "0:a", "-map", "1:v", "-c:v", "copy", "-disposition:v:0", "attached_pic"]

    wav = td / "sample.wav"
    ff(["-i", str(wav0), "-c:a", "pcm_s16le", "-write_id3v2", "1", "-metadata", "title=WavT", "-metadata", "artist=WavA", "-metadata", "album=WavAL", "-metadata", "genre=Rock", "-metadata", "date=2026", "-metadata", "track=3/10", str(wav)])

    mp3_src, mp3_ac = (wav0, ["-c:a", "libmp3lame"]) if "libmp3lame" in encs else (td / "raw.mp3", ["-c:a", "copy"])
    if "libmp3lame" not in encs:
        mp3_src.write_bytes((b"\xff\xfb\x90\x04" + b"\x00" * 413) * 8)
    mp3_cases: list[FixtureCase] = []
    for ver, trk in (("3", "2/9"), ("4", "4/11")):
        mp3_p = td / f"sample_v2{ver}.mp3"
        ff(["-i", str(mp3_src), *pic, *mp3_ac, "-id3v2_version", ver, "-metadata", f"title=Mp3T{ver}", "-metadata", f"artist=Mp3A{ver}", "-metadata", f"album=Mp3AL{ver}", "-metadata", "album_artist=Mp3AA", "-metadata", "genre=Pop", "-metadata", "date=2025", "-metadata", f"track={trk}", str(mp3_p)])
        mp3_cases.append(FixtureCase(f"mp3_id3v2{ver}", mp3_p, "Id3v2", "Audio", True, cov_len))

    flac, opus, vorb, m4a, webm, mkv = td / "s.flac", td / "s.opus", td / "s.ogg", td / "s.m4a", td / "s.webm", td / "s.mkv"
    ff(["-i", str(wav0), *pic, "-c:a", "flac", "-metadata", "TITLE=FlacT", "-metadata", "ARTIST=FlacA", "-metadata", "ALBUM=FlacAL", "-metadata", "ALBUMARTIST=FlacAA", "-metadata", "DATE=2024", "-metadata", "GENRE=Jazz", "-metadata", "TRACKNUMBER=5", "-metadata", "TOTALTRACKS=12", str(flac)])
    ff(["-i", str(wav0), "-c:a", "libopus", "-metadata", "TITLE=OpusT", "-metadata", "ARTIST=OpusA", "-metadata", "ALBUM=OpusAL", "-metadata", "ALBUMARTIST=OpusAA", "-metadata", "DATE=2023", "-metadata", "GENRE=Synth", "-metadata", "TRACKNUMBER=6", "-metadata", "TOTALTRACKS=14", str(opus)])
    vc_enc = ["-c:a", "libvorbis"] if "libvorbis" in encs else ["-strict", "-2", "-c:a", "vorbis"]
    ff(["-i", str(wav0), *vc_enc, "-metadata", "TITLE=VorbT", "-metadata", "ARTIST=VorbA", "-metadata", "ALBUM=VorbAL", "-metadata", "ALBUMARTIST=VorbAA", "-metadata", "DATE=2022", "-metadata", "GENRE=Folk", "-metadata", "TRACKNUMBER=7/15", str(vorb)])
    ff(["-i", str(wav0), *pic, "-c:a", "aac", "-movflags", "+faststart", "-metadata", "title=M4aT", "-metadata", "artist=M4aA", "-metadata", "album=M4aAL", "-metadata", "album_artist=M4aAA", "-metadata", "genre=Soul", "-metadata", "date=2026", "-metadata", "track=8/16", str(m4a)])
    ff(["-i", str(wav0), "-c:a", "libopus", "-f", "webm", "-metadata", "title=WebmT", "-metadata", "artist=WebmA", "-metadata", "album=WebmAL", "-metadata", "genre=Club", "-metadata", "date=2026", str(webm)])
    ff(["-i", str(wav0), "-c:a", "libopus", "-f", "matroska", "-metadata", "title=MkvT", "-metadata", "artist=MkvA", "-metadata", "album=MkvAL", "-metadata", "album_artist=MkvAA", "-metadata", "genre=Ambient", "-metadata", "date=2026", "-metadata", "track=6/8", str(mkv)])

    raw_jpg, jpg, raw_png, png = td / "raw.jpg", td / "s.jpg", td / "raw.png", td / "s.png"
    ff(["-f", "lavfi", "-i", "color=c=navy:s=24x16:d=0.04", "-frames:v", "1", str(raw_jpg)])
    ff(["-f", "lavfi", "-i", "color=c=plum:s=24x16:d=0.04", "-frames:v", "1", str(raw_png)])
    tiff, jb, pb = _exif_tiff_gps(), raw_jpg.read_bytes(), raw_png.read_bytes()
    jpg.write_bytes(jb[:2] + b"\xff\xe1" + struct.pack(">H", 8 + len(tiff)) + b"Exif\x00\x00" + tiff + jb[2:])
    png.write_bytes(pb[:-12] + _png_chunk(b"tEXt", b"Title\x00PngT") + _png_chunk(b"tEXt", b"Artist\x00PngA") + _png_chunk(b"eXIf", tiff) + pb[-12:])

    return [
        FixtureCase("wav_info_id3", wav, "Wav", "Audio"), *mp3_cases,
        FixtureCase("flac_vorbis", flac, "Flac", "Audio", True, cov_len),
        FixtureCase("ogg_opus", opus, "Ogg", "Audio"), FixtureCase("ogg_vorbis", vorb, "Ogg", "Audio"),
        FixtureCase("m4a_faststart", m4a, "Mp4", "Audio", True, cov_len),
        FixtureCase("webm_opus", webm, "Webm", "Audio", False), FixtureCase("matroska_opus", mkv, "Webm", "Audio", False),
        FixtureCase("jpeg_exif", jpg, "Jpeg", "Image", False, 0, True, True),
        FixtureCase("png_exif", png, "Png", "Image", True, 0, True, True),
    ]


def verify_case(exe: pathlib.Path, td: pathlib.Path, c: FixtureCase) -> tuple[int, int, int]:
    is_img = c.media == "Image"
    kv, fp = etch_read(exe, c.path), ffprobe_inspect(c.path, show_frames=is_img)
    assert kv["status"] == "Ok" and kv["container"] == c.container and kv["media"] == c.media, (c.name, kv)
    if not is_img:
        tags = fp["tags"]
        assert isinstance(tags, dict)
        tn, tt = parse_track_pair(tags)
        aa = tags.get("album_artist") or tags.get("albumartist") or ""
        assert (kv["title"], kv["artist"], kv["album"], kv["album_artist"], kv["genre"], kv["year"]) == (
            tags.get("title", ""), tags.get("artist", ""), tags.get("album", ""), aa, tags.get("genre", ""), tags.get("date", "")
        ), (c.name, kv, tags)
        assert (int(kv["track_num"]), int(kv["track_total"])) == (tn, tt), (c.name, kv, tn, tt)
        assert kv["has_picture"] == str(bool(fp["has_pic"])).lower() and kv["picture_mime"] == fp["pic_mime"], (c.name, kv, fp)
        assert int(kv["cover_len"]) == c.expect_cover, (c.name, kv["cover_len"], c.expect_cover)
    else:
        ft = fp["frame_tags"]
        assert isinstance(ft, dict)
        assert kv["has_exif"] == str(c.expect_exif).lower() and kv["has_gps"] == str(c.expect_gps).lower(), (c.name, kv)
        assert any(k.startswith("gpsinfo/") for k in ft) == c.expect_gps, (c.name, ft)

    wrote = 0
    if c.can_write:
        wt, wa, wal = f"UpdT_{c.name}", f"UpdA_{c.name}", f"UpdAL_{c.name}"
        wp = td / f"wrote_{c.path.name}"
        run_cmd([str(exe), "write", str(c.path), str(wp), wt, wa, wal])
        wkv, wfp = etch_read(exe, wp), ffprobe_inspect(wp, show_frames=is_img)
        assert wkv["status"] == "Ok" and wkv["title"] == wt and wkv["artist"] == wa, (c.name, wkv)
        if not is_img:
            wtags = wfp["tags"]
            assert isinstance(wtags, dict) and wkv["album"] == wal
            assert (wtags.get("title"), wtags.get("artist"), wtags.get("album")) == (wt, wa, wal), (c.name, wtags)
        ff(["-i", str(wp), "-f", "null", "-"])
        wrote = 1

    sp = td / f"strip_{c.path.name}"
    run_cmd([str(exe), "strip", str(c.path), str(sp)])
    skv, sfp = etch_read(exe, sp), ffprobe_inspect(sp, show_frames=is_img)
    assert skv["status"] == "Ok" and (skv["title"], skv["artist"], skv["album"]) == ("", "", ""), (c.name, skv)
    assert (skv["has_picture"], skv["has_exif"], skv["has_gps"]) == ("false", "false", "false"), (c.name, skv)
    stags, sft = sfp["tags"], sfp["frame_tags"]
    assert isinstance(stags, dict) and isinstance(sft, dict)
    assert not any(stags.get(k) for k in ("title", "artist", "album")) and not any(k.startswith("gpsinfo/") for k in sft), (c.name, stags, sft)
    ff(["-i", str(sp), "-f", "null", "-"])
    return 1, wrote, 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Differential metadata oracle for goose-etch vs ffmpeg/ffprobe.")
    ap.add_argument("--filter", default="", help="Substring filter on fixture case name.")
    args, exe = ap.parse_args(), build_runner()
    r_ok = w_ok = s_ok = fails = 0
    with tempfile.TemporaryDirectory() as td_raw:
        td = pathlib.Path(td_raw)
        cases = [c for c in generate_fixtures(td) if args.filter in c.name]
        for c in cases:
            try:
                r, w, s = verify_case(exe, td, c)
                r_ok, w_ok, s_ok = r_ok + r, w_ok + w, s_ok + s
                print(f"[PASS] {c.name:15s} container={c.container:6s} media={c.media:5s} read=ok write={'ok' if w else 'skip':4s} strip=ok", flush=True)
            except (AssertionError, subprocess.CalledProcessError, OSError) as exc:
                fails += 1
                print(f"[FAIL] {c.name:15s} {type(exc).__name__}: {exc}", flush=True)
    print(f"[oracle-summary] cases={len(cases)} read_pass={r_ok} write_pass={w_ok} strip_pass={s_ok} failures={fails}", flush=True)
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
