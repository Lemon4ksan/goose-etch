# goose-etch

[![Goose Language](https://img.shields.io/badge/lang-goose-blue.svg?style=flat-square)](https://github.com/aardappel/goose)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-etch/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-etch/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-etch?style=flat-square)](https://github.com/Lemon4ksan/goose-etch/releases)

Pure-Goose, Sans-IO audio, video, and image metadata library (`namespace etch;`)
for the [Goose programming language](https://github.com/aardappel/goose)
(`v2026.5+`; Linux x64, macOS arm64, Windows x64, and `wasm32`).

- **Zero heap allocations** and **zero extra data stacks (`T[>..]`)** on parsing, encoding, and privacy-stripping paths.
- **Zero OS / C shims**: uses only freestanding Goose `std`; compiles cleanly on native targets and `wasm32`.
- **Range-aware Sans-IO (`NeedRange`)**: `ProbeSession` feeds bounded prefix chunks and requests tail ranges (MP4 `moov`, WebM `SeekHead` `Tags`/`Attachments`, trailing APEv2 + ID3v1 footers) without loading whole files.
- **Transactional safety**: buffer-mutating encoders, rewriters, and privacy strippers roll back partial output via `defer` on overflow or error.

## Unified Public API (`etch::`)

- **Container detection**: `detect(src)` -> `ContainerKind, MediaKind` (`Id3v2`, `Id3v1`, `Mp3Adts`, `Flac`, `Ogg`, `Mp4` incl. HEIF/AVIF as `MediaKind.Image`, `Webm`, `Wav`, `Aiff`, `Asf`, `Ape`, `Webp`, `Jpeg`, `Png`, `Tiff`, `Gif`, `Svg`, `Jxl`).
- **Reading**:
  - `read_bag(src, bag, meta, cover_out)` -> `Status`
  - `read(src, meta, cover_out)` -> `Status`
  - Handles compound `ID3v2 + FLAC/Ogg/APEv2 + ID3v1` and `MP3 + APEv2 + ID3v1` (preserving ID3v2 / APEv2 priority and Front Cover priority), WebP `EXIF` bridge, HEIF/AVIF `iloc`/`Exif`/`XMP`/`irot` bridge, AIFF/AIFF-C, ASF/WMA, APEv2, GIF87a/89a, SVG, and JPEG XL while preserving text/audio on `cover_out` overflow.
- **Writing**: `write(src, bag, meta, cover_mime, cover_bytes, opts, out)` -> `Status` (`Flac`, `Ogg`, `Mp4` audio/video, `Wav`, `Aiff`, `Asf`, `Ape`, `Id3v2`/`Mp3Adts`/`Id3v1` ID3v2.4 preserving unknown frames & secondary `APIC` + ID3v1 when originally present, `Png` `tEXt`/`iTXt`/`eXIf`, `Jpeg` `APP1` EXIF + `COM`, `Webp` `EXIF`, `Webm` `Tags`; `Tiff`/`Gif`/`Svg`/`Jxl`/HEIF return `UnsupportedFormat`).
- **Privacy sanitization**: `strip_privacy(src, opts, out)` -> `Status` (honors `opts.strip_gps_only` on `Jpeg`, `Png`, `Tiff` pixel-safe offset patching, `Webp` keeping XMP under `strip_gps_only`, HEIF/AVIF `Mp4`, and `Jxl`; strips metadata on `Gif` and `Svg`; strips audio/video tags across `Id3v2`/`Id3v1`/`Mp3Adts`, `Ape`, `Wav`, `Aiff`, `Asf`, `Flac`, `Ogg`, `Mp4`, and `Webm` in-place `Void`).
- **Range probing**: `ProbeSession` with `ps.begin(file_size)`, `ps.feed_head(head, bag, meta, cover_out)` -> `RangeReq, Status`, and `ps.feed_range(chunk, bag, meta, cover_out)` -> `Status`.

## Layout

- [`etch.goose`](etch.goose): Root package facade exporting `core.*`, `id3.*`, `riff.*`, `asf.asf_tags`, `flac.flac`, `ogg.ogg`, `mp4.mp4_tags`, `ebml.ebml_tags`, `image.*`, and `api.etch_api`.
- [`api/etch_api.goose`](api/etch_api.goose): Unified `detect`, `read_bag`, `read`, `write`, `strip_privacy`, and `ProbeSession`.
- [`core/types.goose`](core/types.goose): `Status`, `ContainerKind`, `MediaKind`, `PictureMime`, bounded `TagMeta`, `RangeReq`, `WriteOpts`, `PatchSpan`.
- [`core/encoding.goose`](core/encoding.goose), [`core/inflate.goose`](core/inflate.goose): UTF-8 <-> UTF-16LE/BE, ISO-8859-1, Windows-1251 + mojibake repair, synchsafe, BE/LE helpers, `B64Decoder`, IEEE + Ogg CRC-32 LUTs, and freestanding DEFLATE/zlib inflater.
- [`core/tag_bag.goose`](core/tag_bag.goose): Bounded `root struct TagBag`, `Field`, `PicMeta`, `to_meta`/`from_meta`.
- [`id3/id3v1.goose`](id3/id3v1.goose), [`id3/id3v2.goose`](id3/id3v2.goose), [`id3/apev2.goose`](id3/apev2.goose): ID3v1/1.1 reader/appender, ID3v2.2/v2.3/v2.4 reader + unknown-frame-preserving ID3v2.4 writer, and APEv2 (`APETAGEX`) reader/writer/stripper.
- [`riff/riff_tags.goose`](riff/riff_tags.goose), [`riff/aiff_tags.goose`](riff/aiff_tags.goose), [`asf/asf_tags.goose`](asf/asf_tags.goose): RIFF/WAVE + WebP inspector/writer/stripper, AIFF/AIFF-C (`FORM`) reader/rewriter/stripper, and ASF/WMA reader/rewriter/stripper.
- [`flac/flac.goose`](flac/flac.goose), [`ogg/ogg.goose`](ogg/ogg.goose): FLAC `STREAMINFO`/Vorbis Comment/`PICTURE` + in-place `PADDING` rewriter; Ogg Opus/Vorbis/FLAC CRC-32 stream reader + multi-page rewriter.
- [`mp4/mp4_tags.goose`](mp4/mp4_tags.goose), [`ebml/ebml_tags.goose`](ebml/ebml_tags.goose): ISO BMFF/MP4/HEIF reader/privacy stripper, `NeedRange` prober, `stco`/`co64`-shifting rewriter; EBML/WebM/Matroska `Info`/`Tracks`/`Tags`/`Attachments`/`SeekHead` prober, writer, and `Void` tag stripper.
- [`image/exif.goose`](image/exif.goose), [`image/jpeg.goose`](image/jpeg.goose), [`image/png.goose`](image/png.goose), [`image/gif_svg_jxl.goose`](image/gif_svg_jxl.goose): TIFF/EXIF parser + pixel-safe `tiff_strip_privacy` + EXIF builder/XMP extractor, JPEG segment reader/writer/stripper, PNG CRC-32 chunk reader/`tEXt`/`iTXt`/`eXIf` writer/stripper, and GIF/SVG/JXL readers + privacy strippers.
- [`tests/`](tests/): `goose-lit` suites (`core_test`, `id3_test`, `ape_test`, `riff_test`, `aiff_asf_test`, `flac_ogg_test`, `mp4_ebml_test`, `image_test`, `image_extra_test`, `api_roundtrip_test`).

## Quick start

```goose
import std;
import etch from "github.com/Lemon4ksan/goose-etch@v0.1.0";

fn inspect_bytes(data: const u8[:]) {
    let kind, media = etch::detect(data);
    let _ = kind;
    let _ = media;

    var meta = etch::TagMeta { .. };
    var cover: u8[..65536] = [];
    let st = etch::read(data, meta, cover);
    if etch::ok(st) && meta.found {
        print(meta.artist_slice(), " - ", meta.title_slice(), "\n");
    }
}
```

## Verification

```bash
just check
just test
just fmt-check
just license-check
just lint
```

## License

`goose-etch` uses the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
