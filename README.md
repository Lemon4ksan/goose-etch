# goose-etch

Pure-Goose, Sans-IO audio, video, and image metadata library (`namespace etch;`).

- **Zero heap allocations** and **zero extra data stacks (`T[>..]`)** on parsing, encoding, and privacy-stripping paths.
- **Zero OS / C shims**: uses only freestanding Goose `std`; compiles cleanly on native targets and `wasm32`.
- **Range-aware Sans-IO (`NeedRange`)**: `ProbeSession` feeds bounded prefix chunks and requests tail ranges (MP4 `moov`, WebM `SeekHead` `Tags`/`Attachments`, trailing ID3v1 footers) without loading whole files.
- **Transactional safety**: buffer-mutating encoders, rewriters, and privacy strippers roll back partial output via `defer` on overflow or error.

## Unified Public API (`etch::`)

- **Container detection**: `detect(src)` -> `ContainerKind, MediaKind` (`Id3v2`, `Id3v1`, `Mp3Adts`, `Flac`, `Ogg`, `Mp4` incl. HEIF/AVIF as `MediaKind.Image`, `Webm`, `Wav`, `Webp`, `Jpeg`, `Png`, `Tiff`).
- **Reading**:
  - `read_bag(src, bag, meta, cover_out)` -> `Status`
  - `read(src, meta, cover_out)` -> `Status`
  - Handles compound `ID3v2 + FLAC/Ogg + ID3v1` (preserving ID3v2 text and Front Cover priority), WebP `EXIF` bridge, and HEIF/AVIF `iloc`/`Exif` bridge while preserving text/audio on `cover_out` overflow.
- **Writing**: `write(src, bag, meta, cover_mime, cover_bytes, opts, out)` -> `Status` (`Flac`, `Ogg`, `Mp4` audio/video, `Wav`, `Id3v2`/`Mp3Adts`/`Id3v1` ID3v2.4 + optional ID3v1, `Png` `tEXt`).
- **Privacy sanitization**: `strip_privacy(src, opts, out)` -> `Status` (honors `opts.strip_gps_only` on `Jpeg`, `Png`, `Tiff`, `Webp` while preserving Orientation `2..8` and ICC profiles; strips audio/video tags across `Id3v2`/`Id3v1`/`Mp3Adts`, `Wav`, `Flac`, `Ogg`, `Mp4`, and `Webm` in-place `Void`).
- **Range probing**: `ProbeSession` with `ps.begin(file_size)`, `ps.feed_head(head, bag, meta, cover_out)` -> `RangeReq, Status`, and `ps.feed_range(chunk, bag, meta, cover_out)` -> `Status`.

## Layout

- [`etch.goose`](etch.goose): Root package facade exporting `core.*`, `id3.*`, `riff.riff_tags`, `flac.flac`, `ogg.ogg`, `mp4.mp4_tags`, `ebml.ebml_tags`, `image.*`, and `api.etch_api`.
- [`api/etch_api.goose`](api/etch_api.goose): Unified `detect`, `read_bag`, `read`, `write`, `strip_privacy`, and `ProbeSession`.
- [`core/types.goose`](core/types.goose): `Status`, `ContainerKind`, `MediaKind`, `PictureMime`, bounded `TagMeta`, `RangeReq`, `WriteOpts`, `PatchSpan`.
- [`core/encoding.goose`](core/encoding.goose): UTF-8 <-> UTF-16LE/BE, ISO-8859-1, Windows-1251 + mojibake repair, synchsafe, BE/LE helpers, `B64Decoder`, IEEE + Ogg CRC-32 LUTs.
- [`core/tag_bag.goose`](core/tag_bag.goose): Bounded `root struct TagBag`, `Field`, `PicMeta`, `to_meta`/`from_meta`.
- [`id3/id3v1.goose`](id3/id3v1.goose), [`id3/id3v2.goose`](id3/id3v2.goose): ID3v1/1.1 reader/appender and ID3v2.2/v2.3/v2.4 reader + ID3v2.4 writer.
- [`riff/riff_tags.goose`](riff/riff_tags.goose): RIFF/WAVE (`fmt `, `LIST/INFO`, embedded `id3 `) and WebP (`VP8`/`VP8L`/`VP8X`/`EXIF`/`XMP`/`ICCP`) inspector and chunk stripper.
- [`flac/flac.goose`](flac/flac.goose), [`ogg/ogg.goose`](ogg/ogg.goose): FLAC `STREAMINFO`/Vorbis Comment/`PICTURE` + in-place `PADDING` rewriter; Ogg Opus/Vorbis/FLAC CRC-32 stream reader + multi-page rewriter.
- [`mp4/mp4_tags.goose`](mp4/mp4_tags.goose), [`ebml/ebml_tags.goose`](ebml/ebml_tags.goose): ISO BMFF/MP4/HEIF reader, `NeedRange` prober, `stco`/`co64`-shifting rewriter; EBML/WebM/Matroska `Info`/`Tracks`/`Tags`/`Attachments`/`SeekHead` prober and `Void` tag stripper.
- [`image/exif.goose`](image/exif.goose), [`image/jpeg.goose`](image/jpeg.goose), [`image/png.goose`](image/png.goose): TIFF/EXIF parser + GPS/privacy stripper, JPEG segment reader/stripper, PNG CRC-32 chunk reader/`tEXt` writer/stripper.
- [`tests/`](tests/): `goose-lit` suites (`core_test`, `id3_test`, `riff_test`, `flac_ogg_test`, `mp4_ebml_test`, `image_test`, `api_roundtrip_test`).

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
