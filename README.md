# goose-etch

<p>
  <a href="https://github.com/Lemon4ksan/goose-etch/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-etch/ci.yml?branch=main&style=flat-square" alt="CI"></a>
  <a href="https://github.com/Lemon4ksan/goose-etch/releases"><img src="https://img.shields.io/github/v/release/Lemon4ksan/goose-etch?style=flat-square" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/aardappel/goose"><img src="https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square" alt="Goose"></a>
</p>

Pure-Goose, zero-allocation Sans-IO audio, video, and image metadata parser, writer, and privacy stripper (`namespace etch;`). Compiles with zero C shims on Linux, macOS, Windows, and `wasm32`.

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

Range-aware probing (`ProbeSession`) reads bounded prefix chunks and requests tail ranges (`NeedRange`) for MP4 `moov`, WebM `SeekHead`, and APEv2/ID3v1 footers without loading full files. Buffer mutators roll back partial output via `defer` on error or overflow.

## Format support

| Kind | Formats | Read | Write | Strip privacy |
| :--- | :--- | :---: | :---: | :---: |
| Audio | ID3v1/1.1, ID3v2.2-2.4, APEv2, FLAC, Ogg (Opus/Vorbis/FLAC), WAV, AIFF/AIFF-C, ASF/WMA | Yes | Yes | Yes |
| Video | MP4, WebM / Matroska | Yes | Yes | Yes (`Void` in WebM) |
| Image | JPEG, PNG, WebP | Yes | Yes | Yes (`strip_gps_only`) |
| Image | TIFF, GIF, SVG, JXL, HEIF/AVIF | Yes | No | Yes |

## Package layout

- `etch.goose`, `api/etch_api.goose`: facade and unified `detect`, `read_bag`, `read`, `write`, `strip_privacy`, `ProbeSession`.
- `core/`: `TagBag`, `TagMeta`, UTF-8/UTF-16/CP1251 codecs, CRC-32, freestanding DEFLATE/zlib.
- `id3/`, `riff/`, `asf/`, `flac/`, `ogg/`, `mp4/`, `ebml/`, `image/`: container codecs.
- `tests/`: `goose-lit` suites (`core`, `id3`, `ape`, `riff`, `aiff_asf`, `flac_ogg`, `mp4_ebml`, `image`, `api_roundtrip`).

## Verification

```bash
just check
just test
just fmt-check
just license-check
just lint
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
