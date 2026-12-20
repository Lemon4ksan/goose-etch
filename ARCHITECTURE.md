# Architecture

`goose-etch` separates core primitives, format parsers/writers, image EXIF/segment sanitizers, and the unified Sans-IO API behind a strict acyclic import graph (`namespace etch;`).

## Design Principles

1. **Freestanding pure Goose**: Modules import only `std` and sibling `etch` modules. Zero `os`, zero sockets, zero `libm`, zero C/FFI shims, and zero `T[>..]` data stacks so `goose-etch` compiles identically on native hosts and `wasm32`.
2. **Caller-owned bounded storage**: Summary metadata lives in POD `TagMeta`; arbitrary key/value tags and picture descriptors live in bounded `root struct TagBag` (~13 KiB); embedded cover art and rewritten streams write into caller-supplied bounded buffers (`B&`) or `PatchSpan` in-place spans.
3. **Fail-closed & transactional (`defer`)**: Mutating parsers, tag writers, and privacy strippers save cursor/output positions and roll back via `defer if !committed { ... }` on capacity overflow or malformed input.
4. **Priority-preserving compound audio & EXIF bridges**: `read_bag` extracts leading `ID3v2`, overlays missing audio parameters and tags from trailing `FLAC`, `Ogg`, or `APEv2` without overwriting `ID3v2` text or Front Cover, and fills remaining gaps from trailing `ID3v1`. `WebP`, `HEIF`/`AVIF` (`Exif`, `XMP`, `irot`), and `JXL` bridge embedded TIFF/XMP spans directly to `exif_read_into` / `exif_extract_xmp_summary`.
5. **UTF-8 boundary safety & compile-time LUTs**: Fixed-width `TagMeta` truncation uses `utf8_trunc_len`; character tables (`CP1251_TO_UNICODE`, UTF-8 DFA) and both CRC-32 tables (`CRC32_IEEE_TABLE`, `CRC32_OGG_TABLE`) live in `const` arrays.

## Import DAG

- `core/types.goose` -> `std`
- `core/encoding.goose` -> `std`, `core.types`
- `core/inflate.goose` -> `std`, `core.types`, `core.encoding`
- `core/tag_bag.goose` -> `std`, `core.types`, `core.encoding`
- `id3/id3v1.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`
- `id3/id3v2.goose` -> `std`, `core.types`, `core.encoding`, `core.inflate`, `core.tag_bag`, `id3.id3v1`
- `id3/apev2.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `id3.id3v1`
- `riff/riff_tags.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `id3.id3v2`
- `riff/aiff_tags.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `id3.id3v2`
- `asf/asf_tags.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`
- `flac/flac.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`
- `ogg/ogg.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `flac.flac`
- `ebml/ebml_tags.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`
- `image/exif.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`
- `image/jpeg.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `image.exif`
- `image/png.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `core.inflate`, `image.exif`
- `image/gif_svg_jxl.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `image.exif`
- `mp4/mp4_tags.goose` -> `std`, `core.types`, `core.encoding`, `core.tag_bag`, `image.exif`
- `api/etch_api.goose` -> `std`, `core.{types,encoding,tag_bag}`, `id3.*`, `riff.*`, `asf.asf_tags`, `flac.flac`, `ogg.ogg`, `ebml.ebml_tags`, `image.*`, `mp4.mp4_tags`
- `etch.goose` -> `std`, `core.*`, `id3.*`, `riff.*`, `asf.asf_tags`, `flac.flac`, `ogg.ogg`, `ebml.ebml_tags`, `image.*`, `mp4.mp4_tags`, `api.etch_api`

## Additive `ledger/` slice (`namespace etch_ledger;`)

The standalone `ledger/` package (`ledger/etch_ledger.build`, excluded from `etch.build`) adds a zero-copy span IR, pure `step` contract, and seeded simulator alongside `namespace etch;` without renaming or altering existing `etch::` public APIs. See [docs/architecture.md](docs/architecture.md) for the internal-mechanism glossary and [docs/internals.md](docs/internals.md) for extracted defense and invariant tags.

- Span Ledger (`SpanAtom[]`): offset-indexed view over caller `src: const u8[:]` avoiding `TagBag` payload copies.
- Edit Plan (`EditOp[]`): sorted, non-overlapping `Keep`/`Drop`/`ZeroInPlace` spans covering `[0..src.len)`.
- Privacy Class (`PrivacyClass`): `Safe`, `Gps`, `Identifying`, and `Unknown` sensitivity buckets.
- Bounds Guard (`BoundsBudget`): overflow-safe offset, synchsafe, depth, IFD cycle, `iloc`, and inflate checks.
- Redaction Sweep (`redaction_sweep`): post-strip scan verifying zero residual identifying byte spans remain.

Standard format names (`EXIF`, `XMP`, `IPTC`, `ID3`, `MP4`, `EBML`, `FLAC`, `Ogg`, `RIFF`, `ASF`) stay standard.
