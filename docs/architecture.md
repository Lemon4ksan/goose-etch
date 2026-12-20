# Architecture (`etch_ledger` sidecar)

See root [`../ARCHITECTURE.md`](../ARCHITECTURE.md) for the existing `namespace etch;` package layout and import DAG.
This document covers the additive `ledger/` vertical slice (`namespace etch_ledger;`) sitting alongside `etch` without modifying existing `etch::` public APIs.

## Internal mechanism glossary

Standard format names remain unchanged: `MP4`, `ISOBMFF`, `HEIF`, `EBML`, `Matroska`, `WebM`, `ID3v1`, `ID3v2`, `APEv2`, `FLAC`, `Ogg`, `Vorbis`, `RIFF`, `WAV`, `WebP`, `AIFF`, `ASF`, `EXIF`, `TIFF`, `XMP`, `IPTC`, `JPEG`, `PNG`, `GIF`, `SVG`, `JPEG XL`.

- Span Ledger (`SpanAtom[]` in `ledger/ir.goose`): offset-indexed metadata table referencing immutable caller `src: const u8[:]` bytes with zero payload copy.
- Edit Plan (`EditOp[]` in `ledger/plan_strip.goose`): sorted, non-overlapping `Keep`/`Drop`/`ZeroInPlace` ranges covering `[0..src.len)` without gaps.
- Privacy Class (`PrivacyClass` in `ledger/ir.goose`): sensitivity bucket (`Safe`, `Gps`, `Identifying`, `Unknown`) mapping atoms to strip policy decisions.
- Bounds Guard (`LedgerState` + `BoundsBudget` in `ledger/step.goose`): overflow-safe offset, synchsafe, EBML depth, IFD cycle/count, `iloc` extent, and inflate-ratio checks.
- Redaction Sweep (`redaction_sweep` in `ledger/adapter_etch.goose` and `ledger/sim.goose`): post-strip scan verifying zero residual non-zero identifying byte spans remain in output.

Existing public `etch::` APIs (`TagBag`, `TagMeta`, `detect`, `read_bag`, `read`, `write`, `strip_privacy`, `ProbeSession`) and `api/etch_api.goose` calls to `png_slice` are NOT renamed or modified here.

## Package isolation

`ledger/etch_ledger.build` compiles `etch_ledger` as a standalone package importing `etch` from `..`.
`etch.build` lists `"ledger"` in `exclude` so downstream consumers of `etch` keep zero coupling to `etch_ledger`.

## Internals logbook

Run `just logbook` to regenerate [`internals.md`](internals.md) from `// Defense(...)`, `// Invariant(...)`, `// Quirk(...)`, and header ASCII diagrams across `.goose` files.
Run `just logbook-check` (also wired into CI `lint-format-sloc`) to validate tag rules, source references, and output drift.
