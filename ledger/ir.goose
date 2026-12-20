// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === etch_ledger data flow ===
//
//   caller src: const u8[:]
//          |
//          v
//   +------------------+    SpanAtom[]     +------------------+
//   | adapter_etch     | ----------------> | step             |
//   | (single-pass     |                   | (bounds guard +  |
//   |  offset scanner) | <--- RangeReq[] - |  state machine)  |
//   +------------------+                   +------------------+
//                                                   |
//                                                   v EditOp[]
//   +------------------+    out: u8[:]     +------------------+
//   | redaction_sweep  | <---------------- | plan_strip       |
//   | (post-strip scan |                   | (sort, coalesce, |
//   |  0 leaks check)  |                   |  materialize)    |
//   +------------------+                   +------------------+

// Flat zero-copy span IR, privacy classes, bounds budgets, and state records.
namespace etch_ledger;

import std;
import etch from "..";

const NO_PARENT_IDX: u16 = 0xFFFF;
const MAX_U32_U64:   u64 = 0xFFFF_FFFF;

const ATOM_FLAG_NONE:          u8 = 0x00;
const ATOM_FLAG_SYNTHETIC:     u8 = 0x01;
const ATOM_FLAG_TRUNCATED:     u8 = 0x02;
const ATOM_FLAG_COMPOUND_TAIL: u8 = 0x04;
const ATOM_FLAG_NESTED_DEPTH:  u8 = 0x08;
const ATOM_FLAG_REDACT_ZERO:   u8 = 0x10;

const DEFAULT_MAX_MOOV_BYTES:    u64 = 32 * 1024 * 1024;
const DEFAULT_MAX_IFDS:          u32 = 16;
const DEFAULT_MAX_ENTRIES:       u32 = 512;
const DEFAULT_MAX_EBML_DEPTH:    u32 = 4;
const DEFAULT_MAX_INFLATE_BYTES: u64 = 16384;
const DEFAULT_MAX_ATOMS:         u32 = 256;
const DEFAULT_MAX_SYNCHSAFE:     u32 = 0x0FFFFFFF;
const DEFAULT_MAX_ILOC_EXTENTS:  u32 = 16;
const MAX_VISITED_IFDS:          i64 = 16;

// Metadata atom role recorded directly as byte offsets into caller input.
enum AtomKind {
    Title,
    Artist,
    Album,
    AlbumArtist,
    Genre,
    Date,
    TrackNo,
    DiscNo,
    Comment,
    Lyrics,
    Cover,
    ExifOrientation,
    ExifGps,
    ExifMakerNote,
    ExifInterop,
    Xmp,
    Iptc,
    JpegComment,
    PngText,
    Unknown,
    ContainerFrame,
}

// Sensitivity bucket driving Inspect, StripGpsOnly, and StripPrivacy edits.
enum PrivacyClass {
    Safe,
    Gps,
    Identifying,
    Unknown,
}

// Output rewrite operation over a contiguous slice of caller source bytes.
enum EditKind {
    Keep,
    Drop,
    ZeroInPlace,
    ReplaceRange,
}

// Execution mode for LedgerState and edit-plan generation.
enum LedgerMode {
    Inspect,
    StripPrivacy,
    StripGpsOnly,
}

// Lifecycle phase of a caller-owned LedgerState instance.
enum LedgerPhase {
    Idle,
    Probing,
    Scanning,
    Planning,
    Done,
    Error,
}

// Explicit rejection code set whenever BoundsGuard or phase checks fail.
enum RejectReason {
    None,
    BadPhase,
    OutOfBounds,
    Overflow,
    AtomCap,
    DepthLimit,
    IfdLimit,
    IfdCycle,
    EntryLimit,
    IlocLimit,
    InflateLimit,
    InflateRatio,
    SynchsafeHighBit,
    Overlap,
    BadParent,
    EditCap,
    ReqCap,
    CorruptHeader,
    InvalidMode,
}

// Invariant(file:ledger/ir.goose#L130): SpanAtom stores only byte offsets and lengths into caller src without copying payload or picture bytes. Cost: restoring a TagBag-style arena reintroduces a 24 KiB copy per read and double tail parses on compound files.
struct SpanAtom {
    kind:       AtomKind            = AtomKind.Unknown,
    privacy:    PrivacyClass        = PrivacyClass.Unknown,
    container:  etch::ContainerKind = etch::ContainerKind.Unknown,
    flags:      u8                  = ATOM_FLAG_NONE,
    key_len:    u16                 = 0,
    parent_idx: u16                 = NO_PARENT_IDX,
    key_off:    u32                 = 0,
    val_off:    u32                 = 0,
    val_len:    u32                 = 0,
}

// One sorted, non-overlapping segment in an Edit Plan covering [0..src.len).
struct EditOp {
    op:       EditKind = EditKind.Keep,
    atom_idx: u16      = NO_PARENT_IDX,
    src_off:  u32      = 0,
    src_len:  u32      = 0,
}

// Explicit container parsing caps enforced by step before admitting spans.
struct BoundsBudget {
    max_moov_bytes:    u64 = DEFAULT_MAX_MOOV_BYTES,
    max_ifds:          u32 = DEFAULT_MAX_IFDS,
    max_entries:       u32 = DEFAULT_MAX_ENTRIES,
    max_ebml_depth:    u32 = DEFAULT_MAX_EBML_DEPTH,
    max_inflate_bytes: u64 = DEFAULT_MAX_INFLATE_BYTES,
    max_atoms:         u32 = DEFAULT_MAX_ATOMS,
    max_synchsafe:     u32 = DEFAULT_MAX_SYNCHSAFE,
    max_iloc_extents:  u32 = DEFAULT_MAX_ILOC_EXTENTS,
}

// Caller-owned state ledger tracking probe progress, bounds counts, and trace hash.
struct LedgerState {
    mode:                    LedgerMode          = LedgerMode.Inspect,
    phase:                   LedgerPhase         = LedgerPhase.Idle,
    container:               etch::ContainerKind = etch::ContainerKind.Unknown,
    media_kind:              etch::MediaKind     = etch::MediaKind.Unknown,
    budget:                  BoundsBudget        = BoundsBudget { .. },
    file_size:               u64                 = 0,
    cursor_off:              u64                 = 0,
    atom_count:              u32                 = 0,
    ifd_count:               u32                 = 0,
    entry_count:             u32                 = 0,
    depth:                   u32                 = 0,
    iloc_count:              u32                 = 0,
    op_count:                u32                 = 0,
    privacy_leaks_remaining: u32                 = 0,
    truncated:               bool                = false,
    has_tail_probe:          bool                = false,
    last_status:             etch::Status        = etch::Status.Ok,
    last_reject:             RejectReason        = RejectReason.None,
    trace_hash:              u64                 = 0,
    visited_ifds:            u32[..16]           = [],
}

// Tagged-union command fed into the pure step transition.
enum LedgerInput {
    Begin { file_size: u64, mode: LedgerMode },
    FeedChunk { file_off: u64, len: u32 },
    AddAtom { atom: SpanAtom },
    EnterIfd { offset: u32, entries: u32 },
    EnterDepth { depth: u32 },
    CheckInflate { declared_len: u64, compressed_len: u64 },
    CheckSynchsafe { b0: u8, b1: u8, b2: u8, b3: u8 },
    AddIlocExtent { offset: u64, len: u64 },
    Finalize,
    Abort,
}

// Returns true when `b` has zeroed caps and requires default initialization.
checkfree fn budget_is_unset(b: const BoundsBudget&) -> bool {
    return b.max_atoms == 0
        && b.max_ifds == 0
        && b.max_entries == 0
        && b.max_ebml_depth == 0
        && b.max_inflate_bytes == 0;
}

// Normalizes unset budgets to defaults matching etch container constants.
checkfree fn default_budget() -> BoundsBudget {
    return BoundsBudget {
        max_moov_bytes:    DEFAULT_MAX_MOOV_BYTES,
        max_ifds:          DEFAULT_MAX_IFDS,
        max_entries:       DEFAULT_MAX_ENTRIES,
        max_ebml_depth:    DEFAULT_MAX_EBML_DEPTH,
        max_inflate_bytes: DEFAULT_MAX_INFLATE_BYTES,
        max_atoms:         DEFAULT_MAX_ATOMS,
        max_synchsafe:     DEFAULT_MAX_SYNCHSAFE,
        max_iloc_extents:  DEFAULT_MAX_ILOC_EXTENTS,
    };
}

// Stable numeric tag for hashing LedgerMode in trace hashes.
checkfree fn mode_code(m: LedgerMode) -> u64 {
    return match m {
        Inspect => 1,
        StripPrivacy => 2,
        StripGpsOnly => 3,
    };
}

// Stable numeric tag for hashing RejectReason in trace hashes.
checkfree fn reject_code(r: RejectReason) -> u64 {
    return match r {
        None => 0,
        BadPhase => 1,
        OutOfBounds => 2,
        Overflow => 3,
        AtomCap => 4,
        DepthLimit => 5,
        IfdLimit => 6,
        IfdCycle => 7,
        EntryLimit => 8,
        IlocLimit => 9,
        InflateLimit => 10,
        InflateRatio => 11,
        SynchsafeHighBit => 12,
        Overlap => 13,
        BadParent => 14,
        EditCap => 15,
        ReqCap => 16,
        CorruptHeader => 17,
        InvalidMode => 18,
    };
}

// Stable numeric tag for hashing AtomKind in trace hashes.
checkfree fn atom_kind_code(k: AtomKind) -> u64 {
    return match k {
        Title => 1,
        Artist => 2,
        Album => 3,
        AlbumArtist => 4,
        Genre => 5,
        Date => 6,
        TrackNo => 7,
        DiscNo => 8,
        Comment => 9,
        Lyrics => 10,
        Cover => 11,
        ExifOrientation => 12,
        ExifGps => 13,
        ExifMakerNote => 14,
        ExifInterop => 15,
        Xmp => 16,
        Iptc => 17,
        JpegComment => 18,
        PngText => 19,
        Unknown => 20,
        ContainerFrame => 21,
    };
}

// Stable numeric tag for hashing etch::ContainerKind in trace hashes.
checkfree fn container_code(c: etch::ContainerKind) -> u64 {
    return match c {
        Unknown => 0,
        Id3v2 => 1,
        Id3v1 => 2,
        Mp3Adts => 3,
        Flac => 4,
        Ogg => 5,
        Mp4 => 6,
        Wav => 7,
        Webm => 8,
        Jpeg => 9,
        Png => 10,
        Webp => 11,
        Tiff => 12,
        Aiff => 13,
        Ape => 14,
        Asf => 15,
        Gif => 16,
        Svg => 17,
        Jxl => 18,
    };
}
