// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure privacy policy mapping SpanAtom arrays to sorted non-overlapping EditOp plans.
namespace etch_ledger;

import std;
import etch from "..";
import ir;
import slice_util;

// Maps an atom kind to its canonical sensitivity bucket.
checkfree fn classify_privacy(kind: AtomKind) -> PrivacyClass {
    return match kind {
        ExifGps => PrivacyClass.Gps,
        ExifOrientation, ContainerFrame => PrivacyClass.Safe,
        Unknown => PrivacyClass.Unknown,
        Title, Artist, Album, AlbumArtist, Genre, Date, TrackNo, DiscNo, Comment, Lyrics, Cover,
        ExifMakerNote, ExifInterop, Xmp, Iptc, JpegComment, PngText => PrivacyClass.Identifying,
    };
}

// Resolves the edit action for one atom under the active LedgerMode.
checkfree fn action_for_atom(mode: LedgerMode, privacy: PrivacyClass, flags: u8) -> EditKind {
    if mode == LedgerMode.Inspect {
        return EditKind.Keep;
    }
    if mode == LedgerMode.StripGpsOnly {
        if privacy == PrivacyClass.Gps {
            return if (flags & ATOM_FLAG_REDACT_ZERO) != 0 {
                EditKind.ZeroInPlace
            } else {
                EditKind.Drop
            };
        }
        return EditKind.Keep;
    }
    if privacy == PrivacyClass.Safe {
        return EditKind.Keep;
    }
    return if (flags & ATOM_FLAG_REDACT_ZERO) != 0 {
        EditKind.ZeroInPlace
    } else {
        EditKind.Drop
    };
}

// Sorts pending non-Keep EditOps in place by ascending `(src_off, src_len)`.
fn sort_pending_ops(ops: EditOp[:]) {
    let count = ops.len;
    for i in 1..count {
        let cur = ops[i];
        var j = i;
        while j > 0 {
            let prev = ops[j - 1];
            let swap = prev.src_off > cur.src_off
                || (prev.src_off == cur.src_off && prev.src_len > cur.src_len);
            if !swap { break; }
            ops[j] = prev;
            j -= 1;
        }
        ops[j] = cur;
    }
}

// Builds a sorted, gap-free Edit Plan covering `[0..src_len)` inside `out_ops`.
// Uses the tail of `out_ops` as zero-allocation scratch for sorting redacted spans.
// Invariant(file:ledger/plan_strip.goose#L69): output ops are strictly sorted, non-overlapping, and cover [0..src_len) without gaps. Cost: any gap or overlap silently drops media bytes or leaks redacted metadata slices.
fn build_edit_plan(
    mode:    LedgerMode,
    src_len: i64,
    atoms:   const SpanAtom[:],
    out_ops: EditOp[:],
) -> i64, u32, RejectReason, etch::Status {
    guard src_len >= 0 && (src_len as! u64) <= MAX_U32_U64 else {
        return 0, 0, RejectReason.Overflow, etch::Status.CorruptedData;
    }
    let total_u32 = src_len as! u32;
    if mode == LedgerMode.Inspect {
        if src_len == 0 {
            return 0, 0, RejectReason.None, etch::Status.Ok;
        }
        guard out_ops.len >= 1 else {
            return 0, 0, RejectReason.EditCap, etch::Status.BufferTooSmall;
        }
        out_ops[0] = EditOp { op: EditKind.Keep, atom_idx: NO_PARENT_IDX, src_off: 0, src_len: total_u32 };
        return 1, 0, RejectReason.None, etch::Status.Ok;
    }

    // Collect redacted spans temporarily into the front of caller out_ops.
    var raw_count: i64 = 0;
    for i in atoms.len {
        let a = atoms[i];
        if a.kind == AtomKind.ContainerFrame { continue; }
        let act = action_for_atom(mode, a.privacy, a.flags);
        if act == EditKind.Keep { continue; }
        if a.val_len == 0 { continue; }
        guard span_in_bounds(a.val_off, a.val_len, src_len) else {
            return 0, 0, RejectReason.OutOfBounds, etch::Status.CorruptedData;
        }
        guard raw_count < out_ops.len else {
            return 0, 0, RejectReason.EditCap, etch::Status.BufferTooSmall;
        }
        out_ops[raw_count] = EditOp {
            op:       act,
            atom_idx: i as! u16,
            src_off:  a.val_off,
            src_len:  a.val_len,
        };
        raw_count += 1;
    }

    if raw_count == 0 {
        if src_len == 0 { return 0, 0, RejectReason.None, etch::Status.Ok; }
        guard out_ops.len >= 1 else {
            return 0, 0, RejectReason.EditCap, etch::Status.BufferTooSmall;
        }
        out_ops[0] = EditOp { op: EditKind.Keep, atom_idx: NO_PARENT_IDX, src_off: 0, src_len: total_u32 };
        return 1, 0, RejectReason.None, etch::Status.Ok;
    }

    sort_pending_ops(out_ops[..raw_count]);

    // Validate no conflicting overlaps and copy compacted redacted spans to the tail of out_ops.
    var merged_count: i64 = 0;
    var last_end:     i64 = 0;
    for i in raw_count {
        let cur = out_ops[i];
        let c_start: i64 = cur.src_off;
        let c_end:   i64 = c_start + cur.src_len;
        if i > 0 && c_start < last_end {
            // Identical or nested range with matching action collapses cleanly; conflicting action rejects.
            let prev = out_ops[merged_count - 1];
            if c_end <= last_end && prev.op == cur.op {
                continue;
            }
            return 0, 0, RejectReason.Overlap, etch::Status.CorruptedData;
        }
        out_ops[merged_count] = cur;
        merged_count += 1;
        last_end = c_end;
    }

    // Reserve upper slice of out_ops to avoid aliasing during gap-fill expansion.
    let needed_max = merged_count * 2 + 1;
    guard out_ops.len >= needed_max else {
        return 0, 0, RejectReason.EditCap, etch::Status.BufferTooSmall;
    }
    let stage_start = out_ops.len - merged_count;
    var k: i64 = merged_count;
    while k > 0 {
        k -= 1;
        out_ops[stage_start + k] = out_ops[k];
    }

    var cursor: i64 = 0;
    var out_n:  i64 = 0;
    for i in merged_count {
        let red = out_ops[stage_start + i];
        let r_start: i64 = red.src_off;
        if r_start > cursor {
            out_ops[out_n] = EditOp {
                op:       EditKind.Keep,
                atom_idx: NO_PARENT_IDX,
                src_off:  cursor as! u32,
                src_len:  (r_start - cursor) as! u32,
            };
            out_n += 1;
        }
        out_ops[out_n] = red;
        out_n += 1;
        cursor = r_start + red.src_len;
    }
    if cursor < src_len {
        out_ops[out_n] = EditOp {
            op:       EditKind.Keep,
            atom_idx: NO_PARENT_IDX,
            src_off:  cursor as! u32,
            src_len:  (src_len - cursor) as! u32,
        };
        out_n += 1;
    }
    return out_n, 0, RejectReason.None, etch::Status.Ok;
}

// Verifies that `ops` are sorted, non-overlapping, and cover `[0..src_len)` cleanly.
checkfree fn verify_edit_plan_invariants(src_len: i64, ops: const EditOp[:]) -> bool {
    guard src_len >= 0 && (src_len as! u64) <= MAX_U32_U64 else { return false; }
    if src_len == 0 {
        return ops.len == 0;
    }
    var cursor: i64 = 0;
    for i in ops.len {
        let op = ops[i];
        let op_off: i64 = op.src_off;
        let op_len: i64 = op.src_len;
        if op_len <= 0 || op_off != cursor { return false; }
        if op_len > src_len - cursor { return false; }
        cursor += op_len;
    }
    return cursor == src_len;
}

// Materializes `ops` from immutable `src` into bounded caller buffer `out` in one pass.
fn materialize_edit_plan<B>(src: const u8[:], ops: const EditOp[:], out: B&) -> i64, etch::Status {
    let saved_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    guard verify_edit_plan_invariants(src.len, ops) else {
        return 0, etch::Status.CorruptedData;
    }
    var written: i64 = 0;
    for i in ops.len {
        let op = ops[i];
        let start: i64 = op.src_off;
        let len:   i64 = op.src_len;
        match op.op {
            Keep => {
                guard len <= out.cap - out.len else { return 0, etch::Status.BufferTooSmall; }
                let chunk = sub_bytes(src, start, start + len);
                guard chunk.len == len else { return 0, etch::Status.CorruptedData; }
                if chunk.len > 0 { out.append(chunk); }
                written += chunk.len;
            },
            ZeroInPlace => {
                guard append_zeros(out, len) else { return 0, etch::Status.BufferTooSmall; }
                written += len;
            },
            Drop => {},
            ReplaceRange => {
                return 0, etch::Status.UnsupportedFormat;
            },
        }
    }
    committed = true;
    return written, etch::Status.Ok;
}
