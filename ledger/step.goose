// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure state-machine transition contract for etch_ledger with BoundsGuard enforcement.
namespace etch_ledger;

import std;
import etch from "..";
import ir;
import slice_util;
import plan_strip;

fn reject_step(
    st:     LedgerState&,
    reason: RejectReason,
    status: etch::Status,
) -> i64, i64, etch::Status {
    st.last_reject = reason;
    st.last_status = status;
    st.trace_hash = hash_mix_u64(st.trace_hash, reject_code(reason));
    if status != etch::Status.BufferTooSmall {
        st.phase = LedgerPhase.Error;
    }
    return 0, 0, status;
}

fn push_range_req(
    out_reqs: etch::RangeReq[:],
    req_n:    i64&,
    offset:   i64,
    length:   i64,
) -> bool {
    guard req_n < out_reqs.len && offset >= 0 && length > 0 else { return false; }
    out_reqs[req_n] = etch::RangeReq { offset: offset, length: length, valid: true };
    req_n += 1;
    return true;
}

// Checks whether an IFD offset has already been visited in this ledger session.
checkfree fn has_visited_ifd(st: const LedgerState&, offset: u32) -> bool {
    for i in st.visited_ifds.len {
        if st.visited_ifds[i] == offset {
            return true;
        }
    }
    return false;
}

fn step_begin(st: LedgerState&, file_size: u64, mode: LedgerMode) -> i64, i64, etch::Status {
    let saved_budget = if budget_is_unset(st.budget) { default_budget() } else { st.budget };
    st = LedgerState {
        mode:       mode,
        phase:      LedgerPhase.Probing,
        budget:     saved_budget,
        file_size:  file_size,
        trace_hash: hash_mix_u64(0, file_size ^ mode_code(mode)),
        ..
    };
    return 0, 0, etch::Status.Ok;
}

fn step_feed_chunk(
    st:       LedgerState&,
    file_off: u64,
    len:      u32,
    src:      const u8[:],
    out_reqs: etch::RangeReq[:],
) -> i64, i64, etch::Status {
    guard st.phase == LedgerPhase.Probing || st.phase == LedgerPhase.Scanning else {
        return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
    }
    let chunk_end, ok_end = add_u64_checked(file_off, len);
    guard ok_end else {
        return reject_step(st, RejectReason.Overflow, etch::Status.CorruptedData);
    }
    if st.file_size > 0 && chunk_end > st.file_size {
        return reject_step(st, RejectReason.OutOfBounds, etch::Status.CorruptedData);
    }
    var req_n: i64 = 0;
    if st.phase == LedgerPhase.Probing && file_off == 0 {
        let probe_len = if len <= src.len { len as i64 } else { src.len };
        let head = sub_bytes(src, 0, probe_len);
        let kind, mkind = etch::detect(head);
        st.container = kind;
        st.media_kind = mkind;
        st.phase = LedgerPhase.Scanning;
        if kind == etch::ContainerKind.Mp4 && mkind != etch::MediaKind.Image && head.len >= 8 {
            let box, bst = etch::mp4_peek_box_header(head, 0, head.len, etch::Mp4BoundsMode.TopLevel);
            if !bst.ok() || box.box_size > head.len {
                let want_off = if bst.ok() && box.box_size > 0 { box.offset + box.box_size } else { head.len };
                if st.file_size > (want_off as! u64) && !st.has_tail_probe {
                    let rem = st.file_size - (want_off as! u64);
                    let req_len = if rem > st.budget.max_moov_bytes { st.budget.max_moov_bytes } else { rem };
                    guard push_range_req(out_reqs, req_n, want_off, req_len as! i64) else {
                        return reject_step(st, RejectReason.ReqCap, etch::Status.BufferTooSmall);
                    }
                    st.has_tail_probe = true;
                    st.truncated = true;
                }
            }
        } else if (kind == etch::ContainerKind.Id3v1 || kind == etch::ContainerKind.Mp3Adts)
            && st.file_size > chunk_end && !st.has_tail_probe
        {
            let tail_len: u64 = if st.file_size < 16384 { st.file_size } else { 16384 };
            let tail_off = st.file_size - tail_len;
            guard push_range_req(out_reqs, req_n, tail_off as! i64, tail_len as! i64) else {
                return reject_step(st, RejectReason.ReqCap, etch::Status.BufferTooSmall);
            }
            st.has_tail_probe = true;
        }
    }
    if chunk_end > st.cursor_off {
        st.cursor_off = chunk_end;
    }
    st.trace_hash = hash_mix_u64(st.trace_hash, chunk_end ^ (container_code(st.container) << 40));
    st.last_reject = RejectReason.None;
    st.last_status = if req_n > 0 { etch::Status.NeedRange } else { etch::Status.Ok };
    return 0, req_n, st.last_status;
}

fn step_add_atom(
    st:    LedgerState&,
    atom:  SpanAtom,
    src:   const u8[:],
    atoms: SpanAtom[:],
) -> i64, i64, etch::Status {
    guard st.phase == LedgerPhase.Scanning else {
        return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
    }
    if st.atom_count >= atoms.len || st.atom_count >= st.budget.max_atoms {
        return reject_step(st, RejectReason.AtomCap, etch::Status.BufferTooSmall);
    }
    guard span_in_bounds(atom.key_off, atom.key_len, src.len) else {
        return reject_step(st, RejectReason.OutOfBounds, etch::Status.CorruptedData);
    }
    guard span_in_bounds(atom.val_off, atom.val_len, src.len) else {
        return reject_step(st, RejectReason.OutOfBounds, etch::Status.CorruptedData);
    }
    if atom.parent_idx != NO_PARENT_IDX && atom.parent_idx >= st.atom_count {
        return reject_step(st, RejectReason.BadParent, etch::Status.CorruptedData);
    }
    if (atom.flags & ATOM_FLAG_NESTED_DEPTH) != 0 && st.depth >= st.budget.max_ebml_depth {
        return reject_step(st, RejectReason.DepthLimit, etch::Status.CorruptedData);
    }
    var stored = atom;
    if stored.container == etch::ContainerKind.Unknown {
        stored.container = st.container;
    }
    if stored.privacy == PrivacyClass.Unknown && stored.kind != AtomKind.Unknown {
        stored.privacy = classify_privacy(stored.kind);
    }
    atoms[st.atom_count as i64] = stored;
    st.atom_count += 1;
    st.trace_hash = hash_mix_u64(
        st.trace_hash,
        (atom_kind_code(stored.kind) << 48) ^ ((stored.val_off as u64) << 16) ^ stored.val_len,
    );
    st.last_reject = RejectReason.None;
    st.last_status = etch::Status.Ok;
    return 0, 0, etch::Status.Ok;
}

// Pure transition advancing `st` for one LedgerInput without globals, heap allocs, or OS calls.
// Returns `(ops_written, reqs_written, status)`.
fn step(
    st:       LedgerState&,
    input:    LedgerInput,
    src:      const u8[:],
    atoms:    SpanAtom[:],
    out_ops:  EditOp[:],
    out_reqs: etch::RangeReq[:],
) -> i64, i64, etch::Status {
    match input {
        Begin b => {
            return step_begin(st, b.file_size, b.mode);
        },
        FeedChunk fc => {
            return step_feed_chunk(st, fc.file_off, fc.len, src, out_reqs);
        },
        AddAtom aa => {
            return step_add_atom(st, aa.atom, src, atoms);
        },
        EnterIfd ev => {
            guard st.phase == LedgerPhase.Scanning else {
                return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
            }
            if has_visited_ifd(st, ev.offset) {
                return reject_step(st, RejectReason.IfdCycle, etch::Status.CorruptedData);
            }
            if st.ifd_count >= st.budget.max_ifds || st.visited_ifds.len >= MAX_VISITED_IFDS {
                return reject_step(st, RejectReason.IfdLimit, etch::Status.CorruptedData);
            }
            let next_entries, ok_e = add_u64_checked(st.entry_count, ev.entries);
            if !ok_e || next_entries > st.budget.max_entries {
                return reject_step(st, RejectReason.EntryLimit, etch::Status.CorruptedData);
            }
            st.visited_ifds.push(ev.offset);
            st.ifd_count += 1;
            st.entry_count = next_entries as! u32;
            st.trace_hash = hash_mix_u64(st.trace_hash, ((ev.offset as u64) << 16) ^ ev.entries);
            st.last_reject = RejectReason.None;
            st.last_status = etch::Status.Ok;
            return 0, 0, etch::Status.Ok;
        },
        EnterDepth d => {
            guard st.phase == LedgerPhase.Scanning else {
                return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
            }
            if d.depth > st.budget.max_ebml_depth {
                return reject_step(st, RejectReason.DepthLimit, etch::Status.CorruptedData);
            }
            st.depth = d.depth;
            st.trace_hash = hash_mix_u64(st.trace_hash, d.depth);
            st.last_reject = RejectReason.None;
            st.last_status = etch::Status.Ok;
            return 0, 0, etch::Status.Ok;
        },
        CheckInflate ci => {
            guard st.phase == LedgerPhase.Scanning else {
                return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
            }
            if ci.declared_len > st.budget.max_inflate_bytes {
                return reject_step(st, RejectReason.InflateLimit, etch::Status.BufferTooSmall);
            }
            // Defense(inflate-bomb): rejects extreme expansion ratios even below the byte ceiling. Cost: a crafted 1-byte stream can force full max_inflate_bytes decompression work per frame.
            if (ci.compressed_len == 0 && ci.declared_len > 0)
                || (ci.declared_len > 4096 && ci.compressed_len <= U64_MAX_VAL / 1024
                    && ci.declared_len > ci.compressed_len * 1024)
            {
                return reject_step(st, RejectReason.InflateRatio, etch::Status.CorruptedData);
            }
            st.trace_hash = hash_mix_u64(st.trace_hash, ci.declared_len ^ (ci.compressed_len << 32));
            st.last_reject = RejectReason.None;
            st.last_status = etch::Status.Ok;
            return 0, 0, etch::Status.Ok;
        },
        CheckSynchsafe ss => {
            guard st.phase == LedgerPhase.Scanning || st.phase == LedgerPhase.Probing else {
                return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
            }
            let val, ok_ss = decode_synchsafe_strict(ss.b0, ss.b1, ss.b2, ss.b3);
            if !ok_ss || val > st.budget.max_synchsafe {
                return reject_step(st, RejectReason.SynchsafeHighBit, etch::Status.CorruptedData);
            }
            st.trace_hash = hash_mix_u64(st.trace_hash, val);
            st.last_reject = RejectReason.None;
            st.last_status = etch::Status.Ok;
            return 0, 0, etch::Status.Ok;
        },
        AddIlocExtent il => {
            guard st.phase == LedgerPhase.Scanning else {
                return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
            }
            if st.iloc_count >= st.budget.max_iloc_extents {
                return reject_step(st, RejectReason.IlocLimit, etch::Status.CorruptedData);
            }
            let limit = if st.file_size > (src.len as! u64) { st.file_size } else { src.len as! u64 };
            if !span_fits_u64(il.offset, il.len, limit) {
                return reject_step(st, RejectReason.Overflow, etch::Status.CorruptedData);
            }
            st.iloc_count += 1;
            st.trace_hash = hash_mix_u64(st.trace_hash, il.offset ^ il.len);
            st.last_reject = RejectReason.None;
            st.last_status = etch::Status.Ok;
            return 0, 0, etch::Status.Ok;
        },
        Finalize => {
            guard st.phase == LedgerPhase.Scanning || st.phase == LedgerPhase.Probing else {
                return reject_step(st, RejectReason.BadPhase, etch::Status.InvalidFormat);
            }
            st.phase = LedgerPhase.Planning;
            let op_n, leaks, rsn, pst = build_edit_plan(
                st.mode,
                src.len,
                atoms[..st.atom_count as i64],
                out_ops,
            );
            guard pst.ok() else {
                return reject_step(st, rsn, pst);
            }
            st.op_count = op_n as! u32;
            st.privacy_leaks_remaining = leaks;
            st.phase = LedgerPhase.Done;
            st.last_reject = RejectReason.None;
            st.last_status = etch::Status.Ok;
            st.trace_hash = hash_mix_u64(st.trace_hash, (op_n as u64) << 8 | st.atom_count);
            return op_n, 0, etch::Status.Ok;
        },
        Abort => {
            return reject_step(st, RejectReason.CorruptHeader, etch::Status.CorruptedData);
        },
    }
}
