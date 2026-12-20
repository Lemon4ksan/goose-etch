// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic seeded simulator for truncation, overflow, depth, and redaction sweeps.
namespace etch_ledger;

import std;
import etch from "..";
import ir;
import slice_util;
import plan_strip;
import step;
import adapter_etch;

// Summary counters produced by one deterministic simulator run.
struct SimSummary {
    seed:              u64  = 0,
    cases_run:         u32  = 0,
    bounds_rejected:   u32  = 0,
    truncations_ok:    u32  = 0,
    redactions_ok:     u32  = 0,
    leaks_detected:    u32  = 0,
    plan_invariant_ok: bool = true,
    trace_hash:        u64  = 0,
}

fn sim_push_be32<B>(out: B&, v: u32) {
    let _ = etch::write_u32be(out, v);
}

fn sim_push_le16<B>(out: B&, v: u16) {
    let _ = etch::write_u16le(out, v);
}

fn sim_push_le32<B>(out: B&, v: u32) {
    let _ = etch::write_u32le(out, v);
}

fn sim_build_mp4<B>(out: B&, marker: const u8[:]) {
    out.clear();
    sim_push_be32(out, 20);
    out.append("ftyp");
    out.append("M4A ");
    sim_push_be32(out, 0);
    out.append("isom");
    let moov_off = out.len;
    sim_push_be32(out, 0);
    out.append("moov");
    let udta_off = out.len;
    sim_push_be32(out, 0);
    out.append("udta");
    out.append(marker);
    let _ = put_u32be(out[..], udta_off, (out.len - udta_off) as! u32);
    let _ = put_u32be(out[..], moov_off, (out.len - moov_off) as! u32);
    sim_push_be32(out, 16);
    out.append("mdat");
    out.append("AUDIODAT");
}

fn sim_build_compound_id3_flac<B>(out: B&, marker: const u8[:]) {
    out.clear();
    out.append("ID3");
    out.push(4);
    out.push(0);
    out.push(0);
    let payload_len = marker.len;
    out.push(((payload_len >> 21) & 0x7F) as! u8);
    out.push(((payload_len >> 14) & 0x7F) as! u8);
    out.push(((payload_len >> 7) & 0x7F) as! u8);
    out.push((payload_len & 0x7F) as! u8);
    out.append(marker);
    out.append("fLaC");
    out.push(0x80);
    out.push(0);
    out.push(0);
    out.push(8);
    out.append("STRMINFO");
    out.append("TAG");
    out.append("V1TITLE_______________________");
    for _ in 95 { out.push(0); }
}

fn sim_build_png_with_trailing<B>(out: B&, marker: const u8[:]) {
    out.clear();
    out.append(etch::PNG_SIG[..]);
    const ihdr: u8[13] = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
    let _ = etch::png_write_chunk("IHDR", ihdr[..], out);
    let _ = etch::png_write_text("Author", marker, out);
    let _ = etch::png_write_chunk("IEND", "", out);
    out.append(marker);
}

fn sim_build_jpeg_with_trail<B>(out: B&, marker: const u8[:]) {
    out.clear();
    out.push(0xFF);
    out.push(0xD8);
    let _ = etch::jpeg_write_seg(etch::JPEG_M_COM, marker, out);
    out.push(0xFF);
    out.push(0xD9);
    out.append(marker);
}

fn sim_build_tiff_with_gps<B>(out: B&, orient: u16) {
    out.clear();
    out.append("II");
    sim_push_le16(out, 0x002A);
    sim_push_le32(out, 8);
    let gps_off: i64 = 8 + 2 + 2 * 12 + 4;
    sim_push_le16(out, 2);
    sim_push_le16(out, 0x0112);
    sim_push_le16(out, 3);
    sim_push_le32(out, 1);
    sim_push_le16(out, orient);
    sim_push_le16(out, 0);
    sim_push_le16(out, 0x8825);
    sim_push_le16(out, 4);
    sim_push_le32(out, 1);
    sim_push_le32(out, gps_off as! u32);
    sim_push_le32(out, 0);
    sim_push_le16(out, 1);
    sim_push_le16(out, 0x0001);
    sim_push_le16(out, 2);
    sim_push_le32(out, 2);
    out.append("N\0\0\0");
    sim_push_le32(out, 0);
}

fn sim_check_bounds_guards(sum: SimSummary&, rng: RngState&) {
    var st = LedgerState { .. };
    var atoms: SpanAtom[64]      = [SpanAtom { .. }; 64];
    var ops:   EditOp[128]       = [EditOp { .. }; 128];
    var reqs:  etch::RangeReq[4] = [etch::RangeReq { .. }; 4];
    var buf:   u8[..64]          = [];
    for _ in 32 { buf.push((rng_next_u64(rng) & 0xFF) as! u8); }

    let _, _, b0 = step(st, LedgerInput.Begin { file_size: 32, mode: LedgerMode.StripPrivacy }, buf[..], atoms[..], ops[..], reqs[..]);
    if !b0.ok() { sum.plan_invariant_ok = false; return; }
    let _, _, f0 = step(st, LedgerInput.FeedChunk { file_off: 0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    if !f0.ok() { sum.plan_invariant_ok = false; return; }

    // Overflowing SpanAtom offset + length.
    let bad_atom = SpanAtom { kind: AtomKind.Xmp, privacy: PrivacyClass.Identifying, val_off: 0xFFFF_FFF0, val_len: 32, .. };
    let _, _, s1 = step(st, LedgerInput.AddAtom { atom: bad_atom }, buf[..], atoms[..], ops[..], reqs[..]);
    if !s1.ok() && st.last_reject == RejectReason.OutOfBounds { sum.bounds_rejected += 1; }
    else { sum.plan_invariant_ok = false; }

    let _, _, _ = step(st, LedgerInput.Begin { file_size: 32, mode: LedgerMode.StripPrivacy }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, _ = step(st, LedgerInput.FeedChunk { file_off: 0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, s2 = step(st, LedgerInput.EnterDepth { depth: DEFAULT_MAX_EBML_DEPTH + 1 }, buf[..], atoms[..], ops[..], reqs[..]);
    if !s2.ok() && st.last_reject == RejectReason.DepthLimit { sum.bounds_rejected += 1; }
    else { sum.plan_invariant_ok = false; }

    let _, _, _ = step(st, LedgerInput.Begin { file_size: 32, mode: LedgerMode.StripPrivacy }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, _ = step(st, LedgerInput.FeedChunk { file_off: 0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, s3 = step(st, LedgerInput.CheckSynchsafe { b0: 0x80, b1: 0, b2: 0, b3: 0 }, buf[..], atoms[..], ops[..], reqs[..]);
    if !s3.ok() && st.last_reject == RejectReason.SynchsafeHighBit { sum.bounds_rejected += 1; }
    else { sum.plan_invariant_ok = false; }

    let _, _, _ = step(st, LedgerInput.Begin { file_size: 32, mode: LedgerMode.StripPrivacy }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, _ = step(st, LedgerInput.FeedChunk { file_off: 0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, s4 = step(st, LedgerInput.CheckInflate { declared_len: DEFAULT_MAX_INFLATE_BYTES + 1, compressed_len: 16 }, buf[..], atoms[..], ops[..], reqs[..]);
    if !s4.ok() && st.last_reject == RejectReason.InflateLimit { sum.bounds_rejected += 1; }
    else { sum.plan_invariant_ok = false; }

    let _, _, _ = step(st, LedgerInput.Begin { file_size: 32, mode: LedgerMode.StripPrivacy }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, _ = step(st, LedgerInput.FeedChunk { file_off: 0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, s5 = step(st, LedgerInput.CheckInflate { declared_len: 8192, compressed_len: 2 }, buf[..], atoms[..], ops[..], reqs[..]);
    if !s5.ok() && st.last_reject == RejectReason.InflateRatio { sum.bounds_rejected += 1; }
    else { sum.plan_invariant_ok = false; }

    // IFD cycle detection.
    let _, _, _ = step(st, LedgerInput.Begin { file_size: 32, mode: LedgerMode.StripPrivacy }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, _ = step(st, LedgerInput.FeedChunk { file_off: 0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, _ = step(st, LedgerInput.EnterIfd { offset: 8, entries: 1 }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, s6 = step(st, LedgerInput.EnterIfd { offset: 8, entries: 1 }, buf[..], atoms[..], ops[..], reqs[..]);
    if !s6.ok() && st.last_reject == RejectReason.IfdCycle { sum.bounds_rejected += 1; }
    else { sum.plan_invariant_ok = false; }

    // iloc overflow rejection.
    let _, _, _ = step(st, LedgerInput.Begin { file_size: 32, mode: LedgerMode.StripPrivacy }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, _ = step(st, LedgerInput.FeedChunk { file_off: 0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    let _, _, s7 = step(st, LedgerInput.AddIlocExtent { offset: 0xFFFF_FFFF_FFFF_FFF0, len: 32 }, buf[..], atoms[..], ops[..], reqs[..]);
    if !s7.ok() && st.last_reject == RejectReason.Overflow { sum.bounds_rejected += 1; }
    else { sum.plan_invariant_ok = false; }

    sum.trace_hash = hash_mix_u64(sum.trace_hash, st.trace_hash);
    sum.cases_run += 7;
}

fn sim_check_container_redaction(
    sum:     SimSummary&,
    src:     const u8[:],
    mode:    LedgerMode,
    mut_rng: RngState&,
) {
    var st = LedgerState { .. };
    var atoms_arr: SpanAtom[64]      = [SpanAtom { .. }; 64];
    var ops_arr:   EditOp[128]       = [EditOp { .. }; 128];
    var reqs_arr:  etch::RangeReq[4] = [etch::RangeReq { .. }; 4];

    let op_n, pst = scan_and_plan(st, mode, src, atoms_arr[..], ops_arr[..], reqs_arr[..]);
    sum.trace_hash = hash_mix_u64(sum.trace_hash, st.trace_hash);
    sum.cases_run += 1;

    if pst.ok() {
        if !verify_edit_plan_invariants(src.len, ops_arr[..op_n]) {
            sum.plan_invariant_ok = false;
            return;
        }
        var out_buf: u8[..4096] = [];
        let _, mst = materialize_edit_plan(src, ops_arr[..op_n], out_buf);
        if !mst.ok() {
            sum.plan_invariant_ok = false;
            return;
        }
        let leaks = redaction_sweep(mode, src, atoms_arr[..st.atom_count as i64], out_buf[..]);
        sum.leaks_detected += leaks;
        if leaks == 0 {
            sum.redactions_ok += 1;
        }
    }

    // Seeded truncation sweep across a pseudo-random prefix boundary.
    if src.len > 1 {
        let cut = (rng_range(mut_rng, (src.len - 1) as! u64) + 1) as! i64;
        var tst = LedgerState { .. };
        let t_ops, _ = scan_and_plan(tst, mode, src[..cut], atoms_arr[..], ops_arr[..], reqs_arr[..]);
        if tst.phase == LedgerPhase.Done && !verify_edit_plan_invariants(cut, ops_arr[..t_ops]) {
            sum.plan_invariant_ok = false;
            return;
        }
        sum.truncations_ok += 1;
        sum.cases_run += 1;
    }
}

// Runs one deterministic fuzz/invariant pass over adversarial container fixtures for `seed`.
fn run_sim(seed: u64) -> SimSummary {
    var rng = rng_init(seed);
    var sum = SimSummary { seed: seed, trace_hash: hash_mix_u64(0, seed), .. };

    var marker: u8[..16] = [];
    marker.append("PRV");
    for _ in 5 {
        let ch = 'A' + ((rng_next_u64(rng) % 26) as! u8);
        marker.push(ch);
    }

    sim_check_bounds_guards(sum, rng);

    var buf: u8[..1024] = [];
    sim_build_mp4(buf, marker[..]);
    sim_check_container_redaction(sum, buf[..], LedgerMode.StripPrivacy, rng);

    sim_build_compound_id3_flac(buf, marker[..]);
    sim_check_container_redaction(sum, buf[..], LedgerMode.StripPrivacy, rng);

    sim_build_png_with_trailing(buf, marker[..]);
    sim_check_container_redaction(sum, buf[..], LedgerMode.StripPrivacy, rng);

    sim_build_jpeg_with_trail(buf, marker[..]);
    sim_check_container_redaction(sum, buf[..], LedgerMode.StripPrivacy, rng);

    sim_build_tiff_with_gps(buf, 6);
    sim_check_container_redaction(sum, buf[..], LedgerMode.StripGpsOnly, rng);
    sim_check_container_redaction(sum, buf[..], LedgerMode.StripPrivacy, rng);

    // Random noise buffer must complete or reject cleanly without violating invariants.
    buf.clear();
    let noise_len = (rng_range(rng, 96) + 1) as! i64;
    for _ in noise_len {
        buf.push((rng_next_u64(rng) & 0xFF) as! u8);
    }
    sim_check_container_redaction(sum, buf[..], LedgerMode.StripPrivacy, rng);

    return sum;
}
