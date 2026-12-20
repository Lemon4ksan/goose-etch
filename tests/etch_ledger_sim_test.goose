// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: etch ledger sim tests ok
import std;
import etch from "..";
import etch_ledger from "../ledger";

fn test_determinism_and_seeds() {
    let s1 = etch_ledger::run_sim(0x5EED_1234_ABCD_0001);
    let s2 = etch_ledger::run_sim(0x5EED_1234_ABCD_0001);
    assert(s1.plan_invariant_ok && s2.plan_invariant_ok);
    assert(s1.trace_hash == s2.trace_hash);
    assert(s1.leaks_detected == 0);
    assert(s1.bounds_rejected == 7);
    assert(s1.redactions_ok >= 5);
    assert(s1.truncations_ok >= 6);

    for i in 64 {
        let seed: u64 = 0x1000_0000_0000_0000 + (i as! u64) * 97;
        let r = etch_ledger::run_sim(seed);
        assert(r.plan_invariant_ok);
        assert(r.leaks_detected == 0);
        assert(r.bounds_rejected == 7);
    }
}

fn test_overlap_and_gps_policy() {
    var st = etch_ledger::LedgerState { .. };
    var atoms: etch_ledger::SpanAtom[8] = [etch_ledger::SpanAtom { .. }; 8];
    var ops:   etch_ledger::EditOp[24]  = [etch_ledger::EditOp { .. }; 24];
    var reqs:  etch::RangeReq[4]        = [etch::RangeReq { .. }; 4];
    const sample: const u8[:] = "0123456789ABCDEFXXXXYYYY";

    // Overlapping Drop + ZeroInPlace spans must reject with RejectReason.Overlap.
    let _, _, b0 = etch_ledger::step(
        st,
        etch_ledger::LedgerInput.Begin { file_size: sample.len as! u64, mode: etch_ledger::LedgerMode.StripPrivacy },
        sample, atoms[..], ops[..], reqs[..],
    );
    assert(b0.ok());
    let _, _, f0 = etch_ledger::step(
        st,
        etch_ledger::LedgerInput.FeedChunk { file_off: 0, len: sample.len as! u32 },
        sample, atoms[..], ops[..], reqs[..],
    );
    assert(f0.ok());
    let a1 = etch_ledger::SpanAtom {
        kind:    etch_ledger::AtomKind.Xmp,
        privacy: etch_ledger::PrivacyClass.Identifying,
        val_off: 4,
        val_len: 8,
        flags:   etch_ledger::ATOM_FLAG_NONE,
        ..
    };
    let a2 = etch_ledger::SpanAtom {
        kind:    etch_ledger::AtomKind.ExifGps,
        privacy: etch_ledger::PrivacyClass.Gps,
        val_off: 8,
        val_len: 6,
        flags:   etch_ledger::ATOM_FLAG_REDACT_ZERO,
        ..
    };
    let _, _, s1 = etch_ledger::step(st, etch_ledger::LedgerInput.AddAtom { atom: a1 }, sample, atoms[..], ops[..], reqs[..]);
    let _, _, s2 = etch_ledger::step(st, etch_ledger::LedgerInput.AddAtom { atom: a2 }, sample, atoms[..], ops[..], reqs[..]);
    assert(s1.ok() && s2.ok());
    let _, _, fin = etch_ledger::step(st, etch_ledger::LedgerInput.Finalize, sample, atoms[..], ops[..], reqs[..]);
    assert(!fin.ok() && st.last_reject == etch_ledger::RejectReason.Overlap);

    // StripGpsOnly must preserve Identifying XMP bytes and drop only GPS bytes.
    let op_n, leaks, rsn, pst = etch_ledger::build_edit_plan(
        etch_ledger::LedgerMode.StripGpsOnly,
        sample.len,
        atoms[..2],
        ops[..],
    );
    assert(pst.ok() && rsn == etch_ledger::RejectReason.None && leaks == 0);
    assert(etch_ledger::verify_edit_plan_invariants(sample.len, ops[..op_n]));
    var out: u8[..64] = [];
    let _, mst = etch_ledger::materialize_edit_plan(sample, ops[..op_n], out);
    assert(mst.ok());
    assert(etch_ledger::redaction_sweep(etch_ledger::LedgerMode.StripGpsOnly, sample, atoms[..2], out[..]) == 0);
    assert(etch_ledger::bytes_contains(out[..], "4567"));
}

fn test_etch_strip_cross_check() {
    var src: u8[..256] = [];
    src.append(etch::PNG_SIG[..]);
    const ihdr: u8[13] = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
    assert(etch::png_write_chunk("IHDR", ihdr[..], src).ok());
    assert(etch::png_write_text("Artist", "LEAK_AUTHOR_99", src).ok());
    assert(etch::png_write_chunk("IEND", "", src).ok());

    var st = etch_ledger::LedgerState { .. };
    var atoms: etch_ledger::SpanAtom[16] = [etch_ledger::SpanAtom { .. }; 16];
    var ops:   etch_ledger::EditOp[48]   = [etch_ledger::EditOp { .. }; 48];
    var reqs:  etch::RangeReq[4]         = [etch::RangeReq { .. }; 4];
    let op_n, pst = etch_ledger::scan_and_plan(
        st, etch_ledger::LedgerMode.StripPrivacy, src[..], atoms[..], ops[..], reqs[..],
    );
    assert(pst.ok() && etch_ledger::verify_edit_plan_invariants(src.len, ops[..op_n]));

    var out_etch: u8[..256] = [];
    let est = etch::strip_privacy(src[..], etch::WriteOpts { strip_privacy: true, .. }, out_etch);
    assert(est.ok());
    assert(etch_ledger::redaction_sweep(
        etch_ledger::LedgerMode.StripPrivacy, src[..], atoms[..st.atom_count as i64], out_etch[..],
    ) == 0);
}

fn main() {
    test_determinism_and_seeds();
    test_overlap_and_gps_policy();
    test_etch_strip_cross_check();
    print("etch ledger sim tests ok\n");
}
