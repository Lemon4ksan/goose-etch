// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-copy adapter scanning etch containers into SpanAtom ledgers in a single pass.
namespace etch_ledger;

import std;
import etch from "..";
import ir;
import slice_util;
import plan_strip;
import step;

// Emits one validated SpanAtom into `st` and `atoms`.
fn emit_atom(
    st:         LedgerState&,
    src:        const u8[:],
    atoms:      SpanAtom[:],
    dummy_ops:  EditOp[:],
    dummy_reqs: etch::RangeReq[:],
    kind:       AtomKind,
    privacy:    PrivacyClass,
    val_off:    i64,
    val_len:    i64,
    parent_idx: u16,
    flags:      u8,
) -> u16, etch::Status {
    guard val_off >= 0 && val_len >= 0 && (val_off as! u64) <= MAX_U32_U64 && (val_len as! u64) <= MAX_U32_U64 else {
        return NO_PARENT_IDX, etch::Status.CorruptedData;
    }
    let idx = st.atom_count as! u16;
    let atom = SpanAtom {
        kind:       kind,
        privacy:    privacy,
        container:  st.container,
        flags:      flags,
        parent_idx: parent_idx,
        val_off:    val_off as! u32,
        val_len:    val_len as! u32,
        ..
    };
    let _, _, s = step(st, LedgerInput.AddAtom { atom: atom }, src, atoms, dummy_ops, dummy_reqs);
    guard s.ok() else { return NO_PARENT_IDX, s; }
    return idx, etch::Status.Ok;
}

// Scans a TIFF/EXIF payload at `base_off` inside `src`, guarding IFD cycles and caps.
fn scan_tiff_into(
    st:         LedgerState&,
    src:        const u8[:],
    base_off:   i64,
    tiff_len:   i64,
    atoms:      SpanAtom[:],
    dummy_ops:  EditOp[:],
    dummy_reqs: etch::RangeReq[:],
    parent_idx: u16,
) -> etch::Status {
    let tiff = sub_bytes(src, base_off, base_off + tiff_len);
    let hdr, hst = etch::exif_parse_header(tiff);
    guard hst.ok() else { return hst; }

    var queue: i64[..16] = [];
    queue.push(hdr.ifd0_off);
    var head: i64 = 0;

    for _ in 16 {
        if head >= queue.len { break; }
        let ifd_off = queue[head];
        head += 1;
        guard ifd_off >= etch::EXIF_HEADER_LEN && ifd_off <= tiff.len - 2 else {
            return etch::Status.CorruptedData;
        }
        let cnt_u16, ok_c = etch::exif_u16(tiff, ifd_off, hdr.is_be);
        guard ok_c else { return etch::Status.CorruptedData; }
        let count: i64 = cnt_u16;

        let _, _, est = step(
            st,
            LedgerInput.EnterIfd { offset: ifd_off as! u32, entries: count as! u32 },
            src,
            atoms,
            dummy_ops,
            dummy_reqs,
        );
        guard est.ok() else { return est; }

        let entries_start = ifd_off + 2;
        let entries_bytes = count * etch::EXIF_ENTRY_LEN;
        guard entries_start <= tiff.len && entries_bytes <= tiff.len - entries_start else {
            return etch::Status.CorruptedData;
        }

        for i in count {
            let e_off = entries_start + i * etch::EXIF_ENTRY_LEN;
            let e, e_st = etch::exif_parse_entry(tiff, e_off, hdr.is_be);
            guard e_st.ok() else { return e_st; }

            if e.tag == etch::TIFF_TAG_ORIENTATION {
                let _, ast = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    AtomKind.ExifOrientation, PrivacyClass.Safe,
                    base_off + e.data_off, 2, parent_idx, ATOM_FLAG_NONE,
                );
                guard ast.ok() else { return ast; }
            } else if e.tag == etch::TIFF_TAG_GPS_IFD {
                let gps_off: i64 = e.val_raw;
                guard gps_off >= etch::EXIF_HEADER_LEN && gps_off <= tiff.len - 2 else {
                    return etch::Status.CorruptedData;
                }
                let _, ast = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    AtomKind.ExifGps, PrivacyClass.Gps,
                    base_off + gps_off, 2, parent_idx, ATOM_FLAG_REDACT_ZERO,
                );
                guard ast.ok() else { return ast; }
                let gcnt, gok = etch::exif_u16(tiff, gps_off, hdr.is_be);
                if gok {
                    let _, _, gst = step(
                        st,
                        LedgerInput.EnterIfd { offset: gps_off as! u32, entries: gcnt },
                        src, atoms, dummy_ops, dummy_reqs,
                    );
                    guard gst.ok() else { return gst; }
                }
            } else if e.tag == etch::TIFF_TAG_EXIF_IFD || e.tag == etch::TIFF_TAG_INTEROP_IFD {
                let sub_off: i64 = e.val_raw;
                guard sub_off >= etch::EXIF_HEADER_LEN && sub_off <= tiff.len - 2 else {
                    return etch::Status.CorruptedData;
                }
                if queue.len < 16 {
                    queue.push(sub_off);
                }
                if e.tag == etch::TIFF_TAG_INTEROP_IFD {
                    let _, ast = emit_atom(
                        st, src, atoms, dummy_ops, dummy_reqs,
                        AtomKind.ExifInterop, PrivacyClass.Identifying,
                        base_off + sub_off, 2, parent_idx, ATOM_FLAG_REDACT_ZERO,
                    );
                    guard ast.ok() else { return ast; }
                }
            } else if e.tag == etch::TIFF_TAG_MAKER_NOTE {
                let _, ast = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    AtomKind.ExifMakerNote, PrivacyClass.Identifying,
                    base_off + e.data_off, e.byte_len, parent_idx, ATOM_FLAG_REDACT_ZERO,
                );
                guard ast.ok() else { return ast; }
            } else if e.tag == etch::TIFF_TAG_XMP {
                let _, ast = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    AtomKind.Xmp, PrivacyClass.Identifying,
                    base_off + e.data_off, e.byte_len, parent_idx, ATOM_FLAG_REDACT_ZERO,
                );
                guard ast.ok() else { return ast; }
            } else if e.tag == etch::TIFF_TAG_IPTC {
                let _, ast = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    AtomKind.Iptc, PrivacyClass.Identifying,
                    base_off + e.data_off, e.byte_len, parent_idx, ATOM_FLAG_REDACT_ZERO,
                );
                guard ast.ok() else { return ast; }
            } else if e.tag == etch::TIFF_TAG_ARTIST || e.tag == etch::TIFF_TAG_MAKE || e.tag == etch::TIFF_TAG_MODEL {
                let ak = if e.tag == etch::TIFF_TAG_ARTIST { AtomKind.Artist } else { AtomKind.Unknown };
                let _, ast = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    ak, PrivacyClass.Identifying,
                    base_off + e.data_off, e.byte_len, parent_idx, ATOM_FLAG_REDACT_ZERO,
                );
                guard ast.ok() else { return ast; }
            }
        }
    }
    return etch::Status.Ok;
}

// Single-pass compound ID3v2 + FLAC/Ogg/APEv2 + ID3v1 scanner (zero TagBag copy).
fn scan_id3_compound_into(
    st:         LedgerState&,
    src:        const u8[:],
    atoms:      SpanAtom[:],
    dummy_ops:  EditOp[:],
    dummy_reqs: etch::RangeReq[:],
) -> etch::Status {
    if src.len >= 10 && src[0] == 'I' && src[1] == 'D' && src[2] == '3' {
        let _, _, ss = step(
            st,
            LedgerInput.CheckSynchsafe { b0: src[6], b1: src[7], b2: src[8], b3: src[9] },
            src, atoms, dummy_ops, dummy_reqs,
        );
        guard ss.ok() else { return ss; }
        let hdr, ok = etch::id3v2_parse_header(src);
        guard ok else { return etch::Status.CorruptedData; }
        let tag_len = if hdr.total_size <= src.len { hdr.total_size } else { src.len };
        let _, ast = emit_atom(
            st, src, atoms, dummy_ops, dummy_reqs,
            AtomKind.Title, PrivacyClass.Identifying,
            0, tag_len, NO_PARENT_IDX, ATOM_FLAG_NONE,
        );
        guard ast.ok() else { return ast; }
    }
    let body_start = etch::id3v2_strip(src);
    let body_end = etch::id3v1_strip_len(src);
    if body_start > 0 && body_start < body_end {
        let tail = sub_bytes(src, body_start, body_end);
        if tail.len >= 4 && (tail[..4] == etch::FLAC_MAGIC || tail[..4] == etch::OGG_CAPTURE_PATTERN) {
            let _, ast = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.ContainerFrame, PrivacyClass.Safe,
                body_start, body_end - body_start, NO_PARENT_IDX, ATOM_FLAG_COMPOUND_TAIL,
            );
            guard ast.ok() else { return ast; }
        }
    }
    let ape_off, ape_end, has_ape = etch::apev2_find_span(src);
    if has_ape && ape_off >= 0 && ape_end >= ape_off && ape_end <= src.len {
        let _, ast = emit_atom(
            st, src, atoms, dummy_ops, dummy_reqs,
            AtomKind.Comment, PrivacyClass.Identifying,
            ape_off, ape_end - ape_off, NO_PARENT_IDX, ATOM_FLAG_COMPOUND_TAIL,
        );
        guard ast.ok() else { return ast; }
    }
    if etch::id3v1_has_footer(src) && src.len >= etch::ID3V1_TAG_LEN {
        let _, ast = emit_atom(
            st, src, atoms, dummy_ops, dummy_reqs,
            AtomKind.Title, PrivacyClass.Identifying,
            src.len - etch::ID3V1_TAG_LEN, etch::ID3V1_TAG_LEN, NO_PARENT_IDX, ATOM_FLAG_COMPOUND_TAIL,
        );
        guard ast.ok() else { return ast; }
    }
    return etch::Status.Ok;
}

fn scan_mp4_into(
    st:         LedgerState&,
    src:        const u8[:],
    atoms:      SpanAtom[:],
    dummy_ops:  EditOp[:],
    dummy_reqs: etch::RangeReq[:],
) -> etch::Status {
    var pos: i64 = 0;
    for _ in src.len / 8 + 1 {
        if pos >= src.len { break; }
        let box, bst = etch::mp4_next_box(src, pos, src.len, etch::Mp4BoundsMode.TopLevel);
        guard bst.ok() else { return bst; }
        if box.box_type == etch::MP4_BOX_MOOV {
            let moov_idx, ast = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.ContainerFrame, PrivacyClass.Safe,
                box.offset, box.end - box.offset, NO_PARENT_IDX, ATOM_FLAG_NONE,
            );
            guard ast.ok() else { return ast; }
            var mp = box.payload_start;
            while mp < box.end {
                let c, cst = etch::mp4_next_box(src, mp, box.end, etch::Mp4BoundsMode.Nested);
                guard cst.ok() else { return cst; }
                if c.box_type == etch::MP4_BOX_UDTA || c.box_type == etch::MP4_BOX_META {
                    let _, _, dst = step(
                        st, LedgerInput.EnterDepth { depth: 1 }, src, atoms, dummy_ops, dummy_reqs,
                    );
                    guard dst.ok() else { return dst; }
                    let _, uas = emit_atom(
                        st, src, atoms, dummy_ops, dummy_reqs,
                        AtomKind.Title, PrivacyClass.Identifying,
                        c.offset, c.end - c.offset, moov_idx, ATOM_FLAG_REDACT_ZERO,
                    );
                    guard uas.ok() else { return uas; }
                }
                mp = c.end;
            }
        }
        pos = box.end;
    }
    return etch::Status.Ok;
}

fn scan_ebml_into(
    st:         LedgerState&,
    src:        const u8[:],
    atoms:      SpanAtom[:],
    dummy_ops:  EditOp[:],
    dummy_reqs: etch::RangeReq[:],
) -> etch::Status {
    let seg, seg_st = etch::ebml_open_segment_elem(src);
    guard seg_st.ok() else { return seg_st; }
    let seg_idx, ast = emit_atom(
        st, src, atoms, dummy_ops, dummy_reqs,
        AtomKind.ContainerFrame, PrivacyClass.Safe,
        seg.offset, seg.end - seg.offset, NO_PARENT_IDX, ATOM_FLAG_NONE,
    );
    guard ast.ok() else { return ast; }
    var p = seg.payload_start;
    while p < seg.end {
        let elem, est = etch::ebml_next_element(src, p, seg.end, etch::EbmlBoundsMode.Nested);
        guard est.ok() else { return est; }
        if elem.id == etch::EBML_ID_TAGS {
            let _, tas = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.Title, PrivacyClass.Identifying,
                elem.offset, elem.end - elem.offset, seg_idx, ATOM_FLAG_REDACT_ZERO,
            );
            guard tas.ok() else { return tas; }
        } else if elem.id == etch::EBML_ID_INFO {
            var ip = elem.payload_start;
            while ip < elem.end {
                let ic, icst = etch::ebml_next_element(src, ip, elem.end, etch::EbmlBoundsMode.Nested);
                guard icst.ok() else { return icst; }
                if ic.id == etch::EBML_ID_TITLE
                    || ic.id == etch::EBML_ID_MUXING_APP
                    || ic.id == etch::EBML_ID_WRITING_APP
                {
                    let _, ias = emit_atom(
                        st, src, atoms, dummy_ops, dummy_reqs,
                        AtomKind.Title, PrivacyClass.Identifying,
                        ic.offset, ic.end - ic.offset, seg_idx, ATOM_FLAG_REDACT_ZERO,
                    );
                    guard ias.ok() else { return ias; }
                }
                ip = ic.end;
            }
        }
        if elem.is_unknown_size { break; }
        p = elem.end;
    }
    return etch::Status.Ok;
}

fn scan_jpeg_into(
    st:         LedgerState&,
    src:        const u8[:],
    atoms:      SpanAtom[:],
    dummy_ops:  EditOp[:],
    dummy_reqs: etch::RangeReq[:],
) -> etch::Status {
    var pos: i64 = 0;
    let soi_st = etch::jpeg_check_soi(src);
    guard soi_st.ok() else { return soi_st; }
    let total_len = src.len;
    pos = 2;
    while pos < total_len {
        let seg, sst = etch::jpeg_next_seg(src, pos);
        guard sst.ok() else { return sst; }
        if seg.marker == etch::JPEG_M_EOI {
            if pos < src.len {
                let _, tas = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    AtomKind.Xmp, PrivacyClass.Identifying,
                    pos, src.len - pos, NO_PARENT_IDX, ATOM_FLAG_NONE,
                );
                guard tas.ok() else { return tas; }
            }
            break;
        }
        if seg.marker == etch::JPEG_M_SOS { break; }
        let pay = sub_bytes(src, seg.payload_off, seg.payload_off + seg.payload_len);
        let seg_start = seg.marker_pos;
        let seg_len = (seg.payload_off + seg.payload_len) - seg_start;
        if seg.marker == etch::JPEG_M_APP1 && etch::jpeg_has_prefix(pay, etch::JPEG_EXIF_PREFIX) {
            let ex_idx, eas = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.ContainerFrame, PrivacyClass.Safe,
                seg_start, seg_len, NO_PARENT_IDX, ATOM_FLAG_NONE,
            );
            guard eas.ok() else { return eas; }
            let tst = scan_tiff_into(
                st, src, seg.payload_off + etch::JPEG_EXIF_PREFIX_LEN,
                seg.payload_len - etch::JPEG_EXIF_PREFIX_LEN,
                atoms, dummy_ops, dummy_reqs, ex_idx,
            );
            guard tst.ok() else { return tst; }
        } else if seg.marker == etch::JPEG_M_APP1 && etch::jpeg_has_prefix(pay, etch::JPEG_XMP_PREFIX) {
            let _, xas = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.Xmp, PrivacyClass.Identifying,
                seg_start, seg_len, NO_PARENT_IDX, ATOM_FLAG_NONE,
            );
            guard xas.ok() else { return xas; }
        } else if seg.marker == etch::JPEG_M_APP13 {
            let _, ias = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.Iptc, PrivacyClass.Identifying,
                seg_start, seg_len, NO_PARENT_IDX, ATOM_FLAG_NONE,
            );
            guard ias.ok() else { return ias; }
        } else if seg.marker == etch::JPEG_M_COM {
            let _, cas = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.JpegComment, PrivacyClass.Identifying,
                seg_start, seg_len, NO_PARENT_IDX, ATOM_FLAG_NONE,
            );
            guard cas.ok() else { return cas; }
        }
    }
    return etch::Status.Ok;
}

fn scan_png_into(
    st:         LedgerState&,
    src:        const u8[:],
    atoms:      SpanAtom[:],
    dummy_ops:  EditOp[:],
    dummy_reqs: etch::RangeReq[:],
) -> etch::Status {
    let sig_st = etch::png_check_sig(src);
    guard sig_st.ok() else { return sig_st; }
    let total_len = src.len;
    var pos: i64 = etch::PNG_SIG_LEN;
    while pos < total_len {
        let ch, cst = etch::png_next_chunk(src, pos);
        guard cst.ok() else { return cst; }
        let full_len = pos - ch.raw_off;
        if etch::png_type_is(src, ch.type_off, "tEXt")
            || etch::png_type_is(src, ch.type_off, "iTXt")
            || etch::png_type_is(src, ch.type_off, "zTXt")
        {
            let _, tas = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.PngText, PrivacyClass.Identifying,
                ch.raw_off, full_len, NO_PARENT_IDX, ATOM_FLAG_NONE,
            );
            guard tas.ok() else { return tas; }
        } else if etch::png_type_is(src, ch.type_off, "eXIf") {
            let ex_idx, eas = emit_atom(
                st, src, atoms, dummy_ops, dummy_reqs,
                AtomKind.ContainerFrame, PrivacyClass.Safe,
                ch.raw_off, full_len, NO_PARENT_IDX, ATOM_FLAG_NONE,
            );
            guard eas.ok() else { return eas; }
            let _ = scan_tiff_into(
                st, src, ch.data_off, ch.data_len, atoms, dummy_ops, dummy_reqs, ex_idx,
            );
        } else if etch::png_type_is(src, ch.type_off, "IEND") {
            if pos < src.len {
                let _, tas = emit_atom(
                    st, src, atoms, dummy_ops, dummy_reqs,
                    AtomKind.Xmp, PrivacyClass.Identifying,
                    pos, src.len - pos, NO_PARENT_IDX, ATOM_FLAG_NONE,
                );
                guard tas.ok() else { return tas; }
            }
            break;
        }
    }
    return etch::Status.Ok;
}

// Scans `src` in a single pass via `etch` parsers, populates `atoms`, and emits `out_ops`.
fn scan_and_plan(
    st:       LedgerState&,
    mode:     LedgerMode,
    src:      const u8[:],
    atoms:    SpanAtom[:],
    out_ops:  EditOp[:],
    out_reqs: etch::RangeReq[:],
) -> i64, etch::Status {
    let _, _, bst = step(
        st,
        LedgerInput.Begin { file_size: src.len as! u64, mode: mode },
        src, atoms, out_ops, out_reqs,
    );
    guard bst.ok() else { return 0, bst; }
    guard (src.len as! u64) <= MAX_U32_U64 else {
        return 0, etch::Status.UnsupportedFormat;
    }
    let _, _, fst = step(
        st,
        LedgerInput.FeedChunk { file_off: 0, len: src.len as! u32 },
        src, atoms, out_ops, out_reqs,
    );
    guard fst.ok() || fst == etch::Status.NeedRange else { return 0, fst; }

    var scan_st = etch::Status.Ok;
    match st.container {
        Id3v2, Id3v1, Ape, Mp3Adts => {
            scan_st = scan_id3_compound_into(st, src, atoms, out_ops, out_reqs);
        },
        Mp4 => {
            scan_st = scan_mp4_into(st, src, atoms, out_ops, out_reqs);
        },
        Webm => {
            scan_st = scan_ebml_into(st, src, atoms, out_ops, out_reqs);
        },
        Jpeg => {
            scan_st = scan_jpeg_into(st, src, atoms, out_ops, out_reqs);
        },
        Png => {
            scan_st = scan_png_into(st, src, atoms, out_ops, out_reqs);
        },
        Tiff => {
            scan_st = scan_tiff_into(st, src, 0, src.len, atoms, out_ops, out_reqs, NO_PARENT_IDX);
        },
        _ => {
            scan_st = etch::Status.Ok;
        },
    }
    guard scan_st.ok() else {
        let _, _, _ = step(st, LedgerInput.Abort, src, atoms, out_ops, out_reqs);
        return 0, scan_st;
    }
    let op_n, _, fin_st = step(st, LedgerInput.Finalize, src, atoms, out_ops, out_reqs);
    return op_n, fin_st;
}

// Rescans `out_bytes` against redacted atoms from `orig_src` and counts residual leaks.
fn redaction_sweep(
    mode:      LedgerMode,
    orig_src:  const u8[:],
    atoms:     const SpanAtom[:],
    out_bytes: const u8[:],
) -> u32 {
    if mode == LedgerMode.Inspect { return 0; }
    var leaks: u32 = 0;
    for i in atoms.len {
        let a = atoms[i];
        if a.kind == AtomKind.ContainerFrame { continue; }
        let act = action_for_atom(mode, a.privacy, a.flags);
        if act == EditKind.Keep { continue; }
        if a.val_len < 4 { continue; }
        let needle = sub_bytes(orig_src, a.val_off, a.val_off + a.val_len);
        if needle.len < 4 { continue; }
        var all_zero = true;
        for b in needle {
            if b != 0 {
                all_zero = false;
                break;
            }
        }
        if all_zero { continue; }
        if bytes_contains(out_bytes, needle) {
            leaks += 1;
        }
    }
    return leaks;
}
