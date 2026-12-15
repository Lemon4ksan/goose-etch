// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose JPEG segment metadata extractor (SOF, EXIF, XMP, ICC, IPTC, COM)
// and lossless privacy-stripping writer.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import image.exif;

const JPEG_MARKER_PREFIX: u8 = 0xFF;
const JPEG_M_TEM:         u8 = 0x01;
const JPEG_M_DHT:         u8 = 0xC4;
const JPEG_M_JPG:         u8 = 0xC8;
const JPEG_M_DAC:         u8 = 0xCC;
const JPEG_M_RST0:        u8 = 0xD0;
const JPEG_M_RST7:        u8 = 0xD7;
const JPEG_M_SOI:         u8 = 0xD8;
const JPEG_M_EOI:         u8 = 0xD9;
const JPEG_M_SOS:         u8 = 0xDA;
const JPEG_M_APP0:        u8 = 0xE0;
const JPEG_M_APP1:        u8 = 0xE1;
const JPEG_M_APP2:        u8 = 0xE2;
const JPEG_M_APP13:       u8 = 0xED;
const JPEG_M_APP14:       u8 = 0xEE;
const JPEG_M_APP15:       u8 = 0xEF;
const JPEG_M_COM:         u8 = 0xFE;

const JPEG_EXIF_PREFIX:     const u8[:] = "Exif\0\0";
const JPEG_EXIF_PREFIX_LEN: i64         = 6;
const JPEG_XMP_PREFIX:      const u8[:] = "http://ns.adobe.com/xap/1.0/\0";
const JPEG_XMP_PREFIX_LEN:  i64         = 29;
const JPEG_ICC_PREFIX:      const u8[:] = "ICC_PROFILE\0";
const JPEG_IPTC_PREFIX:     const u8[:] = "Photoshop 3.0\0";

struct JpegSeg {
    marker:      u8   = 0,
    marker_pos:  i64  = 0,
    payload_off: i64  = 0,
    payload_len: i64  = 0,
    standalone:  bool = false,
}

checkfree fn jpeg_has_prefix(buf: const u8[:], prefix: const u8[:]) -> bool {
    guard buf.len >= prefix.len else { return false; }
    for i in prefix.len {
        if buf[i] != prefix[i] {
            return false;
        }
    }
    return true;
}

checkfree inline fn jpeg_is_sof(m: u8) -> bool {
    return m >= 0xC0 && m <= 0xCF && m != JPEG_M_DHT && m != JPEG_M_JPG && m != JPEG_M_DAC;
}

checkfree inline fn jpeg_is_standalone(m: u8) -> bool {
    return m == JPEG_M_TEM
        || m == JPEG_M_SOI
        || m == JPEG_M_EOI
        || m == JPEG_M_SOS
        || (m >= JPEG_M_RST0 && m <= JPEG_M_RST7);
}

checkfree fn jpeg_slice(src: const u8[:], start: i64, end: i64) -> const u8[:] {
    guard start >= 0 && start <= end && end <= src.len else { return ""; }
    return src[start..end];
}

fn jpeg_next_seg(src: const u8[:], pos: i64&) -> JpegSeg, Status {
    let p = pos;
    guard p >= 0 && p < src.len else { return JpegSeg { .. }, Status.NeedMore; }
    let rem = src[p..];
    guard rem.len > 0 && rem[0] == JPEG_MARKER_PREFIX else {
        return JpegSeg { .. }, Status.CorruptedData;
    }

    var marker: u8  = JPEG_MARKER_PREFIX;
    var m_rel:  i64 = -1;
    for &b, idx in rem {
        if b != JPEG_MARKER_PREFIX { marker = b; m_rel = idx; break; }
    }
    if m_rel < 0 { pos = src.len; return JpegSeg { .. }, Status.NeedMore; }

    let m_pos = p + m_rel - 1;
    pos = p + m_rel + 1;
    guard marker != 0 else { return JpegSeg { .. }, Status.CorruptedData; }

    if jpeg_is_standalone(marker) {
        return JpegSeg {
            marker:      marker,
            marker_pos:  m_pos,
            payload_off: pos,
            payload_len: 0,
            standalone:  true,
        }, Status.Ok;
    }

    guard pos <= src.len - 2 else { return JpegSeg { .. }, Status.NeedMore; }
    let seg_len_u16, _ = read_u16be(src, pos);
    let seg_len: i64 = seg_len_u16;
    guard seg_len >= 2 else { return JpegSeg { .. }, Status.CorruptedData; }
    let payload_len = seg_len - 2;
    let payload_off = pos + 2;
    guard payload_len <= src.len - payload_off else { return JpegSeg { .. }, Status.NeedMore; }
    pos = payload_off + payload_len;

    return JpegSeg {
        marker:      marker,
        marker_pos:  m_pos,
        payload_off: payload_off,
        payload_len: payload_len,
        standalone:  false,
    }, Status.Ok;
}
fn jpeg_check_soi(src: const u8[:]) -> Status {
    if src.len == 0 { return Status.NeedMore; }
    if src[0] != JPEG_MARKER_PREFIX { return Status.InvalidFormat; }
    if src.len == 1 { return Status.NeedMore; }
    if src[1] != JPEG_M_SOI { return Status.InvalidFormat; }
    return Status.Ok;
}

fn jpeg_apply_segment(marker: u8, payload: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    if jpeg_is_sof(marker) {
        guard payload.len >= 5 else { return Status.CorruptedData; }
        let h, _ = read_u16be(payload, 1);
        let w, _ = read_u16be(payload, 3);
        if w > 0 { meta.width = w; }
        if h > 0 { meta.height = h; }
        meta.found = true;
        return Status.Ok;
    }

    if marker == JPEG_M_APP1 {
        if payload.len >= JPEG_EXIF_PREFIX_LEN && jpeg_has_prefix(payload, JPEG_EXIF_PREFIX) {
            return exif_read_into(payload[JPEG_EXIF_PREFIX_LEN..], bag, meta);
        }
        if payload.len >= JPEG_XMP_PREFIX_LEN && jpeg_has_prefix(payload, JPEG_XMP_PREFIX) {
            meta.has_xmp = true;
            meta.found = true;
            exif_extract_xmp_summary(payload[JPEG_XMP_PREFIX_LEN..], bag, meta);
        }
        return Status.Ok;
    }

    if marker == JPEG_M_APP2 {
        if jpeg_has_prefix(payload, JPEG_ICC_PREFIX) {
            meta.has_icc = true;
            meta.found = true;
        }
        return Status.Ok;
    }

    if marker == JPEG_M_APP13 {
        if jpeg_has_prefix(payload, JPEG_IPTC_PREFIX) {
            let _ = bag.set_text("IPTC", "present");
            meta.found = true;
        }
        return Status.Ok;
    }

    if marker == JPEG_M_COM {
        let trimmed = trim_ascii_nul(payload);
        if trimmed.len > 0 {
            var buf: u8[..256] = [];
            let capped = if trimmed.len > 256 { trimmed[..256] } else { trimmed };
            if cp1251_normalize_text(capped, buf) && buf.len > 0 {
                let _ = bag.set_text("COMMENT", buf[..]);
                if meta.comment_len == 0 {
                    meta.set_comment(buf[..]);
                }
                meta.found = true;
            }
        }
    }
    return Status.Ok;
}

// Walks JPEG segments up to SOS (0xFF 0xDA) or EOI (0xFF 0xD9), extracting SOF dimensions,
// EXIF/GPS/Orientation, XMP summary, ICC presence, IPTC presence, and COM comment.
// Rolls back `meta` via `defer` if parsing fails on corrupted markers or forged EXIF.
//
// Example:
//   // FF D8 FF E1 ... Exif\0\0 ... FF C0 ... FF DA -> Status.Ok, meta.container == ContainerKind.Jpeg
fn jpeg_read_into(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let h_st = jpeg_check_soi(src);
    guard h_st.ok() else { return h_st; }

    let saved_meta = meta;
    var committed = false;
    defer if !committed {
        meta = saved_meta;
    }

    var pos: i64 = 2;
    loop {
        let seg, st = jpeg_next_seg(src, pos);
        guard st.ok() else { return st; }
        if seg.marker == JPEG_M_SOS || seg.marker == JPEG_M_EOI {
            break;
        }
        if seg.standalone {
            continue;
        }
        let payload = jpeg_slice(src, seg.payload_off, seg.payload_off + seg.payload_len);
        let ast = jpeg_apply_segment(seg.marker, payload, bag, meta);
        guard ast.ok() else { return ast; }
    }

    meta.container = ContainerKind.Jpeg;
    meta.media_kind = MediaKind.Image;
    committed = true;
    return Status.Ok;
}
fn jpeg_write_seg<B>(marker: u8, payload: const u8[:], out: B&) -> Status {
    guard payload.len <= 65533 else { return Status.CorruptedData; }
    let total = 4 + payload.len;
    guard out.cap - out.len >= total else { return Status.BufferTooSmall; }
    out.push(JPEG_MARKER_PREFIX);
    out.push(marker);
    let _ = write_u16be(out, (payload.len + 2) as! u16);
    out.append(payload);
    return Status.Ok;
}

fn jpeg_should_keep_seg(marker: u8, payload: const u8[:], opts: WriteOpts) -> bool {
    if marker == JPEG_M_APP0 || marker == JPEG_M_APP14 { return true; }
    if marker == JPEG_M_DHT || marker == JPEG_M_DAC || marker == 0xDB || marker == 0xDC || marker == 0xDD {
        return true;
    }
    if jpeg_is_sof(marker) { return true; }
    if marker == JPEG_M_APP2 {
        if jpeg_has_prefix(payload, JPEG_ICC_PREFIX) { return true; }
        return !opts.strip_privacy && opts.preserve_unknown;
    }
    if marker == JPEG_M_APP13 || marker == JPEG_M_COM {
        return !opts.strip_privacy;
    }
    return !opts.strip_privacy && opts.preserve_unknown;
}

fn jpeg_write_app1<B>(payload: const u8[:], opts: WriteOpts, out: B&) -> Status {
    if jpeg_has_prefix(payload, JPEG_EXIF_PREFIX) {
        if !opts.strip_privacy && !opts.strip_gps_only {
            return jpeg_write_seg(JPEG_M_APP1, payload, out);
        }
        let seg_out = out.len;
        let hdr_need = 4 + JPEG_EXIF_PREFIX_LEN;
        guard out.cap - out.len >= hdr_need && payload.len >= JPEG_EXIF_PREFIX_LEN else {
            return Status.BufferTooSmall;
        }
        out.push(JPEG_MARKER_PREFIX);
        out.push(JPEG_M_APP1);
        let _ = write_u16be(out, 0);
        out.append(JPEG_EXIF_PREFIX);

        let est = exif_strip_tiff(payload[JPEG_EXIF_PREFIX_LEN..], opts, out);
        guard est.ok() else { return est; }

        let tiff_len = out.len - (seg_out + hdr_need);
        if tiff_len == 0 {
            out.resize(seg_out);
            return Status.Ok;
        }
        let seg_len = 2 + JPEG_EXIF_PREFIX.len + tiff_len;
        guard seg_len <= 65535 else { return Status.CorruptedData; }
        let _ = patch_u16be(out[..], seg_out + 2, seg_len as! u16);
        return Status.Ok;
    }
    if jpeg_has_prefix(payload, JPEG_XMP_PREFIX) {
        if opts.strip_privacy { return Status.Ok; }
        return jpeg_write_seg(JPEG_M_APP1, payload, out);
    }
    if opts.strip_privacy || !opts.preserve_unknown {
        return Status.Ok;
    }
    return jpeg_write_seg(JPEG_M_APP1, payload, out);
}

// Losslessly strips privacy metadata from JPEG bytes into `out` while copying SOS..EOF bit-exact.
// Preserves APP0, DQT, DHT, DRI, SOF*, APP2 ICC_PROFILE, and (if orientation 2..8) a tiny
// Orientation-only APP1 EXIF segment; drops COM, APP13 IPTC, and APP1 XMP under `strip_privacy`.
// Rolls back `out` via `defer` on malformed input or buffer overflow.
//
// Example:
//   // WriteOpts { strip_privacy: true, .. } -> drops GPS/XMP/COM/IPTC, preserves SOS pixel stream
fn jpeg_strip_privacy<B>(src: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let h_st = jpeg_check_soi(src);
    guard h_st.ok() else { return h_st; }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    guard out.cap - out.len >= 2 else { return Status.BufferTooSmall; }
    out.push(JPEG_MARKER_PREFIX);
    out.push(JPEG_M_SOI);

    var pos: i64 = 2;
    loop {
        let seg, st = jpeg_next_seg(src, pos);
        guard st.ok() else { return st; }
        if seg.marker == JPEG_M_SOS {
            let tail = jpeg_slice(src, seg.marker_pos, src.len);
            guard out.cap - out.len >= tail.len else { return Status.BufferTooSmall; }
            out.append(tail);
            committed = true;
            return Status.Ok;
        }
        if seg.standalone {
            guard out.cap - out.len >= 2 else { return Status.BufferTooSmall; }
            out.push(JPEG_MARKER_PREFIX);
            out.push(seg.marker);
            if seg.marker == JPEG_M_EOI {
                committed = true;
                return Status.Ok;
            }
            continue;
        }
        let payload = jpeg_slice(src, seg.payload_off, seg.payload_off + seg.payload_len);
        if seg.marker == JPEG_M_APP1 {
            let ast = jpeg_write_app1(payload, opts, out);
            guard ast.ok() else { return ast; }
        } else if jpeg_should_keep_seg(seg.marker, payload, opts) {
            let wst = jpeg_write_seg(seg.marker, payload, out);
            guard wst.ok() else { return wst; }
        }
    }
    return Status.Ok;
}

fn jpeg_emit_new_metadata<B>(
    bag:  const TagBag&,
    meta: const TagMeta&,
    opts: WriteOpts,
    out:  B&,
) -> Status {
    let seg_out = out.len;
    let hdr_need = 4 + JPEG_EXIF_PREFIX_LEN;
    guard out.cap - out.len >= hdr_need else { return Status.BufferTooSmall; }
    out.push(JPEG_MARKER_PREFIX);
    out.push(JPEG_M_APP1);
    let _ = write_u16be(out, 0);
    out.append(JPEG_EXIF_PREFIX);

    var est = Status.Ok;
    if opts.strip_privacy {
        if meta.orientation >= 2 && meta.orientation <= 8 {
            est = exif_build_orientation_only(meta.orientation, true, out);
        }
    } else {
        est = exif_build_from_meta(bag, meta, true, out);
    }
    guard est.ok() else { return est; }

    let tiff_len = out.len - (seg_out + hdr_need);
    if tiff_len == 0 {
        out.resize(seg_out);
    } else {
        let seg_len = 2 + JPEG_EXIF_PREFIX.len + tiff_len;
        guard seg_len <= 65535 else { return Status.CorruptedData; }
        let _ = patch_u16be(out[..], seg_out + 2, seg_len as! u16);
    }

    if !opts.strip_privacy && meta.comment_len > 0 {
        let cst = jpeg_write_seg(JPEG_M_COM, meta.comment_slice(), out);
        guard cst.ok() else { return cst; }
    }
    return Status.Ok;
}

// Rewrites JPEG metadata from `bag` and `meta` into `out`, preserving SOI, APP0, APP2 ICC_PROFILE,
// DQT, DHT, DRI, SOF*, APP14, and copying SOS..EOF bit-exact.
// Emits an APP1 `Exif\0\0` block via `exif_build_from_meta` (and COM when `meta.comment_len > 0`
// and `!opts.strip_privacy`). Rolls back `out` via `defer` on malformed input or overflow.
//
// Example:
//   // jpeg_write_metadata(src, bag, meta, WriteOpts { .. }, out) -> new APP1 Exif + bit-exact SOS..EOI
fn jpeg_write_metadata<B>(
    src:  const u8[:],
    bag:  const TagBag&,
    meta: const TagMeta&,
    opts: WriteOpts,
    out:  B&,
) -> Status {
    let h_st = jpeg_check_soi(src);
    guard h_st.ok() else { return h_st; }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    guard out.cap - out.len >= 2 else { return Status.BufferTooSmall; }
    out.push(JPEG_MARKER_PREFIX);
    out.push(JPEG_M_SOI);

    var meta_emitted = false;
    var pos: i64 = 2;
    loop {
        let seg, st = jpeg_next_seg(src, pos);
        guard st.ok() else { return st; }
        if seg.marker == JPEG_M_SOS {
            if !meta_emitted {
                let mst = jpeg_emit_new_metadata(bag, meta, opts, out);
                guard mst.ok() else { return mst; }
                meta_emitted = true;
            }
            let tail = jpeg_slice(src, seg.marker_pos, src.len);
            guard out.cap - out.len >= tail.len else { return Status.BufferTooSmall; }
            out.append(tail);
            committed = true;
            return Status.Ok;
        }
        if seg.standalone {
            if seg.marker == JPEG_M_EOI && !meta_emitted {
                let mst = jpeg_emit_new_metadata(bag, meta, opts, out);
                guard mst.ok() else { return mst; }
                meta_emitted = true;
            }
            guard out.cap - out.len >= 2 else { return Status.BufferTooSmall; }
            out.push(JPEG_MARKER_PREFIX);
            out.push(seg.marker);
            if seg.marker == JPEG_M_EOI {
                committed = true;
                return Status.Ok;
            }
            continue;
        }
        if seg.marker != JPEG_M_APP0 && !meta_emitted {
            let mst = jpeg_emit_new_metadata(bag, meta, opts, out);
            guard mst.ok() else { return mst; }
            meta_emitted = true;
        }
        let payload = jpeg_slice(src, seg.payload_off, seg.payload_off + seg.payload_len);
        if seg.marker == JPEG_M_APP1 {
            if jpeg_has_prefix(payload, JPEG_EXIF_PREFIX) {
                continue;
            }
            if !opts.strip_privacy && opts.preserve_unknown {
                let wst = jpeg_write_seg(seg.marker, payload, out);
                guard wst.ok() else { return wst; }
            }
        } else if seg.marker == JPEG_M_COM {
            continue;
        } else if jpeg_should_keep_seg(seg.marker, payload, opts) {
            let wst = jpeg_write_seg(seg.marker, payload, out);
            guard wst.ok() else { return wst; }
        }
    }
    return Status.Ok;
}
