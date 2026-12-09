// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose EXIF / TIFF IFD metadata reader, orientation builder, and privacy sanitizer.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;

const EXIF_MAX_IFDS:    i64 = 8;
const EXIF_MAX_ENTRIES: i64 = 128;
const EXIF_TIFF_MAGIC:  u16 = 0x002A;
const EXIF_HEADER_LEN:  i64 = 8;
const EXIF_ENTRY_LEN:   i64 = 12;
const EXIF_MIN_OOB_LEN: i64 = 26;

const TIFF_TAG_WIDTH:         u16 = 0x0100;
const TIFF_TAG_HEIGHT:        u16 = 0x0101;
const TIFF_TAG_DESC:          u16 = 0x010E;
const TIFF_TAG_MAKE:          u16 = 0x010F;
const TIFF_TAG_MODEL:         u16 = 0x0110;
const TIFF_TAG_ORIENTATION:   u16 = 0x0112;
const TIFF_TAG_SOFTWARE:      u16 = 0x0131;
const TIFF_TAG_DATETIME:      u16 = 0x0132;
const TIFF_TAG_ARTIST:        u16 = 0x013B;
const TIFF_TAG_XMP:           u16 = 0x02BC;
const TIFF_TAG_COPYRIGHT:     u16 = 0x8298;
const TIFF_TAG_EXIF_IFD:      u16 = 0x8769;
const TIFF_TAG_ICC:           u16 = 0x8773;
const TIFF_TAG_GPS_IFD:       u16 = 0x8825;
const TIFF_TAG_DATETIME_ORIG: u16 = 0x9003;
const TIFF_TAG_EXIF_WIDTH:    u16 = 0xA002;
const TIFF_TAG_EXIF_HEIGHT:   u16 = 0xA003;
const TIFF_TAG_INTEROP_IFD:   u16 = 0xA005;

const TIFF_TYPE_SHORT: u16 = 3;
const TIFF_TYPE_LONG:  u16 = 4;
const TIFF_TYPE_IFD:   u16 = 13;

// TIFF 6.0 / EXIF field type byte widths indexed by type code (0 unused, 13 = IFD LONG).
const TIFF_TYPE_SIZES: u8[14] = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8, 4];

struct ExifHeader {
    is_be:    bool = false,
    ifd0_off: i64  = 0,
}

struct ExifEntry {
    tag:      u16 = 0,
    typ:      u16 = 0,
    count:    u32 = 0,
    val_raw:  u32 = 0,
    byte_len: i64 = 0,
    data_off: i64 = 0,
}

checkfree fn exif_u16(buf: const u8[:], off: i64, is_be: bool) -> u16, bool {
    if is_be {
        return read_u16be(buf, off);
    }
    return read_u16le(buf, off);
}

checkfree fn exif_u32(buf: const u8[:], off: i64, is_be: bool) -> u32, bool {
    if is_be {
        return read_u32be(buf, off);
    }
    return read_u32le(buf, off);
}

inline fn exif_write_u16<B>(out: B&, val: u16, is_be: bool) -> bool {
    if is_be {
        return write_u16be(out, val);
    }
    return write_u16le(out, val);
}

inline fn exif_write_u32<B>(out: B&, val: u32, is_be: bool) -> bool {
    if is_be {
        return write_u32be(out, val);
    }
    return write_u32le(out, val);
}

checkfree inline fn exif_patch_u32(buf: u8[:], off: i64, val: u32, is_be: bool) -> bool {
    if is_be {
        return patch_u32be(buf, off, val);
    }
    return patch_u32le(buf, off, val);
}

fn exif_parse_header(tiff: const u8[:]) -> ExifHeader, Status {
    guard tiff.len >= EXIF_HEADER_LEN else { return ExifHeader { .. }, Status.InvalidFormat; }
    var is_be = false;
    if tiff[0] == 'M' && tiff[1] == 'M' {
        is_be = true;
    } else if tiff[0] != 'I' || tiff[1] != 'I' {
        return ExifHeader { .. }, Status.InvalidFormat;
    }

    let magic, ok_m = exif_u16(tiff, 2, is_be);
    guard ok_m && magic == EXIF_TIFF_MAGIC else { return ExifHeader { .. }, Status.InvalidFormat; }

    let raw_off, ok_o = exif_u32(tiff, 4, is_be);
    let ifd0_off: i64 = raw_off;
    guard ok_o && ifd0_off >= EXIF_HEADER_LEN && ifd0_off <= tiff.len - 2 else {
        return ExifHeader { .. }, Status.CorruptedData;
    }
    return ExifHeader { is_be: is_be, ifd0_off: ifd0_off }, Status.Ok;
}
fn exif_parse_entry(tiff: const u8[:], entry_off: i64, is_be: bool) -> ExifEntry, Status {
    guard entry_off >= 0 && entry_off <= tiff.len - EXIF_ENTRY_LEN else {
        return ExifEntry { .. }, Status.CorruptedData;
    }
    let tag, _ = exif_u16(tiff, entry_off, is_be);
    let typ, _ = exif_u16(tiff, entry_off + 2, is_be);
    let count, _ = exif_u32(tiff, entry_off + 4, is_be);
    let val_raw, _ = exif_u32(tiff, entry_off + 8, is_be);

    var byte_len: i64 = 0;
    var data_off: i64 = entry_off + 8;
    if typ >= 1 && typ <= 13 {
        let elem_sz:   i64 = TIFF_TYPE_SIZES[typ as i64];
        let count_i64: i64 = count;
        byte_len = count_i64 * elem_sz;
        if byte_len > 4 {
            let voff: i64 = val_raw;
            guard voff >= EXIF_HEADER_LEN && voff <= tiff.len && byte_len <= tiff.len - voff else {
                return ExifEntry { .. }, Status.CorruptedData;
            }
            data_off = voff;
        }
    }
    return ExifEntry {
        tag:      tag,
        typ:      typ,
        count:    count,
        val_raw:  val_raw,
        byte_len: byte_len,
        data_off: data_off,
    }, Status.Ok;
}

fn exif_entry_scalar_u32(tiff: const u8[:], e: ExifEntry, is_be: bool) -> u32, bool {
    guard e.count == 1 else { return 0, false; }
    if e.typ == TIFF_TYPE_SHORT {
        let v, ok = exif_u16(tiff, e.data_off, is_be);
        return v, ok;
    }
    if e.typ == TIFF_TYPE_LONG || e.typ == TIFF_TYPE_IFD {
        return e.val_raw, true;
    }
    return 0, false;
}

checkfree fn exif_visited_contains(visited: const i64[:], off: i64) -> bool {
    for v in visited {
        if v == off {
            return true;
        }
    }
    return false;
}

checkfree fn exif_slice(buf: const u8[:], off: i64, n: i64) -> const u8[:], bool {
    guard off >= 0 && off <= buf.len && n >= 0 else { return "", false; }
    let tail = buf[off..];
    guard n <= tail.len else { return "", false; }
    return tail[..n], true;
}

fn exif_read_ascii_norm(tiff: const u8[:], e: ExifEntry, out: u8[..256]&) -> bool {
    out.clear();
    let raw, ok = exif_slice(tiff, e.data_off, e.byte_len);
    guard ok && e.byte_len > 0 else { return false; }
    let trimmed = trim_ascii_nul(raw);
    guard trimmed.len > 0 else { return false; }
    let capped = if trimmed.len > 256 { trimmed[..256] } else { trimmed };
    if !cp1251_normalize_text(capped, out) {
        out.clear();
        return false;
    }
    return out.len > 0;
}

checkfree fn exif_split_sub(hay: const u8[:], needle: const u8[:]) -> const u8[:], const u8[:], bool {
    guard needle.len > 0 else { return "", "", false; }
    for i in hay.len {
        let tail = hay[i..];
        guard needle.len <= tail.len else { return "", "", false; }
        if tail[..needle.len] == needle {
            return hay[..i], tail[needle.len..], true;
        }
    }
    return "", "", false;
}

checkfree fn exif_tag_inner(src: const u8[:], open_tag: const u8[:], close_tag: const u8[:]) -> const u8[:], bool {
    let _, after_open, ok1 = exif_split_sub(src, open_tag);
    let _, after_gt, ok2 = exif_split_sub(after_open, ">");
    let body, _, ok3 = exif_split_sub(after_gt, close_tag);
    return body, ok1 && ok2 && ok3;
}

fn exif_extract_xmp_tag(xml: const u8[:], open_tag: const u8[:], close_tag: const u8[:], out: u8[..256]&) -> bool {
    out.clear();
    var inner, ok = exif_tag_inner(xml, open_tag, close_tag);
    guard ok else { return false; }
    let _, _, has_li = exif_split_sub(inner, "<rdf:li");
    if has_li {
        let li_body, li_ok = exif_tag_inner(inner, "<rdf:li", "</rdf:li>");
        guard li_ok else { return false; }
        inner = li_body;
    }
    let cleaned = trim_ascii_nul(inner);
    guard cleaned.len > 0 && cleaned[0] != '<' else { return false; }
    let capped = if cleaned.len > 256 { cleaned[..256] } else { cleaned };
    return cp1251_normalize_text(capped, out) && out.len > 0;
}

fn exif_extract_xmp_summary(xml: const u8[:], bag: TagBag&, meta: TagMeta&) {
    var buf: u8[..256] = [];
    if meta.title_len == 0 && exif_extract_xmp_tag(xml, "<dc:title", "</dc:title>", buf) {
        meta.set_title(buf[..]);
        let _ = bag.set_text("Title", buf[..]);
        meta.found = true;
    }
    if meta.artist_len == 0 && exif_extract_xmp_tag(xml, "<dc:creator", "</dc:creator>", buf) {
        meta.set_artist(buf[..]);
        let _ = bag.set_text("Artist", buf[..]);
        meta.found = true;
    }
}
struct ExifScanResult {
    hdr:          ExifHeader = ExifHeader { .. },
    exif_ifd_off: i64        = 0,
    gps_ifd_off:  i64        = 0,
}

fn exif_validate_one_ifd(
    tiff:          const u8[:],
    ifd_off:       i64,
    is_be:         bool,
    visited:       i64[..8]&,
    total_entries: i64&,
    exif_off:      i64&,
    gps_off:       i64&,
    next_off:      i64&,
) -> Status {
    guard !exif_visited_contains(visited[..], ifd_off) else { return Status.CorruptedData; }
    guard visited.len < EXIF_MAX_IFDS else { return Status.CorruptedData; }
    visited.push(ifd_off);

    let count_u16, ok_c = exif_u16(tiff, ifd_off, is_be);
    guard ok_c else { return Status.CorruptedData; }
    let count: i64 = count_u16;
    guard count <= EXIF_MAX_ENTRIES && total_entries + count <= EXIF_MAX_ENTRIES else {
        return Status.CorruptedData;
    }
    let table_bytes = 2 + count * EXIF_ENTRY_LEN + 4;
    guard ifd_off <= tiff.len - table_bytes else { return Status.CorruptedData; }

    for i in count {
        let e_off = ifd_off + 2 + i * EXIF_ENTRY_LEN;
        let e, st = exif_parse_entry(tiff, e_off, is_be);
        guard st.ok() else { return st; }
        if e.tag == TIFF_TAG_EXIF_IFD || e.tag == TIFF_TAG_GPS_IFD {
            let ptr, ok_p = exif_entry_scalar_u32(tiff, e, is_be);
            guard ok_p && (e.typ == TIFF_TYPE_LONG || e.typ == TIFF_TYPE_IFD) else {
                return Status.CorruptedData;
            }
            let sub: i64 = ptr;
            guard sub >= EXIF_HEADER_LEN && sub <= tiff.len - 2 else { return Status.CorruptedData; }
            guard !exif_visited_contains(visited[..], sub) else { return Status.CorruptedData; }
            if e.tag == TIFF_TAG_EXIF_IFD && exif_off == 0 {
                exif_off = sub;
            } else if e.tag == TIFF_TAG_GPS_IFD && gps_off == 0 {
                gps_off = sub;
            }
        }
    }

    let raw_next, ok_n = exif_u32(tiff, ifd_off + 2 + count * EXIF_ENTRY_LEN, is_be);
    guard ok_n else { return Status.CorruptedData; }
    let n_off: i64 = raw_next;
    if n_off != 0 {
        guard n_off >= EXIF_HEADER_LEN && n_off <= tiff.len - 2 else { return Status.CorruptedData; }
        guard !exif_visited_contains(visited[..], n_off) else { return Status.CorruptedData; }
    }
    next_off = n_off;
    total_entries += count;
    return Status.Ok;
}

fn exif_validate_tiff(tiff: const u8[:]) -> ExifScanResult, Status {
    let hdr, h_st = exif_parse_header(tiff);
    guard h_st.ok() else { return ExifScanResult { .. }, h_st; }

    var visited:       i64[..8] = [];
    var total_entries: i64      = 0;
    var exif_off:      i64      = 0;
    var gps_off:       i64      = 0;
    var next_off:      i64      = 0;

    let st0 = exif_validate_one_ifd(
        tiff, hdr.ifd0_off, hdr.is_be, visited, total_entries, exif_off, gps_off, next_off,
    );
    guard st0.ok() else { return ExifScanResult { .. }, st0; }

    var dummy_e:  i64 = 0;
    var dummy_g:  i64 = 0;
    var sub_next: i64 = 0;
    if exif_off != 0 {
        let ste = exif_validate_one_ifd(
            tiff, exif_off, hdr.is_be, visited, total_entries, dummy_e, dummy_g, sub_next,
        );
        guard ste.ok() else { return ExifScanResult { .. }, ste; }
    }
    if gps_off != 0 {
        let stg = exif_validate_one_ifd(
            tiff, gps_off, hdr.is_be, visited, total_entries, dummy_e, dummy_g, sub_next,
        );
        guard stg.ok() else { return ExifScanResult { .. }, stg; }
    }
    var cur_next = next_off;
    while cur_next != 0 {
        var step_next: i64 = 0;
        let stn = exif_validate_one_ifd(
            tiff, cur_next, hdr.is_be, visited, total_entries, dummy_e, dummy_g, step_next,
        );
        guard stn.ok() else { return ExifScanResult { .. }, stn; }
        cur_next = step_next;
    }

    return ExifScanResult { hdr: hdr, exif_ifd_off: exif_off, gps_ifd_off: gps_off }, Status.Ok;
}
struct ExifExtractAcc {
    ifd0_w:     u32       = 0,
    ifd0_h:     u32       = 0,
    exif_w:     u32       = 0,
    exif_h:     u32       = 0,
    saw_artist: bool      = false,
    make_buf:   u8[..128] = [],
    dt_buf:     u8[..32]  = [],
    dto_buf:    u8[..32]  = [],
}

fn exif_copy_once<B>(dst: B&, txt: const u8[:]) {
    guard dst.len == 0 else { return; }
    let src = if txt.len > dst.cap { txt[..dst.cap] } else { txt };
    if dst.cap - dst.len >= src.len { dst.append(src); }
}

fn exif_apply_text(tag: u16, txt: const u8[:], bag: TagBag&, meta: TagMeta&, acc: ExifExtractAcc&) {
    if tag == TIFF_TAG_DESC {
        let _ = bag.set_text("ImageDescription", txt);
        if meta.title_len == 0 { meta.set_title(txt); }
    } else if tag == TIFF_TAG_MAKE {
        let _ = bag.set_text("Make", txt);
        exif_copy_once(acc.make_buf, txt);
    } else if tag == TIFF_TAG_MODEL {
        let _ = bag.set_text("Model", txt);
    } else if tag == TIFF_TAG_SOFTWARE {
        let _ = bag.set_text("Software", txt);
        if meta.encoder_len == 0 { meta.set_encoder(txt); }
    } else if tag == TIFF_TAG_DATETIME {
        let _ = bag.set_text("DateTime", txt);
        exif_copy_once(acc.dt_buf, txt);
    } else if tag == TIFF_TAG_ARTIST {
        let _ = bag.set_text("Artist", txt);
        acc.saw_artist = true;
        if meta.artist_len == 0 { meta.set_artist(txt); }
    } else if tag == TIFF_TAG_COPYRIGHT {
        let _ = bag.set_text("Copyright", txt);
    } else if tag == TIFF_TAG_DATETIME_ORIG {
        let _ = bag.set_text("DateTimeOriginal", txt);
        exif_copy_once(acc.dto_buf, txt);
    }
}

fn exif_is_text_tag(tag: u16) -> bool {
    return tag == TIFF_TAG_DESC
        || tag == TIFF_TAG_MAKE
        || tag == TIFF_TAG_MODEL
        || tag == TIFF_TAG_SOFTWARE
        || tag == TIFF_TAG_DATETIME
        || tag == TIFF_TAG_ARTIST
        || tag == TIFF_TAG_COPYRIGHT
        || tag == TIFF_TAG_DATETIME_ORIG;
}

fn exif_scan_ifd_tags(
    tiff:    const u8[:],
    ifd_off: i64,
    is_be:   bool,
    is_ifd0: bool,
    bag:     TagBag&,
    meta:    TagMeta&,
    acc:     ExifExtractAcc&,
) {
    let count_u16, _ = exif_u16(tiff, ifd_off, is_be);
    let count: i64 = count_u16;
    var str_buf: u8[..256] = [];

    for i in count {
        let e, _ = exif_parse_entry(tiff, ifd_off + 2 + i * EXIF_ENTRY_LEN, is_be);
        if e.tag == TIFF_TAG_WIDTH {
            let v, ok = exif_entry_scalar_u32(tiff, e, is_be);
            if ok && v > 0 && acc.ifd0_w == 0 { acc.ifd0_w = v; }
        } else if e.tag == TIFF_TAG_HEIGHT {
            let v, ok = exif_entry_scalar_u32(tiff, e, is_be);
            if ok && v > 0 && acc.ifd0_h == 0 { acc.ifd0_h = v; }
        } else if e.tag == TIFF_TAG_EXIF_WIDTH {
            let v, ok = exif_entry_scalar_u32(tiff, e, is_be);
            if ok && v > 0 && acc.exif_w == 0 { acc.exif_w = v; }
        } else if e.tag == TIFF_TAG_EXIF_HEIGHT {
            let v, ok = exif_entry_scalar_u32(tiff, e, is_be);
            if ok && v > 0 && acc.exif_h == 0 { acc.exif_h = v; }
        } else if is_ifd0 && e.tag == TIFF_TAG_ORIENTATION {
            let v, ok = exif_entry_scalar_u32(tiff, e, is_be);
            meta.orientation = if ok && v >= 1 && v <= 8 { v as! u8 } else { 0 };
        } else if e.tag == TIFF_TAG_XMP {
            meta.has_xmp = true;
            let xmp, ok = exif_slice(tiff, e.data_off, e.byte_len);
            if ok && e.byte_len > 0 {
                exif_extract_xmp_summary(xmp, bag, meta);
            }
        } else if e.tag == TIFF_TAG_ICC {
            meta.has_icc = true;
        } else if exif_is_text_tag(e.tag) && exif_read_ascii_norm(tiff, e, str_buf) {
            exif_apply_text(e.tag, str_buf[..], bag, meta, acc);
        }
    }
}
// Parses TIFF / EXIF IFD0, ExifIFD (0x8769), and GPSInfoIFD (0x8825) into `bag` and `meta`.
// Rejects forged IFD cycles (> 8 IFDs / > 128 entries) and out-of-bounds offsets fail-closed.
//
// Example:
//   // "MM\x00\x2A..." with Orientation=6 -> meta.has_exif == true, meta.orientation == 6
fn exif_read_into(tiff_bytes: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let scan, st = exif_validate_tiff(tiff_bytes);
    guard st.ok() else { return st; }

    var acc = ExifExtractAcc { .. };
    exif_scan_ifd_tags(tiff_bytes, scan.hdr.ifd0_off, scan.hdr.is_be, true, bag, meta, acc);
    if scan.exif_ifd_off != 0 {
        exif_scan_ifd_tags(tiff_bytes, scan.exif_ifd_off, scan.hdr.is_be, false, bag, meta, acc);
    }

    if !acc.saw_artist && meta.artist_len == 0 && acc.make_buf.len > 0 {
        meta.set_artist(acc.make_buf[..]);
    }
    if meta.year_len == 0 {
        if acc.dto_buf.len >= 4 {
            meta.set_year(acc.dto_buf[..4]);
        } else if acc.dto_buf.len > 0 {
            meta.set_year(acc.dto_buf[..]);
        } else if acc.dt_buf.len >= 4 {
            meta.set_year(acc.dt_buf[..4]);
        }
    }
    let w = if acc.ifd0_w > 0 { acc.ifd0_w } else { acc.exif_w };
    let h = if acc.ifd0_h > 0 { acc.ifd0_h } else { acc.exif_h };
    if meta.width == 0 && w > 0 { meta.width = w; }
    if meta.height == 0 && h > 0 { meta.height = h; }

    meta.has_exif = true;
    if scan.gps_ifd_off != 0 {
        meta.has_gps = true;
    }
    meta.found = true;
    return Status.Ok;
}

// Parses standalone TIFF container bytes into `bag` and `meta`, setting `ContainerKind.Tiff`.
//
// Example:
//   // "II\x2A\x00..." -> Status.Ok, meta.container == ContainerKind.Tiff, meta.media_kind == MediaKind.Image
fn tiff_read_into(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    if src.len == 0 { return Status.NeedMore; }
    if src.len == 1 {
        if src[0] == 'I' || src[0] == 'M' { return Status.NeedMore; }
        return Status.InvalidFormat;
    }
    let is_le = src[0] == 'I' && src[1] == 'I';
    let is_be = src[0] == 'M' && src[1] == 'M';
    if !is_le && !is_be { return Status.InvalidFormat; }
    if src.len < EXIF_HEADER_LEN { return Status.NeedMore; }

    let st = exif_read_into(src, bag, meta);
    guard st.ok() else { return st; }
    meta.container = ContainerKind.Tiff;
    meta.media_kind = MediaKind.Image;
    meta.found = true;
    return Status.Ok;
}

// Emits a minimal 26-byte 1-tag Orientation-only TIFF header and IFD0 into `out`.
// Rolls back `out` via `defer` on capacity overflow or invalid orientation outside `1..8`.
fn exif_build_orientation_only<B>(orientation: u8, be: bool, out: B&) -> Status {
    guard orientation >= 1 && orientation <= 8 else { return Status.InvalidFormat; }
    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }
    guard out.cap - out.len >= EXIF_MIN_OOB_LEN else { return Status.BufferTooSmall; }

    if be {
        out.push('M');
        out.push('M');
    } else {
        out.push('I');
        out.push('I');
    }
    guard exif_write_u16(out, EXIF_TIFF_MAGIC, be) else { return Status.BufferTooSmall; }
    guard exif_write_u32(out, EXIF_HEADER_LEN as! u32, be) else { return Status.BufferTooSmall; }
    guard exif_write_u16(out, 1, be) else { return Status.BufferTooSmall; }
    guard exif_write_u16(out, TIFF_TAG_ORIENTATION, be) else { return Status.BufferTooSmall; }
    guard exif_write_u16(out, TIFF_TYPE_SHORT, be) else { return Status.BufferTooSmall; }
    guard exif_write_u32(out, 1, be) else { return Status.BufferTooSmall; }
    guard exif_write_u16(out, orientation as u16, be) else { return Status.BufferTooSmall; }
    guard exif_write_u16(out, 0, be) else { return Status.BufferTooSmall; }
    guard exif_write_u32(out, 0, be) else { return Status.BufferTooSmall; }

    committed = true;
    return Status.Ok;
}
fn exif_find_orientation(tiff: const u8[:], ifd0_off: i64, is_be: bool) -> u8 {
    let count_u16, _ = exif_u16(tiff, ifd0_off, is_be);
    let count: i64 = count_u16;
    for i in count {
        let e, _ = exif_parse_entry(tiff, ifd0_off + 2 + i * EXIF_ENTRY_LEN, is_be);
        if e.tag == TIFF_TAG_ORIENTATION {
            let v, ok = exif_entry_scalar_u32(tiff, e, is_be);
            if ok && v >= 1 && v <= 8 {
                return v as! u8;
            }
            return 0;
        }
    }
    return 0;
}

fn exif_write_ifd_block<B>(
    tiff:    const u8[:],
    ifd_off: i64,
    base:    i64,
    is_be:   bool,
    drop_a:  u16,
    drop_b:  u16,
    out:     B&,
) -> i64, Status {
    let count_u16, _ = exif_u16(tiff, ifd_off, is_be);
    let count: i64 = count_u16;
    var kept: i64 = 0;
    for i in count {
        let tag, _ = exif_u16(tiff, ifd_off + 2 + i * EXIF_ENTRY_LEN, is_be);
        if tag != drop_a && tag != drop_b {
            kept += 1;
        }
    }

    guard exif_write_u16(out, kept as! u16, is_be) else { return -1, Status.BufferTooSmall; }
    let entries_out_off = out.len;
    for i in count {
        let e_off = ifd_off + 2 + i * EXIF_ENTRY_LEN;
        let tag, _ = exif_u16(tiff, e_off, is_be);
        if tag == drop_a || tag == drop_b { continue; }
        let raw, ok = exif_slice(tiff, e_off, EXIF_ENTRY_LEN);
        guard ok && out.cap - out.len >= EXIF_ENTRY_LEN else { return -1, Status.BufferTooSmall; }
        out.append(raw);
    }
    guard exif_write_u32(out, 0, is_be) else { return -1, Status.BufferTooSmall; }

    var exif_slot_off: i64 = -1;
    var k:             i64 = 0;
    for i in count {
        let e_off = ifd_off + 2 + i * EXIF_ENTRY_LEN;
        let e, _ = exif_parse_entry(tiff, e_off, is_be);
        if e.tag == drop_a || e.tag == drop_b { continue; }
        let slot_off = entries_out_off + k * EXIF_ENTRY_LEN + 8;
        k += 1;
        if e.tag == TIFF_TAG_EXIF_IFD {
            exif_slot_off = slot_off;
        } else if e.byte_len > 4 {
            if ((out.len - base) & 1) != 0 {
                guard out.cap - out.len >= 1 else { return -1, Status.BufferTooSmall; }
                out.push(0);
            }
            let rel_off: u32 = (out.len - base) as! u32;
            let raw, ok = exif_slice(tiff, e.data_off, e.byte_len);
            guard ok && out.cap - out.len >= e.byte_len else { return -1, Status.BufferTooSmall; }
            out.append(raw);
            let _ = exif_patch_u32(out[..], slot_off, rel_off, is_be);
        }
    }
    return exif_slot_off, Status.Ok;
}

// Rebuilds or strips TIFF / EXIF metadata according to `opts` into bounded buffer `out`.
// - `opts.strip_privacy`: emits nothing if orientation <= 1, or a <= 26-byte Orientation-only IFD if `2..8`.
// - `opts.strip_gps_only`: omits GPSInfoIFD (0x8825) while keeping IFD0 and ExifIFD intact.
// Rolls back `out` via `defer` on malformed TIFF input or buffer overflow.
//
// Example:
//   // strip_privacy on Orientation=6 TIFF -> writes 26-byte Orientation-only TIFF, Status.Ok
fn exif_strip_tiff<B>(tiff_bytes: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let scan, st = exif_validate_tiff(tiff_bytes);
    guard st.ok() else { return st; }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    if opts.strip_privacy {
        let orient = exif_find_orientation(tiff_bytes, scan.hdr.ifd0_off, scan.hdr.is_be);
        if orient <= 1 {
            committed = true;
            return Status.Ok;
        }
        let bst = exif_build_orientation_only(orient, scan.hdr.is_be, out);
        guard bst.ok() else { return bst; }
        committed = true;
        return Status.Ok;
    }

    if !opts.strip_gps_only {
        guard out.cap - out.len >= tiff_bytes.len else { return Status.BufferTooSmall; }
        out.append(tiff_bytes);
        committed = true;
        return Status.Ok;
    }

    guard tiff_bytes.len >= EXIF_HEADER_LEN else { return Status.InvalidFormat; }
    guard out.cap - out.len >= EXIF_HEADER_LEN else { return Status.BufferTooSmall; }
    out.append(tiff_bytes[..4]);
    guard exif_write_u32(out, EXIF_HEADER_LEN as! u32, scan.hdr.is_be) else {
        return Status.BufferTooSmall;
    }

    let exif_slot, st0 = exif_write_ifd_block(
        tiff_bytes, scan.hdr.ifd0_off, saved_len, scan.hdr.is_be,
        TIFF_TAG_GPS_IFD, TIFF_TAG_INTEROP_IFD, out,
    );
    guard st0.ok() else { return st0; }

    if scan.exif_ifd_off != 0 && exif_slot >= 0 {
        if ((out.len - saved_len) & 1) != 0 {
            guard out.cap - out.len >= 1 else { return Status.BufferTooSmall; }
            out.push(0);
        }
        let exif_rel: u32 = (out.len - saved_len) as! u32;
        let _ = exif_patch_u32(out[..], exif_slot, exif_rel, scan.hdr.is_be);
        let _, ste = exif_write_ifd_block(
            tiff_bytes, scan.exif_ifd_off, saved_len, scan.hdr.is_be,
            TIFF_TAG_GPS_IFD, TIFF_TAG_INTEROP_IFD, out,
        );
        guard ste.ok() else { return ste; }
    }

    committed = true;
    return Status.Ok;
}
