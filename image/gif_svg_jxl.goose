// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose GIF87a/89a, SVG, and JPEG XL (JXL) metadata readers and lossless privacy strippers.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import image.exif;

const GIF_SIG_LEN:        i64         = 6;
const GIF_LSD_LEN:        i64         = 7;
const GIF_IMG_DESC_LEN:   i64         = 10;
const GIF_EXT_INTRO:      u8          = 0x21;
const GIF_IMG_INTRO:      u8          = 0x2C;
const GIF_TRAILER:        u8          = 0x3B;
const GIF_EXT_PLAIN_TEXT: u8          = 0x01;
const GIF_EXT_GCE:        u8          = 0xF9;
const GIF_EXT_COMMENT:    u8          = 0xFE;
const GIF_EXT_APP:        u8          = 0xFF;
const GIF_APP_ID_LEN:     i64         = 11;
const GIF_SIG_87A:        const u8[:] = "GIF87a";
const GIF_SIG_89A:        const u8[:] = "GIF89a";
const GIF_APP_XMP:        const u8[:] = "XMP DataXMP";
const GIF_APP_NETSCAPE:   const u8[:] = "NETSCAPE2.0";
const GIF_APP_ANIMEXTS:   const u8[:] = "ANIMEXTS1.0";

const SVG_DETECT_WINDOW: i64         = 512;
const SVG_UTF8_BOM:      u8[3]       = [0xEF, 0xBB, 0xBF];
const SVG_TAG_OPEN:      const u8[:] = "<svg";
const SVG_TAG_CLOSE:     const u8[:] = "</svg";
const SVG_XML_DECL:      const u8[:] = "<?xml";

const JXL_NAKED_0:        u8     = 0xFF;
const JXL_NAKED_1:        u8     = 0x0A;
const JXL_CONTAINER_SIG:  u8[12] = [0x00, 0x00, 0x00, 0x0C, 'J', 'X', 'L', ' ', 0x0D, 0x0A, 0x87, 0x0A];
const JXL_BOX_HDR_SIZE:   i64    = 8;
const JXL_LARGE_BOX_SIZE: i64    = 16;
const JXL_MAX_I64_U64:    u64    = 9_223_372_036_854_775_807;
const JXL_BOX_EXIF:       u32    = 0x45786966; // "Exif"
const JXL_BOX_XML:        u32    = 0x786D6C20; // "xml "
const JXL_BOX_BROB:       u32    = 0x62726F62; // "brob"

checkfree inline fn img_slice(src: const u8[:], start: i64, end: i64) -> const u8[:] {
    guard start >= 0 && start <= end && end <= src.len else { return ""; }
    return src[start..end];
}

checkfree fn img_byte(src: const u8[:], pos: i64) -> u8, bool {
    guard pos >= 0 && pos < src.len else { return 0, false; }
    return src[pos], true;
}

fn img_append_checked<B>(out: B&, data: const u8[:]) -> Status {
    guard out.cap - out.len >= data.len else { return Status.BufferTooSmall; }
    out.append(data);
    return Status.Ok;
}

checkfree fn img_find_sub(hay: const u8[:], start: i64, needle: const u8[:]) -> i64, bool {
    guard start >= 0 && start <= hay.len && needle.len > 0 else { return -1, false; }
    if needle.len > hay.len - start { return -1, false; }
    let limit = hay.len - needle.len + 1;
    for i in start..limit {
        let seg = img_slice(hay, i, i + needle.len);
        if seg == needle {
            return i, true;
        }
    }
    return -1, false;
}

checkfree fn img_find_sub_ci(hay: const u8[:], start: i64, needle: const u8[:]) -> i64, bool {
    guard start >= 0 && start <= hay.len && needle.len > 0 else { return -1, false; }
    if needle.len > hay.len - start { return -1, false; }
    let limit = hay.len - needle.len + 1;
    for i in start..limit {
        let seg = img_slice(hay, i, i + needle.len);
        if ascii_ieq(seg, needle) {
            return i, true;
        }
    }
    return -1, false;
}

// ============================================================================
// GIF87a / GIF89a
// ============================================================================

checkfree fn gif_check_header(src: const u8[:]) -> Status {
    if src.len == 0 { return Status.NeedMore; }
    if src.len < GIF_SIG_LEN {
        if is_partial_prefix(src, GIF_SIG_87A) || is_partial_prefix(src, GIF_SIG_89A) {
            return Status.NeedMore;
        }
        return Status.InvalidFormat;
    }
    let sig = img_slice(src, 0, GIF_SIG_LEN);
    if sig != GIF_SIG_87A && sig != GIF_SIG_89A {
        return Status.InvalidFormat;
    }
    if src.len < GIF_SIG_LEN + GIF_LSD_LEN {
        return Status.NeedMore;
    }
    return Status.Ok;
}

checkfree fn gif_color_table_bytes(packed: u8) -> i64 {
    if (packed & 0x80) == 0 {
        return 0;
    }
    let bits: i64 = (packed & 0x07) as i64 + 1;
    return 3 * (1 << bits);
}

fn gif_skip_subblocks(src: const u8[:], pos: i64&) -> Status {
    loop {
        let sub_len_u8, ok = img_byte(src, pos);
        guard ok else { return Status.NeedMore; }
        pos += 1;
        let sub_len: i64 = sub_len_u8;
        if sub_len == 0 {
            return Status.Ok;
        }
        guard pos <= src.len && sub_len <= src.len - pos else {
            return Status.NeedMore;
        }
        pos += sub_len;
    }
}

fn gif_collect_subblocks<B>(src: const u8[:], pos: i64&, out: B&) -> Status {
    loop {
        let sub_len_u8, ok = img_byte(src, pos);
        guard ok else { return Status.NeedMore; }
        pos += 1;
        let sub_len: i64 = sub_len_u8;
        if sub_len == 0 {
            return Status.Ok;
        }
        guard pos <= src.len && sub_len <= src.len - pos else {
            return Status.NeedMore;
        }
        let room = out.cap - out.len;
        if room > 0 {
            let take = min(sub_len, room);
            out.append(img_slice(src, pos, pos + take));
        }
        pos += sub_len;
    }
}

fn gif_skip_image(src: const u8[:], pos: i64&) -> Status {
    guard pos >= 0 && pos <= src.len && GIF_IMG_DESC_LEN <= src.len - pos else {
        return Status.NeedMore;
    }
    let packed, _ = img_byte(src, pos + 9);
    pos += GIF_IMG_DESC_LEN;
    let lct_bytes = gif_color_table_bytes(packed);
    guard lct_bytes <= src.len - pos else { return Status.NeedMore; }
    pos += lct_bytes;
    guard pos < src.len else { return Status.NeedMore; }
    pos += 1; // LZW minimum code size
    return gif_skip_subblocks(src, pos);
}

fn gif_handle_comment(src: const u8[:], pos: i64&, bag: TagBag&, meta: TagMeta&) -> Status {
    var raw: u8[..256] = [];
    let st = gif_collect_subblocks(src, pos, raw);
    guard st.ok() else { return st; }

    let trimmed = trim_ascii_nul(raw[..]);
    guard trimmed.len > 0 else { return Status.Ok; }
    var norm: u8[..256] = [];
    if cp1251_normalize_text(trimmed, norm) && norm.len > 0 {
        let _ = bag.set_text("COMMENT", norm[..]);
        if meta.comment_len == 0 {
            meta.set_comment(norm[..]);
        }
        meta.found = true;
    }
    return Status.Ok;
}

fn gif_collect_subblocks_fixed(src: const u8[:], pos: i64&, dst: u8[:], written: i64&) -> Status {
    var w: i64 = 0;
    loop {
        let sub_len_u8, ok = img_byte(src, pos);
        guard ok else { written = w; return Status.NeedMore; }
        pos += 1;
        let sub_len: i64 = sub_len_u8;
        if sub_len == 0 {
            written = w;
            return Status.Ok;
        }
        guard pos <= src.len && sub_len <= src.len - pos else {
            written = w;
            return Status.NeedMore;
        }
        let room = dst.len - w;
        if room > 0 && w >= 0 && w <= dst.len {
            let take = min(sub_len, room);
            let dst_end = w + take;
            guard w >= 0 && w <= dst_end && dst_end <= dst.len else {
                written = w;
                return Status.CorruptedData;
            }
            dst[w..dst_end].copy_from(img_slice(src, pos, pos + take));
            w = dst_end;
        }
        pos += sub_len;
    }
}

fn gif_handle_app_ext(src: const u8[:], pos: i64&, bag: TagBag&, meta: TagMeta&) -> Status {
    let hdr_len_u8, ok = img_byte(src, pos);
    guard ok else { return Status.NeedMore; }
    let hdr_len: i64 = hdr_len_u8;
    if hdr_len != GIF_APP_ID_LEN {
        return gif_skip_subblocks(src, pos);
    }
    guard pos <= src.len && 1 + GIF_APP_ID_LEN <= src.len - pos else {
        return Status.NeedMore;
    }
    let app_id = img_slice(src, pos + 1, pos + 1 + GIF_APP_ID_LEN);
    pos += 1 + GIF_APP_ID_LEN;

    if app_id == GIF_APP_XMP {
        var xmp_buf: u8[2048] = [0; 2048];
        var xmp_len: i64      = 0;
        let st = gif_collect_subblocks_fixed(src, pos, xmp_buf[..], xmp_len);
        guard st.ok() else { return st; }
        meta.has_xmp = true;
        meta.found = true;
        exif_extract_xmp_summary(img_slice(xmp_buf[..], 0, xmp_len), bag, meta);
        return Status.Ok;
    }
    return gif_skip_subblocks(src, pos);
}

// Parses GIF87a/89a Logical Screen Descriptor dimensions, Comment Extensions (0x21 0xFE),
// and XMP Application Extensions (0x21 0xFF "XMP DataXMP") while walking all blocks cleanly.
// Rolls back `meta` and `bag` via `defer` on truncated or malformed input.
//
// Example:
//   // "GIF89a" + LSD(320x240) + 0x21 0xFE Comment + 0x3B -> Status.Ok, ContainerKind.Gif
fn gif_read_into(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let h_st = gif_check_header(src);
    guard h_st.ok() else { return h_st; }

    let saved_meta = meta;
    let saved_fields = bag.fields.len;
    let saved_arena = bag.arena.len;
    let saved_trunc = bag.truncated;
    var committed = false;
    defer if !committed {
        meta = saved_meta;
        bag.fields.resize(saved_fields);
        bag.arena.resize(saved_arena);
        bag.truncated = saved_trunc;
    }

    let w, _ = read_u16le(src, 6);
    let h, _ = read_u16le(src, 8);
    let packed, _ = img_byte(src, 10);
    let gct_bytes = gif_color_table_bytes(packed);
    var pos: i64 = GIF_SIG_LEN + GIF_LSD_LEN;
    guard gct_bytes <= src.len - pos else { return Status.NeedMore; }
    pos += gct_bytes;

    if w > 0 { meta.width = w; }
    if h > 0 { meta.height = h; }

    loop {
        let intro, ok = img_byte(src, pos);
        guard ok else { return Status.NeedMore; }
        if intro == GIF_TRAILER {
            pos += 1;
            break;
        }
        if intro == GIF_IMG_INTRO {
            let ist = gif_skip_image(src, pos);
            guard ist.ok() else { return ist; }
            continue;
        }
        if intro == GIF_EXT_INTRO {
            let label, ok_l = img_byte(src, pos + 1);
            guard ok_l else { return Status.NeedMore; }
            pos += 2;
            if label == GIF_EXT_COMMENT {
                let cst = gif_handle_comment(src, pos, bag, meta);
                guard cst.ok() else { return cst; }
            } else if label == GIF_EXT_APP {
                let ast = gif_handle_app_ext(src, pos, bag, meta);
                guard ast.ok() else { return ast; }
            } else {
                let sst = gif_skip_subblocks(src, pos);
                guard sst.ok() else { return sst; }
            }
            continue;
        }
        return Status.CorruptedData;
    }

    meta.container = ContainerKind.Gif;
    meta.media_kind = MediaKind.Image;
    meta.found = true;
    committed = true;
    return Status.Ok;
}

fn gif_is_loop_app_ext(src: const u8[:], sub_start: i64) -> bool {
    let hdr_len_u8, ok = img_byte(src, sub_start);
    let hdr_len: i64 = hdr_len_u8;
    guard ok && hdr_len == GIF_APP_ID_LEN else { return false; }
    guard sub_start <= src.len && 1 + GIF_APP_ID_LEN <= src.len - sub_start else { return false; }
    let app_id = img_slice(src, sub_start + 1, sub_start + 1 + GIF_APP_ID_LEN);
    return app_id == GIF_APP_NETSCAPE || app_id == GIF_APP_ANIMEXTS;
}

// Losslessly copies GIF87a/89a header, GCT, GCE (0x21 0xF9), NETSCAPE2.0/ANIMEXTS1.0 loop
// extensions, Image Descriptors + LCT + LZW sub-blocks, Plain Text, and trailer (0x3B) bit-exact
// while dropping Comment (0x21 0xFE) and XMP/metadata Application Extensions under `strip_privacy`.
// Rolls back `out` via `defer` on malformed/truncated input or buffer overflow.
//
// Example:
//   // WriteOpts { strip_privacy: true, .. } -> drops 0x21 0xFE and XMP AppExt, keeps NETSCAPE2.0
fn gif_strip_privacy<B>(src: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let h_st = gif_check_header(src);
    guard h_st.ok() else { return h_st; }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    let packed, _ = img_byte(src, 10);
    let gct_bytes = gif_color_table_bytes(packed);
    var pos: i64 = GIF_SIG_LEN + GIF_LSD_LEN;
    guard gct_bytes <= src.len - pos else { return Status.NeedMore; }
    pos += gct_bytes;

    let hdr_st = img_append_checked(out, img_slice(src, 0, pos));
    guard hdr_st.ok() else { return hdr_st; }

    loop {
        let block_start = pos;
        let intro, ok = img_byte(src, pos);
        guard ok else { return Status.NeedMore; }
        if intro == GIF_TRAILER {
            pos += 1;
            let tst = img_append_checked(out, img_slice(src, block_start, pos));
            guard tst.ok() else { return tst; }
            break;
        }
        if intro == GIF_IMG_INTRO {
            let ist = gif_skip_image(src, pos);
            guard ist.ok() else { return ist; }
            let wst = img_append_checked(out, img_slice(src, block_start, pos));
            guard wst.ok() else { return wst; }
            continue;
        }
        if intro == GIF_EXT_INTRO {
            let label, ok_l = img_byte(src, pos + 1);
            guard ok_l else { return Status.NeedMore; }
            pos += 2;
            var keep = false;
            if label == GIF_EXT_GCE || label == GIF_EXT_PLAIN_TEXT {
                keep = true;
            } else if label == GIF_EXT_APP {
                if gif_is_loop_app_ext(src, pos) {
                    keep = true;
                } else {
                    keep = !opts.strip_privacy && opts.preserve_unknown;
                }
            } else if label == GIF_EXT_COMMENT {
                keep = !opts.strip_privacy;
            } else {
                keep = !opts.strip_privacy && opts.preserve_unknown;
            }
            let sst = gif_skip_subblocks(src, pos);
            guard sst.ok() else { return sst; }
            if keep {
                let wst = img_append_checked(out, img_slice(src, block_start, pos));
                guard wst.ok() else { return wst; }
            }
            continue;
        }
        return Status.CorruptedData;
    }

    committed = true;
    return Status.Ok;
}

// ============================================================================
// SVG
// ============================================================================

checkfree inline fn svg_is_ws(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\r' || b == '\n';
}

checkfree inline fn svg_is_tag_delim(b: u8) -> bool {
    return svg_is_ws(b) || b == '>' || b == '/' || b == ':';
}

checkfree fn svg_skip_bom(src: const u8[:]) -> i64 {
    if src.len >= 3 && src[0] == SVG_UTF8_BOM[0] && src[1] == SVG_UTF8_BOM[1] && src[2] == SVG_UTF8_BOM[2] {
        return 3;
    }
    return 0;
}

checkfree fn svg_skip_ws(src: const u8[:], start: i64) -> i64 {
    guard start >= 0 && start <= src.len else { return src.len; }
    var i = start;
    for k in start..src.len {
        if !svg_is_ws(src[k]) {
            break;
        }
        i = k + 1;
    }
    return i;
}

checkfree fn svg_tag_matches_at(src: const u8[:], pos: i64, tag: const u8[:]) -> bool {
    guard pos >= 0 && pos <= src.len && tag.len <= src.len - pos else { return false; }
    let seg = img_slice(src, pos, pos + tag.len);
    guard ascii_ieq(seg, tag) else { return false; }
    if pos + tag.len == src.len {
        return true;
    }
    let next_b, _ = img_byte(src, pos + tag.len);
    return svg_is_tag_delim(next_b) || next_b == '?';
}

// Detects SVG documents with optional UTF-8 BOM + ASCII whitespace + `<svg`
// or `<?xml` followed by `<svg` within the first 512 bytes.
//
// Example:
//   svg_detect("\xEF\xBB\xBF<?xml version=\"1.0\"?><svg width=\"10\"/>") == true
checkfree fn svg_detect(src: const u8[:]) -> bool {
    let limit = min(src.len, SVG_DETECT_WINDOW);
    let head = img_slice(src, 0, limit);
    let pos = svg_skip_ws(head, svg_skip_bom(head));
    if svg_tag_matches_at(head, pos, SVG_TAG_OPEN) {
        return true;
    }
    if svg_tag_matches_at(head, pos, SVG_XML_DECL) {
        let scan_limit = head.len - SVG_TAG_OPEN.len + 1;
        if pos + SVG_XML_DECL.len <= scan_limit {
            for i in (pos + SVG_XML_DECL.len)..scan_limit {
                if svg_tag_matches_at(head, i, SVG_TAG_OPEN) {
                    return true;
                }
            }
        }
    }
    return false;
}

checkfree fn svg_validate_prefix(src: const u8[:]) -> Status {
    if src.len == 0 { return Status.NeedMore; }
    if src.len < 3 && is_partial_prefix(src, SVG_UTF8_BOM[..]) {
        return Status.NeedMore;
    }
    let pos = svg_skip_ws(src, svg_skip_bom(src));
    if pos >= src.len { return Status.NeedMore; }
    if svg_detect(src) { return Status.Ok; }

    let tail = img_slice(src, pos, src.len);
    if is_partial_prefix(tail, SVG_TAG_OPEN) || is_partial_prefix(tail, SVG_XML_DECL) {
        return Status.NeedMore;
    }
    if svg_tag_matches_at(src, pos, SVG_XML_DECL) && src.len < SVG_DETECT_WINDOW {
        return Status.NeedMore;
    }
    return Status.InvalidFormat;
}

checkfree fn svg_find_tag_end(src: const u8[:], start: i64) -> i64, bool, bool {
    guard start >= 0 && start <= src.len else { return -1, false, false; }
    var quote: u8 = 0;
    for i in start..src.len {
        let b = src[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
            continue;
        }
        if b == '"' || b == '\'' {
            quote = b;
            continue;
        }
        if b == '>' {
            let prev, ok_p = img_byte(src, i - 1);
            let self_close = i > start && ok_p && prev == '/';
            return i, self_close, true;
        }
    }
    return -1, false, false;
}

checkfree fn svg_find_open_tag(src: const u8[:], start: i64) -> i64, i64, bool, Status {
    var pos = start;
    loop {
        guard pos < src.len else { return -1, -1, false, Status.NeedMore; }
        let lt, ok_lt = img_find_sub(src, pos, "<");
        guard ok_lt else { return -1, -1, false, Status.NeedMore; }

        if lt + 4 <= src.len && img_slice(src, lt, lt + 4) == "<!--" {
            let end_c, ok_c = img_find_sub(src, lt + 4, "-->");
            guard ok_c else { return -1, -1, false, Status.NeedMore; }
            pos = end_c + 3;
            continue;
        }
        if lt + 2 <= src.len && img_slice(src, lt, lt + 2) == "<?" {
            let end_p, ok_p = img_find_sub(src, lt + 2, "?>");
            guard ok_p else { return -1, -1, false, Status.NeedMore; }
            pos = end_p + 2;
            continue;
        }
        if lt + 2 <= src.len && img_slice(src, lt, lt + 2) == "<!" {
            let end_d, ok_d = img_find_sub(src, lt + 2, ">");
            guard ok_d else { return -1, -1, false, Status.NeedMore; }
            pos = end_d + 1;
            continue;
        }
        if svg_tag_matches_at(src, lt, SVG_TAG_OPEN) {
            let gt, self_close, ok_gt = svg_find_tag_end(src, lt + SVG_TAG_OPEN.len);
            guard ok_gt else { return -1, -1, false, Status.NeedMore; }
            return lt, gt, self_close, Status.Ok;
        }
        return -1, -1, false, Status.InvalidFormat;
    }
}

fn svg_parse_px(raw: const u8[:]) -> u32, bool {
    let s = trim_ascii_nul(raw);
    guard s.len > 0 else { return 0, false; }
    var pos: i64 = 0;
    var val: i64 = 0;
    var saw_digit = false;
    for &b, i in s {
        if b < '0' || b > '9' { break; }
        saw_digit = true;
        val = val * 10 + (b - '0');
        if val > 0xFFFFFFFF { val = 0xFFFFFFFF; }
        pos = i + 1;
    }
    guard saw_digit else { return 0, false; }
    let dot_b, has_dot = img_byte(s, pos);
    if has_dot && dot_b == '.' {
        pos += 1;
        let frac = img_slice(s, pos, s.len);
        for &b in frac {
            if b < '0' || b > '9' { break; }
            pos += 1;
        }
    }
    pos = svg_skip_ws(s, pos);
    let unit = img_slice(s, pos, s.len);
    if unit.len == 0 || ascii_ieq(unit, "px") {
        return val as! u32, val > 0;
    }
    return 0, false;
}

checkfree inline fn svg_is_vb_sep(b: u8) -> bool {
    return svg_is_ws(b) || b == ',';
}

fn svg_next_vb_num(s: const u8[:], pos: i64&) -> u32, bool {
    guard pos >= 0 && pos <= s.len else { return 0, false; }
    var i = pos;
    let lead = img_slice(s, i, s.len);
    for &b in lead {
        if !svg_is_vb_sep(b) { break; }
        i += 1;
    }
    let sign_b, has_sign = img_byte(s, i);
    guard has_sign else { pos = i; return 0, false; }
    if sign_b == '-' || sign_b == '+' {
        i += 1;
    }
    var val: i64 = 0;
    var saw = false;
    let digits = img_slice(s, i, s.len);
    for &b in digits {
        if b < '0' || b > '9' { break; }
        saw = true;
        val = val * 10 + (b - '0');
        if val > 0xFFFFFFFF { val = 0xFFFFFFFF; }
        i += 1;
    }
    let dot_b, has_dot = img_byte(s, i);
    if has_dot && dot_b == '.' {
        i += 1;
        let frac = img_slice(s, i, s.len);
        for &b in frac {
            if b < '0' || b > '9' { break; }
            saw = true;
            i += 1;
        }
    }
    pos = i;
    return val as! u32, saw;
}

fn svg_parse_viewbox(raw: const u8[:]) -> u32, u32, bool {
    var pos: i64 = 0;
    let _, ok0 = svg_next_vb_num(raw, pos);
    let _, ok1 = svg_next_vb_num(raw, pos);
    let w, ok2 = svg_next_vb_num(raw, pos);
    let h, ok3 = svg_next_vb_num(raw, pos);
    return w, h, ok0 && ok1 && ok2 && ok3 && w > 0 && h > 0;
}

fn svg_parse_attrs(attrs: const u8[:], meta: TagMeta&) {
    var pos:    i64 = 0;
    var attr_w: u32 = 0;
    var attr_h: u32 = 0;
    var vb_w:   u32 = 0;
    var vb_h:   u32 = 0;

    loop {
        pos = svg_skip_ws(attrs, pos);
        guard pos < attrs.len else { break; }
        let name_start = pos;
        let name_tail = img_slice(attrs, pos, attrs.len);
        for &b in name_tail {
            if svg_is_ws(b) || b == '=' || b == '/' { break; }
            pos += 1;
        }
        let name = img_slice(attrs, name_start, pos);
        pos = svg_skip_ws(attrs, pos);
        let eq_b, has_eq = img_byte(attrs, pos);
        guard has_eq && eq_b == '=' else {
            if pos == name_start && pos < attrs.len { pos += 1; }
            continue;
        }
        pos = svg_skip_ws(attrs, pos + 1);
        let q, has_q = img_byte(attrs, pos);
        guard has_q else { break; }
        if q != '"' && q != '\'' {
            let unq_tail = img_slice(attrs, pos, attrs.len);
            for &b in unq_tail {
                if svg_is_ws(b) { break; }
                pos += 1;
            }
            continue;
        }
        pos += 1;
        let val_start = pos;
        let val_tail = img_slice(attrs, pos, attrs.len);
        for &b in val_tail {
            if b == q { break; }
            pos += 1;
        }
        let val = img_slice(attrs, val_start, pos);
        let end_q, has_end_q = img_byte(attrs, pos);
        if has_end_q && end_q == q {
            pos += 1;
        }

        if ascii_ieq(name, "width") {
            let w, ok = svg_parse_px(val);
            if ok && attr_w == 0 { attr_w = w; }
        } else if ascii_ieq(name, "height") {
            let h, ok = svg_parse_px(val);
            if ok && attr_h == 0 { attr_h = h; }
        } else if ascii_ieq(name, "viewBox") {
            let vw, vh, ok = svg_parse_viewbox(val);
            if ok && vb_w == 0 {
                vb_w = vw;
                vb_h = vh;
            }
        }
    }

    let final_w = if attr_w > 0 { attr_w } else { vb_w };
    let final_h = if attr_h > 0 { attr_h } else { vb_h };
    if final_w > 0 { meta.width = final_w; }
    if final_h > 0 { meta.height = final_h; }
}

fn svg_store_text_elem(inner: const u8[:], is_title: bool, bag: TagBag&, meta: TagMeta&) {
    let trimmed = trim_ascii_nul(inner);
    guard trimmed.len > 0 else { return; }
    var norm: u8[..256] = [];
    let capped = if trimmed.len > 256 { trimmed[..256] } else { trimmed };
    guard cp1251_normalize_text(capped, norm) && norm.len > 0 else { return; }
    if is_title {
        let _ = bag.set_text("Title", norm[..]);
        if meta.title_len == 0 {
            meta.set_title(norm[..]);
        }
    } else {
        let _ = bag.set_text("Description", norm[..]);
        if meta.comment_len == 0 {
            meta.set_comment(norm[..]);
        }
    }
    meta.found = true;
}

fn svg_scan_body(
    src:   const u8[:],
    start: i64,
    bag:   TagBag&,
    meta:  TagMeta&,
) -> Status {
    var pos = start;
    var depth: i64 = 1;
    loop {
        let lt, ok_lt = img_find_sub(src, pos, "<");
        guard ok_lt else { return Status.NeedMore; }

        if lt + 4 <= src.len && img_slice(src, lt, lt + 4) == "<!--" {
            let end_c, ok_c = img_find_sub(src, lt + 4, "-->");
            guard ok_c else { return Status.NeedMore; }
            pos = end_c + 3;
            continue;
        }
        if lt + 9 <= src.len && img_slice(src, lt, lt + 9) == "<![CDATA[" {
            let end_cd, ok_cd = img_find_sub(src, lt + 9, "]]>");
            guard ok_cd else { return Status.NeedMore; }
            pos = end_cd + 3;
            continue;
        }
        if svg_tag_matches_at(src, lt, SVG_TAG_CLOSE) {
            let gt, _, ok_gt = svg_find_tag_end(src, lt + SVG_TAG_CLOSE.len);
            guard ok_gt else { return Status.NeedMore; }
            pos = gt + 1;
            depth -= 1;
            if depth == 0 {
                return Status.Ok;
            }
            continue;
        }
        if svg_tag_matches_at(src, lt, SVG_TAG_OPEN) {
            let gt, self_close, ok_gt = svg_find_tag_end(src, lt + SVG_TAG_OPEN.len);
            guard ok_gt else { return Status.NeedMore; }
            pos = gt + 1;
            if !self_close {
                depth += 1;
            }
            continue;
        }
        if svg_tag_matches_at(src, lt, "<title") {
            let gt, self_close, ok_gt = svg_find_tag_end(src, lt + 6);
            guard ok_gt else { return Status.NeedMore; }
            if self_close {
                pos = gt + 1;
                continue;
            }
            let close_off, ok_cl = img_find_sub_ci(src, gt + 1, "</title>");
            guard ok_cl else { return Status.NeedMore; }
            svg_store_text_elem(img_slice(src, gt + 1, close_off), true, bag, meta);
            pos = close_off + 8;
            continue;
        }
        if svg_tag_matches_at(src, lt, "<desc") {
            let gt, self_close, ok_gt = svg_find_tag_end(src, lt + 5);
            guard ok_gt else { return Status.NeedMore; }
            if self_close {
                pos = gt + 1;
                continue;
            }
            let close_off, ok_cl = img_find_sub_ci(src, gt + 1, "</desc>");
            guard ok_cl else { return Status.NeedMore; }
            svg_store_text_elem(img_slice(src, gt + 1, close_off), false, bag, meta);
            pos = close_off + 7;
            continue;
        }
        if svg_tag_matches_at(src, lt, "<metadata") {
            let gt, self_close, ok_gt = svg_find_tag_end(src, lt + 9);
            guard ok_gt else { return Status.NeedMore; }
            meta.has_xmp = true;
            meta.found = true;
            if self_close {
                pos = gt + 1;
                continue;
            }
            let close_off, ok_cl = img_find_sub_ci(src, gt + 1, "</metadata>");
            guard ok_cl else { return Status.NeedMore; }
            exif_extract_xmp_summary(img_slice(src, gt + 1, close_off), bag, meta);
            pos = close_off + 11;
            continue;
        }
        pos = lt + 1;
    }
}

// Parses SVG root dimensions (`width`/`height` numeric px or `viewBox` fallback), `<title>`,
// `<desc>`, and `<metadata>` (via `exif_extract_xmp_summary`, setting `meta.has_xmp = true`).
// Rolls back `meta` and `bag` via `defer` on malformed or truncated SVG input.
//
// Example:
//   // "<svg viewBox=\"0 0 800 600\"><title>Icon</title></svg>" -> width=800, height=600, title="Icon"
fn svg_read_into(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let p_st = svg_validate_prefix(src);
    guard p_st.ok() else { return p_st; }

    let saved_meta = meta;
    let saved_fields = bag.fields.len;
    let saved_arena = bag.arena.len;
    let saved_trunc = bag.truncated;
    var committed = false;
    defer if !committed {
        meta = saved_meta;
        bag.fields.resize(saved_fields);
        bag.arena.resize(saved_arena);
        bag.truncated = saved_trunc;
    }

    let bom_end = svg_skip_bom(src);
    let svg_off, gt_off, self_close, o_st = svg_find_open_tag(src, bom_end);
    guard o_st.ok() else { return o_st; }

    let attr_end = if self_close { gt_off - 1 } else { gt_off };
    svg_parse_attrs(img_slice(src, svg_off + SVG_TAG_OPEN.len, attr_end), meta);

    if !self_close {
        let b_st = svg_scan_body(src, gt_off + 1, bag, meta);
        guard b_st.ok() else { return b_st; }
    }

    meta.container = ContainerKind.Svg;
    meta.media_kind = MediaKind.Image;
    meta.found = true;
    committed = true;
    return Status.Ok;
}

fn svg_validate_body(src: const u8[:], start: i64) -> Status {
    var pos = start;
    var depth: i64 = 1;
    loop {
        let lt, ok_lt = img_find_sub(src, pos, "<");
        guard ok_lt else { return Status.NeedMore; }

        if lt + 4 <= src.len && img_slice(src, lt, lt + 4) == "<!--" {
            let end_c, ok_c = img_find_sub(src, lt + 4, "-->");
            guard ok_c else { return Status.NeedMore; }
            pos = end_c + 3;
            continue;
        }
        if lt + 9 <= src.len && img_slice(src, lt, lt + 9) == "<![CDATA[" {
            let end_cd, ok_cd = img_find_sub(src, lt + 9, "]]>");
            guard ok_cd else { return Status.NeedMore; }
            pos = end_cd + 3;
            continue;
        }
        if svg_tag_matches_at(src, lt, SVG_TAG_CLOSE) {
            let gt, _, ok_gt = svg_find_tag_end(src, lt + SVG_TAG_CLOSE.len);
            guard ok_gt else { return Status.NeedMore; }
            pos = gt + 1;
            depth -= 1;
            if depth == 0 {
                return Status.Ok;
            }
            continue;
        }
        if svg_tag_matches_at(src, lt, SVG_TAG_OPEN) {
            let gt, self_close, ok_gt = svg_find_tag_end(src, lt + SVG_TAG_OPEN.len);
            guard ok_gt else { return Status.NeedMore; }
            pos = gt + 1;
            if !self_close {
                depth += 1;
            }
            continue;
        }
        pos = lt + 1;
    }
}

// Strips `<metadata>...</metadata>` blocks and `<!--...-->` comments from SVG input while
// preserving XML prolog, vector elements, attributes, and CDATA sections verbatim.
// Rolls back `out` via `defer` on malformed/truncated SVG or buffer overflow.
//
// Example:
//   // WriteOpts { strip_privacy: true, .. } -> strips <!--comment--> and <metadata>...</metadata>
fn svg_strip_privacy<B>(src: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let p_st = svg_validate_prefix(src);
    guard p_st.ok() else { return p_st; }

    let bom_end = svg_skip_bom(src);
    let _, gt_off, self_close, o_st = svg_find_open_tag(src, bom_end);
    guard o_st.ok() else { return o_st; }
    if !self_close {
        let b_st = svg_validate_body(src, gt_off + 1);
        guard b_st.ok() else { return b_st; }
    }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    if !opts.strip_privacy {
        let cst = img_append_checked(out, src);
        guard cst.ok() else { return cst; }
        committed = true;
        return Status.Ok;
    }

    var copy_from_pos: i64 = 0;
    var scan:          i64 = 0;
    loop {
        let lt, ok_lt = img_find_sub(src, scan, "<");
        if !ok_lt {
            let tail_st = img_append_checked(out, img_slice(src, copy_from_pos, src.len));
            guard tail_st.ok() else { return tail_st; }
            break;
        }
        if lt + 9 <= src.len && img_slice(src, lt, lt + 9) == "<![CDATA[" {
            let end_cd, ok_cd = img_find_sub(src, lt + 9, "]]>");
            guard ok_cd else { return Status.NeedMore; }
            scan = end_cd + 3;
            continue;
        }
        if lt + 4 <= src.len && img_slice(src, lt, lt + 4) == "<!--" {
            let end_c, ok_c = img_find_sub(src, lt + 4, "-->");
            guard ok_c else { return Status.NeedMore; }
            let pre_st = img_append_checked(out, img_slice(src, copy_from_pos, lt));
            guard pre_st.ok() else { return pre_st; }
            copy_from_pos = end_c + 3;
            scan = copy_from_pos;
            continue;
        }
        if svg_tag_matches_at(src, lt, "<metadata") {
            let gt, meta_self_close, ok_gt = svg_find_tag_end(src, lt + 9);
            guard ok_gt else { return Status.NeedMore; }
            let pre_st = img_append_checked(out, img_slice(src, copy_from_pos, lt));
            guard pre_st.ok() else { return pre_st; }
            if meta_self_close {
                copy_from_pos = gt + 1;
            } else {
                let close_off, ok_cl = img_find_sub_ci(src, gt + 1, "</metadata>");
                guard ok_cl else { return Status.NeedMore; }
                copy_from_pos = close_off + 11;
            }
            scan = copy_from_pos;
            continue;
        }
        scan = lt + 1;
    }

    committed = true;
    return Status.Ok;
}

// ============================================================================
// JPEG XL (JXL)
// ============================================================================

struct JxlBox {
    box_type:    u32 = 0,
    raw_off:     i64 = 0,
    payload_off: i64 = 0,
    end:         i64 = 0,
}

// Detects naked JXL codestreams (`0xFF 0x0A`) or ISOBMFF JXL containers (`\x00\x00\x00\x0CJXL \x0D\x0A\x87\x0A`).
//
// Example:
//   jxl_detect([0xFF, 0x0A, 0x00]) == true
checkfree fn jxl_detect(src: const u8[:]) -> bool {
    if src.len >= 2 && src[0] == JXL_NAKED_0 && src[1] == JXL_NAKED_1 {
        return true;
    }
    if src.len >= 12 && src[..12] == JXL_CONTAINER_SIG[..] {
        return true;
    }
    return false;
}

checkfree fn jxl_check_format(src: const u8[:]) -> bool, Status {
    if src.len == 0 { return false, Status.NeedMore; }
    if src[0] == JXL_NAKED_0 {
        if src.len == 1 { return false, Status.NeedMore; }
        if src[1] == JXL_NAKED_1 { return false, Status.Ok; }
        return false, Status.InvalidFormat;
    }
    if src.len < 12 {
        if is_partial_prefix(src, JXL_CONTAINER_SIG[..]) {
            return false, Status.NeedMore;
        }
        return false, Status.InvalidFormat;
    }
    if src[..12] == JXL_CONTAINER_SIG[..] {
        return true, Status.Ok;
    }
    return false, Status.InvalidFormat;
}

fn jxl_next_box(src: const u8[:], pos: i64&) -> JxlBox, Status {
    let p = pos;
    guard p >= 0 && p <= src.len else { return JxlBox { .. }, Status.CorruptedData; }
    let avail = src.len - p;
    guard avail >= JXL_BOX_HDR_SIZE else { return JxlBox { .. }, Status.NeedMore; }

    let size32, _ = read_u32be(src, p);
    let box_type, _ = read_u32be(src, p + 4);
    guard box_type != 0 else { return JxlBox { .. }, Status.CorruptedData; }

    var hdr_size: i64 = JXL_BOX_HDR_SIZE;
    var box_size: i64 = 0;
    if size32 == 1 {
        hdr_size = JXL_LARGE_BOX_SIZE;
        guard avail >= JXL_LARGE_BOX_SIZE else { return JxlBox { .. }, Status.NeedMore; }
        let large, _ = read_u64be(src, p + JXL_BOX_HDR_SIZE);
        guard large >= (JXL_LARGE_BOX_SIZE as! u64) && large <= JXL_MAX_I64_U64 else {
            return JxlBox { .. }, Status.CorruptedData;
        }
        box_size = large as! i64;
    } else if size32 == 0 {
        box_size = avail;
    } else {
        let s64: i64 = size32;
        guard s64 >= JXL_BOX_HDR_SIZE else { return JxlBox { .. }, Status.CorruptedData; }
        box_size = s64;
    }

    guard box_size <= avail else { return JxlBox { .. }, Status.NeedMore; }
    pos = p + box_size;
    return JxlBox {
        box_type:    box_type,
        raw_off:     p,
        payload_off: p + hdr_size,
        end:         p + box_size,
    }, Status.Ok;
}

fn jxl_exif_tiff_slice(payload: const u8[:]) -> const u8[:], Status {
    guard payload.len >= 4 else { return "", Status.CorruptedData; }
    let tiff_off_u32, _ = read_u32be(payload, 0);
    let tiff_off: i64 = 4 + (tiff_off_u32 as i64);
    guard tiff_off >= 4 && tiff_off < payload.len else {
        return "", Status.CorruptedData;
    }
    return img_slice(payload, tiff_off, payload.len), Status.Ok;
}

// Parses naked JXL codestreams (`0xFF 0x0A`) or ISOBMFF JXL top-level boxes (`Exif` with 4-byte
// TIFF offset prefix and `xml ` XMP summary), setting `ContainerKind.Jxl` and `MediaKind.Image`.
// Rolls back `meta` and `bag` via `defer` on truncated boxes or corrupted EXIF.
//
// Example:
//   // \x00\x00\x00\x0CJXL \x0D\x0A\x87\x0A + ftyp + Exif + jxlc -> ContainerKind.Jxl
fn jxl_read_into(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let is_container, f_st = jxl_check_format(src);
    guard f_st.ok() else { return f_st; }

    let saved_meta = meta;
    let saved_fields = bag.fields.len;
    let saved_arena = bag.arena.len;
    let saved_trunc = bag.truncated;
    var committed = false;
    defer if !committed {
        meta = saved_meta;
        bag.fields.resize(saved_fields);
        bag.arena.resize(saved_arena);
        bag.truncated = saved_trunc;
    }

    if is_container {
        var pos: i64 = 0;
        loop {
            if pos >= src.len { break; }
            let box, bst = jxl_next_box(src, pos);
            guard bst.ok() else { return bst; }
            let payload = img_slice(src, box.payload_off, box.end);
            if box.box_type == JXL_BOX_EXIF {
                let tiff, tst = jxl_exif_tiff_slice(payload);
                guard tst.ok() else { return tst; }
                let est = exif_read_into(tiff, bag, meta);
                guard est.ok() else { return est; }
            } else if box.box_type == JXL_BOX_XML {
                meta.has_xmp = true;
                meta.found = true;
                exif_extract_xmp_summary(payload, bag, meta);
            }
        }
    }

    meta.container = ContainerKind.Jxl;
    meta.media_kind = MediaKind.Image;
    meta.found = true;
    committed = true;
    return Status.Ok;
}

fn jxl_write_stripped_exif<B>(raw_box: const u8[:], payload: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let tiff, tst = jxl_exif_tiff_slice(payload);
    guard tst.ok() else { return tst; }

    if !opts.strip_privacy && !opts.strip_gps_only {
        return img_append_checked(out, raw_box);
    }

    let box_start = out.len;
    guard out.cap - out.len >= 12 else { return Status.BufferTooSmall; }
    let _ = write_u32be(out, 0);
    let _ = write_u32be(out, JXL_BOX_EXIF);
    let _ = write_u32be(out, 0);

    let est = exif_strip_tiff(tiff, opts, out);
    guard est.ok() else { return est; }

    let tiff_len = out.len - (box_start + 12);
    if tiff_len == 0 {
        out.resize(box_start);
        return Status.Ok;
    }
    let total_box_len = 12 + tiff_len;
    guard total_box_len <= 0x7FFFFFFF else { return Status.CorruptedData; }
    let _ = patch_u32be(out[..], box_start, total_box_len as! u32);
    return Status.Ok;
}

// Losslessly strips privacy metadata from JXL bytes:
// - Naked codestream (`0xFF 0x0A`): copied verbatim.
// - ISOBMFF JXL: sanitizes `Exif` via `exif_strip_tiff` (keeping 4-byte `0` prefix when
//   Orientation-only or GPS-stripped EXIF remains, dropping `Exif` box if empty) and drops `xml `
//   under `strip_privacy` (unless `strip_gps_only` without `strip_privacy`), while copying
//   codestream and container boxes (`JXL `, `ftyp`, `jxlc`, `jxlp`, etc.) bit-exact.
// Rolls back `out` via `defer` on malformed input or buffer overflow.
//
// Example:
//   // WriteOpts { strip_privacy: true, .. } -> drops xml  & strips EXIF, preserves jxlc bit-exact
fn jxl_strip_privacy<B>(src: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let is_container, f_st = jxl_check_format(src);
    guard f_st.ok() else { return f_st; }

    let saved_len: i64 = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    if !is_container {
        let cst = img_append_checked(out, src);
        guard cst.ok() else { return cst; }
        committed = true;
        return Status.Ok;
    }

    var pos: i64 = 0;
    loop {
        if pos >= src.len { break; }
        let box, bst = jxl_next_box(src, pos);
        guard bst.ok() else { return bst; }
        let raw_box = img_slice(src, box.raw_off, box.end);
        let payload = img_slice(src, box.payload_off, box.end);

        if box.box_type == JXL_BOX_EXIF {
            let est = jxl_write_stripped_exif(raw_box, payload, opts, out);
            guard est.ok() else { return est; }
        } else if box.box_type == JXL_BOX_XML {
            if !opts.strip_privacy {
                let xst = img_append_checked(out, raw_box);
                guard xst.ok() else { return xst; }
            }
        } else if box.box_type == JXL_BOX_BROB && opts.strip_privacy && payload.len >= 4 {
            let inner_type, _ = read_u32be(payload, 0);
            if inner_type != JXL_BOX_EXIF && inner_type != JXL_BOX_XML {
                let bst2 = img_append_checked(out, raw_box);
                guard bst2.ok() else { return bst2; }
            }
        } else {
            let wst = img_append_checked(out, raw_box);
            guard wst.ok() else { return wst; }
        }
    }

    committed = true;
    return Status.Ok;
}
