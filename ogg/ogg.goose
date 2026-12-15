// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation RFC 3533 Ogg page scanner, streaming Opus/Vorbis/FLAC
// metadata reader (with streaming Base64 METADATA_BLOCK_PICTURE), and page-preserving rewriter.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import flac.flac;

const OGG_CAPTURE_PATTERN:    const u8[:] = "OggS";
const OGG_MIN_HEADER_LEN:     i64         = 27;
const OGG_MAX_SEGMENTS:       i64         = 255;
const OGG_FLAG_CONTINUED:     u8          = 0x01;
const OGG_FLAG_BOS:           u8          = 0x02;
const OGG_FLAG_EOS:           u8          = 0x04;
const OGG_STREAM_VERSION:     u8          = 0;
const OGG_UNFINISHED_GRANULE: u64         = 0xFFFFFFFFFFFFFFFF;

const OGG_HEADER_VERSION_OFFSET:  i64   = 4;
const OGG_HEADER_FLAGS_OFFSET:    i64   = 5;
const OGG_HEADER_GRANULE_OFFSET:  i64   = 6;
const OGG_HEADER_SERIAL_OFFSET:   i64   = 14;
const OGG_HEADER_SEQ_OFFSET:      i64   = 18;
const OGG_HEADER_CRC_OFFSET:      i64   = 22;
const OGG_HEADER_CRC_END:         i64   = 26;
const OGG_HEADER_SEGMENTS_OFFSET: i64   = 26;
const OGG_CAPTURE_LEN:            i64   = 4;
const OGG_ZERO_CRC_BYTES:         u8[4] = [0, 0, 0, 0];

const OGG_OPUS_HEAD_MAGIC:      const u8[:] = "OpusHead";
const OGG_OPUS_TAGS_MAGIC:      const u8[:] = "OpusTags";
const OGG_VORBIS_ID_MAGIC:      const u8[:] = "\x01vorbis";
const OGG_VORBIS_COMMENT_MAGIC: const u8[:] = "\x03vorbis";
const OGG_VORBIS_SETUP_MAGIC:   const u8[:] = "\x05vorbis";
const OGG_FLAC_BOS_MAGIC:       const u8[:] = "\x7fFLAC";

// Logical bitstream codec detected from an Ogg BOS page body.
enum OggCodec {
    Unknown,
    Opus,
    Vorbis,
    Flac,
}

// Result status of scanning for an Ogg page via `ogg_next_page`.
enum OggPageStatus {
    Found,
    NeedMore,
    BadCrc,
    Invalid,
}

// Parsed RFC 3533 Ogg page header and byte extents inside the source buffer.
struct OggPage {
    offset:        i64 = 0,
    header_len:    i64 = 0,
    body_len:      i64 = 0,
    total_len:     i64 = 0,
    flags:         u8  = 0,
    granule_pos:   u64 = 0,
    serial:        u32 = 0,
    seq_num:       u32 = 0,
    checksum:      u32 = 0,
    segment_count: u8  = 0,
}

// Zero-copy byte span of one `KEY=VALUE` entry inside a comment buffer.
struct OggTagSpan {
    key_start: i64 = 0,
    key_end:   i64 = 0,
    val_start: i64 = 0,
    val_end:   i64 = 0,
}

// Zero-copy cursor iterating over an `"OpusTags"` or `"\x03vorbis"` comment packet body.
struct OggCommentCursor {
    pos:          i64  = 0,
    remaining:    u32  = 0,
    vendor_start: i64  = 0,
    vendor_end:   i64  = 0,
    valid:        bool = false,
}

// Verifies the RFC 3533 CRC-32 of a complete Ogg page without mutating `page`.
// Bytes [22..26] are hashed as four 0x00 bytes via `core.encoding::crc32_ogg_update`.
//
// Example:
//   ogg_verify_page_crc(valid_page) == true
fn ogg_verify_page_crc(page: const u8[:]) -> bool {
    guard page.len >= OGG_MIN_HEADER_LEN else { return false; }
    let stored, ok = read_u32le(page, OGG_HEADER_CRC_OFFSET);
    guard ok else { return false; }
    var crc = crc32_ogg_update(CRC32_OGG_INIT, page[..OGG_HEADER_CRC_OFFSET]);
    crc = crc32_ogg_update(crc, OGG_ZERO_CRC_BYTES);
    crc = crc32_ogg_update(crc, page[OGG_HEADER_CRC_END..]);
    return stored == crc32_ogg_finish(crc);
}

// Zeroes bytes [22..26], computes RFC 3533 CRC-32 via `core.encoding::crc32_ogg`,
// and writes the little-endian checksum back into `page[22..26]`.
//
// Example:
//   ogg_write_page_crc(page_buf) == true
fn ogg_write_page_crc(page: u8[:]) -> bool {
    guard page.len >= OGG_MIN_HEADER_LEN else { return false; }
    page[OGG_HEADER_CRC_OFFSET] = 0;
    page[OGG_HEADER_CRC_OFFSET + 1] = 0;
    page[OGG_HEADER_CRC_OFFSET + 2] = 0;
    page[OGG_HEADER_CRC_OFFSET + 3] = 0;
    let crc = crc32_ogg(page);
    return patch_u32le(page, OGG_HEADER_CRC_OFFSET, crc);
}

checkfree fn ogg_sum_lacing(lacing: const u8[:]) -> i64 {
    var total: i64 = 0;
    for seg in lacing {
        let seg_len: i64 = seg;
        total += seg_len;
    }
    return total;
}

fn ogg_find_capture(buf: const u8[:], start_pos: i64) -> i64 {
    guard start_pos >= 0 && start_pos <= buf.len else { return -1; }
    let rest = buf[start_pos..];
    guard rest.len >= OGG_CAPTURE_LEN else { return -1; }
    let count = rest.len - (OGG_CAPTURE_LEN - 1);
    for i in count {
        guard i + 3 < rest.len else { break; }
        if rest[i] == 'O'
            && rest[i + 1] == 'g'
            && rest[i + 2] == 'g'
            && rest[i + 3] == 'S'
        {
            return start_pos + i;
        }
    }
    return -1;
}

// Scans forward from `start_pos` for the next RFC 3533 Ogg page and verifies its CRC-32.
// On `BadCrc` or `Invalid`, `page.offset` points at the rejected `"OggS"` capture.
//
// Example:
//   let page, st = ogg_next_page(stream, 0);
fn ogg_next_page(buf: const u8[:], start_pos: i64) -> OggPage, OggPageStatus {
    guard start_pos >= 0 else { return OggPage { .. }, OggPageStatus.Invalid; }

    let p = ogg_find_capture(buf, start_pos);
    guard p >= 0 && p <= buf.len else { return OggPage { .. }, OggPageStatus.NeedMore; }
    let rest = buf[p..];
    guard rest.len >= OGG_MIN_HEADER_LEN else {
        return OggPage { offset: p, .. }, OggPageStatus.NeedMore;
    }
    if rest[OGG_HEADER_VERSION_OFFSET] != OGG_STREAM_VERSION {
        return OggPage { offset: p, .. }, OggPageStatus.Invalid;
    }

    let seg_count = rest[OGG_HEADER_SEGMENTS_OFFSET];
    let seg_len: i64 = seg_count;
    let header_len = OGG_MIN_HEADER_LEN + seg_len;
    guard header_len <= rest.len else {
        return OggPage {
            offset:        p,
            header_len:    header_len,
            segment_count: seg_count,
            ..
        }, OggPageStatus.NeedMore;
    }

    let body_len = ogg_sum_lacing(rest[OGG_MIN_HEADER_LEN..header_len]);
    let total_len = header_len + body_len;
    guard body_len >= 0 && total_len >= header_len && total_len <= rest.len else {
        return OggPage {
            offset:        p,
            header_len:    header_len,
            body_len:      body_len,
            total_len:     total_len,
            segment_count: seg_count,
            ..
        }, OggPageStatus.NeedMore;
    }

    let granule, _ = read_u64le(rest, OGG_HEADER_GRANULE_OFFSET);
    let serial, _ = read_u32le(rest, OGG_HEADER_SERIAL_OFFSET);
    let seq_num, _ = read_u32le(rest, OGG_HEADER_SEQ_OFFSET);
    let checksum, _ = read_u32le(rest, OGG_HEADER_CRC_OFFSET);
    let page = OggPage {
        offset:        p,
        header_len:    header_len,
        body_len:      body_len,
        total_len:     total_len,
        flags:         rest[OGG_HEADER_FLAGS_OFFSET],
        granule_pos:   granule,
        serial:        serial,
        seq_num:       seq_num,
        checksum:      checksum,
        segment_count: seg_count,
    };
    if !ogg_verify_page_crc(rest[..total_len]) {
        return page, OggPageStatus.BadCrc;
    }
    return page, OggPageStatus.Found;
}

// Identifies the codec of an Ogg beginning-of-stream (BOS) page body from its magic header.
//
// Example:
//   ogg_identify_bos_codec("OpusHead...") == OggCodec.Opus
fn ogg_identify_bos_codec(body: const u8[:]) -> OggCodec {
    if has_prefix(body, OGG_OPUS_HEAD_MAGIC) {
        return OggCodec.Opus;
    }
    if has_prefix(body, OGG_VORBIS_ID_MAGIC) {
        return OggCodec.Vorbis;
    }
    if has_prefix(body, OGG_FLAC_BOS_MAGIC) {
        return OggCodec.Flac;
    }
    return OggCodec.Unknown;
}

// Opens a zero-copy comment cursor over an `"OpusTags"` or `"\x03vorbis"` page body.
//
// Example:
//   let cur, ok = ogg_open_comments(body);
fn ogg_open_comments(body: const u8[:]) -> OggCommentCursor, bool {
    var pos: i64 = 0;
    if has_prefix(body, OGG_OPUS_TAGS_MAGIC) {
        pos = OGG_OPUS_TAGS_MAGIC.len;
    } else if has_prefix(body, OGG_VORBIS_COMMENT_MAGIC) {
        pos = OGG_VORBIS_COMMENT_MAGIC.len;
    } else {
        return OggCommentCursor { .. }, false;
    }

    let vlen_u32, ok_vl = read_u32le(body, pos);
    guard ok_vl else { return OggCommentCursor { .. }, false; }
    pos += 4;
    let vlen: i64 = vlen_u32;
    guard vlen <= body.len - pos else { return OggCommentCursor { .. }, false; }

    let vendor_start = pos;
    let vendor_end = pos + vlen;
    pos = vendor_end;

    let comment_count, ok_cc = read_u32le(body, pos);
    guard ok_cc else { return OggCommentCursor { .. }, false; }
    pos += 4;

    let count_i64: i64 = comment_count;
    guard count_i64 <= (body.len - pos) / 4 else { return OggCommentCursor { .. }, false; }

    return OggCommentCursor {
        pos:          pos,
        remaining:    comment_count,
        vendor_start: vendor_start,
        vendor_end:   vendor_end,
        valid:        true,
    }, true;
}

fn ogg_find_byte(buf: const u8[:], start: i64, end: i64, needle: u8) -> i64 {
    guard start >= 0 && end >= start && end <= buf.len else { return -1; }
    for &b, i in buf[start..end] {
        if b == needle {
            return start + i;
        }
    }
    return -1;
}

// Advances `cur` to the next `KEY=VALUE` entry in `body`, rolling back via `defer` on error.
//
// Example:
//   let span, ok = cur.next(body);
fn next(cur: OggCommentCursor&, body: const u8[:]) -> OggTagSpan, bool {
    let saved = cur;
    var committed = false;
    defer if !committed {
        cur = saved;
    }

    guard cur.valid && cur.remaining > 0 else { return OggTagSpan { .. }, false; }
    guard cur.pos >= 0 && cur.pos <= body.len else { return OggTagSpan { .. }, false; }
    let entry_len_u32, ok_el = read_u32le(body, cur.pos);
    guard ok_el else { return OggTagSpan { .. }, false; }

    let entry_len: i64 = entry_len_u32;
    let entry_start = cur.pos + 4;
    guard entry_len <= body.len - entry_start else { return OggTagSpan { .. }, false; }
    let entry_end = entry_start + entry_len;

    let eq = ogg_find_byte(body, entry_start, entry_end, '=');
    guard eq > entry_start else { return OggTagSpan { .. }, false; }

    cur.pos = entry_end;
    cur.remaining -= 1;
    committed = true;
    return OggTagSpan {
        key_start: entry_start,
        key_end:   eq,
        val_start: eq + 1,
        val_end:   entry_end,
    }, true;
}

struct OggPacketStream {
    serial:         u32    = 0,
    next_page_pos:  i64    = 0,
    lacing_pos:     i64    = 0,
    lacing_end:     i64    = 0,
    chunk_pos:      i64    = 0,
    chunk_end:      i64    = 0,
    page_body_pos:  i64    = 0,
    page_end:       i64    = 0,
    page_granule:   u64    = 0,
    packet_ended:   bool   = false,
    need_cont_page: bool   = false,
    eof:            bool   = false,
    err_status:     Status = Status.Ok,
}

enum OggPageCont {
    Fresh,
    Continued,
}

fn pull_page_chunk(st: OggPacketStream&, src: const u8[:]) -> bool {
    let lpos = st.lacing_pos;
    let lend = st.lacing_end;
    guard lpos >= 0 && lend >= lpos && lend <= src.len else {
        st.err_status = Status.CorruptedData;
        st.eof = true;
        return false;
    }
    var chunk_len: i64 = 0;
    var consumed:  i64 = 0;
    var ended = false;
    for &b in src[lpos..lend] {
        consumed += 1;
        let seg: i64 = b;
        chunk_len += seg;
        if seg < 255 {
            ended = true;
            break;
        }
    }
    st.lacing_pos += consumed;
    guard chunk_len <= st.page_end - st.page_body_pos else {
        st.err_status = Status.CorruptedData;
        st.eof = true;
        return false;
    }
    st.chunk_pos = st.page_body_pos;
    st.chunk_end = st.page_body_pos + chunk_len;
    st.page_body_pos = st.chunk_end;
    st.packet_ended = ended;
    st.need_cont_page = !ended && st.lacing_pos == st.lacing_end;
    return true;
}

fn fetch_next_serial_page(
    st:   OggPacketStream&,
    src:  const u8[:],
    cont: OggPageCont,
) -> bool {
    guard st.next_page_pos >= 0 && st.next_page_pos <= src.len else {
        st.err_status = Status.NeedMore;
        st.eof = true;
        return false;
    }
    var pos = st.next_page_pos;
    let max_pages = (src.len - pos) / OGG_MIN_HEADER_LEN + 1;
    for _ in max_pages {
        guard pos < src.len else { break; }
        let page, pst = ogg_next_page(src, pos);
        if pst == OggPageStatus.BadCrc || pst == OggPageStatus.Invalid {
            st.err_status = Status.CorruptedData;
            st.eof = true;
            return false;
        }
        if pst == OggPageStatus.NeedMore {
            st.err_status = Status.NeedMore;
            st.eof = true;
            return false;
        }
        if page.offset != pos {
            st.err_status = Status.CorruptedData;
            st.eof = true;
            return false;
        }
        pos = page.offset + page.total_len;
        if page.serial != st.serial {
            continue;
        }
        let is_cont = (page.flags & OGG_FLAG_CONTINUED) != 0;
        let expect_cont = cont == OggPageCont.Continued;
        if is_cont != expect_cont {
            st.err_status = Status.CorruptedData;
            st.eof = true;
            return false;
        }
        st.next_page_pos = pos;
        st.lacing_pos = page.offset + OGG_MIN_HEADER_LEN;
        st.lacing_end = page.offset + page.header_len;
        st.page_body_pos = st.lacing_end;
        st.page_end = page.offset + page.total_len;
        st.page_granule = page.granule_pos;
        return st.pull_page_chunk(src);
    }
    st.err_status = Status.NeedMore;
    st.eof = true;
    return false;
}

fn begin_next_packet(st: OggPacketStream&, src: const u8[:]) -> bool {
    guard !st.eof else { return false; }
    if st.lacing_pos < st.lacing_end {
        return st.pull_page_chunk(src);
    }
    return st.fetch_next_serial_page(src, OggPageCont.Fresh);
}

fn ensure_chunk(st: OggPacketStream&, src: const u8[:]) -> bool {
    while st.chunk_pos >= st.chunk_end {
        if st.packet_ended || !st.need_cont_page {
            return false;
        }
        guard st.fetch_next_serial_page(src, OggPageCont.Continued) else { return false; }
    }
    return true;
}

fn read_bytes(st: OggPacketStream&, src: const u8[:], dst: u8[:]) -> bool {
    let saved = st;
    var committed = false;
    defer if !committed {
        st = saved;
    }

    var written: i64 = 0;
    for _ in dst.len {
        if written >= dst.len {
            break;
        }
        guard st.ensure_chunk(src) else { return false; }
        let cpos = st.chunk_pos;
        let cend = st.chunk_end;
        guard cpos >= 0 && cend >= cpos && cend <= src.len else { return false; }
        let src_rem = src[cpos..cend];
        let dst_rem = dst[written..];
        let take = min(dst_rem.len, src_rem.len);
        dst_rem[..take].copy_from(src_rem[..take]);
        st.chunk_pos += take;
        written += take;
    }
    committed = true;
    return true;
}

fn read_u32_le(st: OggPacketStream&, src: const u8[:]) -> u32, bool {
    var b: u8[4] = [0; 4];
    guard st.read_bytes(src, b[..]) else { return 0, false; }
    let v, ok = read_u32le(b[..], 0);
    return v, ok;
}

fn skip_bytes(st: OggPacketStream&, src: const u8[:], count: i64) -> bool {
    let saved = st;
    var committed = false;
    defer if !committed {
        st = saved;
    }

    var rem = count;
    while rem > 0 {
        guard st.ensure_chunk(src) else { return false; }
        let take = min(rem, st.chunk_end - st.chunk_pos);
        st.chunk_pos += take;
        rem -= take;
    }
    committed = true;
    return true;
}

fn finish_packet(st: OggPacketStream&, src: const u8[:]) -> bool {
    while !st.packet_ended {
        if st.chunk_pos < st.chunk_end {
            st.chunk_pos = st.chunk_end;
        }
        if !st.need_cont_page {
            return false;
        }
        guard st.fetch_next_serial_page(src, OggPageCont.Continued) else { return false; }
    }
    st.chunk_pos = st.chunk_end;
    return true;
}

fn copy_current_packet<B>(st: OggPacketStream&, src: const u8[:], out: B&) -> Status {
    let saved_out = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_out);
    }

    loop {
        if st.chunk_pos < st.chunk_end {
            let cpos = st.chunk_pos;
            let cend = st.chunk_end;
            guard cpos >= 0 && cend >= cpos && cend <= src.len else {
                return Status.CorruptedData;
            }
            let chunk = src[cpos..cend];
            guard out.cap - out.len >= chunk.len else {
                return Status.BufferTooSmall;
            }
            out.append(chunk);
            st.chunk_pos = st.chunk_end;
        }
        if st.packet_ended {
            break;
        }
        guard st.need_cont_page else { return Status.CorruptedData; }
        guard st.fetch_next_serial_page(src, OggPageCont.Continued) else {
            return if st.err_status != Status.Ok { st.err_status } else { Status.CorruptedData };
        }
    }
    committed = true;
    return Status.Ok;
}

fn ogg_stream_err(st: const OggPacketStream&) -> Status {
    return if st.err_status != Status.Ok { st.err_status } else { Status.CorruptedData };
}

fn ogg_stream_vorbis_comments<B>(
    st:        OggPacketStream&,
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> Status {
    let vlen_u32, ok_vl = st.read_u32_le(src);
    guard ok_vl else { return ogg_stream_err(st); }
    guard st.skip_bytes(src, vlen_u32) else { return ogg_stream_err(st); }

    let ccount_u32, ok_cc = st.read_u32_le(src);
    guard ok_cc else { return ogg_stream_err(st); }
    let ccount: i64 = ccount_u32;
    guard ccount <= src.len / 4 else { return Status.CorruptedData; }

    for _ in ccount {
        let elen_u32, ok_el = st.read_u32_le(src);
        guard ok_el else { return ogg_stream_err(st); }
        let elen: i64 = elen_u32;

        var key_buf:  u8[..64] = [];
        var consumed: i64      = 0;
        var saw_eq = false;
        var key_too_long = false;
        while consumed < elen {
            guard st.ensure_chunk(src) else { return ogg_stream_err(st); }
            let cpos = st.chunk_pos;
            let cend = st.chunk_end;
            guard cpos >= 0 && cend >= cpos && cend <= src.len else {
                return Status.CorruptedData;
            }
            let src_rem = src[cpos..cend];
            let avail = min(elen - consumed, src_rem.len);
            guard avail >= 0 && avail <= src_rem.len else {
                return Status.CorruptedData;
            }
            var matched = false;
            var take = avail;
            for &ch, j in src_rem[..avail] {
                if ch == '=' {
                    matched = true;
                    take = j + 1;
                    break;
                }
                if key_buf.len < key_buf.cap {
                    key_buf.push(ch);
                } else {
                    key_too_long = true;
                }
            }
            st.chunk_pos += take;
            consumed += take;
            if matched {
                saw_eq = true;
                break;
            }
        }

        let val_len = elen - consumed;
        if !saw_eq || key_buf.len == 0 || key_too_long {
            guard st.skip_bytes(src, val_len) else { return ogg_stream_err(st); }
            continue;
        }

        let key = key_buf[..];
        if ascii_ieq(key, FLAC_PIC_KEY) {
            var b64 = B64Decoder { .. };
            var pic = FlacPicStreamParser { .. };
            var rem = val_len;
            var pic_ok = true;
            while rem > 0 {
                guard st.ensure_chunk(src) else { return ogg_stream_err(st); }
                let cpos = st.chunk_pos;
                let cend = st.chunk_end;
                guard cpos >= 0 && cend >= cpos && cend <= src.len else {
                    return Status.CorruptedData;
                }
                let src_rem = src[cpos..cend];
                let take = min(rem, src_rem.len);
                let chunk = src_rem[..take];
                st.chunk_pos += take;
                rem -= take;
                if pic_ok && !flac_b64_feed_picture(b64, chunk, pic, meta, cover_out, state) {
                    pic_ok = false;
                }
            }
            if pic_ok {
                let _ = flac_b64_finish_picture(b64, pic, bag, meta, cover_out, state);
            } else if pic.cover_started {
                flac_clear_cover(meta, cover_out, state);
            }
            continue;
        }

        var val_buf: u8[..1024] = [];
        let copy_len = min(val_len, val_buf.cap);
        var val_read: i64 = 0;
        while val_read < copy_len {
            guard st.ensure_chunk(src) else { return ogg_stream_err(st); }
            let cpos = st.chunk_pos;
            let cend = st.chunk_end;
            guard cpos >= 0 && cend >= cpos && cend <= src.len else {
                return Status.CorruptedData;
            }
            let src_rem = src[cpos..cend];
            let take = min(copy_len - val_read, src_rem.len);
            if take > 0 && val_buf.cap - val_buf.len >= take {
                val_buf.append(src_rem[..take]);
            }
            st.chunk_pos += take;
            val_read += take;
        }
        if val_len > copy_len {
            guard st.skip_bytes(src, val_len - copy_len) else { return ogg_stream_err(st); }
        }
        flac_apply_vorbis_kv(key, val_buf[..], bag, meta, state);
    }
    return Status.Ok;
}

fn ogg_stream_flac_picture<B>(
    st:        OggPacketStream&,
    src:       const u8[:],
    block_len: i64,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
    state:     FlacVorbisState&,
) -> Status {
    var pic = FlacPicStreamParser { .. };
    var rem = block_len;
    var ok = true;
    while rem > 0 {
        guard st.ensure_chunk(src) else { return ogg_stream_err(st); }
        let cpos = st.chunk_pos;
        let cend = st.chunk_end;
        guard cpos >= 0 && cend >= cpos && cend <= src.len else {
            return Status.CorruptedData;
        }
        let src_rem = src[cpos..cend];
        let take = min(rem, src_rem.len);
        let chunk = src_rem[..take];
        st.chunk_pos += take;
        rem -= take;
        if ok && !pic.feed(chunk, meta, cover_out, state) {
            ok = false;
        }
    }
    if ok {
        let _ = pic.finish(bag, meta, cover_out, state);
        return Status.Ok;
    }
    if pic.cover_started {
        flac_clear_cover(meta, cover_out, state);
    }
    return Status.Ok;
}

fn ogg_parse_bos_header(
    bos_body: const u8[:],
    meta:     TagMeta&,
) -> OggCodec, i64, Status {
    let codec = ogg_identify_bos_codec(bos_body);
    if codec == OggCodec.Opus {
        guard bos_body.len >= 19 else { return codec, 0, Status.CorruptedData; }
        let ver = bos_body[8];
        let ch = bos_body[9];
        let _, ok_skip = read_u16le(bos_body, 10);
        guard ok_skip && (ver & 0xF0) == 0 && ch > 0 else {
            return codec, 0, Status.CorruptedData;
        }
        meta.sample_rate_hz = 48000;
        meta.channels = ch;
        return codec, 0, Status.Ok;
    }
    if codec == OggCodec.Vorbis {
        guard bos_body.len >= 16 else { return codec, 0, Status.CorruptedData; }
        let vver, _ = read_u32le(bos_body, 7);
        let ch = bos_body[11];
        let sr, _ = read_u32le(bos_body, 12);
        guard vver == 0 && ch > 0 && sr > 0 else { return codec, 0, Status.CorruptedData; }
        meta.sample_rate_hz = sr;
        meta.channels = ch;
        if bos_body.len >= 24 {
            let nom_u32, ok_br = read_u32le(bos_body, 20);
            let nom_br: i32 = nom_u32 as! i32;
            if ok_br && nom_br > 0 {
                meta.bitrate_kbps = (nom_br as! u32) / 1000;
            }
        }
        return codec, 0, Status.Ok;
    }
    if codec == OggCodec.Flac {
        guard bos_body.len >= 51 else { return codec, 0, Status.CorruptedData; }
        guard bos_body[5] == 1 && bos_body[6] == 0 else {
            return codec, 0, Status.UnsupportedFormat;
        }
        guard has_prefix(bos_body[9..], FLAC_MAGIC) else {
            return codec, 0, Status.CorruptedData;
        }
        let extra_u16, _ = read_u16be(bos_body, 7);
        guard flac_parse_streaminfo(bos_body[17..51], meta) else {
            return codec, 0, Status.CorruptedData;
        }
        return codec, extra_u16, Status.Ok;
    }
    return OggCodec.Unknown, 0, Status.UnsupportedFormat;
}

fn ogg_init_stream(src: const u8[:], bos_page: OggPage) -> OggPacketStream {
    var st = OggPacketStream {
        serial:        bos_page.serial,
        next_page_pos: bos_page.offset + bos_page.total_len,
        lacing_pos:    bos_page.offset + OGG_MIN_HEADER_LEN,
        lacing_end:    bos_page.offset + bos_page.header_len,
        page_body_pos: bos_page.offset + bos_page.header_len,
        page_end:      bos_page.offset + bos_page.total_len,
        page_granule:  bos_page.granule_pos,
        ..
    };
    let _ = st.pull_page_chunk(src);
    let _ = st.finish_packet(src);
    return st;
}

// Reads an Ogg stream (`Opus`, `Vorbis`, or `\x7fFLAC`) into `bag`, `meta`, and `cover_out`.
// Rejects bad Ogg page CRCs fail-closed (`CorruptedData`), streams multi-page comment packets
// (`OGG_FLAG_CONTINUED`) and Base64 `METADATA_BLOCK_PICTURE`, and preserves text on cover overflow.
//
// Example:
//   let st = ogg_read_into(ogg_bytes, bag, meta, cover_out);
fn ogg_read_into<B>(
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    bag.clear();
    meta.clear();
    cover_out.resize(0);
    var committed = false;
    defer if !committed {
        bag.clear();
        meta.clear();
        cover_out.resize(0);
    }

    if src.len < OGG_CAPTURE_LEN {
        if !has_prefix(OGG_CAPTURE_PATTERN, src) {
            return Status.InvalidFormat;
        }
        return Status.NeedMore;
    }
    guard has_prefix(src, OGG_CAPTURE_PATTERN) else { return Status.InvalidFormat; }

    let bos_page, bos_st = ogg_next_page(src, 0);
    if bos_st == OggPageStatus.NeedMore {
        return Status.NeedMore;
    }
    let bos_hdr = bos_page.header_len;
    let bos_tot = bos_page.total_len;
    guard bos_st == OggPageStatus.Found
        && bos_page.offset == 0
        && bos_hdr >= 0
        && bos_tot >= bos_hdr
        && bos_tot <= src.len
    else {
        return Status.CorruptedData;
    }

    let bos_body = src[bos_hdr..bos_tot];
    let codec, extra_pkts, bos_parse_st = ogg_parse_bos_header(bos_body, meta);
    guard bos_parse_st.ok() else { return bos_parse_st; }

    meta.container = ContainerKind.Ogg;
    meta.media_kind = MediaKind.Audio;
    meta.found = true;

    var st = ogg_init_stream(src, bos_page);
    var vstate = FlacVorbisState { .. };

    if codec == OggCodec.Opus {
        guard st.begin_next_packet(src) else { return ogg_stream_err(st); }
        var magic: u8[8] = [0; 8];
        guard st.read_bytes(src, magic[..]) else { return ogg_stream_err(st); }
        guard magic[..] == OGG_OPUS_TAGS_MAGIC else { return Status.CorruptedData; }
        let cst = ogg_stream_vorbis_comments(st, src, bag, meta, cover_out, vstate);
        guard cst.ok() else { return cst; }
        committed = true;
        return Status.Ok;
    }

    if codec == OggCodec.Vorbis {
        guard st.begin_next_packet(src) else { return ogg_stream_err(st); }
        var magic: u8[7] = [0; 7];
        guard st.read_bytes(src, magic[..]) else { return ogg_stream_err(st); }
        guard magic[..] == OGG_VORBIS_COMMENT_MAGIC else { return Status.CorruptedData; }
        let cst = ogg_stream_vorbis_comments(st, src, bag, meta, cover_out, vstate);
        guard cst.ok() else { return cst; }
        committed = true;
        return Status.Ok;
    }

    var meta_idx: i64 = 0;
    loop {
        if extra_pkts > 0 && meta_idx >= extra_pkts {
            break;
        }
        guard st.begin_next_packet(src) else {
            if st.err_status == Status.CorruptedData {
                return Status.CorruptedData;
            }
            if extra_pkts == 0 && meta_idx > 0 {
                break;
            }
            return ogg_stream_err(st);
        }
        var hdr4: u8[4] = [0; 4];
        guard st.read_bytes(src, hdr4[..]) else { return ogg_stream_err(st); }
        if extra_pkts == 0 && hdr4[0] == 0xFF && (hdr4[1] & 0xFE) == 0xF8 {
            break;
        }
        let is_last = (hdr4[0] & FLAC_LAST_BLOCK_FLAG) != 0;
        let btype = hdr4[0] & FLAC_TYPE_MASK;
        let blen, _ = read_u24be(hdr4[..], 1);
        if btype == FLAC_BLK_VORBIS_COMMENT {
            let cst = ogg_stream_vorbis_comments(st, src, bag, meta, cover_out, vstate);
            guard cst.ok() else { return cst; }
        } else if btype == FLAC_BLK_PICTURE {
            let pst = ogg_stream_flac_picture(st, src, blen, bag, meta, cover_out, vstate);
            guard pst.ok() else { return pst; }
        }
        meta_idx += 1;
        if extra_pkts == 0 && is_last {
            break;
        }
        guard st.finish_packet(src) else { return ogg_stream_err(st); }
    }
    committed = true;
    return Status.Ok;
}

fn ogg_frame_packet_in_place<B>(
    out:         B&,
    pkt_base:    i64,
    serial:      u32,
    next_seqno:  u32&,
    granule_pos: u64,
) -> Status {
    guard pkt_base >= 0 && pkt_base <= out.len else { return Status.InvalidFormat; }
    let pkt_len = out.len - pkt_base;
    let total_segs = (pkt_len / OGG_MAX_SEGMENTS) + 1;
    let num_pages = (total_segs + OGG_MAX_SEGMENTS - 1) / OGG_MAX_SEGMENTS;
    let total_hdr_bytes = num_pages * OGG_MIN_HEADER_LEN + total_segs;
    guard out.cap - out.len >= total_hdr_bytes else { return Status.BufferTooSmall; }

    for _ in total_hdr_bytes {
        out.push(0);
    }
    var work = out[pkt_base..];
    guard total_hdr_bytes > 0 && pkt_len >= 0 && pkt_len <= work.len - total_hdr_bytes else {
        return Status.InvalidFormat;
    }
    var shift_rem = pkt_len;
    while shift_rem > 0 {
        let take = min(shift_rem, total_hdr_bytes);
        let src_off = shift_rem - take;
        let dst_off = src_off + total_hdr_bytes;
        let dst_end = dst_off + take;
        guard src_off >= 0 && dst_off >= src_off && dst_end >= dst_off && dst_end <= work.len else {
            return Status.InvalidFormat;
        }
        work[dst_off..dst_end].copy_from(work[src_off..shift_rem]);
        shift_rem = src_off;
    }

    var dst: i64 = 0;
    var src_p = total_hdr_bytes;
    var rem_bytes = pkt_len;
    var rem_segs = total_segs;
    for p_idx in num_pages {
        let page_off = dst;
        let segs_here = min(rem_segs, OGG_MAX_SEGMENTS);
        let hdr_len = OGG_MIN_HEADER_LEN + segs_here;
        let hdr_end = dst + hdr_len;
        guard segs_here >= 0
            && hdr_len >= OGG_MIN_HEADER_LEN
            && dst >= 0
            && hdr_end >= dst
            && hdr_end <= work.len
        else {
            return Status.InvalidFormat;
        }
        let is_first = p_idx == 0;
        let is_last = p_idx == num_pages - 1;
        let flags: u8  = if is_first { 0 } else { OGG_FLAG_CONTINUED };
        let gran:  u64 = if is_last { granule_pos } else { OGG_UNFINISHED_GRANULE };

        var hdr = work[dst..hdr_end];
        guard hdr.len >= OGG_MIN_HEADER_LEN else { return Status.InvalidFormat; }
        hdr[0] = 'O';
        hdr[1] = 'g';
        hdr[2] = 'g';
        hdr[3] = 'S';
        hdr[4] = OGG_STREAM_VERSION;
        hdr[5] = flags;
        let _ = patch_u64le(hdr, OGG_HEADER_GRANULE_OFFSET, gran);
        let _ = patch_u32le(hdr, OGG_HEADER_SERIAL_OFFSET, serial);
        let _ = patch_u32le(hdr, OGG_HEADER_SEQ_OFFSET, next_seqno);
        let _ = patch_u32le(hdr, OGG_HEADER_CRC_OFFSET, 0);
        hdr[OGG_HEADER_SEGMENTS_OFFSET] = segs_here as! u8;

        var lacing = hdr[OGG_MIN_HEADER_LEN..];
        var body_here: i64 = 0;
        for s in lacing.len {
            let is_final_seg = is_last && (s == lacing.len - 1);
            let seg_len: i64 = if is_final_seg { rem_bytes - body_here } else { OGG_MAX_SEGMENTS };
            lacing[s] = seg_len as! u8;
            body_here += seg_len;
        }
        dst += hdr_len;
        next_seqno += 1;
        rem_segs -= segs_here;

        guard body_here >= 0 && src_p >= dst && body_here <= work.len - src_p else {
            return Status.InvalidFormat;
        }
        if dst != src_p {
            let gap = src_p - dst;
            guard gap > 0 else { return Status.InvalidFormat; }
            var copied: i64 = 0;
            while copied < body_here {
                let take = min(body_here - copied, gap);
                let d_off = dst + copied;
                let s_off = src_p + copied;
                let d_end = d_off + take;
                let s_end = s_off + take;
                guard d_off >= 0
                    && s_off >= d_off
                    && take >= 0
                    && d_end >= d_off
                    && d_end <= work.len
                    && s_end >= s_off
                    && s_end <= work.len
                else {
                    return Status.InvalidFormat;
                }
                work[d_off..d_end].copy_from(work[s_off..s_end]);
                copied += take;
            }
        }
        dst += body_here;
        src_p += body_here;
        rem_bytes -= body_here;
        guard page_off >= 0 && dst >= page_off && dst <= work.len else {
            return Status.InvalidFormat;
        }
        guard ogg_write_page_crc(work[page_off..dst]) else { return Status.InvalidFormat; }
    }
    return Status.Ok;
}

fn ogg_copy_tail_pages<B>(
    src:        const u8[:],
    start_pos:  i64,
    bos_serial: u32,
    next_seqno: u32&,
    out:        B&,
) -> Status {
    guard start_pos >= 0 && start_pos <= src.len else { return Status.InvalidFormat; }
    var pos = start_pos;
    let max_pages = (src.len - pos) / OGG_MIN_HEADER_LEN + 1;
    for _ in max_pages {
        guard pos < src.len else { break; }
        let page, pst = ogg_next_page(src, pos);
        if pst == OggPageStatus.NeedMore {
            return Status.NeedMore;
        }
        let ptot = page.total_len;
        let pend = pos + ptot;
        guard pst == OggPageStatus.Found
            && page.offset == pos
            && pos >= 0
            && ptot >= OGG_MIN_HEADER_LEN
            && pend >= pos
            && pend <= src.len
        else {
            return Status.CorruptedData;
        }
        let out_off = out.len;
        let page_slice = src[pos..pend];
        guard out.cap - out.len >= page_slice.len else {
            return Status.BufferTooSmall;
        }
        out.append(page_slice);
        if page.serial == bos_serial {
            let expected_seq = next_seqno;
            next_seqno += 1;
            if page.seq_num != expected_seq {
                guard out_off >= 0 && out_off <= out.len else { return Status.CorruptedData; }
                var page_out = out[out_off..];
                let _ = patch_u32le(page_out, OGG_HEADER_SEQ_OFFSET, expected_seq);
                guard ogg_write_page_crc(page_out) else {
                    return Status.CorruptedData;
                }
            }
        }
        pos += page.total_len;
    }
    return Status.Ok;
}

fn ogg_emit_comment_packet<B>(
    magic:       const u8[:],
    framing_bit: bool,
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    serial:      u32,
    next_seqno:  u32&,
    out:         B&,
) -> Status {
    let pkt_base = out.len;
    guard out.cap - out.len >= magic.len else { return Status.BufferTooSmall; }
    out.append(magic);
    let vst = flac_build_vorbis_comment(bag, meta, cover_mime, cover_bytes, out);
    guard vst.ok() else { return vst; }
    if framing_bit {
        guard out.cap - out.len >= 1 else { return Status.BufferTooSmall; }
        out.push(0x01);
    }
    return ogg_frame_packet_in_place(out, pkt_base, serial, next_seqno, 0);
}

fn ogg_emit_same_page_remainder<B>(
    st:         OggPacketStream&,
    src:        const u8[:],
    serial:     u32,
    next_seqno: u32&,
    out:        B&,
) -> Status {
    while st.lacing_pos < st.lacing_end {
        guard st.begin_next_packet(src) else { return ogg_stream_err(st); }
        let pkt_base = out.len;
        let cst = st.copy_current_packet(src, out);
        guard cst.ok() else { return cst; }
        let gran = if st.lacing_pos == st.lacing_end { st.page_granule } else { OGG_UNFINISHED_GRANULE };
        let fst = ogg_frame_packet_in_place(out, pkt_base, serial, next_seqno, gran);
        guard fst.ok() else { return fst; }
    }
    return Status.Ok;
}

fn ogg_peek_packet_magic7(st: OggPacketStream&, src: const u8[:], out: u8[..7]&) -> Status {
    out.clear();
    for _ in 7 {
        if out.len >= 7 {
            break;
        }
        if !st.ensure_chunk(src) {
            if st.err_status != Status.Ok {
                return st.err_status;
            }
            return Status.Ok;
        }
        let cpos = st.chunk_pos;
        let cend = st.chunk_end;
        guard cpos >= 0 && cend >= cpos && cend <= src.len else {
            return Status.CorruptedData;
        }
        let src_rem = src[cpos..cend];
        let take = min(7 - out.len, src_rem.len);
        if take > 0 && out.cap - out.len >= take {
            out.append(src_rem[..take]);
        }
        st.chunk_pos += take;
    }
    return Status.Ok;
}

fn ogg_rewrite_vorbis<B>(
    src:         const u8[:],
    st:          OggPacketStream&,
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    serial:      u32,
    next_seqno:  u32&,
    out:         B&,
) -> Status {
    guard st.begin_next_packet(src) else { return ogg_stream_err(st); }
    var cmagic: u8[7] = [0; 7];
    guard st.read_bytes(src, cmagic[..]) else { return ogg_stream_err(st); }
    guard cmagic[..] == OGG_VORBIS_COMMENT_MAGIC else { return Status.CorruptedData; }
    guard st.finish_packet(src) else { return ogg_stream_err(st); }

    let est = ogg_emit_comment_packet(
        OGG_VORBIS_COMMENT_MAGIC,
        true,
        bag,
        meta,
        cover_mime,
        cover_bytes,
        serial,
        next_seqno,
        out,
    );
    guard est.ok() else { return est; }

    var after_cmt = st;
    if after_cmt.lacing_pos == after_cmt.lacing_end && after_cmt.next_page_pos == src.len {
        return Status.Ok;
    }

    var probe = after_cmt;
    guard probe.begin_next_packet(src) else { return ogg_stream_err(probe); }
    var magic7: u8[..7] = [];
    let mst = ogg_peek_packet_magic7(probe, src, magic7);
    guard mst.ok() else { return mst; }

    if magic7[..] == OGG_VORBIS_SETUP_MAGIC {
        var setup_st = after_cmt;
        guard setup_st.begin_next_packet(src) else { return ogg_stream_err(setup_st); }
        let setup_base = out.len;
        let cst = setup_st.copy_current_packet(src, out);
        guard cst.ok() else { return cst; }
        let fst = ogg_frame_packet_in_place(out, setup_base, serial, next_seqno, 0);
        guard fst.ok() else { return fst; }
        let rst = ogg_emit_same_page_remainder(setup_st, src, serial, next_seqno, out);
        guard rst.ok() else { return rst; }
        return ogg_copy_tail_pages(src, setup_st.next_page_pos, serial, next_seqno, out);
    }

    let rst = ogg_emit_same_page_remainder(after_cmt, src, serial, next_seqno, out);
    guard rst.ok() else { return rst; }
    return ogg_copy_tail_pages(src, after_cmt.next_page_pos, serial, next_seqno, out);
}

fn ogg_emit_flac_meta_packet<B>(
    btype_flags: u8,
    payload_len: i64,
    pkt_base:    i64,
    serial:      u32,
    next_seqno:  u32&,
    out:         B&,
) -> Status {
    guard payload_len <= FLAC_MAX_BLK_LEN else { return Status.UnsupportedFormat; }
    guard pkt_base >= 0 && pkt_base <= out.len - 4 else { return Status.BufferTooSmall; }
    var hdr = out[pkt_base..pkt_base + 4];
    hdr[0] = btype_flags;
    let _ = patch_u24be(hdr, 1, payload_len as! u32);
    return ogg_frame_packet_in_place(out, pkt_base, serial, next_seqno, 0);
}

fn ogg_rewrite_flac<B>(
    src:           const u8[:],
    st:            OggPacketStream&,
    extra_pkts:    i64,
    out_bos_off:   i64,
    bos_hdr_len:   i64,
    bos_total_len: i64,
    bag:           const TagBag&,
    meta:          const TagMeta&,
    cover_mime:    PictureMime,
    cover_bytes:   const u8[:],
    opts:          WriteOpts,
    serial:        u32,
    next_seqno:    u32&,
    out:           B&,
) -> Status {
    var new_extra: u16 = 0;
    var meta_idx:  i64 = 0;
    loop {
        if extra_pkts > 0 && meta_idx >= extra_pkts {
            break;
        }
        let before_pkt = st;
        if !st.begin_next_packet(src) {
            if st.err_status == Status.NeedMore && extra_pkts == 0 && meta_idx > 0 {
                st = before_pkt;
                break;
            }
            return ogg_stream_err(st);
        }
        var hdr4: u8[4] = [0; 4];
        guard st.read_bytes(src, hdr4[..]) else { return ogg_stream_err(st); }
        if extra_pkts == 0 && hdr4[0] == 0xFF && (hdr4[1] & 0xFE) == 0xF8 {
            st = before_pkt;
            break;
        }
        let is_last = (hdr4[0] & FLAC_LAST_BLOCK_FLAG) != 0;
        let btype = hdr4[0] & FLAC_TYPE_MASK;
        if opts.preserve_unknown
            && btype != FLAC_BLK_VORBIS_COMMENT
            && btype != FLAC_BLK_PICTURE
            && btype != FLAC_BLK_PADDING
        {
            let pkt_base = out.len;
            guard out.cap - out.len >= 4 else {
                return Status.BufferTooSmall;
            }
            out.push(btype);
            out.append(hdr4[1..4]);
            let cst = st.copy_current_packet(src, out);
            guard cst.ok() else { return cst; }
            let fst = ogg_frame_packet_in_place(out, pkt_base, serial, next_seqno, 0);
            guard fst.ok() else { return fst; }
            new_extra += 1;
        } else {
            guard st.finish_packet(src) else { return ogg_stream_err(st); }
        }
        meta_idx += 1;
        if extra_pkts == 0 && is_last {
            break;
        }
    }

    let has_pic = cover_bytes.len > 0;
    let vc_base = out.len;
    guard out.cap - out.len >= 4 else { return Status.BufferTooSmall; }
    out.append("\x04\x00\x00\x00");
    let vc_st = flac_build_vorbis_comment(bag, meta, PictureMime.None, "", out);
    guard vc_st.ok() else { return vc_st; }
    let vc_flags: u8 = if has_pic { FLAC_BLK_VORBIS_COMMENT } else { FLAC_BLK_VORBIS_COMMENT | FLAC_LAST_BLOCK_FLAG };
    let vfst = ogg_emit_flac_meta_packet(vc_flags, out.len - vc_base - 4, vc_base, serial, next_seqno, out);
    guard vfst.ok() else { return vfst; }
    new_extra += 1;

    if has_pic {
        let pic_base = out.len;
        guard out.cap - out.len >= 4 else { return Status.BufferTooSmall; }
        out.append("\x06\x00\x00\x00");
        let pst = flac_build_picture(PIC_FRONT_COVER, cover_mime, cover_bytes, out);
        guard pst.ok() else { return pst; }
        let pfst = ogg_emit_flac_meta_packet(
            FLAC_BLK_PICTURE | FLAC_LAST_BLOCK_FLAG,
            out.len - pic_base - 4,
            pic_base,
            serial,
            next_seqno,
            out,
        );
        guard pfst.ok() else { return pfst; }
        new_extra += 1;
    }

    let bos_end = out_bos_off + bos_total_len;
    guard out_bos_off >= 0 && bos_total_len >= 0 && bos_end >= out_bos_off && bos_end <= out.len else {
        return Status.CorruptedData;
    }
    var bos_out = out[out_bos_off..bos_end];
    let _ = patch_u16be(bos_out, bos_hdr_len + 7, new_extra);
    guard ogg_write_page_crc(bos_out) else {
        return Status.CorruptedData;
    }
    let rst = ogg_emit_same_page_remainder(st, src, serial, next_seqno, out);
    guard rst.ok() else { return rst; }
    return ogg_copy_tail_pages(src, st.next_page_pos, serial, next_seqno, out);
}

// Rewrites the comment packet(s) in an Ogg stream (`Opus`, `Vorbis`, or `\x7fFLAC`) into `out`,
// preserving the BOS page, Vorbis setup (`\x05vorbis`) packet, and all trailing audio pages
// while renumbering `page_seqno` and recomputing RFC 3533 CRC-32 whenever page counts change.
// Rolls back `out` via `defer` on error or `out.cap` overflow.
//
// Example:
//   let st = ogg_rewrite_comments(src, bag, meta, PictureMime.Jpeg, jpg_bytes, opts, out);
fn ogg_rewrite_comments<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let saved = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved);
    }

    if src.len < OGG_CAPTURE_LEN {
        if !has_prefix(OGG_CAPTURE_PATTERN, src) {
            return Status.InvalidFormat;
        }
        return Status.NeedMore;
    }
    guard has_prefix(src, OGG_CAPTURE_PATTERN) else { return Status.InvalidFormat; }

    let bos_page, bos_st = ogg_next_page(src, 0);
    if bos_st == OggPageStatus.NeedMore {
        return Status.NeedMore;
    }
    let bos_hdr = bos_page.header_len;
    let bos_tot = bos_page.total_len;
    guard bos_st == OggPageStatus.Found
        && bos_page.offset == 0
        && bos_hdr >= 0
        && bos_tot >= bos_hdr
        && bos_tot <= src.len
    else {
        return Status.CorruptedData;
    }

    let bos_body = src[bos_hdr..bos_tot];
    var dummy_meta = TagMeta { .. };
    let codec, extra_pkts, bos_parse_st = ogg_parse_bos_header(bos_body, dummy_meta);
    guard bos_parse_st.ok() else { return bos_parse_st; }

    let out_bos_off = out.len;
    let bos_slice = src[..bos_tot];
    guard out.cap - out.len >= bos_slice.len else { return Status.BufferTooSmall; }
    out.append(bos_slice);

    var st = ogg_init_stream(src, bos_page);
    var next_seqno: u32 = bos_page.seq_num + 1;
    var res = Status.Ok;

    if codec == OggCodec.Opus {
        guard st.begin_next_packet(src) else { return ogg_stream_err(st); }
        var magic: u8[8] = [0; 8];
        guard st.read_bytes(src, magic[..]) else { return ogg_stream_err(st); }
        guard magic[..] == OGG_OPUS_TAGS_MAGIC else { return Status.CorruptedData; }
        guard st.finish_packet(src) else { return ogg_stream_err(st); }

        res = ogg_emit_comment_packet(
            OGG_OPUS_TAGS_MAGIC,
            false,
            bag,
            meta,
            cover_mime,
            cover_bytes,
            bos_page.serial,
            next_seqno,
            out,
        );
        if res.ok() {
            res = ogg_emit_same_page_remainder(st, src, bos_page.serial, next_seqno, out);
        }
        if res.ok() {
            res = ogg_copy_tail_pages(src, st.next_page_pos, bos_page.serial, next_seqno, out);
        }
    } else if codec == OggCodec.Vorbis {
        res = ogg_rewrite_vorbis(
            src,
            st,
            bag,
            meta,
            cover_mime,
            cover_bytes,
            bos_page.serial,
            next_seqno,
            out,
        );
    } else {
        res = ogg_rewrite_flac(
            src,
            st,
            extra_pkts,
            out_bos_off,
            bos_page.header_len,
            bos_page.total_len,
            bag,
            meta,
            cover_mime,
            cover_bytes,
            opts,
            bos_page.serial,
            next_seqno,
            out,
        );
    }

    guard res.ok() else { return res; }
    committed = true;
    return Status.Ok;
}
