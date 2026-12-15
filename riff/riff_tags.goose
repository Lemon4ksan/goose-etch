// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation RIFF/WAVE metadata reader/writer/stripper
// and WebP (VP8/VP8L/VP8X/EXIF/XMP/ICCP) chunk inspector and privacy stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import id3.id3v2;

const RIFF_HEADER_LEN:       i64 = 12;
const RIFF_CHUNK_HEADER_LEN: i64 = 8;

const WEBP_VP8X_BODY_LEN: i64 = 10;
const WEBP_VP8X_ICCP:     u32 = 0x20;
const WEBP_VP8X_ALPHA:    u32 = 0x10;
const WEBP_VP8X_EXIF:     u32 = 0x08;
const WEBP_VP8X_XMP:      u32 = 0x04;
const WEBP_VP8X_ANIM:     u32 = 0x02;

// Extracted WebP image dimensions and auxiliary metadata chunk spans.
struct WebpChunkInfo {
    width:    u32  = 0,
    height:   u32  = 0,
    exif_off: i64  = 0,
    exif_len: i64  = 0,
    has_xmp:  bool = false,
    has_icc:  bool = false,
    has_exif: bool = false,
}

enum WebpXmpMode {
    Keep,
    Strip,
}

enum WebpIccMode {
    Keep,
    Strip,
}

enum WavBuildMode {
    Rewrite,
    Strip,
}

checkfree fn riff_read_u24le(buf: const u8[:], off: i64) -> u32, bool {
    guard off >= 0 && buf.len >= 3 && off <= buf.len - 3 else { return 0, false; }
    let b0: u32 = buf[off];
    let b1: u32 = buf[off + 1];
    let b2: u32 = buf[off + 2];
    return b0 | (b1 << 8) | (b2 << 16), true;
}

fn riff_write_u24le<B>(out: B&, val: u32) -> bool {
    guard val <= 0xFFFFFF && out.cap - out.len >= 3 else { return false; }
    out.push((val & 0xFF) as! u8);
    out.push(((val >> 8) & 0xFF) as! u8);
    out.push(((val >> 16) & 0xFF) as! u8);
    return true;
}

fn riff_append_chunk<B>(cid: const u8[:], payload: const u8[:], out: B&) -> bool {
    guard cid.len == 4 else { return false; }
    let pad_byte: i64 = payload.len & 1;
    let max_u32:  i64 = 0xFFFFFFFF;
    guard payload.len <= max_u32 else { return false; }
    guard out.cap - out.len >= RIFF_CHUNK_HEADER_LEN + payload.len + pad_byte else { return false; }
    out.append(cid);
    let _ = write_u32le(out, payload.len as! u32);
    if payload.len > 0 {
        out.append(payload);
    }
    if pad_byte != 0 {
        out.push(0);
    }
    return true;
}

fn riff_validate_container(src: const u8[:], form_type: const u8[:]) -> i64, Status {
    if src.len == 0 {
        return 0, Status.InvalidFormat;
    }
    if src.len < 4 {
        if is_partial_prefix(src, "RIFF") {
            return 0, Status.NeedMore;
        }
        return 0, Status.InvalidFormat;
    }
    guard src[0..4] == "RIFF" else { return 0, Status.InvalidFormat; }
    guard src.len >= RIFF_HEADER_LEN else { return 0, Status.NeedMore; }
    guard src[8..12] == form_type else { return 0, Status.InvalidFormat; }
    let riff_sz, _ = read_u32le(src, 4);
    guard riff_sz >= 4 else { return 0, Status.CorruptedData; }
    return 8 + (riff_sz as i64), Status.Ok;
}

fn riff_wav_normalize_field(raw: const u8[:], out: u8[..1024]&) -> const u8[:] {
    out.clear();
    let trimmed = trim_before_nul(raw);
    if trimmed.len == 0 {
        return "";
    }
    if is_valid_utf8(trimmed) {
        if cp1251_looks_like_mojibake(trimmed) {
            let take = min(trimmed.len, 768);
            guard take >= 0 && take <= trimmed.len else { return ""; }
            let _ = cp1251_repair_mojibake(trimmed[..take], out);
        } else {
            let n = utf8_trunc_len(trimmed, out.cap);
            if n > 0 && n <= trimmed.len {
                out.append(trimmed[..n]);
            }
        }
    } else {
        let take = min(trimmed.len, 340);
        guard take >= 0 && take <= trimmed.len else { return ""; }
        let _ = cp1251_decode_to_utf8(trimmed[..take], out);
    }
    return out[..];
}

struct WavId3Precedence {
    artist_primary: bool = false,
    year_primary:   bool = false,
}

fn riff_wav_parse_list_info(
    src:   const u8[:],
    start: i64,
    end:   i64,
    prec:  WavId3Precedence,
    bag:   TagBag&,
    meta:  TagMeta&,
) {
    guard start >= 0 && start <= end && end <= src.len else { return; }
    var pos = start;
    var tmp: u8[..1024] = [];
    loop {
        guard pos >= 0 && end >= pos && end - pos >= RIFF_CHUNK_HEADER_LEN && pos <= src.len - RIFF_CHUNK_HEADER_LEN else {
            break;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32le(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + RIFF_CHUNK_HEADER_LEN;
        let p_end = p_start + csz;
        guard csz >= 0 && p_start >= 0 && p_start <= p_end && p_end <= end else { break; }

        let text = riff_wav_normalize_field(src[p_start..p_end], tmp);
        if text.len > 0 {
            if cid == "INAM" {
                if meta.title_len == 0 {
                    meta.set_title(text);
                    meta.found = true;
                }
                let _, has_k = bag.get_text("INAM");
                if !has_k { let _ = bag.set_text("INAM", text); }
            } else if cid == "IART" {
                if meta.artist_len == 0 || !prec.artist_primary {
                    meta.set_artist(text);
                    meta.found = true;
                }
                let _, has_k = bag.get_text("IART");
                if !has_k { let _ = bag.set_text("IART", text); }
            } else if cid == "IPRD" {
                if meta.album_len == 0 {
                    meta.set_album(text);
                    meta.found = true;
                }
                let _, has_k = bag.get_text("IPRD");
                if !has_k { let _ = bag.set_text("IPRD", text); }
            } else if cid == "ICRD" {
                if meta.year_len == 0 || !prec.year_primary {
                    meta.set_year(text);
                    meta.found = true;
                }
                let _, has_k = bag.get_text("ICRD");
                if !has_k { let _ = bag.set_text("ICRD", text); }
            } else if cid == "ITRK" || cid == "IPRT" {
                let num, total, ok = parse_u16_pair(text);
                if ok && num > 0 && meta.track_num == 0 {
                    meta.track_num = num;
                    meta.found = true;
                }
                if ok && total > 0 && meta.track_total == 0 {
                    meta.track_total = total;
                    meta.found = true;
                }
                let _, has_k = bag.get_text(cid);
                if !has_k {
                    let _ = bag.set_text(cid, text);
                }
            } else if cid == "IGNR" {
                if meta.genre_len == 0 {
                    meta.set_genre(text);
                    meta.found = true;
                }
                let _, has_k = bag.get_text("IGNR");
                if !has_k { let _ = bag.set_text("IGNR", text); }
            } else if cid == "ICMT" {
                if meta.comment_len == 0 {
                    meta.set_comment(text);
                    meta.found = true;
                }
                let _, has_k = bag.get_text("ICMT");
                if !has_k { let _ = bag.set_text("ICMT", text); }
            } else if cid == "ISFT" {
                if meta.encoder_len == 0 {
                    meta.set_encoder(text);
                    meta.found = true;
                }
                let _, has_k = bag.get_text("ISFT");
                if !has_k { let _ = bag.set_text("ISFT", text); }
            }
        }

        let pad_byte = csz & 1;
        guard csz + pad_byte <= end - p_start else { break; }
        pos = p_start + csz + pad_byte;
    }
}

// Parses a RIFF/WAVE container (`fmt `, `data` duration, `LIST/INFO`, and embedded `id3 ` / `ID3 `).
// Embedded ID3v2 tags override overlapping `LIST/INFO` fields while missing `INFO` fields and
// `APIC` cover art merge cleanly. Handles odd-size RIFF chunk padding and CP1251 normalization.
//
// Example:
//   let st = riff_read_wav(wav_bytes, bag, meta, cover_out);
fn riff_read_wav<B>(
    src:       const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    let riff_decl_end, hdr_st = riff_validate_container(src, "WAVE");
    guard hdr_st.ok() else { return hdr_st; }

    let scan_end = min(src.len, riff_decl_end);
    guard scan_end >= RIFF_HEADER_LEN && scan_end <= src.len else { return Status.CorruptedData; }
    var pos = RIFF_HEADER_LEN;
    var eff_byte_rate: i64 = 0;
    var data_bytes:    i64 = 0;
    var saw_list_info = false;
    var saw_trunc_meta = false;
    var parsed_any = false;

    loop {
        guard pos >= RIFF_HEADER_LEN && scan_end >= pos && scan_end - pos >= RIFF_CHUNK_HEADER_LEN
            && pos <= src.len - RIFF_CHUNK_HEADER_LEN else {
            break;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32le(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + RIFF_CHUNK_HEADER_LEN;

        if cid == "data" {
            data_bytes = csz;
            if csz > scan_end - p_start {
                break;
            }
        } else if csz < 0 || csz > scan_end - p_start {
            saw_trunc_meta = true;
            break;
        }

        let p_end = p_start + csz;
        guard p_start >= 0 && p_start <= p_end && p_end <= scan_end else { break; }
        if cid == "fmt " && csz >= 16 {
            let ch, _ = read_u16le(src, p_start + 2);
            let sr, _ = read_u32le(src, p_start + 4);
            let byte_rate, _ = read_u32le(src, p_start + 8);
            let bps, _ = read_u16le(src, p_start + 14);
            if sr > 0 && ch > 0 {
                meta.sample_rate_hz = sr;
                meta.channels = min(ch as i64, 255) as! u8;
                meta.bit_depth = min(bps as i64, 255) as! u8;
                if byte_rate > 0 {
                    meta.bitrate_kbps = (((byte_rate as i64) * 8) / 1000) as! u32;
                    eff_byte_rate = byte_rate as i64;
                } else if bps > 0 {
                    let br_bytes = (sr as i64) * (ch as i64) * ((bps as i64) / 8);
                    meta.bitrate_kbps = ((br_bytes * 8) / 1000) as! u32;
                    eff_byte_rate = br_bytes;
                }
                meta.found = true;
                parsed_any = true;
            }
        } else if cid == "id3 " || cid == "ID3 " {
            let id3_st = id3v2_read_into(src[p_start..p_end], bag, meta, cover_out);
            if id3_st.ok() {
                parsed_any = true;
            }
        } else if cid == "LIST" && csz >= 4 && p_end - p_start >= 4 && p_start <= scan_end - 4
            && src[p_start..p_start + 4] == "INFO"
        {
            saw_list_info = true;
            parsed_any = true;
        }

        let pad_byte = csz & 1;
        if csz + pad_byte > scan_end - p_start {
            break;
        }
        pos = p_start + csz + pad_byte;
    }

    if data_bytes > 0 && eff_byte_rate > 0 {
        meta.duration_ms = ((data_bytes * 1000) / eff_byte_rate) as! u64;
        meta.found = true;
    }

    if saw_list_info {
        let _, has_tpe1 = bag.get_text("TPE1");
        let _, has_tp1 = bag.get_text("TP1");
        let _, has_tdrc = bag.get_text("TDRC");
        let prec = WavId3Precedence {
            artist_primary: has_tpe1 || has_tp1,
            year_primary:   has_tdrc,
        };
        var lpos = RIFF_HEADER_LEN;
        loop {
            guard lpos >= RIFF_HEADER_LEN && scan_end >= lpos && scan_end - lpos >= RIFF_CHUNK_HEADER_LEN
                && lpos <= src.len - RIFF_CHUNK_HEADER_LEN else {
                break;
            }
            let lcid = src[lpos..lpos + 4];
            let lcsz_u32, _ = read_u32le(src, lpos + 4);
            let lcsz: i64 = lcsz_u32;
            let lp_start = lpos + RIFF_CHUNK_HEADER_LEN;
            let lp_end = lp_start + lcsz;
            guard lcsz >= 0 && lp_start >= 0 && lp_start <= lp_end && lp_end <= scan_end else { break; }
            if lcid == "LIST" && lcsz >= 4 && lp_end - lp_start >= 4 && lp_start <= scan_end - 4
                && src[lp_start..lp_start + 4] == "INFO"
            {
                riff_wav_parse_list_info(src, lp_start + 4, lp_end, prec, bag, meta);
            }
            let lpad = lcsz & 1;
            if lcsz + lpad > scan_end - lp_start { break; }
            lpos = lp_start + lcsz + lpad;
        }
    }

    meta.container = ContainerKind.Wav;
    meta.media_kind = MediaKind.Audio;
    if !parsed_any {
        if src.len < riff_decl_end || pos + RIFF_CHUNK_HEADER_LEN > scan_end || saw_trunc_meta {
            return if src.len < riff_decl_end { Status.NeedMore } else { Status.CorruptedData };
        }
    }
    return Status.Ok;
}

fn riff_has_non_ascii(s: const u8[:]) -> bool {
    for b in s {
        if b >= 0x80 { return true; }
    }
    return false;
}

fn riff_append_cstr_chunk<B>(cid: const u8[:], text: const u8[:], out: B&) -> bool {
    if text.len == 0 { return true; }
    let payload_len = text.len + 1;
    let pad_byte: i64 = payload_len & 1;
    let max_u32:  i64 = 0xFFFFFFFF;
    guard payload_len <= max_u32 else { return false; }
    guard out.cap - out.len >= RIFF_CHUNK_HEADER_LEN + payload_len + pad_byte else { return false; }
    out.append(cid);
    let _ = write_u32le(out, payload_len as! u32);
    out.append(text);
    out.push(0);
    if pad_byte != 0 {
        out.push(0);
    }
    return true;
}

fn riff_wav_should_keep_chunk(
    cid:     const u8[:],
    payload: const u8[:],
    mode:    WavBuildMode,
    opts:    WriteOpts,
) -> bool {
    if cid == "id3 " || cid == "ID3 " {
        return false;
    }
    if cid == "LIST" && payload.len >= 4 && payload[0..4] == "INFO" {
        return false;
    }
    if mode == WavBuildMode.Strip || opts.strip_privacy {
        if cid == "bext" || cid == "iXML" || cid == "DISP" {
            return false;
        }
    }
    if !opts.preserve_unknown {
        return cid == "fmt " || cid == "data" || cid == "fact"
            || cid == "cue " || cid == "smpl" || cid == "slnt" || cid == "plst";
    }
    return true;
}

fn riff_wav_needs_id3_chunk(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
) -> bool {
    if cover_bytes.len > 0 && cover_mime != PictureMime.None { return true; }
    if meta.album_artist_len > 0 || meta.station_len > 0 || meta.disc_num > 0 || meta.bpm > 0 {
        return true;
    }
    if riff_has_non_ascii(meta.title_slice())
        || riff_has_non_ascii(meta.artist_slice())
        || riff_has_non_ascii(meta.album_slice())
        || riff_has_non_ascii(meta.genre_slice())
        || riff_has_non_ascii(meta.comment_slice())
        || riff_has_non_ascii(encoder)
    {
        return true;
    }
    if opts.preserve_unknown {
        for i in bag.count() {
            let k = bag.key_at(i);
            if k.len == 4 && k[0] == 'T' && id3v2_is_valid_frame_id(k) {
                return true;
            }
        }
    }
    return false;
}

fn riff_wav_write_list_info<B>(
    bag:     const TagBag&,
    meta:    const TagMeta&,
    encoder: const u8[:],
    out:     B&,
) -> bool {
    let title = if meta.title_len > 0 { meta.title_slice() } else { bag.first_nonempty("INAM", "TIT2", "TT2", "TITLE") };
    let artist = if meta.artist_len > 0 { meta.artist_slice() } else { bag.first_nonempty("IART", "TPE1", "TP1", "ARTIST") };
    let album = if meta.album_len > 0 { meta.album_slice() } else { bag.first_nonempty("IPRD", "TALB", "TAL", "ALBUM") };
    let year = if meta.year_len > 0 { meta.year_slice() } else { bag.first_nonempty("ICRD", "TDRC", "DATE", "TYER", "YEAR") };
    let genre = if meta.genre_len > 0 { meta.genre_slice() } else { bag.first_nonempty("IGNR", "TCON", "TCO", "GENRE") };
    let comment = if meta.comment_len > 0 { meta.comment_slice() } else { bag.first_nonempty("ICMT", "COMM", "COM", "COMMENT") };
    let enc_val = if encoder.len > 0 { encoder } else if meta.encoder_len > 0 { meta.encoder_slice() } else { bag.first_nonempty("ISFT", "TENC", "TEN", "ENCODER") };

    var trk_buf: u8[..16] = [];
    let track_str: const u8[:] = if meta.track_num > 0 || meta.track_total > 0 {
        let _ = format_u16_pair(trk_buf, meta.track_num, meta.track_total);
        trk_buf[..]
    } else {
        bag.first_nonempty("IPRT", "ITRK", "TRCK", "TRK", "TRACKNUMBER")
    };

    if title.len == 0 && artist.len == 0 && album.len == 0 && year.len == 0
        && track_str.len == 0 && genre.len == 0 && comment.len == 0 && enc_val.len == 0
    {
        return true;
    }

    let list_off = out.len;
    guard out.cap - out.len >= RIFF_HEADER_LEN else { return false; }
    out.append("LIST");
    let _ = write_u32le(out, 0);
    out.append("INFO");
    let body_start = out.len - 4;

    guard riff_append_cstr_chunk("INAM", title, out) else { return false; }
    guard riff_append_cstr_chunk("IART", artist, out) else { return false; }
    guard riff_append_cstr_chunk("IPRD", album, out) else { return false; }
    guard riff_append_cstr_chunk("ICRD", year, out) else { return false; }
    guard riff_append_cstr_chunk("IPRT", track_str, out) else { return false; }
    guard riff_append_cstr_chunk("IGNR", genre, out) else { return false; }
    guard riff_append_cstr_chunk("ICMT", comment, out) else { return false; }
    guard riff_append_cstr_chunk("ISFT", enc_val, out) else { return false; }

    let list_sz = out.len - body_start;
    let max_u32: i64 = 0xFFFFFFFF;
    guard list_sz <= max_u32 else { return false; }
    let _ = patch_u32le(out[..], list_off + 4, list_sz as! u32);
    return true;
}

fn riff_wav_rebuild<B>(
    src:         const u8[:],
    mode:        WavBuildMode,
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let riff_decl_end, hdr_st = riff_validate_container(src, "WAVE");
    guard hdr_st.ok() else { return hdr_st; }
    guard riff_decl_end >= RIFF_HEADER_LEN && src.len >= riff_decl_end else { return Status.NeedMore; }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard out.cap - out.len >= RIFF_HEADER_LEN else { return Status.BufferTooSmall; }
    out.append("RIFF");
    let _ = write_u32le(out, 0);
    out.append("WAVE");

    var pos = RIFF_HEADER_LEN;
    loop {
        guard pos >= RIFF_HEADER_LEN && pos < riff_decl_end else { break; }
        guard riff_decl_end - pos >= RIFF_CHUNK_HEADER_LEN && pos <= src.len - RIFF_CHUNK_HEADER_LEN else {
            return Status.CorruptedData;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32le(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + RIFF_CHUNK_HEADER_LEN;
        let p_end = p_start + csz;
        guard csz >= 0 && p_start >= 0 && p_start <= p_end && p_end <= riff_decl_end else {
            return Status.CorruptedData;
        }
        let payload = src[p_start..p_end];

        if riff_wav_should_keep_chunk(cid, payload, mode, opts) {
            guard riff_append_chunk(cid, payload, out) else { return Status.BufferTooSmall; }
        }

        let pad_byte = csz & 1;
        if csz + pad_byte <= riff_decl_end - p_start {
            pos = p_start + csz + pad_byte;
        } else {
            pos = p_start + csz;
        }
    }

    if mode == WavBuildMode.Rewrite && !opts.strip_privacy {
        guard riff_wav_write_list_info(bag, meta, encoder, out) else {
            return Status.BufferTooSmall;
        }
        if riff_wav_needs_id3_chunk(bag, meta, encoder, cover_mime, cover_bytes, opts) {
            let id3_off = out.len;
            guard out.cap - out.len >= RIFF_CHUNK_HEADER_LEN else { return Status.BufferTooSmall; }
            out.append("id3 ");
            let _ = write_u32le(out, 0);
            let id3_opts = WriteOpts {
                preserve_unknown: opts.preserve_unknown,
                id3_padding:      0,
                ..
            };
            let id3_st = id3v2_write_v24(bag, meta, encoder, cover_mime, cover_bytes, id3_opts, out);
            guard id3_st.ok() else { return id3_st; }

            let id3_sz = out.len - (id3_off + RIFF_CHUNK_HEADER_LEN);
            let max_u32: i64 = 0xFFFFFFFF;
            guard id3_sz <= max_u32 else { return Status.UnsupportedFormat; }
            let _ = patch_u32le(out[..], id3_off + 4, id3_sz as! u32);
            if (id3_sz & 1) != 0 {
                guard out.cap - out.len >= 1 else { return Status.BufferTooSmall; }
                out.push(0);
            }
        }
    }

    let total_riff_sz = out.len - (start_len + 8);
    let max_u32: i64 = 0xFFFFFFFF;
    guard total_riff_sz <= max_u32 else { return Status.UnsupportedFormat; }
    let _ = patch_u32le(out[..], start_len + 4, total_riff_sz as! u32);
    committed = true;
    return Status.Ok;
}

// Rebuilds a RIFF/WAVE stream updating `LIST/INFO` and an optional `id3 ` chunk while
// preserving audio chunks (`fmt `, `data`, etc.) bit-exact. Rolls back via `defer` on error.
fn riff_rewrite_wav_info<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    return riff_wav_rebuild(
        src,
        WavBuildMode.Rewrite,
        bag,
        meta,
        encoder,
        cover_mime,
        cover_bytes,
        opts,
        out,
    );
}

// Strips `LIST/INFO`, `id3 `, `ID3 `, and auxiliary metadata chunks from a RIFF/WAVE stream.
fn riff_strip_wav_tags<B>(src: const u8[:], out: B&) -> Status {
    let empty_bag = TagBag { .. };
    let empty_meta = TagMeta { .. };
    let opts = WriteOpts { strip_privacy: true, .. };
    return riff_wav_rebuild(
        src,
        WavBuildMode.Strip,
        empty_bag,
        empty_meta,
        "",
        PictureMime.None,
        "",
        opts,
        out,
    );
}

// Inspects a RIFF/WEBP image (`VP8 `, `VP8L`, `VP8X`, `ICCP`, `EXIF`, `XMP `) without
// decoding pixel bitstreams, returning dimensions and any embedded `EXIF` chunk span.
//
// Example:
//   let info, st = riff_inspect_webp(webp_bytes);
fn riff_inspect_webp(src: const u8[:]) -> WebpChunkInfo, Status {
    var info = WebpChunkInfo { .. };
    let riff_decl_end, hdr_st = riff_validate_container(src, "WEBP");
    guard hdr_st.ok() else { return info, hdr_st; }

    let scan_end = min(src.len, riff_decl_end);
    guard scan_end >= RIFF_HEADER_LEN && scan_end <= src.len else { return info, Status.CorruptedData; }
    var pos = RIFF_HEADER_LEN;
    var saw_trunc = false;

    loop {
        guard pos >= RIFF_HEADER_LEN && scan_end >= pos && scan_end - pos >= RIFF_CHUNK_HEADER_LEN
            && pos <= src.len - RIFF_CHUNK_HEADER_LEN else {
            break;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32le(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + RIFF_CHUNK_HEADER_LEN;
        let p_end = p_start + csz;
        if csz < 0 || p_start < 0 || p_end > scan_end {
            saw_trunc = true;
            break;
        }

        if cid == "VP8X" && csz >= WEBP_VP8X_BODY_LEN {
            let flags, _ = read_u32le(src, p_start);
            let w_m1, _ = riff_read_u24le(src, p_start + 4);
            let h_m1, _ = riff_read_u24le(src, p_start + 7);
            info.width = w_m1 + 1;
            info.height = h_m1 + 1;
            if (flags & WEBP_VP8X_ICCP) != 0 { info.has_icc = true; }
            if (flags & WEBP_VP8X_EXIF) != 0 { info.has_exif = true; }
            if (flags & WEBP_VP8X_XMP) != 0 { info.has_xmp = true; }
        } else if cid == "VP8 " && csz >= 10 && scan_end >= 10 && p_start <= scan_end - 10 {
            let is_keyframe = (src[p_start] & 0x01) == 0;
            if is_keyframe
                && src[p_start + 3] == 0x9D
                && src[p_start + 4] == 0x01
                && src[p_start + 5] == 0x2A
            {
                if info.width == 0 && info.height == 0 {
                    let rw, _ = read_u16le(src, p_start + 6);
                    let rh, _ = read_u16le(src, p_start + 8);
                    info.width = rw & 0x3FFF;
                    info.height = rh & 0x3FFF;
                }
            }
        } else if cid == "VP8L" && csz >= 5 && scan_end >= 5 && p_start <= scan_end - 5 && src[p_start] == 0x2F {
            if info.width == 0 && info.height == 0 {
                let bits, _ = read_u32le(src, p_start + 1);
                info.width = (bits & 0x3FFF) + 1;
                info.height = ((bits >> 14) & 0x3FFF) + 1;
            }
        } else if cid == "ICCP" {
            info.has_icc = true;
        } else if cid == "XMP " {
            info.has_xmp = true;
        } else if cid == "EXIF" {
            info.has_exif = true;
            info.exif_off = p_start;
            info.exif_len = csz;
        }

        let pad_byte = csz & 1;
        if csz + pad_byte > scan_end - p_start {
            if src.len < riff_decl_end { saw_trunc = true; }
            break;
        }
        pos = p_start + csz + pad_byte;
    }

    if saw_trunc || pos < scan_end {
        return info, if src.len < riff_decl_end { Status.NeedMore } else { Status.CorruptedData };
    }
    if src.len < riff_decl_end {
        return info, Status.NeedMore;
    }
    if info.width == 0 || info.height == 0 {
        return info, Status.CorruptedData;
    }
    return info, Status.Ok;
}

// Losslessly strips or replaces WebP privacy chunks (`EXIF`, `XMP `, `ICCP`) while updating
// `VP8X` flags and RIFF container size and copying `VP8 `, `VP8L`, `ALPH`, `ANIM`, `ANMF` bit-exact.
// If `replacement_exif.len > 0`, writes sanitized `EXIF` and sets `0x08`; otherwise drops `EXIF`
// and clears `0x08`. Rolls `out` back via `defer` on capacity overflow or malformed input.
//
// Example:
//   let st = webp_strip_chunks(webp, "", WebpXmpMode.Strip, WebpIccMode.Keep, out);
fn webp_strip_chunks<B>(
    src:              const u8[:],
    replacement_exif: const u8[:],
    xmp_mode:         WebpXmpMode,
    icc_mode:         WebpIccMode,
    out:              B&,
) -> Status {
    let riff_decl_end, hdr_st = riff_validate_container(src, "WEBP");
    guard hdr_st.ok() else { return hdr_st; }
    guard src.len >= riff_decl_end else { return Status.NeedMore; }

    let info, insp_st = riff_inspect_webp(src);
    guard insp_st.ok() else { return insp_st; }
    guard riff_decl_end >= RIFF_HEADER_LEN && riff_decl_end <= src.len else { return Status.CorruptedData; }

    var vp8x_off:       i64  = -1;
    var has_alph_chunk: bool = false;
    var vp8l_has_alpha: bool = false;
    var has_iccp_chunk: bool = false;
    var has_xmp_chunk:  bool = false;
    var has_anim_chunk: bool = false;
    var scan_pos = RIFF_HEADER_LEN;
    loop {
        guard scan_pos >= RIFF_HEADER_LEN && scan_pos < riff_decl_end else { break; }
        guard riff_decl_end - scan_pos >= RIFF_CHUNK_HEADER_LEN && scan_pos <= src.len - RIFF_CHUNK_HEADER_LEN else {
            return Status.CorruptedData;
        }
        let cid = src[scan_pos..scan_pos + 4];
        let csz_u32, _ = read_u32le(src, scan_pos + 4);
        let csz: i64 = csz_u32;
        let p_start = scan_pos + RIFF_CHUNK_HEADER_LEN;
        guard csz >= 0 && csz <= riff_decl_end - p_start else { return Status.CorruptedData; }
        if cid == "VP8X" && vp8x_off < 0 {
            guard csz >= WEBP_VP8X_BODY_LEN else { return Status.CorruptedData; }
            vp8x_off = p_start;
        } else if cid == "ALPH" {
            has_alph_chunk = true;
        } else if cid == "VP8L" && csz >= 5 && p_start <= riff_decl_end - 5 && src[p_start] == 0x2F {
            let bits, _ = read_u32le(src, p_start + 1);
            if ((bits >> 28) & 1) != 0 {
                vp8l_has_alpha = true;
            }
        } else if cid == "ICCP" {
            has_iccp_chunk = true;
        } else if cid == "XMP " {
            has_xmp_chunk = true;
        } else if cid == "ANIM" {
            has_anim_chunk = true;
        }
        let pad_byte = csz & 1;
        scan_pos = if csz + pad_byte <= riff_decl_end - p_start { p_start + csz + pad_byte } else { p_start + csz };
    }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard out.cap - out.len >= RIFF_HEADER_LEN else { return Status.BufferTooSmall; }
    out.append("RIFF");
    let _ = write_u32le(out, 0);
    out.append("WEBP");

    if vp8x_off >= 0 {
        guard vp8x_off >= RIFF_HEADER_LEN + RIFF_CHUNK_HEADER_LEN
            && vp8x_off + WEBP_VP8X_BODY_LEN <= src.len else {
            return Status.CorruptedData;
        }
        var flags, _ = read_u32le(src, vp8x_off);
        if replacement_exif.len > 0 {
            flags |= WEBP_VP8X_EXIF;
        } else {
            flags &= ~WEBP_VP8X_EXIF;
        }
        if xmp_mode == WebpXmpMode.Strip {
            flags &= ~WEBP_VP8X_XMP;
        } else if has_xmp_chunk {
            flags |= WEBP_VP8X_XMP;
        }
        if icc_mode == WebpIccMode.Strip {
            flags &= ~WEBP_VP8X_ICCP;
        } else if has_iccp_chunk {
            flags |= WEBP_VP8X_ICCP;
        }
        guard out.cap - out.len >= RIFF_CHUNK_HEADER_LEN + WEBP_VP8X_BODY_LEN else {
            return Status.BufferTooSmall;
        }
        out.append("VP8X");
        let _ = write_u32le(out, WEBP_VP8X_BODY_LEN as! u32);
        let _ = write_u32le(out, flags);
        let tail_s = vp8x_off + 4;
        let tail_e = vp8x_off + WEBP_VP8X_BODY_LEN;
        guard tail_s >= 0 && tail_s <= tail_e && tail_e <= src.len else { return Status.CorruptedData; }
        out.append(src[tail_s..tail_e]);
    } else if replacement_exif.len > 0 {
        guard info.width > 0 && info.height > 0 && info.width <= 0x1000000 && info.height <= 0x1000000 else {
            return Status.CorruptedData;
        }
        guard out.cap - out.len >= RIFF_CHUNK_HEADER_LEN + WEBP_VP8X_BODY_LEN else {
            return Status.BufferTooSmall;
        }
        var up_flags: u32 = WEBP_VP8X_EXIF;
        if has_iccp_chunk && icc_mode == WebpIccMode.Keep {
            up_flags |= WEBP_VP8X_ICCP;
        }
        if has_xmp_chunk && xmp_mode == WebpXmpMode.Keep {
            up_flags |= WEBP_VP8X_XMP;
        }
        if has_alph_chunk || vp8l_has_alpha {
            up_flags |= WEBP_VP8X_ALPHA;
        }
        if has_anim_chunk {
            up_flags |= WEBP_VP8X_ANIM;
        }
        out.append("VP8X");
        let _ = write_u32le(out, WEBP_VP8X_BODY_LEN as! u32);
        let _ = write_u32le(out, up_flags);
        let _ = riff_write_u24le(out, info.width - 1);
        let _ = riff_write_u24le(out, info.height - 1);
    }

    var pos = RIFF_HEADER_LEN;
    loop {
        guard pos >= RIFF_HEADER_LEN && pos < riff_decl_end else { break; }
        guard riff_decl_end - pos >= RIFF_CHUNK_HEADER_LEN && pos <= src.len - RIFF_CHUNK_HEADER_LEN else {
            return Status.CorruptedData;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32le(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + RIFF_CHUNK_HEADER_LEN;
        let p_end = p_start + csz;
        guard csz >= 0 && p_start >= 0 && p_start <= p_end && p_end <= riff_decl_end else {
            return Status.CorruptedData;
        }
        let payload = src[p_start..p_end];

        let keep = if cid == "VP8X" || cid == "EXIF" {
            false
        } else if cid == "XMP " {
            xmp_mode == WebpXmpMode.Keep
        } else if cid == "ICCP" {
            icc_mode == WebpIccMode.Keep
        } else {
            true
        };
        if keep {
            guard riff_append_chunk(cid, payload, out) else { return Status.BufferTooSmall; }
        }
        let pad_byte = csz & 1;
        pos = if csz + pad_byte <= riff_decl_end - p_start { p_start + csz + pad_byte } else { p_start + csz };
    }

    if replacement_exif.len > 0 {
        guard riff_append_chunk("EXIF", replacement_exif, out) else { return Status.BufferTooSmall; }
    }

    let total_riff_sz = out.len - (start_len + 8);
    let max_u32: i64 = 0xFFFFFFFF;
    guard total_riff_sz <= max_u32 else { return Status.UnsupportedFormat; }
    let _ = patch_u32le(out[..], start_len + 4, total_riff_sz as! u32);
    committed = true;
    return Status.Ok;
}

// Replaces or inserts an even-padded `EXIF` chunk into a RIFF/WEBP image (`VP8 `, `VP8L`, or `VP8X`).
// Upgrades simple `VP8 ` / `VP8L` streams to extended `VP8X` preserving dimensions and `ALPHA`/`ICCP`/`XMP` flags,
// or patches existing `VP8X` `EXIF` / `XMP` flags while rolling back `out` via `defer` on error.
//
// Example:
//   let st = webp_write_exif(webp, tiff_exif, WebpXmpMode.Keep, out);
fn webp_write_exif<B>(
    src:        const u8[:],
    exif_bytes: const u8[:],
    xmp_mode:   WebpXmpMode,
    out:        B&,
) -> Status {
    return webp_strip_chunks(src, exif_bytes, xmp_mode, WebpIccMode.Keep, out);
}
