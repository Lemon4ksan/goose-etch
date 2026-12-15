// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation AIFF / AIFF-C (FORM/IFF) metadata reader, writer, and stripper.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import id3.id3v2;

const AIFF_HEADER_LEN:       i64 = 12;
const AIFF_CHUNK_HEADER_LEN: i64 = 8;
const AIFF_COMM_MIN_LEN:     i64 = 18;
const AIFF_IEEE80_EXP_BIAS:  i32 = 16383;
const AIFF_IEEE80_EXP_MASK:  u16 = 0x7FFF;
const AIFF_IEEE80_SIGN_BIT:  u16 = 0x8000;

enum AiffBuildMode {
    Rewrite,
    Strip,
}

// Pure-integer bit-decoder for 10-byte big-endian IEEE 754 extended floating-point
// sample rates without `libm`. Returns 0 for negative, zero, subnormal, NaN/Inf,
// or out-of-range values (> 2^32 - 1 Hz).
//
// Example:
//   // [0x40, 0x0E, 0xAC, 0x44, 0, 0, 0, 0, 0, 0] -> 44100
checkfree fn aiff_decode_f80_u32(src: const u8[:], off: i64) -> u32 {
    guard off >= 0 && src.len >= 10 && off <= src.len - 10 else { return 0; }
    let exp_sign, _ = read_u16be(src, off);
    let mant, _ = read_u64be(src, off + 2);
    if (exp_sign & AIFF_IEEE80_SIGN_BIT) != 0 || mant == 0 {
        return 0;
    }
    let exp_biased: u16 = exp_sign & AIFF_IEEE80_EXP_MASK;
    if exp_biased == 0 || exp_biased == AIFF_IEEE80_EXP_MASK {
        return 0;
    }
    let exp_i32: i32 = exp_biased - AIFF_IEEE80_EXP_BIAS;
    if exp_i32 < 0 || exp_i32 > 31 {
        return 0;
    }
    let shift:     u64 = (63 - exp_i32) as! u64;
    let base_hz:   u64 = mant >> shift;
    let round_bit: u64 = (mant >> (shift - 1)) & 1;
    let hz:        u64 = if round_bit != 0 && base_hz < 0xFFFFFFFF { base_hz + 1 } else { base_hz };
    return hz as! u32;
}

fn aiff_validate_container(src: const u8[:]) -> i64, Status {
    if src.len == 0 {
        return 0, Status.InvalidFormat;
    }
    if src.len < 4 {
        if is_partial_prefix(src, "FORM") {
            return 0, Status.NeedMore;
        }
        return 0, Status.InvalidFormat;
    }
    guard src[0..4] == "FORM" else { return 0, Status.InvalidFormat; }
    guard src.len >= AIFF_HEADER_LEN else { return 0, Status.NeedMore; }
    let form_type = src[8..12];
    guard form_type == "AIFF" || form_type == "AIFC" else { return 0, Status.InvalidFormat; }
    let form_sz, _ = read_u32be(src, 4);
    guard form_sz >= 4 else { return 0, Status.CorruptedData; }
    return 8 + (form_sz as i64), Status.Ok;
}

fn aiff_normalize_field(raw: const u8[:], out: u8[..1024]&) -> const u8[:] {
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

fn aiff_append_chunk<B>(cid: const u8[:], payload: const u8[:], out: B&) -> bool {
    guard cid.len == 4 else { return false; }
    let pad_byte: i64 = payload.len & 1;
    let max_u32:  i64 = 0xFFFFFFFF;
    guard payload.len <= max_u32 else { return false; }
    guard out.cap - out.len >= AIFF_CHUNK_HEADER_LEN + payload.len + pad_byte else { return false; }
    out.append(cid);
    let _ = write_u32be(out, payload.len as! u32);
    if payload.len > 0 {
        out.append(payload);
    }
    if pad_byte != 0 {
        out.push(0);
    }
    return true;
}

fn aiff_apply_text_chunks(
    src:      const u8[:],
    scan_end: i64,
    bag:      TagBag&,
    meta:     TagMeta&,
) {
    guard scan_end >= AIFF_HEADER_LEN && scan_end <= src.len else { return; }
    var pos = AIFF_HEADER_LEN;
    var tmp: u8[..1024] = [];
    loop {
        guard pos >= AIFF_HEADER_LEN && scan_end >= pos && scan_end - pos >= AIFF_CHUNK_HEADER_LEN
            && pos <= src.len - AIFF_CHUNK_HEADER_LEN else {
            break;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32be(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + AIFF_CHUNK_HEADER_LEN;
        let p_end = p_start + csz;
        guard csz >= 0 && p_start >= 0 && p_start <= p_end && p_end <= scan_end else { break; }

        if cid == "NAME" || cid == "AUTH" || cid == "(c) " || cid == "ANNO" {
            let text = aiff_normalize_field(src[p_start..p_end], tmp);
            if text.len > 0 {
                if cid == "NAME" {
                    if meta.title_len == 0 {
                        meta.set_title(text);
                        meta.found = true;
                    }
                    let _, has_k = bag.get_text("NAME");
                    if !has_k { let _ = bag.set_text("NAME", text); }
                } else if cid == "AUTH" {
                    if meta.artist_len == 0 {
                        meta.set_artist(text);
                        meta.found = true;
                    }
                    let _, has_k = bag.get_text("AUTH");
                    if !has_k { let _ = bag.set_text("AUTH", text); }
                } else if cid == "(c) " {
                    let _, has_k = bag.get_text("(c) ");
                    if !has_k { let _ = bag.set_text("(c) ", text); }
                    meta.found = true;
                } else if cid == "ANNO" {
                    if meta.comment_len == 0 {
                        meta.set_comment(text);
                        meta.found = true;
                    }
                    let _, has_k = bag.get_text("ANNO");
                    if !has_k { let _ = bag.set_text("ANNO", text); }
                }
            }
        }

        let pad_byte = csz & 1;
        guard csz + pad_byte <= scan_end - p_start else { break; }
        pos = p_start + csz + pad_byte;
    }
}

// Parses an AIFF / AIFF-C (`FORM`) container (`COMM`, `NAME`, `AUTH`, `(c) `, `ANNO`, and
// embedded `ID3 ` / `id3 `). Embedded ID3v2 takes precedence over overlapping native IFF text
// chunks while missing fields and `APIC` cover art merge cleanly.
//
// Example:
//   let st = aiff_read_into(aiff_bytes, bag, meta, cover_out);
fn aiff_read_into<B>(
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

    let form_decl_end, hdr_st = aiff_validate_container(src);
    guard hdr_st.ok() else { return hdr_st; }

    let scan_end = min(src.len, form_decl_end);
    guard scan_end >= AIFF_HEADER_LEN && scan_end <= src.len else { return Status.CorruptedData; }
    var pos = AIFF_HEADER_LEN;
    var saw_text = false;
    var saw_trunc_meta = false;
    var parsed_any = false;

    loop {
        guard pos >= AIFF_HEADER_LEN && scan_end >= pos && scan_end - pos >= AIFF_CHUNK_HEADER_LEN
            && pos <= src.len - AIFF_CHUNK_HEADER_LEN else {
            break;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32be(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + AIFF_CHUNK_HEADER_LEN;

        if cid == "SSND" {
            if csz > scan_end - p_start {
                break;
            }
        } else if csz < 0 || csz > scan_end - p_start {
            saw_trunc_meta = true;
            break;
        }

        let p_end = p_start + csz;
        guard p_start >= 0 && p_start <= p_end && p_end <= scan_end else { break; }

        if cid == "COMM" && csz >= AIFF_COMM_MIN_LEN {
            let ch, _ = read_u16be(src, p_start);
            let frames, _ = read_u32be(src, p_start + 2);
            let bps, _ = read_u16be(src, p_start + 6);
            let sr = aiff_decode_f80_u32(src, p_start + 8);
            if sr > 0 && ch > 0 {
                meta.sample_rate_hz = sr;
                meta.channels = min(ch as i64, 255) as! u8;
                meta.bit_depth = min(bps as i64, 255) as! u8;
                if frames > 0 {
                    meta.duration_ms = ((frames as u64) * 1000) / (sr as u64);
                }
                if bps > 0 {
                    let bits_per_sec = (sr as u64) * (ch as u64) * (bps as u64);
                    meta.bitrate_kbps = (bits_per_sec / 1000) as! u32;
                }
                meta.found = true;
                parsed_any = true;
            }
        } else if cid == "ID3 " || cid == "id3 " {
            let id3_st = id3v2_read_into(src[p_start..p_end], bag, meta, cover_out);
            if id3_st.ok() {
                parsed_any = true;
            }
        } else if cid == "NAME" || cid == "AUTH" || cid == "(c) " || cid == "ANNO" {
            saw_text = true;
            parsed_any = true;
        }

        let pad_byte = csz & 1;
        if csz + pad_byte > scan_end - p_start {
            break;
        }
        pos = p_start + csz + pad_byte;
    }

    if saw_text {
        aiff_apply_text_chunks(src, scan_end, bag, meta);
    }

    meta.container = ContainerKind.Aiff;
    meta.media_kind = MediaKind.Audio;
    if !parsed_any {
        if src.len < form_decl_end || pos + AIFF_CHUNK_HEADER_LEN > scan_end || saw_trunc_meta {
            return if src.len < form_decl_end { Status.NeedMore } else { Status.CorruptedData };
        }
    }
    committed = true;
    return Status.Ok;
}

fn aiff_should_keep_chunk(
    cid:  const u8[:],
    mode: AiffBuildMode,
    opts: WriteOpts,
) -> bool {
    if cid == "NAME" || cid == "AUTH" || cid == "(c) " || cid == "ANNO"
        || cid == "COMT" || cid == "ID3 " || cid == "id3 "
    {
        return false;
    }
    if mode == AiffBuildMode.Strip || opts.strip_privacy || !opts.preserve_unknown {
        return cid == "COMM" || cid == "SSND" || cid == "FVER"
            || cid == "MARK" || cid == "INST" || cid == "MIDI" || cid == "AESD";
    }
    return true;
}

fn aiff_needs_id3_chunk(
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
) -> bool {
    if cover_bytes.len > 0 && cover_mime != PictureMime.None { return true; }
    if encoder.len > 0
        || meta.album_len > 0
        || meta.album_artist_len > 0
        || meta.genre_len > 0
        || meta.year_len > 0
        || meta.encoder_len > 0
        || meta.station_len > 0
        || meta.track_num > 0
        || meta.track_total > 0
        || meta.disc_num > 0
        || meta.disc_total > 0
        || meta.bpm > 0
    {
        return true;
    }
    if bag.has_any("TALB", "ALBUM", "TPE2", "ALBUMARTIST", "ALBUM ARTIST")
        || bag.has_any("TCON", "GENRE", "TDRC", "DATE", "TYER")
        || bag.has_any("YEAR", "TENC", "ENCODER", "TRSN", "STATION")
        || bag.has_any("TRCK", "TRACKNUMBER", "TPOS", "DISCNUMBER", "TBPM")
        || bag.has_any("BPM")
    {
        return true;
    }
    if has_non_ascii(meta.title_slice())
        || has_non_ascii(meta.artist_slice())
        || has_non_ascii(meta.comment_slice())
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

fn aiff_write_text_chunks<B>(
    bag:  const TagBag&,
    meta: const TagMeta&,
    out:  B&,
) -> bool {
    let title = if meta.title_len > 0 { meta.title_slice() } else { bag.first_nonempty("NAME", "TIT2", "TT2", "TITLE") };
    let artist = if meta.artist_len > 0 { meta.artist_slice() } else { bag.first_nonempty("AUTH", "TPE1", "TP1", "ARTIST") };
    let copyright = bag.first_nonempty("(c) ", "TCOP", "COPYRIGHT");
    let comment = if meta.comment_len > 0 { meta.comment_slice() } else { bag.first_nonempty("ANNO", "COMM", "COM", "COMMENT") };

    if title.len > 0 {
        guard aiff_append_chunk("NAME", title, out) else { return false; }
    }
    if artist.len > 0 {
        guard aiff_append_chunk("AUTH", artist, out) else { return false; }
    }
    if copyright.len > 0 {
        guard aiff_append_chunk("(c) ", copyright, out) else { return false; }
    }
    if comment.len > 0 {
        guard aiff_append_chunk("ANNO", comment, out) else { return false; }
    }
    return true;
}

fn aiff_rebuild<B>(
    src:         const u8[:],
    mode:        AiffBuildMode,
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let form_decl_end, hdr_st = aiff_validate_container(src);
    guard hdr_st.ok() else { return hdr_st; }
    guard form_decl_end >= AIFF_HEADER_LEN && src.len >= form_decl_end else { return Status.NeedMore; }

    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard out.cap - out.len >= AIFF_HEADER_LEN else { return Status.BufferTooSmall; }
    out.append("FORM");
    let _ = write_u32be(out, 0);
    out.append(src[8..12]);

    var pos = AIFF_HEADER_LEN;
    loop {
        guard pos >= AIFF_HEADER_LEN && pos < form_decl_end else { break; }
        guard form_decl_end - pos >= AIFF_CHUNK_HEADER_LEN && pos <= src.len - AIFF_CHUNK_HEADER_LEN else {
            return Status.CorruptedData;
        }
        let cid = src[pos..pos + 4];
        let csz_u32, _ = read_u32be(src, pos + 4);
        let csz: i64 = csz_u32;
        let p_start = pos + AIFF_CHUNK_HEADER_LEN;
        let p_end = p_start + csz;
        guard csz >= 0 && p_start >= 0 && p_start <= p_end && p_end <= form_decl_end else {
            return Status.CorruptedData;
        }
        let payload = src[p_start..p_end];

        if aiff_should_keep_chunk(cid, mode, opts) {
            guard aiff_append_chunk(cid, payload, out) else { return Status.BufferTooSmall; }
        }

        let pad_byte = csz & 1;
        if csz + pad_byte <= form_decl_end - p_start {
            pos = p_start + csz + pad_byte;
        } else {
            pos = p_start + csz;
        }
    }

    if mode == AiffBuildMode.Rewrite && !opts.strip_privacy {
        guard aiff_write_text_chunks(bag, meta, out) else { return Status.BufferTooSmall; }
        if aiff_needs_id3_chunk(bag, meta, encoder, cover_mime, cover_bytes, opts) {
            let id3_off = out.len;
            guard out.cap - out.len >= AIFF_CHUNK_HEADER_LEN else { return Status.BufferTooSmall; }
            out.append("ID3 ");
            let _ = write_u32be(out, 0);
            let id3_opts = WriteOpts {
                preserve_unknown: opts.preserve_unknown,
                id3_padding:      0,
                ..
            };
            let id3_st = id3v2_write_v24(bag, meta, encoder, cover_mime, cover_bytes, id3_opts, out);
            guard id3_st.ok() else { return id3_st; }

            let id3_sz = out.len - (id3_off + AIFF_CHUNK_HEADER_LEN);
            let max_u32: i64 = 0xFFFFFFFF;
            guard id3_sz <= max_u32 else { return Status.UnsupportedFormat; }
            let _ = patch_u32be(out[..], id3_off + 4, id3_sz as! u32);
            if (id3_sz & 1) != 0 {
                guard out.cap - out.len >= 1 else { return Status.BufferTooSmall; }
                out.push(0);
            }
        }
    }

    let total_form_sz = out.len - (start_len + 8);
    let max_u32: i64 = 0xFFFFFFFF;
    guard total_form_sz <= max_u32 else { return Status.UnsupportedFormat; }
    let _ = patch_u32be(out[..], start_len + 4, total_form_sz as! u32);
    committed = true;
    return Status.Ok;
}

// Rebuilds an AIFF / AIFF-C stream updating `NAME`, `AUTH`, `(c) `, `ANNO`, and an optional `ID3 `
// chunk while preserving `COMM`, `SSND`, and `FVER` bit-exact with even-byte padding.
// Rolls `out` back via `defer` on error.
//
// Example:
//   let st = aiff_rewrite_tags(aiff, bag, meta, "etch", PictureMime.Png, png, WriteOpts { .. }, out);
fn aiff_rewrite_tags<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    encoder:     const u8[:],
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    return aiff_rebuild(
        src,
        AiffBuildMode.Rewrite,
        bag,
        meta,
        encoder,
        cover_mime,
        cover_bytes,
        opts,
        out,
    );
}

// Strips `NAME`, `AUTH`, `(c) `, `ANNO`, `COMT`, and `ID3 ` / `id3 ` chunks from an AIFF / AIFF-C stream.
//
// Example:
//   let st = aiff_strip_tags(aiff, out);
fn aiff_strip_tags<B>(src: const u8[:], out: B&) -> Status {
    let empty_bag = TagBag { .. };
    let empty_meta = TagMeta { .. };
    let opts = WriteOpts { strip_privacy: true, .. };
    return aiff_rebuild(
        src,
        AiffBuildMode.Strip,
        empty_bag,
        empty_meta,
        "",
        PictureMime.None,
        "",
        opts,
        out,
    );
}
