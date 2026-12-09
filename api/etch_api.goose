// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Unified container detection, tag reading/writing, privacy stripping, and Sans-IO range probing.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import id3.id3v1;
import id3.id3v2;
import riff.riff_tags;
import flac.flac;
import ogg.ogg;
import mp4.mp4_tags;
import ebml.ebml_tags;
import image.exif;
import image.jpeg;
import image.png;

const API_MPEG_SYNC_MASK:        u8  = 0xE0;
const API_WEBP_EXIF_SCRATCH_CAP: i64 = 16384;
const API_ID3V1_RANGE_LEN:       i64 = 128;

enum CompoundTailKind {
    Flac,
    Ogg,
}

fn api_detect_ebml_media_kind(src: const u8[:]) -> MediaKind {
    let seg_start, seg_end, seg_st = ebml_open_segment(src);
    if !seg_st.ok() { return MediaKind.Video; }
    var tmp_meta = TagMeta { .. };
    var p = seg_start;
    while p < seg_end {
        let elem, est = ebml_peek_element(src, p, seg_end, EbmlBoundsMode.TopLevel);
        if !est.ok() { break; }
        if !elem.is_unknown_size && (elem.data_size as! i64) > seg_end - elem.payload_start {
            break;
        }
        if elem.id == EBML_ID_TRACKS {
            let tst = ebml_parse_tracks(src, elem, tmp_meta);
            if tst.ok() && tmp_meta.media_kind != MediaKind.Unknown {
                return tmp_meta.media_kind;
            }
            break;
        }
        if elem.is_unknown_size { break; }
        p = elem.end;
    }
    return MediaKind.Video;
}

fn api_detect_mp4(src: const u8[:]) -> ContainerKind, MediaKind, bool {
    guard src.len >= MP4_BOX_HDR_SIZE else {
        return ContainerKind.Unknown, MediaKind.Unknown, false;
    }
    let box, st = mp4_peek_box_header(src, 0, src.len, Mp4BoundsMode.TopLevel);
    guard st.ok() else {
        return ContainerKind.Unknown, MediaKind.Unknown, false;
    }
    if box.box_type == MP4_BOX_FTYP || box.box_type == MP4_BOX_STYP {
        if box.box_size <= src.len - box.offset && mp4_ftyp_has_heif(src, box) {
            return ContainerKind.Mp4, MediaKind.Image, true;
        }
        if box.end - box.payload_start >= 4 {
            let maj, _ = read_u32be(src, box.payload_start);
            if mp4_is_heif_brand(maj) {
                return ContainerKind.Mp4, MediaKind.Image, true;
            }
        }
        return ContainerKind.Mp4, MediaKind.Audio, true;
    }
    if box.box_type == MP4_BOX_MOOV || box.box_type == MP4_BOX_MOOF {
        return ContainerKind.Mp4, MediaKind.Audio, true;
    }
    return ContainerKind.Unknown, MediaKind.Unknown, false;
}

// Identifies the container and high-level media kind from leading (or trailing ID3v1) bytes.
//
// Example:
//   let kind, media = detect(file_bytes);
fn detect(src: const u8[:]) -> ContainerKind, MediaKind {
    if src.len >= 3 && src[0] == 'I' && src[1] == 'D' && src[2] == '3' {
        return ContainerKind.Id3v2, MediaKind.Audio;
    }
    if src.len >= 4 && src[..4] == FLAC_MAGIC {
        return ContainerKind.Flac, MediaKind.Audio;
    }
    if src.len >= 4 && src[..4] == OGG_CAPTURE_PATTERN {
        return ContainerKind.Ogg, MediaKind.Audio;
    }
    if src.len >= 12 && src[..4] == "RIFF" {
        if src[8..12] == "WAVE" { return ContainerKind.Wav, MediaKind.Audio; }
        if src[8..12] == "WEBP" { return ContainerKind.Webp, MediaKind.Image; }
    }
    if src.len >= PNG_SIG_LEN && src[..PNG_SIG_LEN] == PNG_SIG[..] {
        return ContainerKind.Png, MediaKind.Image;
    }
    if src.len >= 3 && src[0] == JPEG_MARKER_PREFIX && src[1] == JPEG_M_SOI && src[2] == JPEG_MARKER_PREFIX {
        return ContainerKind.Jpeg, MediaKind.Image;
    }
    if src.len >= 4 {
        if (src[0] == 'I' && src[1] == 'I' && src[2] == 0x2A && src[3] == 0x00)
            || (src[0] == 'M' && src[1] == 'M' && src[2] == 0x00 && src[3] == 0x2A)
        {
            return ContainerKind.Tiff, MediaKind.Image;
        }
        if src[0] == 0x1A && src[1] == 0x45 && src[2] == 0xDF && src[3] == 0xA3 {
            return ContainerKind.Webm, api_detect_ebml_media_kind(src);
        }
    }
    let mp4_c, mp4_m, is_mp4 = api_detect_mp4(src);
    if is_mp4 { return mp4_c, mp4_m; }
    if id3v1_has_footer(src) {
        return ContainerKind.Id3v1, MediaKind.Audio;
    }
    if src.len >= 2 && src[0] == 0xFF && (src[1] & API_MPEG_SYNC_MASK) == API_MPEG_SYNC_MASK {
        return ContainerKind.Mp3Adts, MediaKind.Audio;
    }
    return ContainerKind.Unknown, MediaKind.Unknown;
}

checkfree fn api_is_partial_prefix(src: const u8[:], magic: const u8[:], need_len: i64) -> bool {
    guard src.len < need_len else { return false; }
    let cmp_len = if src.len < magic.len { src.len } else { magic.len };
    for i in cmp_len {
        if src[i] != magic[i] {
            return false;
        }
    }
    return true;
}

checkfree fn api_is_partial_magic(src: const u8[:]) -> bool {
    guard src.len > 0 else { return true; }
    if api_is_partial_prefix(src, "ID3", 3) { return true; }
    if api_is_partial_prefix(src, FLAC_MAGIC, 4) { return true; }
    if api_is_partial_prefix(src, OGG_CAPTURE_PATTERN, 4) { return true; }
    if api_is_partial_prefix(src, "RIFF", 12) { return true; }
    if api_is_partial_prefix(src, PNG_SIG[..], PNG_SIG_LEN) { return true; }
    if src.len == 1 && src[0] == JPEG_MARKER_PREFIX { return true; }
    if src.len == 2 && src[0] == JPEG_MARKER_PREFIX && src[1] == JPEG_M_SOI { return true; }
    if api_is_partial_prefix(src, "II*\x00", 4) || api_is_partial_prefix(src, "MM\x00*", 4) {
        return true;
    }
    const ebml_sig: u8[4] = [0x1A, 0x45, 0xDF, 0xA3];
    if api_is_partial_prefix(src, ebml_sig[..], 4) { return true; }
    if src.len < MP4_BOX_HDR_SIZE && (src.len < 4 || src[0] == 0) { return true; }
    return false;
}

fn api_bag_has_front_pic(bag: const TagBag&) -> bool {
    for i in bag.pic_count() {
        let p, ok = bag.pic_at(i);
        if ok && p.pic_type == PIC_FRONT_COVER { return true; }
    }
    return false;
}

fn api_bag_has_key(bag: const TagBag&, k: const u8[:]) -> bool {
    if k.len == 0 { return false; }
    let _, ok = bag.get_text(k);
    return ok;
}

fn api_bag_has_any(bag: const TagBag&, a: const u8[:], b: const u8[:], c: const u8[:] = "", d: const u8[:] = "") -> bool {
    return api_bag_has_key(bag, a) || api_bag_has_key(bag, b) || api_bag_has_key(bag, c) || api_bag_has_key(bag, d);
}

fn api_bag_has_canonical_conflict(bag: const TagBag&, k: const u8[:]) -> bool {
    if ascii_ieq(k, "TITLE") { return api_bag_has_any(bag, "TIT2", "TT2", "TITLE"); }
    if ascii_ieq(k, "ARTIST") { return api_bag_has_any(bag, "TPE1", "TP1", "ARTIST"); }
    if ascii_ieq(k, "ALBUMARTIST") || ascii_ieq(k, "ALBUM ARTIST") {
        return api_bag_has_any(bag, "TPE2", "TP2", "ALBUMARTIST", "ALBUM ARTIST");
    }
    if ascii_ieq(k, "ALBUM") { return api_bag_has_any(bag, "TALB", "TAL", "ALBUM"); }
    if ascii_ieq(k, "GENRE") { return api_bag_has_any(bag, "TCON", "TCO", "GENRE"); }
    if ascii_ieq(k, "DATE") || ascii_ieq(k, "YEAR") {
        return api_bag_has_any(bag, "TDRC", "DATE", "TYER", "YEAR");
    }
    if ascii_ieq(k, "COMMENT") || ascii_ieq(k, "DESCRIPTION") {
        return api_bag_has_any(bag, "COMM", "COM", "COMMENT", "DESCRIPTION");
    }
    if ascii_ieq(k, "ENCODER") { return api_bag_has_any(bag, "TENC", "TEN", "ENCODER"); }
    if ascii_ieq(k, "STATION") { return api_bag_has_any(bag, "TRSN", "STATION"); }
    if ascii_ieq(k, "TRACKNUMBER") { return api_bag_has_any(bag, "TRCK", "TRK", "TRACKNUMBER"); }
    if ascii_ieq(k, "DISCNUMBER") { return api_bag_has_any(bag, "TPOS", "TPA", "DISCNUMBER"); }
    if ascii_ieq(k, "BPM") { return api_bag_has_any(bag, "TBPM", "TBP", "BPM"); }
    let existing, has_k = bag.get_text(k);
    return has_k && existing.len > 0;
}

fn api_merge_tail_meta(
    sub_meta: const TagMeta&,
    sub_bag:  const TagBag&,
    bag:      TagBag&,
    meta:     TagMeta&,
) {
    if meta.title_len == 0 && sub_meta.title_len > 0 { meta.set_title(sub_meta.title_slice()); meta.found = true; }
    if meta.artist_len == 0 && sub_meta.artist_len > 0 { meta.set_artist(sub_meta.artist_slice()); meta.found = true; }
    if meta.album_len == 0 && sub_meta.album_len > 0 { meta.set_album(sub_meta.album_slice()); meta.found = true; }
    if meta.album_artist_len == 0 && sub_meta.album_artist_len > 0 {
        meta.set_album_artist(sub_meta.album_artist_slice());
        meta.found = true;
    }
    if meta.genre_len == 0 && sub_meta.genre_len > 0 { meta.set_genre(sub_meta.genre_slice()); meta.found = true; }
    if meta.year_len == 0 && sub_meta.year_len > 0 { meta.set_year(sub_meta.year_slice()); meta.found = true; }
    if meta.comment_len == 0 && sub_meta.comment_len > 0 {
        meta.set_comment(sub_meta.comment_slice());
        meta.found = true;
    }
    if meta.encoder_len == 0 && sub_meta.encoder_len > 0 {
        meta.set_encoder(sub_meta.encoder_slice());
        meta.found = true;
    }
    if meta.station_len == 0 && sub_meta.station_len > 0 {
        meta.set_station(sub_meta.station_slice());
        meta.found = true;
    }
    if meta.track_num == 0 && sub_meta.track_num > 0 { meta.track_num = sub_meta.track_num; meta.found = true; }
    if meta.track_total == 0 && sub_meta.track_total > 0 { meta.track_total = sub_meta.track_total; meta.found = true; }
    if meta.disc_num == 0 && sub_meta.disc_num > 0 { meta.disc_num = sub_meta.disc_num; meta.found = true; }
    if meta.disc_total == 0 && sub_meta.disc_total > 0 { meta.disc_total = sub_meta.disc_total; meta.found = true; }
    if meta.bpm == 0 && sub_meta.bpm > 0 { meta.bpm = sub_meta.bpm; meta.found = true; }
    if meta.sample_rate_hz == 0 && sub_meta.sample_rate_hz > 0 {
        meta.sample_rate_hz = sub_meta.sample_rate_hz;
        meta.found = true;
    }
    if meta.channels == 0 && sub_meta.channels > 0 { meta.channels = sub_meta.channels; meta.found = true; }
    if meta.bit_depth == 0 && sub_meta.bit_depth > 0 { meta.bit_depth = sub_meta.bit_depth; meta.found = true; }
    if meta.duration_ms == 0 && sub_meta.duration_ms > 0 { meta.duration_ms = sub_meta.duration_ms; meta.found = true; }
    if meta.bitrate_kbps == 0 && sub_meta.bitrate_kbps > 0 {
        meta.bitrate_kbps = sub_meta.bitrate_kbps;
        meta.found = true;
    }
    for i in sub_bag.count() {
        let k = sub_bag.key_at(i);
        let v = sub_bag.val_at(i);
        if v.len > 0 && !api_bag_has_canonical_conflict(bag, k) {
            let _ = bag.set_text(k, v);
        }
    }
}

fn api_merge_compound_tail<B>(
    tail:      const u8[:],
    tail_kind: CompoundTailKind,
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    let id3_has_front = meta.has_picture && api_bag_has_front_pic(bag);
    var sub_bag = TagBag { .. };
    var sub_meta = TagMeta { .. };

    if !meta.has_picture {
        let st = if tail_kind == CompoundTailKind.Flac {
            flac_read_into(tail, sub_bag, sub_meta, cover_out)
        } else {
            ogg_read_into(tail, sub_bag, sub_meta, cover_out)
        };
        guard st.ok() else { return st; }
        if sub_meta.has_picture {
            meta.has_picture = true;
            meta.picture_mime = sub_meta.picture_mime;
            meta.found = true;
        }
        for i in sub_bag.pic_count() {
            let p, ok_p = sub_bag.pic_at(i);
            if ok_p { let _ = bag.set_picture(p); }
        }
    } else {
        var no_cov: u8[..0] = [];
        let st = if tail_kind == CompoundTailKind.Flac {
            flac_read_into(tail, sub_bag, sub_meta, no_cov)
        } else {
            ogg_read_into(tail, sub_bag, sub_meta, no_cov)
        };
        guard st.ok() else { return st; }
        if !id3_has_front {
            var front_len: i64 = -1;
            for i in sub_bag.pic_count() {
                let p, ok_p = sub_bag.pic_at(i);
                if ok_p && p.pic_type == PIC_FRONT_COVER {
                    front_len = p.data_len;
                    break;
                }
            }
            if front_len > 0 {
                if front_len <= cover_out.cap {
                    let st2 = if tail_kind == CompoundTailKind.Flac {
                        flac_read_into(tail, sub_bag, sub_meta, cover_out)
                    } else {
                        ogg_read_into(tail, sub_bag, sub_meta, cover_out)
                    };
                    if st2.ok() && sub_meta.has_picture {
                        meta.has_picture = true;
                        meta.picture_mime = sub_meta.picture_mime;
                        bag.clear_pictures();
                        for i in sub_bag.pic_count() {
                            let p, ok_p = sub_bag.pic_at(i);
                            if ok_p { let _ = bag.set_picture(p); }
                        }
                    }
                } else {
                    cover_out.resize(0);
                    meta.has_picture = false;
                    meta.picture_mime = PictureMime.None;
                    bag.clear_pictures();
                    for i in sub_bag.pic_count() {
                        let p, ok_p = sub_bag.pic_at(i);
                        if ok_p { let _ = bag.set_picture(p); }
                    }
                }
            }
        }
    }

    api_merge_tail_meta(sub_meta, sub_bag, bag, meta);
    return Status.Ok;
}

fn api_read_webp(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let info, st = riff_inspect_webp(src);
    guard st.ok() else { return st; }
    meta.width = info.width;
    meta.height = info.height;
    meta.has_xmp = info.has_xmp;
    meta.has_icc = info.has_icc;
    meta.has_exif = info.has_exif;
    meta.container = ContainerKind.Webp;
    meta.media_kind = MediaKind.Image;
    meta.found = true;
    if info.has_exif && info.exif_len > 0 && info.exif_off >= 0 && info.exif_off <= src.len - info.exif_len {
        let est = exif_read_into(png_slice(src, info.exif_off, info.exif_off + info.exif_len), bag, meta);
        guard est.ok() else { return est; }
    }
    return Status.Ok;
}

fn api_read_heif(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    let hi, st = mp4_extract_heif_exif(src);
    guard st.ok() else { return st; }
    meta.width = hi.width;
    meta.height = hi.height;
    meta.container = ContainerKind.Mp4;
    meta.media_kind = MediaKind.Image;
    meta.found = true;
    if hi.has_exif && hi.exif_len > 0 && hi.exif_off >= 0 && hi.exif_off <= src.len - hi.exif_len {
        let est = exif_read_into(png_slice(src, hi.exif_off, hi.exif_off + hi.exif_len), bag, meta);
        guard est.ok() else { return est; }
    }
    return Status.Ok;
}

// Reads container metadata, tags, audio/image parameters, and preferred cover art into `bag`,
// `meta`, and `cover_out`. Handles compound ID3v2+FLAC/Ogg+ID3v1 and WebP/HEIF EXIF bridges.
//
// Example:
//   let st = read_bag(file_bytes, bag, meta, cover_out);
fn read_bag<B>(src: const u8[:], bag: TagBag&, meta: TagMeta&, cover_out: B&) -> Status {
    bag.clear();
    meta.clear();
    cover_out.resize(0);
    var committed = false;
    defer if !committed {
        bag.clear();
        meta.clear();
        cover_out.resize(0);
    }

    guard src.len > 0 else { return Status.NeedMore; }
    let kind, mkind = detect(src);
    if kind == ContainerKind.Unknown {
        return if api_is_partial_magic(src) { Status.NeedMore } else { Status.InvalidFormat };
    }

    var st = Status.Ok;
    match kind {
        Id3v2 => {
            st = id3v2_read_into(src, bag, meta, cover_out);
            guard st.ok() else { return st; }
            let strip_off = id3v2_strip(src);
            let audio_end = id3v1_strip_len(src);
            if strip_off > 0 && strip_off < audio_end {
                let tail = src[strip_off..audio_end];
                if tail.len >= 4 && tail[..4] == FLAC_MAGIC {
                    st = api_merge_compound_tail(tail, CompoundTailKind.Flac, bag, meta, cover_out);
                    guard st.ok() else { return st; }
                } else if tail.len >= 4 && tail[..4] == OGG_CAPTURE_PATTERN {
                    st = api_merge_compound_tail(tail, CompoundTailKind.Ogg, bag, meta, cover_out);
                    guard st.ok() else { return st; }
                }
            }
            if id3v1_has_footer(src) {
                let _ = id3v1_parse_into(src, bag, meta);
            }
        },
        Id3v1 => {
            st = id3v1_parse_into(src, bag, meta);
            guard st.ok() else { return st; }
        },
        Mp3Adts => {
            meta.container = ContainerKind.Mp3Adts;
            meta.media_kind = MediaKind.Audio;
        },
        Flac => {
            st = flac_read_into(src, bag, meta, cover_out);
            guard st.ok() else { return st; }
        },
        Ogg => {
            st = ogg_read_into(src, bag, meta, cover_out);
            guard st.ok() else { return st; }
        },
        Wav => {
            st = riff_read_wav(src, bag, meta, cover_out);
            guard st.ok() else { return st; }
        },
        Mp4 => {
            if mkind == MediaKind.Image {
                st = api_read_heif(src, bag, meta);
                guard st.ok() else { return st; }
            } else {
                var req = RangeReq { .. };
                st = mp4_probe_tags(src, -1, meta, req, bag, cover_out);
                if st.ok() || st == Status.NeedRange {
                    meta.container = ContainerKind.Mp4;
                    if meta.media_kind == MediaKind.Unknown { meta.media_kind = MediaKind.Audio; }
                    committed = true;
                }
                return st;
            }
        },
        Webm => {
            var req = RangeReq { .. };
            st = ebml_probe_tags(src, -1, meta, req, bag, cover_out);
            if st.ok() || st == Status.NeedRange {
                meta.container = ContainerKind.Webm;
                if meta.media_kind == MediaKind.Unknown { meta.media_kind = mkind; }
                committed = true;
            }
            return st;
        },
        Jpeg => {
            st = jpeg_read_into(src, bag, meta);
            guard st.ok() else { return st; }
        },
        Png => {
            st = png_read_into(src, bag, meta);
            guard st.ok() else { return st; }
        },
        Webp => {
            st = api_read_webp(src, bag, meta);
            guard st.ok() else { return st; }
        },
        Tiff => {
            st = tiff_read_into(src, bag, meta);
            guard st.ok() else { return st; }
        },
        Unknown => {
            return Status.InvalidFormat;
        },
    }

    committed = true;
    return Status.Ok;
}

// Convenience wrapper around `read_bag` that extracts summary `TagMeta` and cover art.
//
// Example:
//   let st = read(file_bytes, meta, cover_out);
fn read<B>(src: const u8[:], meta: TagMeta&, cover_out: B&) -> Status {
    var bag = TagBag { .. };
    return read_bag(src, bag, meta, cover_out);
}

fn api_pick_bag(
    meta_val: const u8[:],
    bag:      const TagBag&,
    k0:       const u8[:],
    k1:       const u8[:] = "",
    k2:       const u8[:] = "",
    k3:       const u8[:] = "",
) -> const u8[:] {
    if meta_val.len > 0 { return meta_val; }
    let v0, ok0 = bag.get_text(k0);
    if ok0 && v0.len > 0 { return v0; }
    if k1.len > 0 {
        let v1, ok1 = bag.get_text(k1);
        if ok1 && v1.len > 0 { return v1; }
    }
    if k2.len > 0 {
        let v2, ok2 = bag.get_text(k2);
        if ok2 && v2.len > 0 { return v2; }
    }
    if k3.len > 0 {
        let v3, ok3 = bag.get_text(k3);
        if ok3 && v3.len > 0 { return v3; }
    }
    return "";
}

fn api_is_png_mapped_key(k: const u8[:]) -> bool {
    return ascii_ieq(k, "Title") || ascii_ieq(k, "TIT2")
        || ascii_ieq(k, "Artist") || ascii_ieq(k, "Author") || ascii_ieq(k, "TPE1")
        || ascii_ieq(k, "Comment") || ascii_ieq(k, "Description") || ascii_ieq(k, "COMM")
        || ascii_ieq(k, "Software") || ascii_ieq(k, "Encoder") || ascii_ieq(k, "TENC")
        || ascii_ieq(k, "Creation Time") || ascii_ieq(k, "Date") || ascii_ieq(k, "Year") || ascii_ieq(k, "TDRC");
}

fn api_write_png_text_if_nonempty<B>(kw: const u8[:], val: const u8[:], out: B&) -> Status {
    let clean = trim_before_nul(val);
    if clean.len == 0 { return Status.Ok; }
    return png_write_text(kw, clean, out);
}

fn api_write_png<B>(
    src:  const u8[:],
    bag:  const TagBag&,
    meta: const TagMeta&,
    opts: WriteOpts,
    out:  B&,
) -> Status {
    if opts.strip_privacy {
        return png_strip_privacy(src, opts, out);
    }
    let s_st = png_check_sig(src);
    guard s_st.ok() else { return s_st; }
    guard out.cap - out.len >= PNG_SIG_LEN else { return Status.BufferTooSmall; }
    out.append(PNG_SIG[..]);

    var pos: i64 = PNG_SIG_LEN;
    let ihdr, st0 = png_next_chunk(src, pos);
    guard st0.ok() else { return st0; }
    guard png_type_is(src, ihdr.type_off, "IHDR") && ihdr.data_len == PNG_IHDR_LEN else {
        return Status.CorruptedData;
    }
    let ihdr_raw = png_slice(src, ihdr.raw_off, pos);
    guard out.cap - out.len >= ihdr_raw.len else { return Status.BufferTooSmall; }
    out.append(ihdr_raw);

    var st = api_write_png_text_if_nonempty("Title", api_pick_bag(meta.title_slice(), bag, "Title", "TITLE", "TIT2"), out);
    guard st.ok() else { return st; }
    st = api_write_png_text_if_nonempty("Artist", api_pick_bag(meta.artist_slice(), bag, "Artist", "Author", "ARTIST", "TPE1"), out);
    guard st.ok() else { return st; }
    st = api_write_png_text_if_nonempty("Comment", api_pick_bag(meta.comment_slice(), bag, "Comment", "Description", "COMMENT", "COMM"), out);
    guard st.ok() else { return st; }
    st = api_write_png_text_if_nonempty("Software", api_pick_bag(meta.encoder_slice(), bag, "Software", "Encoder", "ENCODER", "TENC"), out);
    guard st.ok() else { return st; }
    st = api_write_png_text_if_nonempty("Creation Time", api_pick_bag(meta.year_slice(), bag, "Creation Time", "DATE", "YEAR", "TDRC"), out);
    guard st.ok() else { return st; }

    if opts.preserve_unknown {
        for i in bag.count() {
            let k = bag.key_at(i);
            let v = trim_before_nul(bag.val_at(i));
            if v.len > 0 && !api_is_png_mapped_key(k) && png_valid_keyword(k) {
                st = png_write_text(k, v, out);
                guard st.ok() else { return st; }
            }
        }
    }

    loop {
        let ch, cst = png_next_chunk(src, pos);
        guard cst.ok() else { return cst; }
        let is_iend = png_type_is(src, ch.type_off, "IEND");
        if is_iend { guard ch.data_len == 0 else { return Status.CorruptedData; } }
        let is_txt = png_type_is(src, ch.type_off, "tEXt")
            || png_type_is(src, ch.type_off, "iTXt")
            || png_type_is(src, ch.type_off, "zTXt");
        if png_type_is(src, ch.type_off, "eXIf") && opts.strip_gps_only {
            st = png_write_stripped_exif(png_slice(src, ch.data_off, ch.data_off + ch.data_len), opts, out);
            guard st.ok() else { return st; }
        } else if !is_txt && (png_is_safe_chunk(src, ch.type_off) || opts.preserve_unknown || png_type_is(src, ch.type_off, "eXIf")) {
            let raw_chunk = png_slice(src, ch.raw_off, pos);
            guard out.cap - out.len >= raw_chunk.len else { return Status.BufferTooSmall; }
            out.append(raw_chunk);
        }
        if is_iend { break; }
    }
    return Status.Ok;
}

fn api_resolve_id3_body(src: const u8[:], kind: ContainerKind) -> i64, i64, Status {
    var body_start: i64 = 0;
    if kind == ContainerKind.Id3v2 {
        let hdr, ok = id3v2_parse_header(src);
        guard ok else { return 0, 0, Status.CorruptedData; }
        guard hdr.major >= ID3V2_VERSION_MAJOR_22 && hdr.major <= ID3V2_VERSION_MAJOR_24 else {
            return 0, 0, Status.UnsupportedFormat;
        }
        guard hdr.total_size <= src.len else { return 0, 0, Status.NeedMore; }
        body_start = hdr.total_size;
    }
    let body_end = id3v1_strip_len(src);
    guard body_start <= body_end else { return 0, 0, Status.CorruptedData; }
    return body_start, body_end, Status.Ok;
}

fn api_fill_missing_meta(bag: const TagBag&, base: TagMeta) -> TagMeta {
    if bag.count() == 0 { return base; }
    let bm = bag.to_meta();
    var m = base;
    if m.title_len == 0 && bm.title_len > 0 { m.set_title(bm.title_slice()); }
    if m.artist_len == 0 && bm.artist_len > 0 { m.set_artist(bm.artist_slice()); }
    if m.album_len == 0 && bm.album_len > 0 { m.set_album(bm.album_slice()); }
    if m.genre_len == 0 && bm.genre_len > 0 { m.set_genre(bm.genre_slice()); }
    if m.year_len == 0 && bm.year_len > 0 { m.set_year(bm.year_slice()); }
    if m.comment_len == 0 && bm.comment_len > 0 { m.set_comment(bm.comment_slice()); }
    if m.track_num == 0 && bm.track_num > 0 { m.track_num = bm.track_num; }
    return m;
}

fn api_write_id3<B>(
    src:         const u8[:],
    kind:        ContainerKind,
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let body_start, body_end, bst = api_resolve_id3_body(src, kind);
    guard bst.ok() else { return bst; }

    var wopts = opts;
    if opts.strip_privacy { wopts.preserve_unknown = false; }
    let st2 = id3v2_write_v24(bag, meta, "", cover_mime, cover_bytes, wopts, out);
    guard st2.ok() else { return st2; }

    let body = png_slice(src, body_start, body_end);
    guard body.len <= out.cap - out.len else { return Status.BufferTooSmall; }
    if body.len > 0 {
        out.append(body);
    }
    if !opts.strip_privacy {
        let v1_meta = api_fill_missing_meta(bag, meta);
        let st1 = id3v1_append(v1_meta, out);
        guard st1.ok() else { return st1; }
    }
    return Status.Ok;
}

// Rewrites container metadata from `bag`, `meta`, and optional cover art into bounded buffer `out`.
// Rolls `out` back via `defer` on any error or capacity overflow.
//
// Example:
//   let st = write(src, bag, meta, PictureMime.Jpeg, jpg_bytes, WriteOpts { .. }, out);
fn write<B>(
    src:         const u8[:],
    bag:         const TagBag&,
    meta:        const TagMeta&,
    cover_mime:  PictureMime,
    cover_bytes: const u8[:],
    opts:        WriteOpts,
    out:         B&,
) -> Status {
    let saved_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    guard src.len > 0 else { return Status.NeedMore; }
    let kind, mkind = detect(src);
    if kind == ContainerKind.Unknown {
        return if api_is_partial_magic(src) { Status.NeedMore } else { Status.InvalidFormat };
    }

    var st = Status.UnsupportedFormat;
    match kind {
        Flac => { st = flac_rewrite_metadata(src, bag, meta, cover_mime, cover_bytes, opts, out); },
        Ogg => { st = ogg_rewrite_comments(src, bag, meta, cover_mime, cover_bytes, opts, out); },
        Mp4 => {
            if mkind == MediaKind.Image { return Status.UnsupportedFormat; }
            st = mp4_rewrite_tags(src, bag, meta, cover_mime, cover_bytes, opts, out);
        },
        Wav => { st = riff_rewrite_wav_info(src, bag, meta, "", cover_mime, cover_bytes, opts, out); },
        Id3v2, Id3v1, Mp3Adts => {
            st = api_write_id3(src, kind, bag, meta, cover_mime, cover_bytes, opts, out);
        },
        Png => { st = api_write_png(src, bag, meta, opts, out); },
        Jpeg, Webp, Tiff, Webm, Unknown => { return Status.UnsupportedFormat; },
    }
    guard st.ok() else { return st; }
    committed = true;
    return Status.Ok;
}

fn api_strip_webp<B>(src: const u8[:], strip_opts: WriteOpts, out: B&) -> Status {
    let info, st = riff_inspect_webp(src);
    guard st.ok() else { return st; }

    var rep_exif: u8[..16384] = [];
    if info.has_exif && info.exif_len > 0 && info.exif_off >= 0 && info.exif_off <= src.len - info.exif_len {
        let est = exif_strip_tiff(png_slice(src, info.exif_off, info.exif_off + info.exif_len), strip_opts, rep_exif);
        guard est.ok() else { return est; }
    }
    return webp_strip_chunks(src, rep_exif[..], WebpXmpMode.Strip, WebpIccMode.Keep, out);
}

fn api_strip_id3<B>(src: const u8[:], kind: ContainerKind, out: B&) -> Status {
    let body_start, body_end, bst = api_resolve_id3_body(src, kind);
    guard bst.ok() else { return bst; }
    let body = png_slice(src, body_start, body_end);
    guard body.len <= out.cap - out.len else { return Status.BufferTooSmall; }
    if body.len > 0 {
        out.append(body);
    }
    return Status.Ok;
}

// Losslessly strips privacy metadata (GPS, EXIF/XMP/COM/IPTC, or container audio tags) into `out`.
// Honors `opts.strip_gps_only` for images and rolls `out` back via `defer` on any error.
//
// Example:
//   let st = strip_privacy(img_bytes, WriteOpts { strip_privacy: true, .. }, out);
fn strip_privacy<B>(src: const u8[:], opts: WriteOpts, out: B&) -> Status {
    let saved_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(saved_len);
    }

    guard src.len > 0 else { return Status.NeedMore; }
    let kind, mkind = detect(src);
    if kind == ContainerKind.Unknown {
        return if api_is_partial_magic(src) { Status.NeedMore } else { Status.InvalidFormat };
    }

    var strip_opts = opts;
    strip_opts.strip_privacy = !opts.strip_gps_only;

    let empty_bag = TagBag { .. };
    let empty_meta = TagMeta { .. };
    var st = Status.UnsupportedFormat;

    match kind {
        Jpeg => { st = jpeg_strip_privacy(src, strip_opts, out); },
        Png => { st = png_strip_privacy(src, strip_opts, out); },
        Tiff => { st = exif_strip_tiff(src, strip_opts, out); },
        Webp => { st = api_strip_webp(src, strip_opts, out); },
        Id3v2, Id3v1, Mp3Adts => { st = api_strip_id3(src, kind, out); },
        Wav => { st = riff_strip_wav_tags(src, out); },
        Flac => {
            var flac_opts = strip_opts;
            flac_opts.preserve_unknown = opts.preserve_unknown;
            st = flac_rewrite_metadata(src, empty_bag, empty_meta, PictureMime.None, "", flac_opts, out);
        },
        Ogg => {
            st = ogg_rewrite_comments(src, empty_bag, empty_meta, PictureMime.None, "", strip_opts, out);
        },
        Mp4 => {
            if mkind == MediaKind.Image { return Status.UnsupportedFormat; }
            st = mp4_rewrite_tags(src, empty_bag, empty_meta, PictureMime.None, "", strip_opts, out);
        },
        Webm => {
            guard src.len <= out.cap - out.len else { return Status.BufferTooSmall; }
            out.append(src);
            let out_bytes = out[..];
            guard saved_len >= 0 && saved_len <= out_bytes.len else { return Status.CorruptedData; }
            st = ebml_strip_tags_in_place(out_bytes[saved_len..]);
        },
        Unknown => { return Status.InvalidFormat; },
    }
    guard st.ok() else { return st; }
    committed = true;
    return Status.Ok;
}

// Stateful Sans-IO range-probing session for head + tail metadata extraction (MP4, WebM, ID3v1).
struct ProbeSession {
    container:   ContainerKind = ContainerKind.Unknown,
    media_kind:  MediaKind     = MediaKind.Unknown,
    file_size:   i64           = -1,
    pending_req: RangeReq      = RangeReq { .. },
    done:        bool          = false,
}

// Initializes or resets `ps` for probing a stream of optional total length `file_size` (`-1` if unknown).
fn begin(ps: ProbeSession&, file_size: i64 = -1) {
    ps = ProbeSession {
        file_size: file_size,
        ..
    };
}

// Feeds the leading prefix `head` into `ps`, extracting tags or returning `Status.NeedRange` with
// the byte range required to finish probing (e.g. tail MP4 `moov`, WebM `SeekHead`, or ID3v1 footer).
//
// Example:
//   let req, st = ps.feed_head(head, bag, meta, cover);
fn feed_head<B>(
    ps:        ProbeSession&,
    head:      const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> RangeReq, Status {
    ps.pending_req = RangeReq { .. };
    ps.done = false;
    guard head.len > 0 else { return RangeReq { .. }, Status.NeedMore; }

    let kind, mkind = detect(head);
    if kind == ContainerKind.Unknown {
        return RangeReq { .. }, if api_is_partial_magic(head) { Status.NeedMore } else { Status.InvalidFormat };
    }
    ps.container = kind;
    ps.media_kind = mkind;

    if kind == ContainerKind.Mp4 && mkind != MediaKind.Image {
        var req = RangeReq { .. };
        let st = mp4_probe_tags(head, ps.file_size, meta, req, bag, cover_out);
        if st.ok() {
            meta.container = ContainerKind.Mp4;
            if meta.media_kind == MediaKind.Unknown { meta.media_kind = MediaKind.Audio; }
            ps.media_kind = meta.media_kind;
            ps.done = true;
            return RangeReq { .. }, Status.Ok;
        }
        if st == Status.NeedRange {
            meta.container = ContainerKind.Mp4;
            meta.media_kind = MediaKind.Audio;
            ps.pending_req = req;
            return req, Status.NeedRange;
        }
        return RangeReq { .. }, st;
    }

    if kind == ContainerKind.Webm {
        var req = RangeReq { .. };
        let st = ebml_probe_tags(head, ps.file_size, meta, req, bag, cover_out);
        if st.ok() {
            meta.container = ContainerKind.Webm;
            if meta.media_kind == MediaKind.Unknown { meta.media_kind = mkind; }
            ps.media_kind = meta.media_kind;
            ps.done = true;
            return RangeReq { .. }, Status.Ok;
        }
        if st == Status.NeedRange {
            meta.container = ContainerKind.Webm;
            if meta.media_kind == MediaKind.Unknown { meta.media_kind = mkind; }
            ps.media_kind = meta.media_kind;
            ps.pending_req = req;
            return req, Status.NeedRange;
        }
        return RangeReq { .. }, st;
    }

    let st = read_bag(head, bag, meta, cover_out);
    guard st.ok() else { return RangeReq { .. }, st; }
    if (kind == ContainerKind.Mp3Adts || kind == ContainerKind.Id3v1)
        && ps.file_size > head.len
        && ps.file_size >= API_ID3V1_RANGE_LEN
    {
        let req = RangeReq {
            offset: ps.file_size - API_ID3V1_RANGE_LEN,
            length: API_ID3V1_RANGE_LEN,
            valid:  true,
        };
        ps.pending_req = req;
        return req, Status.NeedRange;
    }
    ps.container = meta.container;
    ps.media_kind = meta.media_kind;
    ps.done = true;
    return RangeReq { .. }, Status.Ok;
}

// Feeds the byte slice fetched for `ps.pending_req` into `ps` to complete tag extraction.
//
// Example:
//   let st = ps.feed_range(tail_chunk, bag, meta, cover);
fn feed_range<B>(
    ps:        ProbeSession&,
    chunk:     const u8[:],
    bag:       TagBag&,
    meta:      TagMeta&,
    cover_out: B&,
) -> Status {
    if ps.done { return Status.Ok; }
    guard ps.pending_req.valid else { return Status.InvalidFormat; }

    match ps.container {
        Mp4 => {
            guard chunk.len >= MP4_BOX_HDR_SIZE else { return Status.NeedMore; }
            var p: i64 = 0;
            for _step in chunk.len / MP4_BOX_HDR_SIZE {
                if p >= chunk.len { break; }
                let box, bst = mp4_next_box(chunk, p, chunk.len, Mp4BoundsMode.TopLevel);
                guard bst.ok() else {
                    if p == 0 { return mp4_read_moov(chunk, bag, meta, cover_out); }
                    return bst;
                }
                if box.box_type == MP4_BOX_MOOV {
                    let mst = mp4_read_moov(png_slice(chunk, box.offset, box.end), bag, meta, cover_out);
                    guard mst.ok() else { return mst; }
                    if meta.media_kind == MediaKind.Unknown { meta.media_kind = MediaKind.Audio; }
                    ps.media_kind = meta.media_kind;
                    ps.pending_req = RangeReq { .. };
                    ps.done = true;
                    return Status.Ok;
                }
                guard box.end > p else { return Status.CorruptedData; }
                p = box.end;
            }
            return Status.InvalidFormat;
        },
        Webm => {
            let st = ebml_read_elements(chunk, bag, meta, cover_out);
            guard st.ok() else { return st; }
            if meta.media_kind == MediaKind.Unknown { meta.media_kind = ps.media_kind; }
            ps.media_kind = meta.media_kind;
            ps.pending_req = RangeReq { .. };
            ps.done = true;
            return Status.Ok;
        },
        Mp3Adts, Id3v1 => {
            guard chunk.len >= API_ID3V1_RANGE_LEN else { return Status.NeedMore; }
            if id3v1_has_footer(chunk) {
                let st = id3v1_parse_into(chunk, bag, meta);
                guard st.ok() else { return st; }
                meta.container = ContainerKind.Id3v1;
                ps.container = ContainerKind.Id3v1;
            }
            ps.pending_req = RangeReq { .. };
            ps.done = true;
            return Status.Ok;
        },
        _ => { return Status.UnsupportedFormat; },
    }
}
