// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: aiff asf tests ok
import std;
import etch from "..";
import etch.core.types;
import etch.core.encoding;
import etch.core.tag_bag;
import etch.id3.id3v2;
import etch.riff.aiff_tags;
import etch.asf.asf_tags;

fn make_png() -> u8[16] {
    return [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 1, 'I', 'H', 'D', 'R'];
}

fn make_jpg() -> u8[8] {
    return [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xD9];
}

fn append_aiff_chunk<B>(out: B&, cid: const u8[:], payload: const u8[:]) {
    out.append(cid);
    assert(etch::write_u32be(out, payload.len as! u32));
    out.append(payload);
    if (payload.len & 1) != 0 {
        out.push(0);
    }
}

fn make_comm_44100_16bit_stereo(frames: u32) -> u8[18] {
    // 44100 Hz in 80-bit IEEE 754 extended: 0x400E 0xAC44000000000000
    return [
        0x00, 0x02,
        ((frames >> 24) & 0xFF) as! u8,
        ((frames >> 16) & 0xFF) as! u8,
        ((frames >> 8) & 0xFF) as! u8,
        (frames & 0xFF) as! u8,
        0x00, 0x10,
        0x40, 0x0E, 0xAC, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
}

fn test_aiff_f80_and_read_merge() {
    // Check pure-integer 80-bit IEEE 754 extended sample rates (44100, 48000, 96000, 192000).
    let r44:   u8[10] = [0x40, 0x0E, 0xAC, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let r48:   u8[10] = [0x40, 0x0E, 0xBB, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let r96:   u8[10] = [0x40, 0x0F, 0xBB, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let r192:  u8[10] = [0x40, 0x10, 0xBB, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let r_neg: u8[10] = [0xC0, 0x0E, 0xAC, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let r_nan: u8[10] = [0x7F, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert(etch::aiff_decode_f80_u32(r44[..], 0) == 44100);
    assert(etch::aiff_decode_f80_u32(r48[..], 0) == 48000);
    assert(etch::aiff_decode_f80_u32(r96[..], 0) == 96000);
    assert(etch::aiff_decode_f80_u32(r192[..], 0) == 192000);
    assert(etch::aiff_decode_f80_u32(r_neg[..], 0) == 0);
    assert(etch::aiff_decode_f80_u32(r_nan[..], 0) == 0);

    // Build AIFF with odd-sized NAME/AUTH/(c) /ANNO (CP1251) + ID3  (overriding title + PNG APIC).
    let comm = make_comm_44100_16bit_stereo(88200); // 2000 ms
    let ssnd: u8[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    var id3_meta = etch::TagMeta { .. };
    id3_meta.set_title("AiffId3Title");
    id3_meta.set_album("AiffAlbum");
    id3_meta.track_num = 2;
    id3_meta.track_total = 9;
    var id3_bag = etch::TagBag { .. };
    var id3_chunk: u8[..256] = [];
    let png = make_png();
    assert(etch::id3v2_write_v24(
        id3_bag,
        id3_meta,
        "etch-aiff",
        etch::PictureMime.Png,
        png[..],
        etch::WriteOpts { id3_padding: 0, .. },
        id3_chunk,
    ).ok());

    // CP1251 "Кино" (len 4 even) and odd-length NAME ("AiffOdd" len 7 -> +1 pad).
    let auth_1251: u8[4] = [0xCA, 0xE8, 0xED, 0xEE];
    var aiff: u8[..1024] = [];
    aiff.append("FORM");
    assert(etch::write_u32be(aiff, 0));
    aiff.append("AIFF");
    append_aiff_chunk(aiff, "COMM", comm[..]);
    append_aiff_chunk(aiff, "NAME", "AiffOdd");
    append_aiff_chunk(aiff, "AUTH", auth_1251[..]);
    append_aiff_chunk(aiff, "(c) ", "2026 Lemon"); // len 10
    append_aiff_chunk(aiff, "ANNO", "Note1"); // len 5 odd
    append_aiff_chunk(aiff, "ID3 ", id3_chunk[..]);
    append_aiff_chunk(aiff, "SSND", ssnd[..]);
    assert(etch::patch_u32be(aiff[..], 4, (aiff.len - 8) as! u32));

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..128] = [];
    assert(etch::aiff_read_into(aiff[..], bag, meta, cov).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Aiff && meta.media_kind == etch::MediaKind.Audio);
    assert(meta.sample_rate_hz == 44100 && meta.channels == 2 && meta.bit_depth == 16);
    assert(meta.duration_ms == 2000 && meta.bitrate_kbps == 1411);
    assert(meta.title_slice() == "AiffId3Title");
    assert(meta.artist_slice() == "Кино");
    assert(meta.album_slice() == "AiffAlbum");
    assert(meta.track_num == 2 && meta.track_total == 9);
    assert(meta.comment_slice() == "Note1");
    assert(meta.encoder_slice() == "etch-aiff");
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png && cov[..] == png[..]);
    let cp_val, has_cp = bag.get_text("(c) ");
    assert(has_cp && cp_val == "2026 Lemon");
}

fn test_aifc_rewrite_strip_and_errors() {
    // Build AIFC with FVER + 24-byte COMM (96000 Hz, 24-bit, "NONE") + SSND.
    let fver: u8[4] = [0xA2, 0x80, 0x51, 0x40];
    let comm_aifc: u8[24] = [
        0x00, 0x02,
        0x00, 0x01, 0x77, 0x00, // 96000 frames -> 1000 ms
        0x00, 0x18,             // 24-bit
        0x40, 0x0F, 0xBB, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        'N', 'O', 'N', 'E',
        0x00, 0x00,
    ];
    let ssnd: u8[12] = [0, 0, 0, 0, 0, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF];

    var src_aifc: u8[..512] = [];
    src_aifc.append("FORM");
    assert(etch::write_u32be(src_aifc, 0));
    src_aifc.append("AIFC");
    append_aiff_chunk(src_aifc, "FVER", fver[..]);
    append_aiff_chunk(src_aifc, "COMM", comm_aifc[..]);
    append_aiff_chunk(src_aifc, "SSND", ssnd[..]);
    assert(etch::patch_u32be(src_aifc[..], 4, (src_aifc.len - 8) as! u32));

    var wbag = etch::TagBag { .. };
    assert(wbag.set_text("(c) ", "2026 Kometa"));
    var wmeta = etch::TagMeta { .. };
    wmeta.set_title("Комета AIFF");
    wmeta.set_artist("Крем Сода");
    wmeta.set_album("Night");
    wmeta.set_year("2026");
    wmeta.set_genre("Synth");
    wmeta.set_comment("Master");
    wmeta.track_num = 5;
    wmeta.track_total = 10;
    let jpg = make_jpg();

    var rewritten: u8[..1024] = [];
    assert(etch::aiff_rewrite_tags(
        src_aifc[..],
        wbag,
        wmeta,
        "etch-aifc",
        etch::PictureMime.Jpeg,
        jpg[..],
        etch::WriteOpts { .. },
        rewritten,
    ).ok());
    assert(rewritten.len >= 12 && (rewritten.len & 1) == 0);
    assert(rewritten[8..12] == "AIFC");

    var rbag = etch::TagBag { .. };
    var rmeta = etch::TagMeta { .. };
    var rcov: u8[..64] = [];
    assert(etch::aiff_read_into(rewritten[..], rbag, rmeta, rcov).ok());
    assert(rmeta.container == etch::ContainerKind.Aiff && rmeta.sample_rate_hz == 96000 && rmeta.bit_depth == 24);
    assert(rmeta.duration_ms == 1000);
    assert(rmeta.title_slice() == "Комета AIFF" && rmeta.artist_slice() == "Крем Сода");
    assert(rmeta.album_slice() == "Night" && rmeta.year_slice() == "2026" && rmeta.genre_slice() == "Synth");
    assert(rmeta.comment_slice() == "Master" && rmeta.encoder_slice() == "etch-aifc");
    assert(rmeta.track_num == 5 && rmeta.track_total == 10);
    assert(rmeta.has_picture && rmeta.picture_mime == etch::PictureMime.Jpeg && rcov[..] == jpg[..]);
    let cp, has_cp = rbag.get_text("(c) ");
    assert(has_cp && cp == "2026 Kometa");

    // Cover overflow preserves text and audio fields and returns Status.Ok.
    var tiny_cov: u8[..4] = [0xAA];
    var ov_bag = etch::TagBag { .. };
    var ov_meta = etch::TagMeta { .. };
    assert(etch::aiff_read_into(rewritten[..], ov_bag, ov_meta, tiny_cov).ok());
    assert(!ov_meta.has_picture && tiny_cov.len == 0);
    assert(ov_meta.title_slice() == "Комета AIFF" && ov_meta.sample_rate_hz == 96000);

    // Strip tags restores clean AIFC bit-exact (FVER + COMM + SSND).
    var stripped: u8[..512] = [];
    assert(etch::aiff_strip_tags(rewritten[..], stripped).ok());
    assert(stripped[..] == src_aifc[..]);

    // BufferTooSmall rollback.
    var small_out: u8[..24] = [];
    small_out.append("KEEP");
    assert(etch::aiff_rewrite_tags(
        src_aifc[..],
        wbag,
        wmeta,
        "etch-aifc",
        etch::PictureMime.Jpeg,
        jpg[..],
        etch::WriteOpts { .. },
        small_out,
    ) == etch::Status.BufferTooSmall);
    assert(small_out[..] == "KEEP");

    // Corrupt / truncated / invalid inputs.
    assert(etch::aiff_read_into("", rbag, rmeta, rcov) == etch::Status.InvalidFormat);
    assert(etch::aiff_read_into("FO", rbag, rmeta, rcov) == etch::Status.NeedMore);
    assert(etch::aiff_read_into("RIFF\x04\x00\x00\x00WAVE", rbag, rmeta, rcov) == etch::Status.InvalidFormat);
    assert(etch::aiff_read_into("FORM\x00\x00\x00\x02AIFF", rbag, rmeta, rcov) == etch::Status.CorruptedData);
    assert(etch::aiff_read_into("FORM\x00\x00\x01\x00AIFFCOMM", rbag, rmeta, rcov) == etch::Status.NeedMore);
}

fn asf_begin_obj<B>(out: B&, guid: const u8[:]) -> i64 {
    let off = out.len;
    out.append(guid);
    assert(etch::write_u64le(out, 0));
    return off;
}

fn asf_end_obj<B>(out: B&, off: i64) {
    let sz = (out.len - off) as u64;
    assert(etch::patch_u64le(out[..], off + 16, sz));
}

fn push_asf_file_props<B>(out: B&, play_ms: u64, preroll_ms: u64, max_bitrate: u32) {
    let o = asf_begin_obj(out, etch::ASF_GUID_FILE_PROPS[..]);
    for _ in 16 { out.push(0x11); } // File ID
    assert(etch::write_u64le(out, 1024)); // File Size
    assert(etch::write_u64le(out, 0)); // Creation Date
    assert(etch::write_u64le(out, 4)); // Data Packets
    assert(etch::write_u64le(out, play_ms * 10_000));
    assert(etch::write_u64le(out, play_ms * 10_000));
    assert(etch::write_u64le(out, preroll_ms));
    assert(etch::write_u32le(out, 0x02)); // Seekable
    assert(etch::write_u32le(out, 256));
    assert(etch::write_u32le(out, 256));
    assert(etch::write_u32le(out, max_bitrate));
    asf_end_obj(out, o);
}

fn push_asf_audio_stream<B>(out: B&, sr: u32, ch: u16, bps: u16) {
    let o = asf_begin_obj(out, etch::ASF_GUID_STREAM_PROPS[..]);
    out.append(etch::ASF_GUID_AUDIO_MEDIA[..]);
    for _ in 16 { out.push(0); } // Error Correction Type
    assert(etch::write_u64le(out, 0)); // Time Offset
    assert(etch::write_u32le(out, 18)); // Type-Specific Data Length
    assert(etch::write_u32le(out, 0)); // EC Data Length
    assert(etch::write_u16le(out, 1)); // Stream 1
    assert(etch::write_u32le(out, 0)); // Reserved
    // WAVEFORMATEX (18 bytes)
    assert(etch::write_u16le(out, 0x0161)); // WMAv2
    assert(etch::write_u16le(out, ch));
    assert(etch::write_u32le(out, sr));
    assert(etch::write_u32le(out, 16000)); // avg bytes/sec
    assert(etch::write_u16le(out, 1024));
    assert(etch::write_u16le(out, bps));
    assert(etch::write_u16le(out, 0));
    asf_end_obj(out, o);
}

fn push_asf_utf16<B>(out: B&, s: const u8[:]) {
    assert(etch::utf8_to_utf16(
        s,
        etch::Utf16Endian.Little,
        etch::Utf16Bom.Omit,
        etch::Utf16Null.Write,
        out,
    ));
}

fn push_asf_meta_rec<B>(out: B&, name: const u8[:], dtype: u16, val_utf8: const u8[:], dword_val: u32) {
    assert(etch::write_u16le(out, 0)); // Language index / Reserved
    assert(etch::write_u16le(out, 0)); // Stream number
    let n_off = out.len;
    assert(etch::write_u16le(out, 0));
    assert(etch::write_u16le(out, dtype));
    let d_off = out.len;
    assert(etch::write_u32le(out, 0));
    let ns = out.len;
    push_asf_utf16(out, name);
    assert(etch::patch_u16le(out[..], n_off, (out.len - ns) as! u16));
    let ds = out.len;
    if dtype == 0 {
        push_asf_utf16(out, val_utf8);
    } else if dtype == 3 {
        assert(etch::write_u32le(out, dword_val));
    }
    assert(etch::patch_u32le(out[..], d_off, (out.len - ds) as! u32));
}

fn test_asf_read_rewrite_strip_and_errors() {
    let guid_data: u8[16] = [
        0x36, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
        0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
    ];
    let guid_ext_stream: u8[16] = [
        0xCB, 0xA5, 0xE6, 0x14, 0x72, 0xC6, 0x32, 0x43,
        0x83, 0x99, 0xA9, 0x69, 0x52, 0x06, 0x5B, 0x5A,
    ];

    // 1. Minimal clean ASF (File Props + Audio Stream Props + Header Extension w/ non-metadata child + Data).
    var clean_asf: u8[..1024] = [];
    let hdr_off = asf_begin_obj(clean_asf, etch::ASF_GUID_HEADER[..]);
    assert(etch::write_u32le(clean_asf, 3)); // 3 child objects
    clean_asf.push(0x01);
    clean_asf.push(0x02);
    push_asf_file_props(clean_asf, 125_000, 5_000, 192_000); // 120000 ms, 192 kbps
    push_asf_audio_stream(clean_asf, 44100, 2, 16);

    // Header Extension holding an Extended Stream Properties stub (non-metadata).
    let hext_off = asf_begin_obj(clean_asf, etch::ASF_GUID_HEADER_EXT[..]);
    for _ in 16 { clean_asf.push(0xAA); }
    assert(etch::write_u16le(clean_asf, 6));
    let hext_sz_off = clean_asf.len;
    assert(etch::write_u32le(clean_asf, 0));
    let hext_data_start = clean_asf.len;
    let est_off = asf_begin_obj(clean_asf, guid_ext_stream[..]);
    assert(etch::write_u64le(clean_asf, 0x123456789ABCDEF0));
    asf_end_obj(clean_asf, est_off);
    assert(etch::patch_u32le(clean_asf[..], hext_sz_off, (clean_asf.len - hext_data_start) as! u32));
    asf_end_obj(clean_asf, hext_off);
    asf_end_obj(clean_asf, hdr_off);

    // Data object + payload bytes to verify bit-exact preservation.
    let data_off = asf_begin_obj(clean_asf, guid_data[..]);
    for _ in 26 { clean_asf.push(0x5A); }
    asf_end_obj(clean_asf, data_off);

    assert(etch::asf_detect(clean_asf[..]));
    assert(!etch::asf_detect("RIFFWAVE"));

    // 2. Rewrite tags (with Cyrillic, CJK U+4E2D "中" to test BOM-less UTF-16LE, WM/* tags, unknown tag, PNG cover).
    var wbag = etch::TagBag { .. };
    assert(wbag.set_text("Copyright", "2026 Kometa"));
    assert(wbag.set_text("Rating", "5 stars"));
    assert(wbag.set_text("WM/Lyrics", "La la la"));
    assert(wbag.set_text("WM/Publisher", "IndieLabel"));

    var wmeta = etch::TagMeta { .. };
    wmeta.set_title("Комета 中文");
    wmeta.set_artist("Крем Сода");
    wmeta.set_album("WMA Album");
    wmeta.set_album_artist("Various");
    wmeta.set_genre("Electronic");
    wmeta.set_year("2026");
    wmeta.set_comment("ASF Note");
    wmeta.set_encoder("etch-asf");
    wmeta.track_num = 4;
    wmeta.track_total = 12;
    wmeta.disc_num = 1;
    wmeta.disc_total = 2;
    wmeta.bpm = 126;

    let png = make_png();
    var tagged: u8[..4096] = [];
    assert(etch::asf_rewrite_tags(
        clean_asf[..],
        wbag,
        wmeta,
        etch::PictureMime.Png,
        png[..],
        etch::WriteOpts { .. },
        tagged,
    ).ok());

    var rbag = etch::TagBag { .. };
    var rmeta = etch::TagMeta { .. };
    var rcov: u8[..128] = [];
    assert(etch::asf_read_into(tagged[..], rbag, rmeta, rcov).ok());
    assert(rmeta.found && rmeta.container == etch::ContainerKind.Asf && rmeta.media_kind == etch::MediaKind.Audio);
    assert(rmeta.duration_ms == 120_000 && rmeta.bitrate_kbps == 192);
    assert(rmeta.sample_rate_hz == 44100 && rmeta.channels == 2 && rmeta.bit_depth == 16);
    assert(rmeta.title_slice() == "Комета 中文" && rmeta.artist_slice() == "Крем Сода");
    assert(rmeta.album_slice() == "WMA Album" && rmeta.album_artist_slice() == "Various");
    assert(rmeta.genre_slice() == "Electronic" && rmeta.year_slice() == "2026");
    assert(rmeta.comment_slice() == "ASF Note" && rmeta.encoder_slice() == "etch-asf");
    assert(rmeta.track_num == 4 && rmeta.track_total == 12);
    assert(rmeta.disc_num == 1 && rmeta.disc_total == 2 && rmeta.bpm == 126);
    assert(rmeta.has_picture && rmeta.picture_mime == etch::PictureMime.Png && rcov[..] == png[..]);

    let cp_v, has_cp = rbag.get_text("Copyright");
    let rat_v, has_rat = rbag.get_text("Rating");
    let lyr_v, has_lyr = rbag.get_text("WM/Lyrics");
    let pub_v, has_pub = rbag.get_text("WM/Publisher");
    assert(has_cp && cp_v == "2026 Kometa");
    assert(has_rat && rat_v == "5 stars");
    assert(has_lyr && lyr_v == "La la la");
    assert(has_pub && pub_v == "IndieLabel");

    // 3. Cover overflow keeps text/audio fields intact and returns Status.Ok.
    var tiny_cov: u8[..4] = [0xAA];
    var ov_bag = etch::TagBag { .. };
    var ov_meta = etch::TagMeta { .. };
    assert(etch::asf_read_into(tagged[..], ov_bag, ov_meta, tiny_cov).ok());
    assert(!ov_meta.has_picture && tiny_cov.len == 0);
    assert(ov_meta.title_slice() == "Комета 中文" && ov_meta.duration_ms == 120_000);

    // 4. Strip tags restores clean_asf bit-exact (Header + Header Extension + Data object).
    var stripped: u8[..1024] = [];
    assert(etch::asf_strip_tags(tagged[..], stripped).ok());
    assert(stripped[..] == clean_asf[..]);

    // 5. Header Extension Metadata Library (DWORD WM/TrackNumber + Unicode tag) read & strip.
    var meta_asf: u8[..1024] = [];
    let mh_off = asf_begin_obj(meta_asf, etch::ASF_GUID_HEADER[..]);
    assert(etch::write_u32le(meta_asf, 2));
    meta_asf.push(0x01);
    meta_asf.push(0x02);
    push_asf_file_props(meta_asf, 60_000, 0, 128_000);
    let mhe_off = asf_begin_obj(meta_asf, etch::ASF_GUID_HEADER_EXT[..]);
    for _ in 16 { meta_asf.push(0xBB); }
    assert(etch::write_u16le(meta_asf, 6));
    let mhe_sz_off = meta_asf.len;
    assert(etch::write_u32le(meta_asf, 0));
    let mhe_start = meta_asf.len;

    let ml_off = asf_begin_obj(meta_asf, etch::ASF_GUID_METADATA_LIBRARY[..]);
    assert(etch::write_u16le(meta_asf, 2));
    push_asf_meta_rec(meta_asf, "WM/AlbumTitle", 0, "LibAlbum", 0);
    push_asf_meta_rec(meta_asf, "WM/TrackNumber", 3, "", 7);
    asf_end_obj(meta_asf, ml_off);

    let keep_ext = asf_begin_obj(meta_asf, guid_ext_stream[..]);
    assert(etch::write_u32le(meta_asf, 0xCAFEBABE));
    asf_end_obj(meta_asf, keep_ext);

    assert(etch::patch_u32le(meta_asf[..], mhe_sz_off, (meta_asf.len - mhe_start) as! u32));
    asf_end_obj(meta_asf, mhe_off);
    asf_end_obj(meta_asf, mh_off);

    var m_bag = etch::TagBag { .. };
    var m_meta = etch::TagMeta { .. };
    var m_cov: u8[..32] = [];
    assert(etch::asf_read_into(meta_asf[..], m_bag, m_meta, m_cov).ok());
    assert(m_meta.album_slice() == "LibAlbum" && m_meta.track_num == 7);

    // Stripping removes Metadata Library from Header Extension while keeping guid_ext_stream intact!
    var m_stripped: u8[..1024] = [];
    assert(etch::asf_strip_tags(meta_asf[..], m_stripped).ok());
    assert(etch::asf_read_into(m_stripped[..], m_bag, m_meta, m_cov).ok());
    assert(m_meta.album_len == 0 && m_meta.track_num == 0 && m_meta.duration_ms == 60_000);

    // 6. BufferTooSmall rollback + corrupt inputs.
    var small_out: u8[..32] = [];
    small_out.append("KEEP");
    assert(etch::asf_rewrite_tags(
        clean_asf[..],
        wbag,
        wmeta,
        etch::PictureMime.Png,
        png[..],
        etch::WriteOpts { .. },
        small_out,
    ) == etch::Status.BufferTooSmall);
    assert(small_out[..] == "KEEP");

    assert(etch::asf_read_into("", rbag, rmeta, rcov) == etch::Status.InvalidFormat);
    assert(etch::asf_read_into(etch::ASF_GUID_HEADER[..8], rbag, rmeta, rcov) == etch::Status.NeedMore);
    assert(etch::asf_read_into("NOT_ASF_HEADER_BYTES_1234", rbag, rmeta, rcov) == etch::Status.InvalidFormat);

    // Header size < 30 -> CorruptedData.
    var bad_hdr: u8[30] = [0; 30];
    bad_hdr[..16].copy_from(etch::ASF_GUID_HEADER[..]);
    assert(etch::patch_u64le(bad_hdr[..], 16, 10));
    assert(etch::asf_read_into(bad_hdr[..], rbag, rmeta, rcov) == etch::Status.CorruptedData);

    // Bogus huge num_objs -> CorruptedData.
    var bad_cnt: u8[30] = [0; 30];
    bad_cnt[..16].copy_from(etch::ASF_GUID_HEADER[..]);
    assert(etch::patch_u64le(bad_cnt[..], 16, 30));
    assert(etch::patch_u32le(bad_cnt[..], 24, 999999));
    assert(etch::asf_read_into(bad_cnt[..], rbag, rmeta, rcov) == etch::Status.CorruptedData);
}

fn main() {
    test_aiff_f80_and_read_merge();
    test_aifc_rewrite_strip_and_errors();
    test_asf_read_rewrite_strip_and_errors();
    print("aiff asf tests ok\n");
}
