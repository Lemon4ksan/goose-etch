// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Throughput and latency benchmarks for `goose-etch` across container detection,
// tag reading, rewriting, privacy stripping, range probing, and core encoding/bag ops.
//
// RUN: goose build --include %prof_hook -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import etch from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

const BENCH_PNG_STUB: u8[16] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 1, 'I', 'H', 'D', 'R'];
const BENCH_JPG_STUB: u8[12] = [0xFF, 0xD8, 0xFF, 0xE0, 0, 16, 'J', 'F', 'I', 'F', 0, 1];

struct BenchFixtures {
    id3_mp3:      u8[..4096] = [],
    compound_id3: u8[..4096] = [],
    flac:         u8[..4096] = [],
    ogg_opus:     u8[..4096] = [],
    mp4_head:     u8[..4096] = [],
    mp4_tail:     u8[..4096] = [],
    mp4_moov_off: i64        = 0,
    webm:         u8[..4096] = [],
    wav:          u8[..4096] = [],
    webp:         u8[..4096] = [],
    jpeg:         u8[..4096] = [],
    png:          u8[..4096] = [],
    tiff:         u8[..1024] = [],
    tiff_px:      u8[..1024] = [],
    aiff:         u8[..2048] = [],
    asf:          u8[..2048] = [],
    apev2:        u8[..1024] = [],
    heif:         u8[..2048] = [],
    gif:          u8[..1024] = [],
    svg:          u8[..1024] = [],
    jxl:          u8[..1024] = [],
}

fn push_be16<B>(out: B&, v: u16) { assert(etch::write_u16be(out, v)); }
fn push_be24<B>(out: B&, v: u32) { assert(etch::write_u24be(out, v)); }
fn push_be32<B>(out: B&, v: u32) { assert(etch::write_u32be(out, v)); }
fn push_le16<B>(out: B&, v: u16) { assert(etch::write_u16le(out, v)); }
fn push_le32<B>(out: B&, v: u32) { assert(etch::write_u32le(out, v)); }
fn push_le64<B>(out: B&, v: u64) { assert(etch::write_u64le(out, v)); }

fn append_riff<B>(out: B&, cid: const u8[:], payload: const u8[:]) {
    out.append(cid);
    push_le32(out, payload.len as! u32);
    out.append(payload);
    if (payload.len & 1) != 0 { out.push(0); }
}

fn box_begin<B>(out: B&, tag: const u8[:]) -> i64 {
    let off = out.len;
    push_be32(out, 0);
    out.append(tag);
    return off;
}

fn box_end<B>(out: B&, off: i64) {
    assert(etch::patch_u32be(out[..], off, (out.len - off) as! u32));
}

fn ebml_begin<B>(out: B&, id: u32) -> i64 {
    if id <= 0xFF { out.push(id as! u8); }
    else if id <= 0xFFFF { push_be16(out, id as! u16); }
    else if id <= 0xFFFFFF { push_be24(out, id); }
    else { push_be32(out, id); }
    let sz_pos = out.len;
    push_be32(out, 0);
    return sz_pos;
}

fn ebml_end<B>(out: B&, sz_pos: i64) {
    let plen = (out.len - (sz_pos + 4)) as! u32;
    assert(etch::patch_u32be(out[..], sz_pos, 0x10000000 | plen));
}

fn ebml_push_bytes<B>(out: B&, id: u32, data: const u8[:]) {
    let s = ebml_begin(out, id);
    out.append(data);
    ebml_end(out, s);
}

fn ebml_push_u64<B>(out: B&, id: u32, v: u64) {
    let s = ebml_begin(out, id);
    if v <= 0xFF { out.push(v as! u8); }
    else if v <= 0xFFFF { push_be16(out, v as! u16); }
    else { push_be32(out, v as! u32); }
    ebml_end(out, s);
}

fn append_ogg_page<B>(out: B&, flags: u8, granule: u64, serial: u32, seq_num: u32, body: const u8[:]) {
    let page_off = out.len;
    out.append("OggS");
    out.push(0);
    out.push(flags);
    push_le64(out, granule);
    push_le32(out, serial);
    push_le32(out, seq_num);
    push_le32(out, 0);
    if body.len == 0 {
        out.push(1);
        out.push(0);
    } else {
        let full = body.len / 255;
        let rem = body.len % 255;
        out.push((full + 1) as! u8);
        for _ in full { out.push(255); }
        out.push(rem as! u8);
        out.append(body);
    }
    assert(etch::ogg_write_page_crc(out[page_off..out.len]));
}

fn build_le_tiff<B>(out: B&, orient: u16) {
    out.clear();
    out.append("II");
    push_le16(out, 0x002A);
    push_le32(out, 8);
    let ifd0_sz:  i64 = 2 + 5 * 12 + 4;
    let exif_off: i64 = 8 + ifd0_sz;
    let exif_sz:  i64 = 2 + 1 * 12 + 4;
    let gps_off:  i64 = exif_off + exif_sz;
    let gps_sz:   i64 = 2 + 1 * 12 + 4;
    var dc: i64 = gps_off + gps_sz;
    let make = "SonyA\0";
    let artist = "Alice\0";
    let dto = "2025:12:31 23:59:59\0";
    let off_make = dc as! u32; dc += make.len;
    let off_art = dc as! u32; dc += artist.len;
    let off_dto = dc as! u32;

    push_le16(out, 5);
    push_le16(out, 0x010F); push_le16(out, 2); push_le32(out, make.len as! u32); push_le32(out, off_make);
    push_le16(out, 0x0112); push_le16(out, 3); push_le32(out, 1); push_le16(out, orient); push_le16(out, 0);
    push_le16(out, 0x013B); push_le16(out, 2); push_le32(out, artist.len as! u32); push_le32(out, off_art);
    push_le16(out, 0x8769); push_le16(out, 4); push_le32(out, 1); push_le32(out, exif_off as! u32);
    push_le16(out, 0x8825); push_le16(out, 4); push_le32(out, 1); push_le32(out, gps_off as! u32);
    push_le32(out, 0);

    push_le16(out, 1);
    push_le16(out, 0x9003); push_le16(out, 2); push_le32(out, dto.len as! u32); push_le32(out, off_dto);
    push_le32(out, 0);

    push_le16(out, 1);
    push_le16(out, 0x0001); push_le16(out, 2); push_le32(out, 2); out.append("N\0\0\0");
    push_le32(out, 0);
    out.append(make);
    out.append(artist);
    out.append(dto);
}

fn build_tiff_with_pixels<B>(out: B&, tiff_exif: const u8[:]) {
    let _ = tiff_exif;
    out.clear();
    out.append("II");
    push_le16(out, 0x002A);
    push_le32(out, 8);
    let n0:      i64 = 12;
    let ifd0_sz: i64 = 2 + n0 * 12 + 4;
    let gps_off: i64 = 8 + ifd0_sz;
    let gps_sz:  i64 = 2 + 1 * 12 + 4;
    var dc: i64 = gps_off + gps_sz;
    let bps_off = dc as! u32; dc += 6;
    let art = "TiffBench\0";
    let art_off = dc as! u32; dc += art.len;
    let xmp = "<x:xmpmeta><dc:title>Tiff</dc:title></x:xmpmeta>";
    let xmp_off = dc as! u32; dc += xmp.len;
    let px_off = dc as! u32;
    let px_len: u32 = 48;

    push_le16(out, n0 as! u16);
    push_le16(out, 0x0100); push_le16(out, 3); push_le32(out, 1); push_le32(out, 4);
    push_le16(out, 0x0101); push_le16(out, 3); push_le32(out, 1); push_le32(out, 4);
    push_le16(out, 0x0102); push_le16(out, 3); push_le32(out, 3); push_le32(out, bps_off);
    push_le16(out, 0x0103); push_le16(out, 3); push_le32(out, 1); push_le32(out, 1);
    push_le16(out, 0x0106); push_le16(out, 3); push_le32(out, 1); push_le32(out, 2);
    push_le16(out, 0x0111); push_le16(out, 4); push_le32(out, 1); push_le32(out, px_off);
    push_le16(out, 0x0115); push_le16(out, 3); push_le32(out, 1); push_le32(out, 3);
    push_le16(out, 0x0116); push_le16(out, 3); push_le32(out, 1); push_le32(out, 4);
    push_le16(out, 0x0117); push_le16(out, 4); push_le32(out, 1); push_le32(out, px_len);
    push_le16(out, 0x013B); push_le16(out, 2); push_le32(out, art.len as! u32); push_le32(out, art_off);
    push_le16(out, 0x02BC); push_le16(out, 1); push_le32(out, xmp.len as! u32); push_le32(out, xmp_off);
    push_le16(out, 0x8825); push_le16(out, 4); push_le32(out, 1); push_le32(out, gps_off as! u32);
    push_le32(out, 0);

    push_le16(out, 1);
    push_le16(out, 0x0001); push_le16(out, 2); push_le32(out, 2); out.append("N\0\0\0");
    push_le32(out, 0);

    push_le16(out, 8); push_le16(out, 8); push_le16(out, 8);
    out.append(art);
    out.append(xmp);
    for _ in 48 { out.push(0x44); }
}

fn build_asf<B>(out: B&) {
    out.clear();
    out.append(etch::ASF_GUID_HEADER[..]);
    push_le64(out, 0);
    push_le32(out, 4);
    out.push(0x01); out.push(0x02);

    let fp_off = out.len;
    out.append(etch::ASF_GUID_FILE_PROPS[..]);
    push_le64(out, 104);
    for _ in 40 { out.push(0); }
    push_le64(out, 20_000_000);
    for _ in 32 { out.push(0); }
    assert(out.len - fp_off == 104);

    let sp_off = out.len;
    out.append(etch::ASF_GUID_STREAM_PROPS[..]);
    push_le64(out, 94);
    out.append(etch::ASF_GUID_AUDIO_MEDIA[..]);
    for _ in 24 { out.push(0); }
    push_le32(out, 16); push_le32(out, 0);
    for _ in 6 { out.push(0); }
    push_le16(out, 0x0161); push_le16(out, 2);
    push_le32(out, 44100); push_le32(out, 16000);
    push_le16(out, 4); push_le16(out, 16);
    assert(out.len - sp_off == 94);

    var t_u16: u8[..64] = [];
    var a_u16: u8[..64] = [];
    assert(etch::utf8_to_utf16("Bench ASF", etch::Utf16Endian.Little, etch::Utf16Bom.Omit, etch::Utf16Null.Write, t_u16));
    assert(etch::utf8_to_utf16("ASF Artist", etch::Utf16Endian.Little, etch::Utf16Bom.Omit, etch::Utf16Null.Write, a_u16));
    out.append(etch::ASF_GUID_CONTENT_DESC[..]);
    push_le64(out, (34 + t_u16.len + a_u16.len) as u64);
    push_le16(out, t_u16.len as! u16);
    push_le16(out, a_u16.len as! u16);
    push_le16(out, 0); push_le16(out, 0); push_le16(out, 0);
    out.append(t_u16[..]);
    out.append(a_u16[..]);

    var k_u16: u8[..64] = [];
    var v_u16: u8[..64] = [];
    assert(etch::utf8_to_utf16("WM/AlbumTitle", etch::Utf16Endian.Little, etch::Utf16Bom.Omit, etch::Utf16Null.Write, k_u16));
    assert(etch::utf8_to_utf16("ASF Album", etch::Utf16Endian.Little, etch::Utf16Bom.Omit, etch::Utf16Null.Write, v_u16));
    out.append(etch::ASF_GUID_EXT_CONTENT_DESC[..]);
    push_le64(out, (32 + k_u16.len + v_u16.len) as u64);
    push_le16(out, 1);
    push_le16(out, k_u16.len as! u16);
    out.append(k_u16[..]);
    push_le16(out, 0);
    push_le16(out, v_u16.len as! u16);
    out.append(v_u16[..]);

    assert(etch::patch_u64le(out[..], 16, out.len as u64));
    const data_guid: u8[16] = [0x36, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C];
    out.append(data_guid[..]);
    push_le64(out, 50);
    for _ in 26 { out.push(0); }
}

fn build_heif<B>(out: B&, tiff_bytes: const u8[:]) {
    out.clear();
    let ftyp = box_begin(out, "ftyp");
    out.append("heic"); push_be32(out, 0); out.append("mif1heic");
    box_end(out, ftyp);

    let hmeta = box_begin(out, "meta");
    push_be32(out, 0);
    let pitm = box_begin(out, "pitm");
    push_be32(out, 0); push_be16(out, 1);
    box_end(out, pitm);
    let iprp = box_begin(out, "iprp");
    let ipco = box_begin(out, "ipco");
    let ispe = box_begin(out, "ispe");
    push_be32(out, 0); push_be32(out, 320); push_be32(out, 240);
    box_end(out, ispe);
    box_end(out, ipco);
    let ipma = box_begin(out, "ipma");
    push_be32(out, 0); push_be32(out, 1); push_be16(out, 1);
    out.push(1); out.push(0x01);
    box_end(out, ipma);
    box_end(out, iprp);

    let iinf = box_begin(out, "iinf");
    push_be32(out, 0); push_be16(out, 1);
    let infe = box_begin(out, "infe");
    push_be32(out, 0x02000000); push_be16(out, 5); push_be16(out, 0);
    out.append("Exif\0");
    box_end(out, infe);
    box_end(out, iinf);

    let iloc = box_begin(out, "iloc");
    push_be32(out, 0);
    out.push(0x44); out.push(0x00);
    push_be16(out, 1); push_be16(out, 5); push_be16(out, 0); push_be16(out, 1);
    let iloc_off_pos = out.len;
    push_be32(out, 0);
    push_be32(out, (10 + tiff_bytes.len) as! u32);
    box_end(out, iloc);
    box_end(out, hmeta);

    let mdat = box_begin(out, "mdat");
    let ex_off = out.len;
    push_be32(out, 6);
    out.append("Exif\0\0");
    out.append(tiff_bytes);
    box_end(out, mdat);
    assert(etch::patch_u32be(out[..], iloc_off_pos, ex_off as! u32));
}

fn build_mp4<B>(out: B&, moov_off_out: i64&, tail_moov: bool) {
    out.clear();
    let ftyp = box_begin(out, "ftyp");
    out.append("M4A "); push_be32(out, 0); out.append("isom");
    box_end(out, ftyp);

    var mdat_chunk_off: i64 = 0;
    if tail_moov {
        let mdat = box_begin(out, "mdat");
        mdat_chunk_off = out.len;
        for _ in 64 { out.push(0xAA); }
        box_end(out, mdat);
    }

    moov_off_out = out.len;
    let moov = box_begin(out, "moov");
    let trak = box_begin(out, "trak");
    let mdia = box_begin(out, "mdia");
    let mdhd = box_begin(out, "mdhd");
    push_be32(out, 0); push_be32(out, 0); push_be32(out, 0);
    push_be32(out, 44100); push_be32(out, 88200);
    box_end(out, mdhd);
    let hdlr = box_begin(out, "hdlr");
    push_be32(out, 0); push_be32(out, 0); out.append("soun");
    for _ in 13 { out.push(0); }
    box_end(out, hdlr);
    let minf = box_begin(out, "minf");
    let stbl = box_begin(out, "stbl");
    let stsd = box_begin(out, "stsd");
    push_be32(out, 0); push_be32(out, 1);
    let mp4a = box_begin(out, "mp4a");
    for _ in 16 { out.push(0); }
    push_be16(out, 2); push_be16(out, 16); push_be32(out, 0); push_be32(out, 44100 << 16);
    box_end(out, mp4a); box_end(out, stsd);
    let stco = box_begin(out, "stco");
    push_be32(out, 0); push_be32(out, 1);
    let stco_val_off = out.len;
    push_be32(out, mdat_chunk_off as! u32);
    box_end(out, stco); box_end(out, stbl); box_end(out, minf); box_end(out, mdia); box_end(out, trak);
    let udta = box_begin(out, "udta");
    let meta_b = box_begin(out, "meta"); push_be32(out, 0);
    let ilst = box_begin(out, "ilst");
    let item1 = box_begin(out, "\xa9nam");
    let d1 = box_begin(out, "data"); push_be32(out, 1); push_be32(out, 0); out.append("Bench MP4 Track");
    box_end(out, d1); box_end(out, item1);
    let item2 = box_begin(out, "\xa9ART");
    let d2 = box_begin(out, "data"); push_be32(out, 1); push_be32(out, 0); out.append("Bench Artist");
    box_end(out, d2); box_end(out, item2);
    let fbox = box_begin(out, "free");
    for _ in 32 { out.push(0); }
    box_end(out, fbox);
    box_end(out, ilst); box_end(out, meta_b); box_end(out, udta);
    box_end(out, moov);

    if !tail_moov {
        let mdat = box_begin(out, "mdat");
        let c_off = out.len;
        for _ in 64 { out.push(0x55); }
        box_end(out, mdat);
        assert(etch::patch_u32be(out[..], stco_val_off, c_off as! u32));
    }
}

fn populate_sample_meta(bag: etch::TagBag&, meta: etch::TagMeta&) {
    bag.clear();
    meta.clear();
    meta.set_title("Комета");
    meta.set_artist("Крем Сода");
    meta.set_album("Комета EP");
    meta.set_genre("Electronic");
    meta.set_year("2026");
    meta.set_comment("Live session");
    meta.track_num = 3;
    meta.track_total = 11;
    meta.bpm = 124;
    let _ = bag.set_text("TPUB", "KometaRecords");
    let _ = bag.set_text("CUSTOM", "bench-val");
}

fn build_fixtures(fx: BenchFixtures&) {
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    populate_sample_meta(bag, meta);

    // 1. FLAC with SEEKTABLE, Vorbis Comment, PICTURE, and PADDING.
    fx.flac.append("fLaC");
    var si: u8[34] = [0; 34];
    si[10] = 0x17; si[11] = 0x70; si[12] = 0x03; si[13] = 0x70;
    assert(etch::patch_u32be(si[..], 14, 192000));
    fx.flac.push(0); push_be24(fx.flac, 34); fx.flac.append(si[..]);
    var vc: u8[..512] = [];
    assert(etch::flac_build_vorbis_comment(bag, meta, etch::PictureMime.None, "", vc).ok());
    fx.flac.push(4); push_be24(fx.flac, vc.len as! u32); fx.flac.append(vc[..]);
    var pb: u8[..128] = [];
    assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Jpeg, BENCH_JPG_STUB[..], pb).ok());
    fx.flac.push(6); push_be24(fx.flac, pb.len as! u32); fx.flac.append(pb[..]);
    fx.flac.push(0x81); push_be24(fx.flac, 256);
    for _ in 256 { fx.flac.push(0); }
    for _ in 256 { fx.flac.push(0xFF); }

    // 2. ID3v2.4 + MP3 + ID3v1 and Compound ID3v2 + FLAC + ID3v1.
    assert(etch::id3v2_write_v24(bag, meta, "etch", etch::PictureMime.Png, BENCH_PNG_STUB[..], etch::WriteOpts { id3_padding: 64, .. }, fx.id3_mp3).ok());
    for _ in 128 { fx.id3_mp3.push(0xFF); fx.id3_mp3.push(0xFB); }
    assert(etch::id3v1_append(meta, fx.id3_mp3).ok());

    var id3_meta = etch::TagMeta { .. };
    id3_meta.set_title("ID3 Priority");
    var empty_bag = etch::TagBag { .. };
    assert(etch::id3v2_write_v24(empty_bag, id3_meta, "", etch::PictureMime.None, "", etch::WriteOpts { id3_padding: 0, .. }, fx.compound_id3).ok());
    fx.compound_id3.append(fx.flac[..]);
    assert(etch::id3v1_append(meta, fx.compound_id3).ok());

    // 3. Ogg Opus.
    var bos: u8[19] = [0; 19];
    bos[..8].copy_from("OpusHead");
    bos[8] = 1; bos[9] = 2;
    append_ogg_page(fx.ogg_opus, 0x02, 0, 0x11223344, 0, bos[..]);
    var opkt: u8[..512] = [];
    opkt.append("OpusTags");
    assert(etch::flac_build_vorbis_comment(bag, meta, etch::PictureMime.Png, BENCH_PNG_STUB[..], opkt).ok());
    append_ogg_page(fx.ogg_opus, 0x00, 0, 0x11223344, 1, opkt[..]);
    append_ogg_page(fx.ogg_opus, 0x04, 960, 0x11223344, 2, "OPUS_AUDIO_FRAME_DATA");

    // 4. MP4 head-moov and tail-moov.
    var dummy_off: i64 = 0;
    build_mp4(fx.mp4_head, dummy_off, false);
    build_mp4(fx.mp4_tail, fx.mp4_moov_off, true);

    // 5. WebM.
    let hdr = ebml_begin(fx.webm, 0x1A45DFA3);
    ebml_push_bytes(fx.webm, 0x4282, "webm");
    ebml_end(fx.webm, hdr);
    let seg = ebml_begin(fx.webm, 0x18538067);
    let info_e = ebml_begin(fx.webm, 0x1549A966);
    ebml_push_u64(fx.webm, 0x2AD7B1, 1_000_000);
    const dur_f64: u8[8] = [0x40, 0xA7, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00];
    ebml_push_bytes(fx.webm, 0x4489, dur_f64[..]);
    ebml_end(fx.webm, info_e);
    let tracks_e = ebml_begin(fx.webm, 0x1654AE6B);
    let te_a = ebml_begin(fx.webm, 0xAE);
    ebml_push_u64(fx.webm, 0x83, 2);
    let aud = ebml_begin(fx.webm, 0xE1);
    ebml_push_u64(fx.webm, 0x9F, 2);
    ebml_end(fx.webm, aud); ebml_end(fx.webm, te_a);
    ebml_end(fx.webm, tracks_e);
    let tags_e = ebml_begin(fx.webm, 0x1254C367);
    let tag_e = ebml_begin(fx.webm, 0x7373);
    let st1 = ebml_begin(fx.webm, 0x67C8);
    ebml_push_bytes(fx.webm, 0x45A3, "TITLE"); ebml_push_bytes(fx.webm, 0x4487, "Webm Track");
    ebml_end(fx.webm, st1);
    let st2 = ebml_begin(fx.webm, 0x67C8);
    ebml_push_bytes(fx.webm, 0x45A3, "ARTIST"); ebml_push_bytes(fx.webm, 0x4487, "Bob");
    ebml_end(fx.webm, st2);
    ebml_end(fx.webm, tag_e); ebml_end(fx.webm, tags_e);
    let clus = ebml_begin(fx.webm, 0x1F43B675);
    for _ in 64 { fx.webm.push(0x42); }
    ebml_end(fx.webm, clus);
    ebml_end(fx.webm, seg);

    // 6. WAV.
    fx.wav.append("RIFF"); push_le32(fx.wav, 0); fx.wav.append("WAVE");
    var fmt: u8[16] = [0; 16];
    let _ = etch::patch_u16le(fmt[..], 0, 1);
    let _ = etch::patch_u16le(fmt[..], 2, 2);
    let _ = etch::patch_u32le(fmt[..], 4, 44100);
    let _ = etch::patch_u32le(fmt[..], 8, 176400);
    let _ = etch::patch_u16le(fmt[..], 12, 4);
    let _ = etch::patch_u16le(fmt[..], 14, 16);
    append_riff(fx.wav, "fmt ", fmt[..]);
    var info: u8[..128] = [];
    info.append("INFO");
    append_riff(info, "INAM", "Bench WAV\0");
    append_riff(info, "IART", "WAV Artist\0");
    append_riff(fx.wav, "LIST", info[..]);
    append_riff(fx.wav, "data", "PCM_AUDIO_DATA_PAYLOAD_01234567");
    assert(etch::patch_u32le(fx.wav[..], 4, (fx.wav.len - 8) as! u32));

    // 7. TIFF.
    build_le_tiff(fx.tiff, 6);

    // 8. WebP.
    fx.webp.append("RIFF"); push_le32(fx.webp, 0); fx.webp.append("WEBP");
    var vp8x: u8[10] = [0; 10];
    let _ = etch::patch_u32le(vp8x[..], 0, 0x20 | 0x08 | 0x04);
    vp8x[4] = 0x9F; vp8x[5] = 0x0F; vp8x[7] = 0xB7; vp8x[8] = 0x0B;
    append_riff(fx.webp, "VP8X", vp8x[..]);
    const vp8_body: u8[10] = [0, 0, 0, 0x9D, 0x01, 0x2A, 0xA0, 0x0F, 0xB8, 0x0B];
    append_riff(fx.webp, "VP8 ", vp8_body[..]);
    append_riff(fx.webp, "ICCP", "ICCPDATA");
    append_riff(fx.webp, "EXIF", fx.tiff[..]);
    append_riff(fx.webp, "XMP ", "<x:xmpmeta/>");
    assert(etch::patch_u32le(fx.webp[..], 4, (fx.webp.len - 8) as! u32));

    // 9. JPEG.
    fx.jpeg.push(0xFF); fx.jpeg.push(0xD8);
    var app1_exif: u8[..512] = [];
    app1_exif.append("Exif\0\0");
    app1_exif.append(fx.tiff[..]);
    fx.jpeg.push(0xFF); fx.jpeg.push(0xE1); push_be16(fx.jpeg, (app1_exif.len + 2) as! u16); fx.jpeg.append(app1_exif[..]);
    let xmp_s = "http://ns.adobe.com/xap/1.0/\0<dc:title>BenchJpg</dc:title>";
    fx.jpeg.push(0xFF); fx.jpeg.push(0xE1); push_be16(fx.jpeg, (xmp_s.len + 2) as! u16); fx.jpeg.append(xmp_s);
    const sof0: u8[11] = [8, 0x04, 0x38, 0x07, 0x80, 1, 1, 0x11, 0, 0, 0];
    fx.jpeg.push(0xFF); fx.jpeg.push(0xC0); push_be16(fx.jpeg, 13); fx.jpeg.append(sof0[..]);
    const sos: u8[14] = [0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xDE, 0xAD, 0xFF, 0xD9];
    fx.jpeg.append(sos[..]);

    // 10. PNG.
    fx.png.append(BENCH_PNG_STUB[..8]);
    const ihdr: u8[13] = [0, 0, 5, 0, 0, 0, 2, 0xD0, 8, 6, 0, 0, 0];
    assert(etch::png_write_chunk("IHDR", ihdr[..], fx.png).ok());
    assert(etch::png_write_text("Title", "BenchPng", fx.png).ok());
    assert(etch::png_write_text("Artist", "BenchAuthor", fx.png).ok());
    assert(etch::png_write_chunk("eXIf", fx.tiff[..], fx.png).ok());
    const idat: u8[16] = [0x78, 0x9C, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert(etch::png_write_chunk("IDAT", idat[..], fx.png).ok());
    assert(etch::png_write_chunk("IEND", "", fx.png).ok());

    // 11. TIFF with pixel strip, AIFF, ASF, APEv2, HEIF, GIF, SVG, JXL.
    build_tiff_with_pixels(fx.tiff_px, fx.tiff[..]);

    fx.aiff.append("FORM"); push_be32(fx.aiff, 0); fx.aiff.append("AIFF");
    let comm_off = fx.aiff.len;
    fx.aiff.append("COMM"); push_be32(fx.aiff, 18);
    push_be16(fx.aiff, 2); push_be32(fx.aiff, 4410); push_be16(fx.aiff, 16);
    const sr_44100: u8[10] = [0x40, 0x0E, 0xAC, 0x44, 0, 0, 0, 0, 0, 0];
    fx.aiff.append(sr_44100[..]);
    assert(fx.aiff.len - comm_off == 26);
    fx.aiff.append("NAME"); push_be32(fx.aiff, 10); fx.aiff.append("Bench AIFF");
    fx.aiff.append("AUTH"); push_be32(fx.aiff, 11); fx.aiff.append("AIFF Artist"); fx.aiff.push(0);
    fx.aiff.append("SSND"); push_be32(fx.aiff, 16);
    for _ in 16 { fx.aiff.push(0); }
    assert(etch::patch_u32be(fx.aiff[..], 4, (fx.aiff.len - 8) as! u32));

    build_asf(fx.asf);

    var raw_ape_mp3: u8[..64] = [];
    for _ in 16 { raw_ape_mp3.push(0xFF); raw_ape_mp3.push(0xFB); }
    assert(etch::apev2_rewrite(raw_ape_mp3[..], bag, meta, etch::PictureMime.None, "", etch::WriteOpts { .. }, fx.apev2).ok());

    build_heif(fx.heif, fx.tiff[..]);

    fx.gif.append("GIF89a");
    push_le16(fx.gif, 320); push_le16(fx.gif, 240);
    fx.gif.push(0); fx.gif.push(0); fx.gif.push(0);
    fx.gif.push(0x21); fx.gif.push(0xFE); fx.gif.push(9); fx.gif.append("Bench GIF"); fx.gif.push(0);
    fx.gif.push(0x3B);

    fx.svg.append("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"64\" height=\"64\"><metadata><dc:title>BenchSvg</dc:title></metadata><!-- c --><rect width=\"64\" height=\"64\"/></svg>");

    fx.jxl.append(etch::JXL_CONTAINER_SIG[..]);
    let jftyp = box_begin(fx.jxl, "ftyp");
    fx.jxl.append("jxl "); push_be32(fx.jxl, 0); fx.jxl.append("jxl ");
    box_end(fx.jxl, jftyp);
    let jex = box_begin(fx.jxl, "Exif");
    push_be32(fx.jxl, 0); fx.jxl.append(fx.tiff[..]);
    box_end(fx.jxl, jex);
    let jxml = box_begin(fx.jxl, "xml ");
    fx.jxl.append("<x:xmpmeta/>");
    box_end(fx.jxl, jxml);
    let jxlc = box_begin(fx.jxl, "jxlc");
    push_be32(fx.jxl, 0);
    box_end(fx.jxl, jxlc);
}

fn bench_detect(suite: lit::BenchSuite&, fx: const BenchFixtures&) {
    lit::bench(suite, "Detect_Formats") { b =>
        var checksum: u64 = 0;
        let bytes_per = 17 * 32;
        lit::bench_set_bytes(b, bytes_per);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let c0, _ = etch::detect(fx.id3_mp3[..]);
            let c1, _ = etch::detect(fx.flac[..]);
            let c2, _ = etch::detect(fx.ogg_opus[..]);
            let c3, _ = etch::detect(fx.mp4_head[..]);
            let c4, _ = etch::detect(fx.webm[..]);
            let c5, _ = etch::detect(fx.wav[..]);
            let c6, _ = etch::detect(fx.webp[..]);
            let c7, _ = etch::detect(fx.jpeg[..]);
            let c8, _ = etch::detect(fx.png[..]);
            let c9, _ = etch::detect(fx.tiff[..]);
            let c10, _ = etch::detect(fx.aiff[..]);
            let c11, _ = etch::detect(fx.asf[..]);
            let c12, _ = etch::detect(fx.apev2[..]);
            let c13, m13 = etch::detect(fx.heif[..]);
            let c14, _ = etch::detect(fx.gif[..]);
            let c15, _ = etch::detect(fx.svg[..]);
            let c16, _ = etch::detect(fx.jxl[..]);
            assert(c0 == etch::ContainerKind.Id3v2 && c1 == etch::ContainerKind.Flac && c2 == etch::ContainerKind.Ogg);
            assert(c3 == etch::ContainerKind.Mp4 && c4 == etch::ContainerKind.Webm && c5 == etch::ContainerKind.Wav);
            assert(c6 == etch::ContainerKind.Webp && c7 == etch::ContainerKind.Jpeg && c8 == etch::ContainerKind.Png);
            assert(c9 == etch::ContainerKind.Tiff && c10 == etch::ContainerKind.Aiff && c11 == etch::ContainerKind.Asf);
            assert(c12 == etch::ContainerKind.Ape && c13 == etch::ContainerKind.Mp4 && m13 == etch::MediaKind.Image);
            assert(c14 == etch::ContainerKind.Gif && c15 == etch::ContainerKind.Svg && c16 == etch::ContainerKind.Jxl);
            checksum += 17;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_read_bag_case(suite: lit::BenchSuite&, name: const u8[:], data: const u8[:]) {
    lit::bench(suite, name) { b =>
        var bag = etch::TagBag { .. };
        var meta = etch::TagMeta { .. };
        var cov:      u8[..256] = [];
        var checksum: u64       = 0;
        lit::bench_set_bytes(b, data.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let st = etch::read_bag(data, bag, meta, cov);
            assert(st.ok() && meta.found);
            checksum += (meta.title_len as u64) + (bag.count() as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_write_case(
    suite:    lit::BenchSuite&,
    name:     const u8[:],
    src:      const u8[:],
    bag:      const etch::TagBag&,
    meta:     const etch::TagMeta&,
    has_cov:  bool,
    in_place: bool,
) {
    lit::bench(suite, name) { b =>
        var out: u8[..8192] = [];
        let cmime = if has_cov { etch::PictureMime.Png } else { etch::PictureMime.None };
        let cbytes: const u8[:] = if has_cov { BENCH_PNG_STUB[..] } else { "" };
        let opts = etch::WriteOpts { prefer_in_place: in_place, .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, src.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let st = etch::write(src, bag, meta, cmime, cbytes, opts, out);
            assert(st.ok());
            checksum += out.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_strip_case(suite: lit::BenchSuite&, name: const u8[:], src: const u8[:]) {
    lit::bench(suite, name) { b =>
        var out: u8[..8192] = [];
        let opts = etch::WriteOpts { strip_privacy: true, .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, src.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let st = etch::strip_privacy(src, opts, out);
            assert(st.ok());
            checksum += out.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_probe_and_core(suite: lit::BenchSuite&, fx: const BenchFixtures&) {
    lit::bench(suite, "ProbeSession_MP4_Range") { b =>
        var ps = etch::ProbeSession { .. };
        var bag = etch::TagBag { .. };
        var meta = etch::TagMeta { .. };
        var cov: u8[..256] = [];
        let head = fx.mp4_tail[..fx.mp4_moov_off + 8];
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, fx.mp4_tail.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            ps.begin(fx.mp4_tail.len);
            let req, st1 = ps.feed_head(head, bag, meta, cov);
            assert(st1 == etch::Status.NeedRange && req.valid);
            let st2 = ps.feed_range(fx.mp4_tail[req.offset..req.offset + req.length], bag, meta, cov);
            assert(st2.ok() && meta.title_len > 0);
            checksum += meta.title_len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };

    lit::bench(suite, "Core_CP1251_Base64") { b =>
        const cp_raw: u8[10] = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2, ' ', 0xCC, 0xE8, 0xF0];
        const moji:   u8[10] = [0xC3, 0x90, 0xC3, 0xA0, 0xC3, 0xA4, 0xC3, 0xA8, 0xC3, 0xAE];
        var norm_out: u8[..128] = [];
        var b64_enc:  u8[..128] = [];
        var b64_dec:  u8[..128] = [];
        var checksum: u64       = 0;
        lit::bench_set_bytes(b, 64);
        lit::bench_reset_timer(b);
        for _ in b.n {
            norm_out.clear();
            assert(etch::cp1251_normalize_text(cp_raw[..], norm_out));
            assert(etch::cp1251_normalize_text(moji[..], norm_out));
            b64_enc.clear();
            assert(etch::b64_encode(norm_out[..], b64_enc));
            b64_dec.clear();
            assert(etch::b64_decode(b64_enc[..], b64_dec));
            checksum += b64_dec.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };

    lit::bench(suite, "Core_TagBag_Roundtrip") { b =>
        var bag = etch::TagBag { .. };
        var meta = etch::TagMeta { .. };
        populate_sample_meta(bag, meta);
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 256);
        lit::bench_reset_timer(b);
        for _ in b.n {
            assert(bag.from_meta(meta));
            let m = bag.to_meta();
            let v, ok = bag.get_text("TITLE");
            assert(ok && v.len > 0 && m.title_len > 0);
            checksum += (m.title_len as u64) + (v.len as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    var fx = BenchFixtures { .. };
    build_fixtures(fx);

    var wbag = etch::TagBag { .. };
    var wmeta = etch::TagMeta { .. };
    populate_sample_meta(wbag, wmeta);

    var suite = lit::new_bench_suite("goose-etch Metadata Throughput Suite", 15);
    bench_detect(suite, fx);
    bench_read_bag_case(suite, "Read_ID3v2_Compound", fx.compound_id3[..]);
    bench_read_bag_case(suite, "Read_FLAC_Metadata", fx.flac[..]);
    bench_read_bag_case(suite, "Read_Ogg_Opus", fx.ogg_opus[..]);
    bench_read_bag_case(suite, "Read_MP4_Moov", fx.mp4_head[..]);
    bench_read_bag_case(suite, "Read_WebM_EBML", fx.webm[..]);
    bench_read_bag_case(suite, "Read_WAV_RIFF", fx.wav[..]);
    bench_read_bag_case(suite, "Read_AIFF_ID3", fx.aiff[..]);
    bench_read_bag_case(suite, "Read_ASF_WMA", fx.asf[..]);
    bench_read_bag_case(suite, "Read_APEv2", fx.apev2[..]);
    bench_read_bag_case(suite, "Read_JPEG_EXIF_XMP", fx.jpeg[..]);
    bench_read_bag_case(suite, "Read_PNG_Chunks", fx.png[..]);
    bench_read_bag_case(suite, "Read_HEIF_EXIF", fx.heif[..]);
    bench_read_bag_case(suite, "Read_GIF_Comment", fx.gif[..]);
    bench_write_case(suite, "Write_ID3v2", fx.id3_mp3[..], wbag, wmeta, true, false);
    bench_write_case(suite, "Write_FLAC_InPlace", fx.flac[..], wbag, wmeta, true, true);
    bench_write_case(suite, "Write_Ogg_Opus", fx.ogg_opus[..], wbag, wmeta, true, false);
    bench_write_case(suite, "Write_MP4_ShiftOffsets", fx.mp4_head[..], wbag, wmeta, true, false);
    bench_write_case(suite, "Write_AIFF_ID3", fx.aiff[..], wbag, wmeta, true, false);
    bench_write_case(suite, "Write_ASF_WMA", fx.asf[..], wbag, wmeta, false, false);
    bench_strip_case(suite, "Strip_JPEG_Privacy", fx.jpeg[..]);
    bench_strip_case(suite, "Strip_PNG_Privacy", fx.png[..]);
    bench_strip_case(suite, "Strip_WebP_Privacy", fx.webp[..]);
    bench_strip_case(suite, "Strip_TIFF_Pixels", fx.tiff_px[..]);
    bench_strip_case(suite, "Strip_HEIF_Privacy", fx.heif[..]);
    bench_strip_case(suite, "Strip_GIF_Privacy", fx.gif[..]);
    bench_strip_case(suite, "Strip_SVG_Privacy", fx.svg[..]);
    bench_strip_case(suite, "Strip_JXL_Privacy", fx.jxl[..]);
    bench_strip_case(suite, "Strip_WebM_InPlace", fx.webm[..]);
    bench_probe_and_core(suite, fx);
    lit::finish_bench_suite(suite);
}
