// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: api roundtrip tests ok
import std;
import etch from "..";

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

fn build_le_tiff_with_gps<B>(out: B&, orient: u16) {
    out.clear();
    out.append("II");
    push_le16(out, 0x002A);
    push_le32(out, 8);
    // 5 IFD0 entries: Make(0x010F), Orientation(0x0112), Artist(0x013B), ExifIFD(0x8769), GPS(0x8825)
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

    out.append(make); out.append(artist); out.append(dto);
}

fn build_test_flac<B>(out: B&, title: const u8[:], album: const u8[:], cov: const u8[:]) {
    out.clear();
    out.append("fLaC");
    var si: u8[34] = [0; 34];
    si[10] = 0x17; si[11] = 0x70; si[12] = 0x03; si[13] = 0x70; // 96000Hz, 2ch, 24bit
    assert(etch::patch_u32be(si[..], 14, 192000)); // 2000 ms
    out.push(0); push_be24(out, 34); out.append(si[..]);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    if title.len > 0 { meta.set_title(title); }
    if album.len > 0 { meta.set_album(album); }
    let _ = bag.set_text("CUSTOM_FLAC", "ExtraVal");
    var vc: u8[..512] = [];
    assert(etch::flac_build_vorbis_comment(bag, meta, etch::PictureMime.None, "", vc).ok());
    let has_cov = cov.len > 0;
    out.push(if has_cov { 4 } else { 0x84 });
    push_be24(out, vc.len as! u32);
    out.append(vc[..]);

    if has_cov {
        var pb: u8[..256] = [];
        assert(etch::flac_build_picture(etch::PIC_FRONT_COVER, etch::PictureMime.Jpeg, cov, pb).ok());
        out.push(0x86); push_be24(out, pb.len as! u32); out.append(pb[..]);
    }
    out.append("FLAC_FRAMES_PAYLOAD");
}

fn build_test_opus_ogg<B>(out: B&, title: const u8[:], album: const u8[:], cov: const u8[:]) {
    out.clear();
    var bos: u8[19] = [0; 19];
    bos[..8].copy_from("OpusHead");
    bos[8] = 1; bos[9] = 2;
    append_ogg_page(out, 0x02, 0, 0x11223344, 0, bos[..]);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    if title.len > 0 { meta.set_title(title); }
    if album.len > 0 { meta.set_album(album); }
    var pkt: u8[..512] = [];
    pkt.append("OpusTags");
    let cmime = if cov.len > 0 { etch::PictureMime.Png } else { etch::PictureMime.None };
    assert(etch::flac_build_vorbis_comment(bag, meta, cmime, cov, pkt).ok());
    append_ogg_page(out, 0x00, 0, 0x11223344, 1, pkt[..]);
    append_ogg_page(out, 0x04, 960, 0x11223344, 2, "OPUSDATA");
}

fn build_test_wav<B>(out: B&, title: const u8[:]) {
    out.clear();
    out.append("RIFF"); push_le32(out, 0); out.append("WAVE");
    var fmt: u8[16] = [0; 16];
    let _ = etch::patch_u16le(fmt[..], 0, 1);
    let _ = etch::patch_u16le(fmt[..], 2, 2);
    let _ = etch::patch_u32le(fmt[..], 4, 44100);
    let _ = etch::patch_u32le(fmt[..], 8, 176400);
    let _ = etch::patch_u16le(fmt[..], 12, 4);
    let _ = etch::patch_u16le(fmt[..], 14, 16);
    append_riff(out, "fmt ", fmt[..]);
    var info: u8[..128] = [];
    info.append("INFO");
    var tit: u8[..64] = [];
    tit.append(title); tit.push(0);
    append_riff(info, "INAM", tit[..]);
    append_riff(out, "LIST", info[..]);
    append_riff(out, "data", "PCM12345");
    assert(etch::patch_u32le(out[..], 4, (out.len - 8) as! u32));
}

fn build_test_mp4<B>(out: B&, moov_off_out: i64&, tail_moov: bool, title: const u8[:]) {
    out.clear();
    let ftyp = box_begin(out, "ftyp");
    out.append("M4A "); push_be32(out, 0); out.append("isom");
    box_end(out, ftyp);

    var mdat_chunk_off: i64 = 0;
    if tail_moov {
        let mdat = box_begin(out, "mdat");
        mdat_chunk_off = out.len;
        for _ in 40 { out.push(0xAA); }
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
    let item = box_begin(out, "\xa9nam");
    let dbox = box_begin(out, "data"); push_be32(out, 1); push_be32(out, 0); out.append(title);
    box_end(out, dbox); box_end(out, item);
    box_end(out, ilst); box_end(out, meta_b); box_end(out, udta);
    box_end(out, moov);

    if !tail_moov {
        let mdat = box_begin(out, "mdat");
        let c_off = out.len;
        out.append("AUDIO");
        box_end(out, mdat);
        assert(etch::patch_u32be(out[..], stco_val_off, c_off as! u32));
    }
}

fn build_test_webm<B>(out: B&, head_cut_out: i64&) {
    out.clear();
    let hdr = ebml_begin(out, 0x1A45DFA3);
    ebml_push_bytes(out, 0x4282, "webm");
    ebml_end(out, hdr);

    let seg = ebml_begin(out, 0x18538067);
    let seg_start = out.len;

    let sh = ebml_begin(out, 0x114D9B74);
    let sk1 = ebml_begin(out, 0x4DBB);
    ebml_push_u64(out, 0x53AB, 0x1254C367);
    let sk1_e = ebml_begin(out, 0x53AC);
    let sk1_u32 = out.len; push_be32(out, 0);
    ebml_end(out, sk1_e); ebml_end(out, sk1);
    ebml_end(out, sh);

    let info_e = ebml_begin(out, 0x1549A966);
    ebml_push_u64(out, 0x2AD7B1, 1_000_000);
    const dur_f64: u8[8] = [0x40, 0xA7, 0x70, 0x00, 0x00, 0x00, 0x00, 0x00]; // 3000.0 ms
    ebml_push_bytes(out, 0x4489, dur_f64[..]);
    ebml_end(out, info_e);

    let tracks_e = ebml_begin(out, 0x1654AE6B);
    let te_v = ebml_begin(out, 0xAE);
    ebml_push_u64(out, 0x83, 1);
    let vid = ebml_begin(out, 0xE0);
    ebml_push_u64(out, 0xB0, 1280); ebml_push_u64(out, 0xBA, 720);
    ebml_end(out, vid); ebml_end(out, te_v);
    ebml_end(out, tracks_e);

    let clus = ebml_begin(out, 0x1F43B675);
    head_cut_out = out.len + 8;
    for _ in 32 { out.push(0x42); }
    ebml_end(out, clus);

    let tags_off = out.len;
    assert(etch::patch_u32be(out[..], sk1_u32, (tags_off - seg_start) as! u32));
    let tags_e = ebml_begin(out, 0x1254C367);
    let tag_e = ebml_begin(out, 0x7373);
    let st1 = ebml_begin(out, 0x67C8);
    ebml_push_bytes(out, 0x45A3, "TITLE"); ebml_push_bytes(out, 0x4487, "Webm Clip");
    ebml_end(out, st1);
    let st2 = ebml_begin(out, 0x67C8);
    ebml_push_bytes(out, 0x45A3, "ARTIST"); ebml_push_bytes(out, 0x4487, "Bob");
    ebml_end(out, st2);
    ebml_end(out, tag_e); ebml_end(out, tags_e);
    ebml_end(out, seg);
}

fn build_test_webp<B>(out: B&, orient: u16) {
    out.clear();
    out.append("RIFF"); push_le32(out, 0); out.append("WEBP");
    var vp8x: u8[10] = [0; 10];
    let _ = etch::patch_u32le(vp8x[..], 0, 0x20 | 0x08 | 0x04); // ICCP + EXIF + XMP
    vp8x[4] = 0x9F; vp8x[5] = 0x0F; vp8x[6] = 0x00; // 4000 - 1 = 3999 = 0x0F9F
    vp8x[7] = 0xB7; vp8x[8] = 0x0B; vp8x[9] = 0x00; // 3000 - 1 = 2999 = 0x0BB7
    append_riff(out, "VP8X", vp8x[..]);
    const vp8_body: u8[10] = [0, 0, 0, 0x9D, 0x01, 0x2A, 0xA0, 0x0F, 0xB8, 0x0B];
    append_riff(out, "VP8 ", vp8_body[..]);
    append_riff(out, "ICCP", "ICCPDATA");
    var tiff: u8[..512] = [];
    build_le_tiff_with_gps(tiff, orient);
    append_riff(out, "EXIF", tiff[..]);
    append_riff(out, "XMP ", "<x:xmpmeta/>");
    assert(etch::patch_u32le(out[..], 4, (out.len - 8) as! u32));
}

fn build_test_heic<B>(out: B&, orient: u16) {
    out.clear();
    let ftyp = box_begin(out, "ftyp");
    out.append("heic"); push_be32(out, 0); out.append("mif1heic");
    box_end(out, ftyp);

    let meta_b = box_begin(out, "meta"); push_be32(out, 0);
    let pitm = box_begin(out, "pitm"); push_be32(out, 0); push_be16(out, 1); box_end(out, pitm);
    let iprp = box_begin(out, "iprp");
    let ipco = box_begin(out, "ipco");
    let ispe = box_begin(out, "ispe"); push_be32(out, 0); push_be32(out, 1920); push_be32(out, 1080);
    box_end(out, ispe); box_end(out, ipco);
    let ipma = box_begin(out, "ipma"); push_be32(out, 0); push_be32(out, 1); push_be16(out, 1);
    out.push(1); out.push(0x81);
    box_end(out, ipma); box_end(out, iprp);

    let iinf = box_begin(out, "iinf"); push_be32(out, 0); push_be16(out, 1);
    let infe = box_begin(out, "infe"); push_be32(out, 0x02000000); push_be16(out, 5); push_be16(out, 0);
    out.append("Exif"); out.push(0);
    box_end(out, infe); box_end(out, iinf);

    var tiff: u8[..512] = [];
    build_le_tiff_with_gps(tiff, orient);
    let iloc = box_begin(out, "iloc");
    push_be32(out, 0); out.push(0x44); out.push(0x00);
    push_be16(out, 1); push_be16(out, 5); push_be16(out, 0); push_be16(out, 1);
    let iloc_off = out.len; push_be32(out, 0); push_be32(out, (4 + tiff.len) as! u32);
    box_end(out, iloc); box_end(out, meta_b);

    let mdat = box_begin(out, "mdat");
    let raw_off = out.len;
    push_be32(out, 0); // 4-byte Exif header skip=0
    out.append(tiff[..]);
    box_end(out, mdat);
    assert(etch::patch_u32be(out[..], iloc_off, raw_off as! u32));
}

fn build_test_png<B>(out: B&) {
    out.clear();
    out.append(etch::PNG_SIG[..]);
    var ihdr: u8[13] = [0; 13];
    assert(etch::patch_u32be(ihdr[..], 0, 640));
    assert(etch::patch_u32be(ihdr[..], 4, 480));
    ihdr[8] = 8; ihdr[9] = 2;
    assert(etch::png_write_chunk("IHDR", ihdr[..], out).ok());
    assert(etch::png_write_chunk("iCCP", "sRGB\x00\x00ICC", out).ok());
    var tiff: u8[..512] = [];
    build_le_tiff_with_gps(tiff, 6);
    assert(etch::png_write_chunk("eXIf", tiff[..], out).ok());
    assert(etch::png_write_text("Title", "OldPng", out).ok());
    assert(etch::png_write_chunk("IDAT", "PIXELDATA", out).ok());
    assert(etch::png_write_chunk("IEND", "", out).ok());
}

fn build_test_jpeg<B>(out: B&) {
    out.clear();
    out.push(0xFF); out.push(0xD8);
    var tiff: u8[..512] = [];
    build_le_tiff_with_gps(tiff, 6);
    out.push(0xFF); out.push(0xE1);
    push_be16(out, (2 + 6 + tiff.len) as! u16);
    out.append("Exif\x00\x00"); out.append(tiff[..]);
    out.push(0xFF); out.push(0xE2);
    push_be16(out, (2 + 12 + 3) as! u16);
    out.append("ICC_PROFILE\x00ICC");
    out.push(0xFF); out.push(0xFE);
    push_be16(out, 2 + 6);
    out.append("Secret");
    out.push(0xFF); out.push(0xC0);
    push_be16(out, 11); out.push(8); push_be16(out, 1080); push_be16(out, 1920);
    out.push(1); out.push(1); out.push(0x11); out.push(0);
    const tail: u8[14] = [0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xDE, 0xAD, 0xFF, 0xD9];
    out.append(tail[..]);
}

fn test_detect_all_formats() {
    var c, m = etch::detect("ID3\x04\x00\x00\x00\x00\x00\x00");
    assert(c == etch::ContainerKind.Id3v2 && m == etch::MediaKind.Audio);
    c, m = etch::detect("fLaC\x00\x00");
    assert(c == etch::ContainerKind.Flac && m == etch::MediaKind.Audio);
    c, m = etch::detect("OggS\x00\x02");
    assert(c == etch::ContainerKind.Ogg && m == etch::MediaKind.Audio);
    c, m = etch::detect("RIFF\x24\x00\x00\x00WAVEfmt ");
    assert(c == etch::ContainerKind.Wav && m == etch::MediaKind.Audio);
    c, m = etch::detect("RIFF\x24\x00\x00\x00WEBPVP8 ");
    assert(c == etch::ContainerKind.Webp && m == etch::MediaKind.Image);
    c, m = etch::detect("\x89PNG\r\n\x1a\n");
    assert(c == etch::ContainerKind.Png && m == etch::MediaKind.Image);
    c, m = etch::detect("\xFF\xD8\xFF\xE0");
    assert(c == etch::ContainerKind.Jpeg && m == etch::MediaKind.Image);
    c, m = etch::detect("II*\x00");
    assert(c == etch::ContainerKind.Tiff && m == etch::MediaKind.Image);
    c, m = etch::detect("MM\x00*");
    assert(c == etch::ContainerKind.Tiff && m == etch::MediaKind.Image);
    c, m = etch::detect("\x1A\x45\xDF\xA3\x93\x42\x82\x84webm");
    assert(c == etch::ContainerKind.Webm && m == etch::MediaKind.Video);
    // Audio-only WebM detection.
    var weba: u8[..256] = [];
    let eh = ebml_begin(weba, 0x1A45DFA3); ebml_push_bytes(weba, 0x4282, "webm"); ebml_end(weba, eh);
    let sg = ebml_begin(weba, 0x18538067);
    let tr = ebml_begin(weba, 0x1654AE6B); let te = ebml_begin(weba, 0xAE);
    ebml_push_u64(weba, 0x83, 2); ebml_end(weba, te); ebml_end(weba, tr); ebml_end(weba, sg);
    c, m = etch::detect(weba[..]);
    assert(c == etch::ContainerKind.Webm && m == etch::MediaKind.Audio);

    // MP4 audio/video vs HEIF/AVIF brands.
    c, m = etch::detect("\x00\x00\x00\x14ftypM4A \x00\x00\x00\x00isom");
    assert(c == etch::ContainerKind.Mp4 && m == etch::MediaKind.Audio);
    c, m = etch::detect("\x00\x00\x00\x14stypmsdh\x00\x00\x00\x00msix");
    assert(c == etch::ContainerKind.Mp4 && m == etch::MediaKind.Audio);
    c, m = etch::detect("\x00\x00\x00\x08moov");
    assert(c == etch::ContainerKind.Mp4 && m == etch::MediaKind.Audio);
    c, m = etch::detect("\x00\x00\x00\x08moof");
    assert(c == etch::ContainerKind.Mp4 && m == etch::MediaKind.Audio);
    c, m = etch::detect("\x00\x00\x00\x14ftypheic\x00\x00\x00\x00mif1");
    assert(c == etch::ContainerKind.Mp4 && m == etch::MediaKind.Image);
    c, m = etch::detect("\x00\x00\x00\x14ftypavif\x00\x00\x00\x00avif");
    assert(c == etch::ContainerKind.Mp4 && m == etch::MediaKind.Image);
    c, m = etch::detect("\x00\x00\x00\x14ftypmif1\x00\x00\x00\x00hevc");
    assert(c == etch::ContainerKind.Mp4 && m == etch::MediaKind.Image);

    // Raw MPEG / ADTS & trailing ID3v1 when no primary container header matched.
    const mp3_raw: u8[4] = [0xFF, 0xFB, 0x90, 0x00];
    c, m = etch::detect(mp3_raw[..]);
    assert(c == etch::ContainerKind.Mp3Adts && m == etch::MediaKind.Audio);
    const adts_raw: u8[4] = [0xFF, 0xF1, 0x50, 0x80];
    c, m = etch::detect(adts_raw[..]);
    assert(c == etch::ContainerKind.Mp3Adts && m == etch::MediaKind.Audio);
    var v1_mp3: u8[..256] = [];
    v1_mp3.append(mp3_raw[..]);
    var v1m = etch::TagMeta { .. }; v1m.set_title("V1");
    assert(etch::id3v1_append(v1m, v1_mp3).ok());
    c, m = etch::detect(v1_mp3[..]);
    assert(c == etch::ContainerKind.Id3v1 && m == etch::MediaKind.Audio);
    c, m = etch::detect("NOPE");
    assert(c == etch::ContainerKind.Unknown && m == etch::MediaKind.Unknown);
}

fn test_compound_id3_flac_id3v1_and_ogg() {
    const png_cov: u8[10] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2];
    const jpg_cov: u8[8]  = [0xFF, 0xD8, 0xFF, 0xE0, 0, 2, 0xFF, 0xD9];

    var id3_bag = etch::TagBag { .. };
    var id3_meta = etch::TagMeta { .. };
    id3_meta.set_title("ID3 Title");
    id3_meta.set_artist("ID3 Artist");
    var compound: u8[..2048] = [];
    assert(etch::id3v2_write_v24(
        id3_bag, id3_meta, "", etch::PictureMime.Png, png_cov[..], etch::WriteOpts { id3_padding: 0, .. }, compound,
    ).ok());

    var flac_part: u8[..1024] = [];
    build_test_flac(flac_part, "FLAC Title", "FLAC Album", jpg_cov[..]);
    compound.append(flac_part[..]);

    var v1_meta = etch::TagMeta { .. };
    v1_meta.set_title("V1 Title");
    v1_meta.set_year("2024");
    v1_meta.set_comment("V1 Note");
    v1_meta.track_num = 7;
    assert(etch::id3v1_append(v1_meta, compound).ok());

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..256] = [];
    assert(etch::read_bag(compound[..], bag, meta, cov).ok());
    assert(meta.container == etch::ContainerKind.Id3v2 && meta.media_kind == etch::MediaKind.Audio);
    assert(meta.title_slice() == "ID3 Title" && meta.artist_slice() == "ID3 Artist");
    assert(meta.album_slice() == "FLAC Album");
    assert(meta.year_slice() == "2024" && meta.comment_slice() == "V1 Note" && meta.track_num == 7);
    assert(meta.sample_rate_hz == 96000 && meta.channels == 2 && meta.bit_depth == 24 && meta.duration_ms == 2000);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png && cov[..] == png_cov[..]);
    let cval, has_cf = bag.get_text("CUSTOM_FLAC");
    assert(has_cf && cval == "ExtraVal");

    // Cover overflow preserves ID3v2 + FLAC + ID3v1 text & audio!
    var tiny_cov: u8[..4] = ['Z'];
    assert(etch::read_bag(compound[..], bag, meta, tiny_cov).ok());
    assert(tiny_cov.len == 0 && !meta.has_picture && meta.picture_mime == etch::PictureMime.None);
    assert(meta.title_slice() == "ID3 Title" && meta.album_slice() == "FLAC Album");
    assert(meta.sample_rate_hz == 96000 && meta.year_slice() == "2024");

    // Compound ID3v2 (text-only) + Ogg Opus (audio + album + cover).
    var id3_ogg: u8[..2048] = [];
    var id3_only = etch::TagMeta { .. };
    id3_only.set_title("Top Title");
    assert(etch::id3v2_write_v24(
        id3_bag, id3_only, "", etch::PictureMime.None, "", etch::WriteOpts { id3_padding: 0, .. }, id3_ogg,
    ).ok());
    var ogg_part: u8[..1024] = [];
    build_test_opus_ogg(ogg_part, "Ogg Title", "Ogg Album", png_cov[..]);
    id3_ogg.append(ogg_part[..]);
    assert(etch::read_bag(id3_ogg[..], bag, meta, cov).ok());
    assert(meta.title_slice() == "Top Title" && meta.album_slice() == "Ogg Album");
    assert(meta.sample_rate_hz == 48000 && meta.channels == 2);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png && cov[..] == png_cov[..]);
}

fn test_webp_heif_exif_and_image_strip() {
    var webp: u8[..1024] = [];
    build_test_webp(webp, 6);
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..64] = [];
    assert(etch::read_bag(webp[..], bag, meta, cov).ok());
    assert(meta.container == etch::ContainerKind.Webp && meta.media_kind == etch::MediaKind.Image);
    assert(meta.width == 4000 && meta.height == 3000 && meta.orientation == 6);
    assert(meta.has_exif && meta.has_gps && meta.has_xmp && meta.has_icc);
    assert(meta.artist_slice() == "Alice" && meta.year_slice() == "2025");

    // WebP GPS-only strip keeps Orientation=6, Artist, ICC, drops GPS.
    var w_gps: u8[..1024] = [];
    assert(etch::strip_privacy(webp[..], etch::WriteOpts { strip_gps_only: true, .. }, w_gps).ok());
    assert(etch::read_bag(w_gps[..], bag, meta, cov).ok());
    assert(meta.has_exif && !meta.has_gps && meta.orientation == 6 && meta.has_icc);
    assert(meta.artist_slice() == "Alice");

    // WebP full strip keeps Orientation=6 (26B EXIF) + ICC, drops GPS/Artist/XMP.
    var w_priv: u8[..1024] = [];
    assert(etch::strip_privacy(webp[..], etch::WriteOpts { .. }, w_priv).ok());
    assert(etch::read_bag(w_priv[..], bag, meta, cov).ok());
    assert(meta.has_exif && !meta.has_gps && !meta.has_xmp && meta.has_icc && meta.orientation == 6);
    assert(meta.artist_len == 0);

    // WebP Orientation=1 full strip drops EXIF completely.
    build_test_webp(webp, 1);
    w_priv.clear();
    assert(etch::strip_privacy(webp[..], etch::WriteOpts { .. }, w_priv).ok());
    assert(etch::read(w_priv[..], meta, cov).ok());
    assert(!meta.has_exif && meta.orientation == 0 && meta.has_icc && meta.width == 4000);

    // HEIC + EXIF bridge.
    var heic: u8[..1024] = [];
    build_test_heic(heic, 8);
    assert(etch::read_bag(heic[..], bag, meta, cov).ok());
    assert(meta.container == etch::ContainerKind.Mp4 && meta.media_kind == etch::MediaKind.Image);
    assert(meta.width == 1920 && meta.height == 1080 && meta.orientation == 8);
    assert(meta.has_exif && meta.has_gps && meta.artist_slice() == "Alice");

    // JPEG, PNG, TIFF privacy strip via unified strip_privacy.
    var img:      u8[..1024] = [];
    var stripped: u8[..1024] = [];
    build_test_jpeg(img);
    assert(etch::strip_privacy(img[..], etch::WriteOpts { .. }, stripped).ok());
    assert(etch::read(stripped[..], meta, cov).ok());
    assert(meta.orientation == 6 && !meta.has_gps && meta.has_icc && meta.artist_len == 0);

    build_test_png(img);
    stripped.clear();
    assert(etch::strip_privacy(img[..], etch::WriteOpts { .. }, stripped).ok());
    assert(etch::read(stripped[..], meta, cov).ok());
    assert(meta.orientation == 6 && !meta.has_gps && meta.has_icc && meta.title_len == 0);

    build_le_tiff_with_gps(img, 6);
    stripped.clear();
    assert(etch::strip_privacy(img[..], etch::WriteOpts { strip_gps_only: true, .. }, stripped).ok());
    assert(etch::read(stripped[..], meta, cov).ok());
    assert(meta.has_exif && !meta.has_gps && meta.orientation == 6 && meta.artist_slice() == "Alice");
}

fn test_write_roundtrips_and_id3_mp3() {
    const png_cov: u8[10] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 3, 4];
    var wbag = etch::TagBag { .. };
    var wmeta = etch::TagMeta { .. };
    wmeta.set_title("Roundtrip Song");
    wmeta.set_artist("Kino");
    wmeta.set_album("Black");
    wmeta.set_year("1990");
    wmeta.track_num = 3;

    // 1. Raw MP3 -> write (ID3v2.4 + ID3v1) -> read -> replace -> privacy-strip -> exact MP3 body.
    const raw_mp3: u8[8] = [0xFF, 0xFB, 0x90, 0x00, 0x11, 0x22, 0x33, 0x44];
    var mp3_tagged: u8[..2048] = [];
    assert(etch::write(raw_mp3[..], wbag, wmeta, etch::PictureMime.Png, png_cov[..], etch::WriteOpts { .. }, mp3_tagged).ok());
    assert(mp3_tagged[..3] == "ID3" && etch::id3v1_has_footer(mp3_tagged[..]));

    var rmeta = etch::TagMeta { .. };
    var rcov: u8[..256] = [];
    assert(etch::read(mp3_tagged[..], rmeta, rcov).ok());
    assert(rmeta.title_slice() == "Roundtrip Song" && rmeta.artist_slice() == "Kino");
    assert(rmeta.has_picture && rmeta.picture_mime == etch::PictureMime.Png && rcov[..] == png_cov[..]);

    var mp3_clean: u8[..256] = [];
    assert(etch::strip_privacy(mp3_tagged[..], etch::WriteOpts { .. }, mp3_clean).ok());
    assert(mp3_clean[..] == raw_mp3[..]);
    let dc, dm = etch::detect(mp3_clean[..]);
    assert(dc == etch::ContainerKind.Mp3Adts && dm == etch::MediaKind.Audio);

    // 2. FLAC, Ogg, WAV, MP4, PNG write -> read roundtrips.
    var src: u8[..2048] = [];
    var out: u8[..4096] = [];
    build_test_flac(src, "Old", "", "");
    assert(etch::write(src[..], wbag, wmeta, etch::PictureMime.Png, png_cov[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], rmeta, rcov).ok());
    assert(rmeta.title_slice() == "Roundtrip Song" && rmeta.artist_slice() == "Kino" && rcov[..] == png_cov[..]);

    build_test_opus_ogg(src, "Old", "", "");
    out.clear();
    assert(etch::write(src[..], wbag, wmeta, etch::PictureMime.Png, png_cov[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], rmeta, rcov).ok());
    assert(rmeta.title_slice() == "Roundtrip Song" && rmeta.artist_slice() == "Kino" && rcov[..] == png_cov[..]);

    build_test_wav(src, "OldWav");
    out.clear();
    assert(etch::write(src[..], wbag, wmeta, etch::PictureMime.Png, png_cov[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], rmeta, rcov).ok());
    assert(rmeta.title_slice() == "Roundtrip Song" && rmeta.artist_slice() == "Kino" && rcov[..] == png_cov[..]);

    var moov_off: i64 = 0;
    build_test_mp4(src, moov_off, false, "OldMp4");
    out.clear();
    assert(etch::write(src[..], wbag, wmeta, etch::PictureMime.Png, png_cov[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], rmeta, rcov).ok());
    assert(rmeta.title_slice() == "Roundtrip Song" && rmeta.artist_slice() == "Kino" && rcov[..] == png_cov[..]);

    build_test_png(src);
    out.clear();
    assert(etch::write(src[..], wbag, wmeta, etch::PictureMime.None, "", etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], rmeta, rcov).ok());
    assert(rmeta.title_slice() == "Roundtrip Song" && rmeta.artist_slice() == "Kino" && rmeta.width == 640);

    // Unsupported format & defer rollback on overflow.
    build_test_jpeg(src);
    out.clear();
    assert(etch::write(src[..], wbag, wmeta, etch::PictureMime.None, "", etch::WriteOpts { .. }, out) == etch::Status.UnsupportedFormat);
    var tiny: u8[..8] = ['Z'];
    build_test_flac(src, "Old", "", "");
    assert(etch::write(src[..], wbag, wmeta, etch::PictureMime.None, "", etch::WriteOpts { .. }, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "Z");
}

fn test_audio_video_strip_privacy() {
    const png_cov: u8[10] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 5, 6];
    var src: u8[..2048] = [];
    var out: u8[..2048] = [];
    var meta = etch::TagMeta { .. };
    var cov: u8[..64] = [];

    build_test_flac(src, "PrivTitle", "PrivAlbum", png_cov[..]);
    assert(etch::strip_privacy(src[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], meta, cov).ok());
    assert(meta.title_len == 0 && !meta.has_picture && meta.sample_rate_hz == 96000);

    build_test_opus_ogg(src, "PrivOgg", "Alb", png_cov[..]);
    out.clear();
    assert(etch::strip_privacy(src[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], meta, cov).ok());
    assert(meta.title_len == 0 && !meta.has_picture && meta.sample_rate_hz == 48000);

    build_test_wav(src, "PrivWav");
    out.clear();
    assert(etch::strip_privacy(src[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], meta, cov).ok());
    assert(meta.title_len == 0 && meta.sample_rate_hz == 44100);

    var moov_off: i64 = 0;
    build_test_mp4(src, moov_off, false, "PrivMp4");
    out.clear();
    assert(etch::strip_privacy(src[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], meta, cov).ok());
    assert(meta.title_len == 0 && meta.sample_rate_hz == 44100);

    var head_cut: i64 = 0;
    build_test_webm(src, head_cut);
    out.clear();
    assert(etch::strip_privacy(src[..], etch::WriteOpts { .. }, out).ok());
    assert(etch::read(out[..], meta, cov).ok());
    assert(meta.title_len == 0 && meta.artist_len == 0 && meta.width == 1280 && meta.duration_ms == 3000);

    var tiny: u8[..8] = ['Q'];
    assert(etch::strip_privacy(src[..], etch::WriteOpts { .. }, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "Q");
}

fn test_probe_session_ranges() {
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var cov: u8[..256] = [];
    var ps = etch::ProbeSession { .. };

    // 1. Tail-moov MP4 NeedRange + feed_range.
    var mp4:      u8[..2048] = [];
    var moov_off: i64        = 0;
    build_test_mp4(mp4, moov_off, true, "Tail Moov Song");
    ps.begin(mp4.len);
    var req, st = ps.feed_head(mp4[..36], bag, meta, cov);
    assert(st == etch::Status.NeedRange && req.valid && !ps.done);
    assert(req.offset == moov_off && req.length == mp4.len - moov_off);
    assert(ps.feed_range(mp4[req.offset..req.offset + req.length], bag, meta, cov).ok());
    assert(ps.done && meta.title_slice() == "Tail Moov Song" && meta.sample_rate_hz == 44100);
    assert(meta.container == etch::ContainerKind.Mp4 && meta.media_kind == etch::MediaKind.Audio);

    // 2. WebM SeekHead NeedRange + feed_range.
    var webm:     u8[..2048] = [];
    var head_cut: i64        = 0;
    build_test_webm(webm, head_cut);
    ps.begin(webm.len);
    req, st = ps.feed_head(webm[..head_cut], bag, meta, cov);
    assert(st == etch::Status.NeedRange && req.valid && !ps.done);
    assert(meta.width == 1280 && meta.height == 720 && meta.duration_ms == 3000);
    assert(ps.feed_range(webm[req.offset..req.offset + req.length], bag, meta, cov).ok());
    assert(ps.done && meta.title_slice() == "Webm Clip" && meta.artist_slice() == "Bob");
    assert(meta.container == etch::ContainerKind.Webm && meta.media_kind == etch::MediaKind.Video);

    // 3. Raw MP3 + trailing ID3v1 NeedRange + feed_range.
    var mp3_v1: u8[..512] = [];
    mp3_v1.push(0xFF); mp3_v1.push(0xFB); mp3_v1.push(0x90); mp3_v1.push(0x00);
    for _ in 168 { mp3_v1.push(0); }
    var v1m = etch::TagMeta { .. };
    v1m.set_title("Tail V1");
    v1m.set_artist("V1 Artist");
    assert(etch::id3v1_append(v1m, mp3_v1).ok());

    ps.begin(mp3_v1.len);
    req, st = ps.feed_head(mp3_v1[..64], bag, meta, cov);
    assert(st == etch::Status.NeedRange && req.valid && !ps.done);
    assert(req.offset == mp3_v1.len - 128 && req.length == 128);
    assert(ps.feed_range(mp3_v1[req.offset..req.offset + req.length], bag, meta, cov).ok());
    assert(ps.done && meta.container == etch::ContainerKind.Id3v1);
    assert(meta.title_slice() == "Tail V1" && meta.artist_slice() == "V1 Artist");

    // 4. Raw MP3 without ID3v1 tail finishes cleanly with Mp3Adts.
    var mp3_plain: u8[256] = [0; 256];
    mp3_plain[0] = 0xFF; mp3_plain[1] = 0xFB; mp3_plain[2] = 0x90;
    ps.begin(mp3_plain.len);
    req, st = ps.feed_head(mp3_plain[..64], bag, meta, cov);
    assert(st == etch::Status.NeedRange && req.offset == 128 && req.length == 128);
    assert(ps.feed_range(mp3_plain[128..256], bag, meta, cov).ok());
    assert(ps.done && meta.container == etch::ContainerKind.Mp3Adts && !meta.found);
}

fn main() {
    test_detect_all_formats();
    test_compound_id3_flac_id3v1_and_ogg();
    test_webp_heif_exif_and_image_strip();
    test_write_roundtrips_and_id3_mp3();
    test_audio_video_strip_privacy();
    test_probe_session_ranges();
    print("api roundtrip tests ok\n");
}
