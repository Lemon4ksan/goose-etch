// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: image tests ok
import std;
import etch from "..";
import etch.core.inflate;
import etch.image.exif;
import etch.image.jpeg;
import etch.image.png;

fn push_u16_e<B>(out: B&, v: u16, be: bool) {
    if be {
        assert(etch::write_u16be(out, v));
    } else {
        assert(etch::write_u16le(out, v));
    }
}

fn push_u32_e<B>(out: B&, v: u32, be: bool) {
    if be {
        assert(etch::write_u32be(out, v));
    } else {
        assert(etch::write_u32le(out, v));
    }
}

fn push_ifd_inline_short<B>(out: B&, tag: u16, val: u16, be: bool) {
    push_u16_e(out, tag, be);
    push_u16_e(out, 3, be);
    push_u32_e(out, 1, be);
    push_u16_e(out, val, be);
    push_u16_e(out, 0, be);
}

fn push_ifd_inline_long<B>(out: B&, tag: u16, val: u32, be: bool) {
    push_u16_e(out, tag, be);
    push_u16_e(out, 4, be);
    push_u32_e(out, 1, be);
    push_u32_e(out, val, be);
}

fn push_ifd_ascii<B>(out: B&, tag: u16, str_len: u32, off: u32, raw4: const u8[:], be: bool) {
    push_u16_e(out, tag, be);
    push_u16_e(out, 2, be);
    push_u32_e(out, str_len, be);
    if str_len <= 4 {
        for i in 4 {
            out.push(if i < raw4.len { raw4[i] } else { 0 });
        }
    } else {
        push_u32_e(out, off, be);
    }
}

enum ArtistMode {
    Include,
    FallbackMake,
}

// Builds a rich LE or BE TIFF with IFD0 (Orientation, ImageDescription, Make, Model, Software,
// DateTime, Artist, Copyright, ExifIFD, GPSInfoIFD) + ExifIFD (DateTimeOriginal, ExifImageWidth/Height).
fn build_rich_tiff<B>(out: B&, orient: u16, be: bool, artist_mode: ArtistMode) {
    let include_artist = artist_mode == ArtistMode.Include;
    out.clear();
    if be {
        out.append("MM");
    } else {
        out.append("II");
    }
    push_u16_e(out, 0x002A, be);
    push_u32_e(out, 8, be);

    let ifd0_count:    u16 = if include_artist { 10 } else { 9 };
    let ifd0_size:     i64 = 2 + (ifd0_count as i64) * 12 + 4;
    let exif_ifd_off:  i64 = 8 + ifd0_size;
    let exif_ifd_size: i64 = 2 + 3 * 12 + 4;
    let gps_ifd_off:   i64 = exif_ifd_off + exif_ifd_size;
    let gps_ifd_size:  i64 = 2 + 1 * 12 + 4;
    var data_cursor: i64 = gps_ifd_off + gps_ifd_size;

    let desc = "Sunset\0";
    let make = "SonyA\0";
    let model = "Alpha7\0";
    let sw = "CaptureOne\0";
    let dt = "2026:01:02 03:04:05\0";
    let artist = "Alice\0";
    let copyr = "CC-BY\0";
    let dto = "2025:12:31 23:59:59\0";

    let off_desc:  u32 = data_cursor as! u32; data_cursor += desc.len;
    let off_make:  u32 = data_cursor as! u32; data_cursor += make.len;
    let off_model: u32 = data_cursor as! u32; data_cursor += model.len;
    let off_sw:    u32 = data_cursor as! u32; data_cursor += sw.len;
    let off_dt:    u32 = data_cursor as! u32; data_cursor += dt.len;
    var off_art: u32 = 0;
    if include_artist {
        off_art = data_cursor as! u32;
        data_cursor += artist.len;
    }
    let off_copy: u32 = data_cursor as! u32; data_cursor += copyr.len;
    let off_dto:  u32 = data_cursor as! u32;

    push_u16_e(out, ifd0_count, be);
    push_ifd_ascii(out, 0x010E, desc.len as! u32, off_desc, "", be);
    push_ifd_ascii(out, 0x010F, make.len as! u32, off_make, "", be);
    push_ifd_ascii(out, 0x0110, model.len as! u32, off_model, "", be);
    push_ifd_inline_short(out, 0x0112, orient, be);
    push_ifd_ascii(out, 0x0131, sw.len as! u32, off_sw, "", be);
    push_ifd_ascii(out, 0x0132, dt.len as! u32, off_dt, "", be);
    if include_artist {
        push_ifd_ascii(out, 0x013B, artist.len as! u32, off_art, "", be);
    }
    push_ifd_ascii(out, 0x8298, copyr.len as! u32, off_copy, "", be);
    push_ifd_inline_long(out, 0x8769, exif_ifd_off as! u32, be);
    push_ifd_inline_long(out, 0x8825, gps_ifd_off as! u32, be);
    push_u32_e(out, 0, be);

    push_u16_e(out, 3, be);
    push_ifd_ascii(out, 0x9003, dto.len as! u32, off_dto, "", be);
    push_ifd_inline_long(out, 0xA002, 4000, be);
    push_ifd_inline_long(out, 0xA003, 3000, be);
    push_u32_e(out, 0, be);

    push_u16_e(out, 1, be);
    push_ifd_ascii(out, 0x0001, 2, 0, "N\0", be);
    push_u32_e(out, 0, be);

    out.append(desc); out.append(make); out.append(model); out.append(sw); out.append(dt);
    if include_artist { out.append(artist); }
    out.append(copyr); out.append(dto);
}
fn test_exif_le_be_and_orientations() {
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var buf: u8[..1024] = [];

    // Orientations 1..8 in both LE and BE minimal 26-byte builders.
    for ori_i in 1..9 {
        let ori: u8 = ori_i as! u8;
        for be_i in 2 {
            let be = be_i == 1;
            buf.clear();
            assert(etch::exif_build_orientation_only(ori, be, buf).ok());
            assert(buf.len == 26);

            bag.clear();
            meta.clear();
            assert(etch::tiff_read_into(buf[..], bag, meta).ok());
            assert(meta.found && meta.has_exif && !meta.has_gps);
            assert(meta.container == etch::ContainerKind.Tiff);
            assert(meta.media_kind == etch::MediaKind.Image);
            assert(meta.orientation == ori);
        }
    }
    assert(!etch::exif_build_orientation_only(0, false, buf).ok());
    assert(!etch::exif_build_orientation_only(9, true, buf).ok());

    // Rich TIFF (both LE and BE) + GPS-only strip + privacy strip.
    for be_i in 2 {
        let be = be_i == 1;
        build_rich_tiff(buf, 6, be, ArtistMode.Include);
        bag.clear();
        meta.clear();
        assert(etch::exif_read_into(buf[..], bag, meta).ok());
        assert(meta.has_exif && meta.has_gps && meta.orientation == 6);
        assert(meta.width == 4000 && meta.height == 3000);
        assert(meta.title_slice() == "Sunset");
        assert(meta.artist_slice() == "Alice");
        assert(meta.year_slice() == "2025");
        assert(meta.encoder_slice() == "CaptureOne");
        let mk, ok_mk = bag.get_text("Make");
        let cp, ok_cp = bag.get_text("Copyright");
        assert(ok_mk && mk == "SonyA");
        assert(ok_cp && cp == "CC-BY");

        var gps_stripped: u8[..1024] = [];
        let g_opts = etch::WriteOpts { strip_gps_only: true, .. };
        assert(etch::exif_strip_tiff(buf[..], g_opts, gps_stripped).ok());
        bag.clear();
        meta.clear();
        assert(etch::exif_read_into(gps_stripped[..], bag, meta).ok());
        assert(meta.has_exif && !meta.has_gps && meta.orientation == 6);
        assert(meta.width == 4000 && meta.height == 3000);
        assert(meta.artist_slice() == "Alice" && meta.year_slice() == "2025");

        var priv_stripped: u8[..256] = [];
        let p_opts = etch::WriteOpts { strip_privacy: true, .. };
        assert(etch::exif_strip_tiff(buf[..], p_opts, priv_stripped).ok());
        assert(priv_stripped.len <= 26 && priv_stripped.len == 26);
        bag.clear();
        meta.clear();
        assert(etch::exif_read_into(priv_stripped[..], bag, meta).ok());
        assert(meta.orientation == 6 && !meta.has_gps && meta.artist_len == 0 && meta.title_len == 0);
        let _, mk_gone = bag.get_text("Make");
        assert(!mk_gone);
    }

    // Make fallback for Artist when Artist tag absent; Orientation=1 strip produces 0 bytes.
    build_rich_tiff(buf, 1, false, ArtistMode.FallbackMake);
    bag.clear();
    meta.clear();
    assert(etch::exif_read_into(buf[..], bag, meta).ok());
    assert(meta.artist_slice() == "SonyA" && meta.orientation == 1);

    var empty_out: u8[..64] = [];
    assert(etch::exif_strip_tiff(buf[..], etch::WriteOpts { strip_privacy: true, .. }, empty_out).ok());
    assert(empty_out.len == 0);
}

fn test_exif_security_bounds() {
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };

    // 1. Forged IFD next_ifd cycle pointing back to IFD0 (offset 8).
    const loop_tiff: u8[26] = [
        'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x00, 0x00,
    ];
    assert(etch::exif_read_into(loop_tiff, bag, meta) == etch::Status.CorruptedData);
    assert(!meta.has_exif);

    // 2. Forged 2GB out-of-bounds offset on Make ASCII tag (0x7FFFFFFF).
    const oob_2gb: u8[26] = [
        'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x0F, 0x01, 0x02, 0x00, 0x20, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x7F,
        0x00, 0x00, 0x00, 0x00,
    ];
    assert(etch::exif_read_into(oob_2gb, bag, meta) == etch::Status.CorruptedData);

    // 3. Forged ExifIFD (0x8769) cycle pointing back to IFD0 (offset 8).
    const sub_loop: u8[26] = [
        'M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08,
        0x00, 0x01, 0x87, 0x69, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08,
        0x00, 0x00, 0x00, 0x00,
    ];
    assert(etch::exif_read_into(sub_loop, bag, meta) == etch::Status.CorruptedData);

    var out: u8[..64] = ['Z'];
    assert(etch::exif_strip_tiff(loop_tiff, etch::WriteOpts { strip_privacy: true, .. }, out) == etch::Status.CorruptedData);
    assert(out[..] == "Z");

    // 4. Forged 17-IFD chain (> EXIF_MAX_IFDS = 16) fails closed.
    var chain17: u8[..256] = [];
    chain17.append("II");
    push_u16_e(chain17, 0x002A, false);
    push_u32_e(chain17, 8, false);
    for idx in 17 {
        let next_o: u32 = if idx < 16 { (8 + (idx + 1) * 6) as! u32 } else { 0 };
        push_u16_e(chain17, 0, false);
        push_u32_e(chain17, next_o, false);
    }
    assert(etch::exif_read_into(chain17[..], bag, meta) == etch::Status.CorruptedData);

    // 5. Forged 513-entry IFD (> EXIF_MAX_ENTRIES = 512) & invalid orientation=9 -> 0.
    const over512: u8[14] = ['I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00];
    assert(etch::exif_read_into(over512, bag, meta) == etch::Status.CorruptedData);

    const bad_ori: u8[26] = [
        'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    bag.clear();
    meta.clear();
    assert(etch::exif_read_into(bad_ori, bag, meta).ok());
    assert(meta.orientation == 0 && meta.has_exif);
}
fn push_jpeg_seg<B>(out: B&, marker: u8, payload: const u8[:]) {
    out.push(0xFF);
    out.push(marker);
    assert(etch::write_u16be(out, (payload.len + 2) as! u16));
    out.append(payload);
}

fn build_test_jpeg<B>(out: B&, orient: u16, include_xmp: bool) {
    out.clear();
    out.push(0xFF);
    out.push(0xD8);

    // APP0 JFIF
    const jfif: u8[14] = ['J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0];
    push_jpeg_seg(out, 0xE0, jfif);

    // APP1 EXIF (with fill 0xFF before marker)
    var tiff: u8[..1024] = [];
    build_rich_tiff(tiff, orient, true, ArtistMode.Include);
    var app1_exif: u8[..1100] = [];
    app1_exif.append("Exif\0\0");
    app1_exif.append(tiff[..]);
    out.push(0xFF);
    push_jpeg_seg(out, 0xE1, app1_exif[..]);

    if include_xmp {
        var xmp: u8[..256] = [];
        xmp.append("http://ns.adobe.com/xap/1.0/\0");
        xmp.append("<x:xmpmeta><dc:title><rdf:Alt><rdf:li>XmpPhoto</rdf:li></rdf:Alt></dc:title></x:xmpmeta>");
        push_jpeg_seg(out, 0xE1, xmp[..]);
    }

    // APP2 ICC_PROFILE
    var icc: u8[..32] = [];
    icc.append("ICC_PROFILE\0");
    icc.push(1);
    icc.push(1);
    icc.push(0xAA);
    push_jpeg_seg(out, 0xE2, icc[..]);

    // APP13 Photoshop 3.0 IPTC
    var iptc: u8[..32] = [];
    iptc.append("Photoshop 3.0\0");
    iptc.append("8BIM");
    push_jpeg_seg(out, 0xED, iptc[..]);

    // COM with CP1251 "Привет"
    const com_cp1251: u8[6] = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
    push_jpeg_seg(out, 0xFE, com_cp1251);

    // SOF0 1920x1080
    const sof0: u8[11] = [8, 0x04, 0x38, 0x07, 0x80, 1, 1, 0x11, 0, 0, 0];
    push_jpeg_seg(out, 0xC0, sof0);

    // SOS + entropy payload + EOI
    const sos_tail: u8[12] = [0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xDE, 0xAD];
    out.append(sos_tail);
    out.push(0xFF);
    out.push(0xD9);
}

fn test_jpeg_extract_and_strip() {
    var jpg: u8[..2048] = [];
    build_test_jpeg(jpg, 6, true);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    assert(etch::jpeg_read_into(jpg[..], bag, meta).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Jpeg);
    assert(meta.media_kind == etch::MediaKind.Image);
    assert(meta.width == 1920 && meta.height == 1080 && meta.orientation == 6);
    assert(meta.has_exif && meta.has_gps && meta.has_xmp && meta.has_icc);
    assert(meta.artist_slice() == "Alice" && meta.year_slice() == "2025");
    assert(meta.comment_slice() == "Привет");
    let iptc_v, has_iptc = bag.get_text("IPTC");
    assert(has_iptc && iptc_v == "present");

    // GPS-only strip retains EXIF/XMP/COM/ICC/Orientation, drops GPS.
    var gps_out: u8[..2048] = [];
    assert(etch::jpeg_strip_privacy(jpg[..], etch::WriteOpts { strip_gps_only: true, .. }, gps_out).ok());
    bag.clear();
    meta.clear();
    assert(etch::jpeg_read_into(gps_out[..], bag, meta).ok());
    assert(meta.has_exif && !meta.has_gps && meta.orientation == 6);
    assert(meta.has_xmp && meta.has_icc && meta.artist_slice() == "Alice");

    // Full privacy strip retains ICC + Orientation=6 + bit-exact SOS tail, strips GPS/Make/Model/COM/XMP/IPTC.
    var priv_out: u8[..2048] = [];
    assert(etch::jpeg_strip_privacy(jpg[..], etch::WriteOpts { strip_privacy: true, .. }, priv_out).ok());
    bag.clear();
    meta.clear();
    assert(etch::jpeg_read_into(priv_out[..], bag, meta).ok());
    assert(meta.width == 1920 && meta.height == 1080 && meta.orientation == 6);
    assert(meta.has_exif && !meta.has_gps && !meta.has_xmp && meta.has_icc);
    assert(meta.comment_len == 0 && meta.artist_len == 0 && meta.title_len == 0);
    let _, iptc_gone = bag.get_text("IPTC");
    let _, mk_gone = bag.get_text("Make");
    assert(!iptc_gone && !mk_gone);

    const sos_expected: u8[14] = [0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xDE, 0xAD, 0xFF, 0xD9];
    assert(priv_out[priv_out.len - 14..priv_out.len] == sos_expected);

    // Orientation=1 drops APP1 EXIF completely under strip_privacy.
    build_test_jpeg(jpg, 1, true);
    priv_out.clear();
    assert(etch::jpeg_strip_privacy(jpg[..], etch::WriteOpts { strip_privacy: true, .. }, priv_out).ok());
    bag.clear();
    meta.clear();
    assert(etch::jpeg_read_into(priv_out[..], bag, meta).ok());
    assert(!meta.has_exif && meta.orientation == 0 && meta.width == 1920 && meta.has_icc);

    // Tiny buffer rolls back cleanly via defer; truncated/bad-magic JPEG fail closed.
    var tiny: u8[..8] = ['X'];
    assert(etch::jpeg_strip_privacy(jpg[..], etch::WriteOpts { strip_privacy: true, .. }, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "X");
    assert(etch::jpeg_read_into(jpg[..12], bag, meta) == etch::Status.NeedMore);
    assert(etch::jpeg_read_into("PNG!", bag, meta) == etch::Status.InvalidFormat);

    // SOF2 (0xC2) progressive + RST0 (0xFF 0xD0) standalone marker.
    var prog: u8[..64] = [];
    prog.push(0xFF); prog.push(0xD8);
    prog.push(0xFF); prog.push(0xD0);
    const sof2: u8[11] = [8, 0x02, 0x00, 0x03, 0x00, 1, 1, 0x11, 0, 0, 0];
    push_jpeg_seg(prog, 0xC2, sof2);
    prog.push(0xFF); prog.push(0xD9);
    bag.clear(); meta.clear();
    assert(etch::jpeg_read_into(prog[..], bag, meta).ok());
    assert(meta.width == 768 && meta.height == 512);
}
fn build_zlib_stored<B>(raw: const u8[:], out: B&) {
    out.push(0x78);
    out.push(0x9C);
    out.push(0x01);
    let n:    u16 = raw.len as! u16;
    let nlen: u16 = n ^ 0xFFFF;
    assert(etch::write_u16le(out, n));
    assert(etch::write_u16le(out, nlen));
    out.append(raw);
    assert(etch::write_u32be(out, etch::adler32(raw)));
}

fn build_test_png<B>(out: B&, orient: u16) {
    out.clear();
    const sig: u8[8] = [0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'];
    out.append(sig);

    const ihdr: u8[13] = [0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x02, 0xD0, 8, 6, 0, 0, 0];
    assert(etch::png_write_chunk("IHDR", ihdr, out).ok());

    const iccp: u8[8] = ['s', 'R', 'G', 'B', 0, 0, 0x78, 0x9C];
    assert(etch::png_write_chunk("iCCP", iccp, out).ok());

    const srgb: u8[1] = [0];
    assert(etch::png_write_chunk("sRGB", srgb, out).ok());

    const gama: u8[4] = [0x00, 0x00, 0xB1, 0x8F];
    assert(etch::png_write_chunk("gAMA", gama, out).ok());

    const phys: u8[9] = [0x00, 0x00, 0x0B, 0x13, 0x00, 0x00, 0x0B, 0x13, 1];
    assert(etch::png_write_chunk("pHYs", phys, out).ok());

    assert(etch::png_write_text("Title", "Ocean", out).ok());
    assert(etch::png_write_text("Author", "Nora", out).ok());

    // Uncompressed iTXt for Software and XML:com.adobe.xmp
    var itxt_sw: u8[..64] = [];
    itxt_sw.append("Software\0");
    itxt_sw.push(0); itxt_sw.push(0);
    itxt_sw.append("en\0\0Krita");
    assert(etch::png_write_chunk("iTXt", itxt_sw[..], out).ok());

    var itxt_xmp: u8[..128] = [];
    itxt_xmp.append("XML:com.adobe.xmp\0");
    itxt_xmp.push(0); itxt_xmp.push(0);
    itxt_xmp.append("\0\0<x:xmpmeta><dc:title>Ignored</dc:title></x:xmpmeta>");
    assert(etch::png_write_chunk("iTXt", itxt_xmp[..], out).ok());

    var ztxt: u8[..64] = [];
    ztxt.append("Raw prof\0");
    ztxt.push(0);
    build_zlib_stored("sRGB-prof", ztxt);
    assert(etch::png_write_chunk("zTXt", ztxt[..], out).ok());

    const time_c: u8[7] = [0x07, 0xEA, 5, 1, 12, 0, 0];
    assert(etch::png_write_chunk("tIME", time_c, out).ok());

    const idat: u8[6] = [0x78, 0x9C, 0x63, 0x00, 0x00, 0x01];
    assert(etch::png_write_chunk("IDAT", idat, out).ok());

    // Post-IDAT eXIf chunk
    var tiff: u8[..1024] = [];
    build_rich_tiff(tiff, orient, false, ArtistMode.FallbackMake);
    assert(etch::png_write_chunk("eXIf", tiff[..], out).ok());

    assert(etch::png_write_chunk("IEND", "", out).ok());
}

fn test_png_extract_and_strip() {
    var png: u8[..2048] = [];
    build_test_png(png, 8);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    assert(etch::png_read_into(png[..], bag, meta).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Png);
    assert(meta.media_kind == etch::MediaKind.Image);
    assert(meta.width == 1280 && meta.height == 720 && meta.orientation == 8);
    assert(meta.has_exif && meta.has_gps && meta.has_xmp && meta.has_icc);
    assert(meta.title_slice() == "Ocean");
    assert(meta.artist_slice() == "Nora");
    assert(meta.encoder_slice() == "Krita");
    let zval, zok = bag.get_text("Raw prof");
    assert(zok && zval == "sRGB-prof");

    // CRC verification rejects 1-bit corruption and rolls back meta.
    var bad_png: u8[..2048] = [];
    bad_png.append(png[..]);
    bad_png[40] ^= 0x01;
    meta.clear();
    assert(etch::png_read_into(bad_png[..], bag, meta) == etch::Status.CorruptedData);
    assert(!meta.found);

    // Strip privacy: preserves IHDR/iCCP/sRGB/IDAT/IEND and orientation=8 eXIf; drops tEXt/iTXt/zTXt/tIME/GPS.
    var stripped: u8[..2048] = [];
    assert(etch::png_strip_privacy(png[..], etch::WriteOpts { strip_privacy: true, .. }, stripped).ok());
    bag.clear();
    meta.clear();
    assert(etch::png_read_into(stripped[..], bag, meta).ok());
    assert(meta.width == 1280 && meta.height == 720 && meta.orientation == 8);
    assert(meta.has_icc && meta.has_exif && !meta.has_gps && !meta.has_xmp);
    assert(meta.title_len == 0 && meta.artist_len == 0 && meta.encoder_len == 0);
    assert(bag.count() == 0);

    // Strip GPS-only preserves tEXt/iTXt/Make while removing GPS.
    var gps_out: u8[..2048] = [];
    assert(etch::png_strip_privacy(png[..], etch::WriteOpts { strip_gps_only: true, .. }, gps_out).ok());
    bag.clear();
    meta.clear();
    assert(etch::png_read_into(gps_out[..], bag, meta).ok());
    assert(meta.has_exif && !meta.has_gps && meta.orientation == 8);
    assert(meta.title_slice() == "Ocean" && meta.encoder_slice() == "Krita");

    // Orientation=1 PNG eXIf omitted completely; tiny buffer rolls back via defer.
    build_test_png(png, 1);
    stripped.clear();
    assert(etch::png_strip_privacy(png[..], etch::WriteOpts { strip_privacy: true, .. }, stripped).ok());
    bag.clear(); meta.clear();
    assert(etch::png_read_into(stripped[..], bag, meta).ok());
    assert(!meta.has_exif && meta.orientation == 0 && meta.has_icc && meta.width == 1280);

    var tiny_png: u8[..12] = ['Q'];
    assert(etch::png_strip_privacy(png[..], etch::WriteOpts { strip_privacy: true, .. }, tiny_png) == etch::Status.BufferTooSmall);
    assert(tiny_png[..] == "Q");

    // XMP-only JPEG (no EXIF) populates title & artist from dc:title / dc:creator.
    var xmp_jpg: u8[..512] = [];
    xmp_jpg.push(0xFF); xmp_jpg.push(0xD8);
    var xmp_p: u8[..256] = [];
    xmp_p.append("http://ns.adobe.com/xap/1.0/\0");
    xmp_p.append("<dc:title><rdf:Alt><rdf:li>SoloXmp</rdf:li></rdf:Alt></dc:title><dc:creator><rdf:Seq><rdf:li>XmpUser</rdf:li></rdf:Seq></dc:creator>");
    push_jpeg_seg(xmp_jpg, 0xE1, xmp_p[..]);
    xmp_jpg.push(0xFF); xmp_jpg.push(0xD9);
    bag.clear(); meta.clear();
    assert(etch::jpeg_read_into(xmp_jpg[..], bag, meta).ok());
    assert(meta.has_xmp && meta.title_slice() == "SoloXmp" && meta.artist_slice() == "XmpUser");
}

fn read_u16_e(buf: const u8[:], off: i64, be: bool) -> u16 {
    if be {
        let v, ok = etch::read_u16be(buf, off);
        assert(ok);
        return v;
    }
    let v, ok = etch::read_u16le(buf, off);
    assert(ok);
    return v;
}

fn read_u32_e(buf: const u8[:], off: i64, be: bool) -> u32 {
    if be {
        let v, ok = etch::read_u32be(buf, off);
        assert(ok);
        return v;
    }
    let v, ok = etch::read_u32le(buf, off);
    assert(ok);
    return v;
}

fn tiff_find_ifd_tag(tiff: const u8[:], ifd_off: i64, target_tag: u16, be: bool) -> u16, u32, u32, bool {
    let cnt: i64 = read_u16_e(tiff, ifd_off, be);
    for i in cnt {
        let eo = ifd_off + 2 + i * 12;
        let tag = read_u16_e(tiff, eo, be);
        if tag == target_tag {
            let typ = read_u16_e(tiff, eo + 2, be);
            let count = read_u32_e(tiff, eo + 4, be);
            let val = read_u32_e(tiff, eo + 8, be);
            return typ, count, val, true;
        }
    }
    return 0, 0, 0, false;
}

fn build_pixel_tiff<B>(out: B&, be: bool, tiled: bool) {
    out.clear();
    if be { out.append("MM"); } else { out.append("II"); }
    push_u16_e(out, 0x002A, be);
    push_u32_e(out, 8, be);

    const p0: u8[6] = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22];
    const p1: u8[6] = [0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    let ifd0_cnt: i64 = 18;
    let ifd0_off: i64 = 8;
    let ifd0_sz:  i64 = 2 + ifd0_cnt * 12 + 4;
    let exif_off: i64 = ifd0_off + ifd0_sz;
    let exif_sz:  i64 = 2 + 2 * 12 + 4;
    let gps_off:  i64 = exif_off + exif_sz;
    let gps_sz:   i64 = 2 + 1 * 12 + 4;

    var cur: i64 = gps_off + gps_sz;
    let artist = "Alice\0";
    let copyr = "CC-BY\0";
    let xmp = "<rdf:Description dc:title=\"OldXmp\"/>\0";
    let icc: u8[6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
    let mn:  u8[6] = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x01];

    let off_offs:   i64 = cur; cur += 8;
    let off_cnts:   i64 = cur; cur += 8;
    let off_xres:   i64 = cur; cur += 8;
    let off_artist: i64 = cur; cur += artist.len;
    let off_xmp:    i64 = cur; cur += xmp.len;
    let off_copy:   i64 = cur; cur += copyr.len;
    let off_icc:    i64 = cur; cur += icc.len;
    let off_mn:     i64 = cur; cur += mn.len;
    let off_p0:     i64 = cur; cur += p0.len;
    let off_p1:     i64 = cur;

    let tag_offs: u16 = if tiled { 0x0144 } else { 0x0111 };
    let tag_cnts: u16 = if tiled { 0x0145 } else { 0x0117 };
    let tag_dim:  u16 = if tiled { 0x0142 } else { 0x0116 };

    push_u16_e(out, ifd0_cnt as! u16, be);
    push_ifd_inline_long(out, 0x0100, 16, be);
    push_ifd_inline_long(out, 0x0101, 16, be);
    push_ifd_inline_short(out, 0x0102, 8, be);
    push_ifd_inline_short(out, 0x0103, 1, be);
    push_ifd_inline_short(out, 0x0106, 2, be);
    push_ifd_inline_short(out, 0x0112, 6, be);
    push_ifd_inline_short(out, 0x0115, 3, be);
    push_ifd_inline_short(out, tag_dim, 8, be);
    push_u16_e(out, tag_offs, be); push_u16_e(out, 4, be); push_u32_e(out, 2, be); push_u32_e(out, off_offs as! u32, be);
    push_u16_e(out, tag_cnts, be); push_u16_e(out, 4, be); push_u32_e(out, 2, be); push_u32_e(out, off_cnts as! u32, be);
    push_u16_e(out, 0x011A, be); push_u16_e(out, 5, be); push_u32_e(out, 1, be); push_u32_e(out, off_xres as! u32, be);
    push_ifd_ascii(out, 0x013B, artist.len as! u32, off_artist as! u32, "", be);
    push_u16_e(out, 0x02BC, be); push_u16_e(out, 1, be); push_u32_e(out, xmp.len as! u32, be); push_u32_e(out, off_xmp as! u32, be);
    push_ifd_ascii(out, 0x8298, copyr.len as! u32, off_copy as! u32, "", be);
    push_u16_e(out, 0x83BB, be); push_u16_e(out, 1, be); push_u32_e(out, 4, be); out.append("IPTC");
    push_ifd_inline_long(out, 0x8769, exif_off as! u32, be);
    push_u16_e(out, 0x8773, be); push_u16_e(out, 7, be); push_u32_e(out, icc.len as! u32, be); push_u32_e(out, off_icc as! u32, be);
    push_ifd_inline_long(out, 0x8825, gps_off as! u32, be);
    push_u32_e(out, 0, be);

    // ExifIFD: MakerNote (0x927C) + ExifImageWidth (0xA002)
    push_u16_e(out, 2, be);
    push_u16_e(out, 0x927C, be); push_u16_e(out, 7, be); push_u32_e(out, mn.len as! u32, be); push_u32_e(out, off_mn as! u32, be);
    push_ifd_inline_long(out, 0xA002, 16, be);
    push_u32_e(out, 0, be);

    // GPSInfoIFD
    push_u16_e(out, 1, be);
    push_ifd_ascii(out, 0x0001, 2, 0, "N\0", be);
    push_u32_e(out, 0, be);

    // OOB data
    push_u32_e(out, off_p0 as! u32, be); push_u32_e(out, off_p1 as! u32, be);
    push_u32_e(out, p0.len as! u32, be); push_u32_e(out, p1.len as! u32, be);
    push_u32_e(out, 72, be); push_u32_e(out, 1, be);
    out.append(artist);
    out.append(xmp);
    out.append(copyr);
    out.append(icc);
    out.append(mn);
    out.append(p0);
    out.append(p1);
}

fn test_tiff_strip_privacy_and_makernote() {
    const p0: u8[6] = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22];
    const p1: u8[6] = [0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    var src: u8[..1024] = [];
    var out: u8[..1024] = [];
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };

    for be_i in 2 {
        let be = be_i == 1;
        for tiled_i in 2 {
            let tiled = tiled_i == 1;
            build_pixel_tiff(src, be, tiled);
            let tag_offs: u16 = if tiled { 0x0144 } else { 0x0111 };
            let tag_cnts: u16 = if tiled { 0x0145 } else { 0x0117 };

            // 1. Full strip_privacy keeps structure tags + ICC + pixels, drops Artist/Copyright/XMP/IPTC/ExifIFD/GPS.
            out.clear();
            assert(etch::tiff_strip_privacy(src[..], etch::WriteOpts { strip_privacy: true, .. }, out).ok());
            bag.clear(); meta.clear();
            assert(etch::tiff_read_into(out[..], bag, meta).ok());
            assert(meta.width == 16 && meta.height == 16 && meta.orientation == 6);
            assert(meta.has_icc && !meta.has_gps && !meta.has_xmp);
            assert(meta.artist_len == 0 && bag.count() == 0);

            let ifd0 = read_u32_e(out[..], 4, be) as i64;
            let _, _, _, has_iptc = tiff_find_ifd_tag(out[..], ifd0, 0x83BB, be);
            let _, _, _, has_xres = tiff_find_ifd_tag(out[..], ifd0, 0x011A, be);
            assert(!has_iptc && has_xres);

            let _, cnt_o, val_o, ok_o = tiff_find_ifd_tag(out[..], ifd0, tag_offs, be);
            let _, cnt_c, val_c, ok_c = tiff_find_ifd_tag(out[..], ifd0, tag_cnts, be);
            assert(ok_o && ok_c && cnt_o == 2 && cnt_c == 2);
            let o0 = read_u32_e(out[..], val_o, be) as i64;
            let o1 = read_u32_e(out[..], (val_o as i64) + 4, be) as i64;
            let c0 = read_u32_e(out[..], val_c, be) as i64;
            let c1 = read_u32_e(out[..], (val_c as i64) + 4, be) as i64;
            assert(c0 == 6 && c1 == 6);
            assert(out[o0..o0 + 6] == p0 && out[o1..o1 + 6] == p1);

            // 2. strip_gps_only keeps Artist/Copyright/XMP/ICC + pixels, drops GPSInfoIFD & MakerNote (0x927C).
            out.clear();
            assert(etch::tiff_strip_privacy(src[..], etch::WriteOpts { strip_gps_only: true, .. }, out).ok());
            bag.clear(); meta.clear();
            assert(etch::tiff_read_into(out[..], bag, meta).ok());
            assert(!meta.has_gps && meta.has_icc && meta.has_xmp && meta.orientation == 6);
            assert(meta.artist_slice() == "Alice");
            let cp, ok_cp = bag.get_text("Copyright");
            assert(ok_cp && cp == "CC-BY");

            let g_ifd0 = read_u32_e(out[..], 4, be) as i64;
            let _, _, exif_ptr, ok_ex = tiff_find_ifd_tag(out[..], g_ifd0, 0x8769, be);
            assert(ok_ex);
            let _, _, _, has_mn = tiff_find_ifd_tag(out[..], exif_ptr, 0x927C, be);
            assert(!has_mn);

            let _, _, gval_o, gok_o = tiff_find_ifd_tag(out[..], g_ifd0, tag_offs, be);
            assert(gok_o);
            let go0 = read_u32_e(out[..], gval_o, be) as i64;
            let go1 = read_u32_e(out[..], (gval_o as i64) + 4, be) as i64;
            assert(out[go0..go0 + 6] == p0 && out[go1..go1 + 6] == p1);
        }
    }

    // exif_strip_tiff also strips MakerNote (0x927C) under strip_gps_only.
    build_pixel_tiff(src, false, false);
    out.clear();
    assert(etch::exif_strip_tiff(src[..], etch::WriteOpts { strip_gps_only: true, .. }, out).ok());
    let s_ifd0 = read_u32_e(out[..], 4, false) as i64;
    let _, _, s_exif, s_ok = tiff_find_ifd_tag(out[..], s_ifd0, 0x8769, false);
    assert(s_ok);
    let _, _, _, s_mn = tiff_find_ifd_tag(out[..], s_exif, 0x927C, false);
    assert(!s_mn);

    var tiny_tiff: u8[..16] = ['Z'];
    assert(etch::tiff_strip_privacy(src[..], etch::WriteOpts { strip_privacy: true, .. }, tiny_tiff) == etch::Status.BufferTooSmall);
    assert(tiny_tiff[..] == "Z");
}

fn test_exif_over_128_and_xmp_upgrade() {
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };

    // >128 entries (150 entries) in IFD0 succeeds now that EXIF_MAX_ENTRIES == 512.
    var big: u8[..4096] = [];
    big.append("II");
    push_u16_e(big, 0x002A, false);
    push_u32_e(big, 8, false);
    let n_ent:   i64 = 150;
    let art_off: u32 = (8 + 2 + n_ent * 12 + 4) as! u32;
    push_u16_e(big, n_ent as! u16, false);
    for i in n_ent - 2 {
        push_ifd_inline_short(big, (0x7000 + i) as! u16, 1, false);
    }
    push_ifd_inline_short(big, 0x0112, 6, false);
    push_ifd_ascii(big, 0x013B, 10, art_off, "", false);
    push_u32_e(big, 0, false);
    big.append("LargeExif\0");
    assert(etch::exif_read_into(big[..], bag, meta).ok());
    assert(meta.orientation == 6 && meta.artist_slice() == "LargeExif");

    // Upgraded XMP: attributes, entity unescaping, description, CreateDate, Rating, GPS.
    bag.clear(); meta.clear();
    let xmp_attr = "<x:xmpmeta><rdf:RDF><rdf:Description dc:title=\"Rock &amp; Roll &lt;Live&gt;\" dc:creator=\"Bob &quot;B&quot; &apos;S&apos;\" dc:description=\"Desc &amp; more\" xmp:CreateDate=\"2026-05-01T10:00:00Z\" xmp:Rating=\"5\" exif:GPSLatitude=\"37,46.49N\" exif:GPSLongitude=\"122,25.16W\"/></rdf:RDF></x:xmpmeta>";
    etch::exif_extract_xmp_summary(xmp_attr, bag, meta);
    assert(meta.title_slice() == "Rock & Roll <Live>");
    assert(meta.artist_slice() == "Bob \"B\" 'S'");
    assert(meta.comment_slice() == "Desc & more");
    assert(meta.year_slice() == "2026");
    assert(meta.has_gps);
    let cd, ok_cd = bag.get_text("CreateDate");
    let rt, ok_rt = bag.get_text("Rating");
    let lat, ok_lat = bag.get_text("GPSLatitude");
    let lon, ok_lon = bag.get_text("GPSLongitude");
    assert(ok_cd && cd == "2026-05-01T10:00:00Z");
    assert(ok_rt && rt == "5");
    assert(ok_lat && lat == "37,46.49N");
    assert(ok_lon && lon == "122,25.16W");
}

fn test_jpeg_write_metadata_and_png_roundtrip() {
    // 1. jpeg_write_metadata preserves APP0, APP2 ICC, SOS..EOI bit-exact, writes APP1 Exif + COM.
    var src_jpg: u8[..2048] = [];
    build_test_jpeg(src_jpg, 1, true);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    meta.set_title("Mountain Peak");
    meta.set_artist("Elena");
    meta.set_encoder("Darktable");
    meta.set_year("2026:06:15 08:00:00");
    meta.set_comment("Shot at dawn");
    meta.orientation = 8;
    assert(bag.set_text("Copyright", "All Rights Reserved"));

    var out_jpg: u8[..2048] = [];
    assert(etch::jpeg_write_metadata(src_jpg[..], bag, meta, etch::WriteOpts { .. }, out_jpg).ok());

    var rbag = etch::TagBag { .. };
    var rmeta = etch::TagMeta { .. };
    assert(etch::jpeg_read_into(out_jpg[..], rbag, rmeta).ok());
    assert(rmeta.width == 1920 && rmeta.height == 1080 && rmeta.orientation == 8);
    assert(rmeta.has_exif && rmeta.has_icc && !rmeta.has_gps);
    assert(rmeta.title_slice() == "Mountain Peak");
    assert(rmeta.artist_slice() == "Elena");
    assert(rmeta.encoder_slice() == "Darktable");
    assert(rmeta.year_slice() == "2026");
    assert(rmeta.comment_slice() == "Shot at dawn");
    let cp, ok_cp = rbag.get_text("Copyright");
    assert(ok_cp && cp == "All Rights Reserved");
    const sos_expected: u8[14] = [0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xDE, 0xAD, 0xFF, 0xD9];
    assert(out_jpg[out_jpg.len - 14..out_jpg.len] == sos_expected);

    // jpeg_write_metadata with strip_privacy omits COM/XMP/IPTC while keeping Orientation & ICC & SOS..EOI.
    out_jpg.clear();
    assert(etch::jpeg_write_metadata(src_jpg[..], bag, meta, etch::WriteOpts { strip_privacy: true, .. }, out_jpg).ok());
    rbag.clear(); rmeta.clear();
    assert(etch::jpeg_read_into(out_jpg[..], rbag, rmeta).ok());
    assert(rmeta.orientation == 8 && rmeta.has_icc && rmeta.comment_len == 0 && !rmeta.has_xmp);
    assert(out_jpg[out_jpg.len - 14..out_jpg.len] == sos_expected);

    // png_write_text_auto selects tEXt for ASCII and iTXt for UTF-8.
    var auto_chunk: u8[..128] = [];
    assert(etch::png_write_text_auto("Artist", "Bob", auto_chunk).ok());
    assert(auto_chunk[4..8] == "tEXt");
    auto_chunk.clear();
    assert(etch::png_write_text_auto("Title", "Привет", auto_chunk).ok());
    assert(auto_chunk[4..8] == "iTXt");

    // 2. Compressed iTXt + zTXt real zlib decompression + UTF-8 iTXt + png_write_metadata.
    var png_comp: u8[..2048] = [];
    const sig: u8[8] = [0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'];
    png_comp.append(sig);
    const ihdr: u8[13] = [0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 8, 6, 0, 0, 0];
    assert(etch::png_write_chunk("IHDR", ihdr, png_comp).ok());
    const srgb: u8[1] = [0];
    assert(etch::png_write_chunk("sRGB", srgb, png_comp).ok());

    // Compressed UTF-8 iTXt
    var citxt: u8[..256] = [];
    citxt.append("Title\0");
    citxt.push(1); citxt.push(0);
    citxt.append("ru\0\0");
    build_zlib_stored("Северное сияние", citxt);
    assert(etch::png_write_chunk("iTXt", citxt[..], png_comp).ok());

    // Compressed XMP iTXt with GPS attribute
    var cxmp: u8[..256] = [];
    cxmp.append("XML:com.adobe.xmp\0");
    cxmp.push(1); cxmp.push(0);
    cxmp.append("\0\0");
    build_zlib_stored("<rdf:Description xmp:Rating=\"4\" exif:GPSLatitude=\"60,10.0N\"/>", cxmp);
    assert(etch::png_write_chunk("iTXt", cxmp[..], png_comp).ok());

    // Compressed zTXt
    var cztxt: u8[..256] = [];
    cztxt.append("Software\0");
    cztxt.push(0);
    build_zlib_stored("Oxipng", cztxt);
    assert(etch::png_write_chunk("zTXt", cztxt[..], png_comp).ok());

    const idat: u8[6] = [0x78, 0x9C, 0x63, 0x00, 0x00, 0x01];
    assert(etch::png_write_chunk("IDAT", idat, png_comp).ok());
    assert(etch::png_write_chunk("IEND", "", png_comp).ok());

    rbag.clear(); rmeta.clear();
    assert(etch::png_read_into(png_comp[..], rbag, rmeta).ok());
    assert(rmeta.title_slice() == "Северное сияние");
    assert(rmeta.encoder_slice() == "Oxipng");
    assert(rmeta.has_xmp && rmeta.has_gps);
    let prt, ok_prt = rbag.get_text("Rating");
    assert(ok_prt && prt == "4");

    // png_write_metadata with UTF-8 Title (iTXt via png_write_text_auto), ASCII Artist (tEXt), and eXIf
    bag.clear(); meta.clear();
    meta.set_title("Закат на море");
    meta.set_artist("Nora");
    meta.set_comment("UTF-8 Комментарий");
    meta.set_encoder("Darktable");
    meta.set_year("2026");
    meta.orientation = 6;
    assert(bag.set_text("License", "Apache-2.0"));

    var out_png: u8[..2048] = [];
    assert(etch::png_write_metadata(png_comp[..], bag, meta, etch::WriteOpts { .. }, out_png).ok());
    rbag.clear(); rmeta.clear();
    assert(etch::png_read_into(out_png[..], rbag, rmeta).ok());
    assert(rmeta.width == 256 && rmeta.height == 256 && rmeta.orientation == 6);
    assert(rmeta.has_exif);
    assert(rmeta.title_slice() == "Закат на море");
    assert(rmeta.artist_slice() == "Nora");
    assert(rmeta.comment_slice() == "UTF-8 Комментарий");
    assert(rmeta.encoder_slice() == "Darktable");
    let lic, ok_lic = rbag.get_text("License");
    assert(ok_lic && lic == "Apache-2.0");
}

fn main() {
    test_exif_le_be_and_orientations();
    test_exif_security_bounds();
    test_jpeg_extract_and_strip();
    test_png_extract_and_strip();
    test_tiff_strip_privacy_and_makernote();
    test_exif_over_128_and_xmp_upgrade();
    test_jpeg_write_metadata_and_png_roundtrip();
    print("image tests ok\n");
}
