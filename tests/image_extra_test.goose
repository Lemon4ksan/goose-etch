// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: image_extra tests ok
import std;
import etch from "..";
import etch.image.gif_svg_jxl;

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

fn push_ifd_inline_long<B>(out: B&, tag: u16, val: u32, be: bool) {
    push_u16_e(out, tag, be);
    push_u16_e(out, 4, be);
    push_u32_e(out, 1, be);
    push_u32_e(out, val, be);
}

fn build_jxl_test_tiff<B>(out: B&, orient: u16, be: bool) {
    out.clear();
    if be { out.append("MM"); } else { out.append("II"); }
    push_u16_e(out, 0x002A, be);
    push_u32_e(out, 8, be);

    let ifd0_count:   u16 = 5;
    let ifd0_size:    i64 = 2 + (ifd0_count as i64) * 12 + 4;
    let gps_ifd_off:  i64 = 8 + ifd0_size;
    let gps_ifd_size: i64 = 2 + 1 * 12 + 4;
    var data_cursor: i64 = gps_ifd_off + gps_ifd_size;

    let desc = "JxlScene\0";
    let artist = "Dana\0";
    let make = "Canon\0";
    let off_desc:   u32 = data_cursor as! u32; data_cursor += desc.len;
    let off_make:   u32 = data_cursor as! u32; data_cursor += make.len;
    let off_artist: u32 = data_cursor as! u32;

    push_u16_e(out, ifd0_count, be);
    push_ifd_ascii(out, 0x010E, desc.len as! u32, off_desc, "", be);
    push_ifd_ascii(out, 0x010F, make.len as! u32, off_make, "", be);
    push_ifd_inline_short(out, 0x0112, orient, be);
    push_ifd_ascii(out, 0x013B, artist.len as! u32, off_artist, "", be);
    push_ifd_inline_long(out, 0x8825, gps_ifd_off as! u32, be);
    push_u32_e(out, 0, be);

    push_u16_e(out, 1, be);
    push_ifd_ascii(out, 0x0001, 2, 0, "N\0", be);
    push_u32_e(out, 0, be);

    out.append(desc);
    out.append(make);
    out.append(artist);
}

fn push_gif_subblock<B>(out: B&, data: const u8[:]) {
    assert(data.len <= 255);
    out.push(data.len as! u8);
    out.append(data);
}

fn build_test_gif89a<B>(out: B&, include_privacy: bool) {
    out.clear();
    out.append("GIF89a");
    assert(etch::write_u16le(out, 320));
    assert(etch::write_u16le(out, 240));
    out.push(0x91); // GCT flag=1, 4 entries (2^(1+1) * 3 = 12 bytes)
    out.push(0);
    out.push(0);
    // 12-byte GCT
    for i in 12 {
        out.push((i * 17) as! u8);
    }

    // NETSCAPE2.0 loop extension
    out.push(0x21); out.push(0xFF);
    push_gif_subblock(out, "NETSCAPE2.0");
    const loop_data: u8[3] = [0x01, 0x00, 0x00];
    push_gif_subblock(out, loop_data);
    out.push(0x00);

    // ANIMEXTS1.0 loop extension
    out.push(0x21); out.push(0xFF);
    push_gif_subblock(out, "ANIMEXTS1.0");
    push_gif_subblock(out, loop_data);
    out.push(0x00);

    if include_privacy {
        // Comment Extension split across two sub-blocks (CP1251 "Привет" = CF F0 E8 E2 E5 F2)
        out.push(0x21); out.push(0xFE);
        const c_part1: u8[3] = [0xCF, 0xF0, 0xE8];
        const c_part2: u8[3] = [0xE2, 0xE5, 0xF2];
        push_gif_subblock(out, c_part1);
        push_gif_subblock(out, c_part2);
        out.push(0x00);

        // XMP Application Extension
        out.push(0x21); out.push(0xFF);
        push_gif_subblock(out, "XMP DataXMP");
        push_gif_subblock(out, "<x:xmpmeta><dc:title><rdf:Alt><rdf:li>GifSky</rdf:li></rdf:Alt></dc:title>");
        push_gif_subblock(out, "<dc:creator><rdf:Seq><rdf:li>Mila</rdf:li></rdf:Seq></dc:creator></x:xmpmeta>");
        out.push(0x00);
    }

    // Graphic Control Extension (0x21 0xF9)
    out.push(0x21); out.push(0xF9);
    const gce: u8[4] = [0x04, 0x0A, 0x00, 0x00];
    push_gif_subblock(out, gce);
    out.push(0x00);

    // Plain Text Extension (0x21 0x01)
    out.push(0x21); out.push(0x01);
    const pte_hdr: u8[12] = [0, 0, 0, 0, 10, 0, 10, 0, 8, 8, 1, 0];
    push_gif_subblock(out, pte_hdr);
    push_gif_subblock(out, "Hi");
    out.push(0x00);

    // Image Descriptor + LCT (2 entries = 6 bytes) + LZW min code size + data sub-block
    out.push(0x2C);
    assert(etch::write_u16le(out, 0));
    assert(etch::write_u16le(out, 0));
    assert(etch::write_u16le(out, 2));
    assert(etch::write_u16le(out, 2));
    out.push(0x80); // LCT flag=1, 2 entries (6 bytes)
    for i in 6 { out.push((0xA0 + i) as! u8); }
    out.push(2); // LZW min code size
    const lzw: u8[4] = [0x4C, 0x01, 0x05, 0x00];
    push_gif_subblock(out, lzw);
    out.push(0x00);

    // Trailer
    out.push(0x3B);
}

fn test_gif_read_strip_and_errors() {
    var gif: u8[..1024] = [];
    build_test_gif89a(gif, true);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    assert(etch::gif_read_into(gif[..], bag, meta).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Gif);
    assert(meta.media_kind == etch::MediaKind.Image);
    assert(meta.width == 320 && meta.height == 240);
    assert(meta.has_xmp);
    assert(meta.comment_slice() == "Привет");
    assert(meta.title_slice() == "GifSky");
    assert(meta.artist_slice() == "Mila");
    let c_val, has_c = bag.get_text("COMMENT");
    assert(has_c && c_val == "Привет");

    // Strip privacy: drops Comment & XMP AppExt, keeps NETSCAPE2.0, ANIMEXTS1.0, GCE, PlainText, LZW bit-exact.
    var expected_clean: u8[..1024] = [];
    build_test_gif89a(expected_clean, false);

    var stripped: u8[..1024] = [];
    assert(etch::gif_strip_privacy(gif[..], etch::WriteOpts { strip_privacy: true, .. }, stripped).ok());
    assert(stripped[..] == expected_clean[..]);

    bag.clear();
    meta.clear();
    assert(etch::gif_read_into(stripped[..], bag, meta).ok());
    assert(meta.width == 320 && meta.height == 240);
    assert(!meta.has_xmp && meta.comment_len == 0 && meta.title_len == 0);
    assert(bag.count() == 0);

    // Non-stripping mode preserves Comment & XMP verbatim.
    var kept: u8[..1024] = [];
    assert(etch::gif_strip_privacy(gif[..], etch::WriteOpts { strip_privacy: false, .. }, kept).ok());
    assert(kept[..] == gif[..]);

    // GIF87a minimal without GCT.
    var gif87: u8[..64] = [];
    gif87.append("GIF87a");
    assert(etch::write_u16le(gif87, 16));
    assert(etch::write_u16le(gif87, 32));
    gif87.push(0x00); gif87.push(0); gif87.push(0);
    gif87.push(0x2C);
    assert(etch::write_u16le(gif87, 0));
    assert(etch::write_u16le(gif87, 0));
    assert(etch::write_u16le(gif87, 16));
    assert(etch::write_u16le(gif87, 32));
    gif87.push(0x00);
    gif87.push(2);
    gif87.push(1); gif87.push(0x00);
    gif87.push(0x00);
    gif87.push(0x3B);
    bag.clear(); meta.clear();
    assert(etch::gif_read_into(gif87[..], bag, meta).ok());
    assert(meta.container == etch::ContainerKind.Gif && meta.width == 16 && meta.height == 32);

    // Malformed & truncated GIFs + defer rollback.
    meta.set_title("KeepMe");
    assert(etch::gif_read_into("", bag, meta) == etch::Status.NeedMore);
    assert(etch::gif_read_into("GIF8", bag, meta) == etch::Status.NeedMore);
    assert(etch::gif_read_into("GIF89b0000000", bag, meta) == etch::Status.InvalidFormat);
    assert(etch::gif_read_into(gif[..10], bag, meta) == etch::Status.NeedMore);
    assert(etch::gif_read_into(gif[..20], bag, meta) == etch::Status.NeedMore);
    assert(etch::gif_read_into(gif[..^1], bag, meta) == etch::Status.NeedMore);
    assert(meta.title_slice() == "KeepMe");

    var bad_gif: u8[..64] = [];
    bad_gif.append("GIF89a");
    assert(etch::write_u16le(bad_gif, 10));
    assert(etch::write_u16le(bad_gif, 10));
    bad_gif.push(0); bad_gif.push(0); bad_gif.push(0);
    bad_gif.push(0x77); // invalid block introducer
    assert(etch::gif_read_into(bad_gif[..], bag, meta) == etch::Status.CorruptedData);
    assert(meta.title_slice() == "KeepMe");

    var tiny: u8[..16] = ['Z'];
    assert(etch::gif_strip_privacy(gif[..], etch::WriteOpts { strip_privacy: true, .. }, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "Z");
}

fn test_svg_detect_read_strip_and_errors() {
    // Detection cases (BOM, whitespace, <?xml, >512B boundary, non-SVG).
    assert(etch::svg_detect("<svg width=\"10\"></svg>"));
    assert(etch::svg_detect("  \t\r\n<svg/>"));
    assert(etch::svg_detect("\xEF\xBB\xBF\n  <?xml version=\"1.0\" encoding=\"utf-8\"?><!DOCTYPE svg><svg viewBox=\"0 0 10 10\"/>"));
    assert(!etch::svg_detect("<html><body></body></html>"));
    assert(!etch::svg_detect("<svgfoo/>"));

    var far_svg: u8[..600] = [];
    far_svg.append("<?xml version=\"1.0\"?>");
    for _ in 510 { far_svg.push(' '); }
    far_svg.append("<svg/>");
    assert(!etch::svg_detect(far_svg[..]));

    // Rich SVG with UTF-8 BOM, px dims, stroke-width trap, title, desc, metadata XMP, comments, CDATA.
    var rich_svg: u8[..1024] = [];
    rich_svg.append("\xEF\xBB\xBF<?xml version=\"1.0\"?><!-- top secret -->");
    rich_svg.append("<svg xmlns=\"http://www.w3.org/2000/svg\" stroke-width=\"9\" width=\"640px\" height=\"480.5\" viewBox=\"0 0 100 100\">");
    rich_svg.append("<title>  Vector Sunset  </title>");
    rich_svg.append("<desc>Calm horizon</desc>");
    rich_svg.append("<!-- inline comment -->");
    rich_svg.append("<metadata><x:xmpmeta><dc:creator><rdf:Seq><rdf:li>Leo</rdf:li></rdf:Seq></dc:creator></x:xmpmeta></metadata>");
    rich_svg.append("<g><rect x=\"1\" y=\"2\" width=\"10\" height=\"20\"/></g>");
    rich_svg.append("<style><![CDATA[/* <!-- keep inside cdata --> */]]></style>");
    rich_svg.append("</svg>");

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    assert(etch::svg_read_into(rich_svg[..], bag, meta).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Svg && meta.media_kind == etch::MediaKind.Image);
    assert(meta.width == 640 && meta.height == 480);
    assert(meta.title_slice() == "Vector Sunset");
    assert(meta.comment_slice() == "Calm horizon");
    assert(meta.has_xmp && meta.artist_slice() == "Leo");
    let t_v, t_ok = bag.get_text("Title");
    let d_v, d_ok = bag.get_text("Description");
    assert(t_ok && t_v == "Vector Sunset");
    assert(d_ok && d_v == "Calm horizon");

    // ViewBox fallback when width/height are percentages or absent.
    const vb_svg = "<svg width=\"100%\" height=\"100%\" viewBox=\"-10, -20, 1280, 720\"><svg width=\"50\" height=\"50\"/><path d=\"M0 0\"/></svg>";
    bag.clear(); meta.clear();
    assert(etch::svg_read_into(vb_svg, bag, meta).ok());
    assert(meta.width == 1280 && meta.height == 720);

    // Self-closing SVG.
    const self_svg = "<svg width=\"32\" height=\"24\"/>";
    bag.clear(); meta.clear();
    assert(etch::svg_read_into(self_svg, bag, meta).ok());
    assert(meta.width == 32 && meta.height == 24);

    // Strip privacy: drops <!--...--> and <metadata>...</metadata>, preserves vector elements & CDATA verbatim.
    var stripped: u8[..1024] = [];
    assert(etch::svg_strip_privacy(rich_svg[..], etch::WriteOpts { strip_privacy: true, .. }, stripped).ok());
    var expected_stripped: u8[..1024] = [];
    expected_stripped.append("\xEF\xBB\xBF<?xml version=\"1.0\"?>");
    expected_stripped.append("<svg xmlns=\"http://www.w3.org/2000/svg\" stroke-width=\"9\" width=\"640px\" height=\"480.5\" viewBox=\"0 0 100 100\">");
    expected_stripped.append("<title>  Vector Sunset  </title>");
    expected_stripped.append("<desc>Calm horizon</desc>");
    expected_stripped.append("<g><rect x=\"1\" y=\"2\" width=\"10\" height=\"20\"/></g>");
    expected_stripped.append("<style><![CDATA[/* <!-- keep inside cdata --> */]]></style>");
    expected_stripped.append("</svg>");
    assert(stripped[..] == expected_stripped[..]);

    bag.clear(); meta.clear();
    assert(etch::svg_read_into(stripped[..], bag, meta).ok());
    assert(!meta.has_xmp && meta.artist_len == 0 && meta.width == 640 && meta.height == 480);

    // Non-stripping mode copies verbatim.
    var kept: u8[..1024] = [];
    assert(etch::svg_strip_privacy(rich_svg[..], etch::WriteOpts { strip_privacy: false, .. }, kept).ok());
    assert(kept[..] == rich_svg[..]);

    // Malformed & truncated SVG + rollback.
    meta.set_title("KeepSvg");
    assert(etch::svg_read_into("", bag, meta) == etch::Status.NeedMore);
    assert(etch::svg_read_into("  <sv", bag, meta) == etch::Status.NeedMore);
    assert(etch::svg_read_into("<html></html>", bag, meta) == etch::Status.InvalidFormat);
    assert(etch::svg_read_into("<svg width=\"10\"", bag, meta) == etch::Status.NeedMore);
    assert(etch::svg_read_into("<svg><rect/>", bag, meta) == etch::Status.NeedMore);
    assert(etch::svg_read_into("<svg><!--unclosed</svg>", bag, meta) == etch::Status.NeedMore);
    assert(meta.title_slice() == "KeepSvg");

    var tiny: u8[..16] = ['Q'];
    assert(etch::svg_strip_privacy(rich_svg[..], etch::WriteOpts { strip_privacy: true, .. }, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "Q");
}

fn push_jxl_box<B>(out: B&, box_type: const u8[:], payload: const u8[:]) {
    assert(box_type.len == 4);
    assert(etch::write_u32be(out, (8 + payload.len) as! u32));
    out.append(box_type);
    out.append(payload);
}

fn build_test_jxl_isobmff<B>(out: B&, orient: u16, tiff_offset: u32, include_exif: bool, include_xml: bool) {
    out.clear();
    const sig: u8[12] = [0x00, 0x00, 0x00, 0x0C, 'J', 'X', 'L', ' ', 0x0D, 0x0A, 0x87, 0x0A];
    out.append(sig);
    push_jxl_box(out, "ftyp", "jxl \x00\x00\x00\x00jxl ");

    if include_exif {
        var tiff: u8[..512] = [];
        build_jxl_test_tiff(tiff, orient, true);
        var exif_payload: u8[..540] = [];
        assert(etch::write_u32be(exif_payload, tiff_offset));
        for _ in (tiff_offset as i64) {
            exif_payload.push(0xAA);
        }
        exif_payload.append(tiff[..]);
        push_jxl_box(out, "Exif", exif_payload[..]);
    }

    if include_xml {
        push_jxl_box(
            out,
            "xml ",
            "<x:xmpmeta><dc:title><rdf:Alt><rdf:li>JxlXmp</rdf:li></rdf:Alt></dc:title></x:xmpmeta>",
        );
    }

    const codestream: u8[6] = [0xFF, 0x0A, 0x30, 0x54, 0x10, 0x00];
    push_jxl_box(out, "jxlc", codestream);
}

fn test_jxl_detect_read_strip_and_errors() {
    const naked_jxl: u8[6] = [0xFF, 0x0A, 0x01, 0x02, 0x03, 0x04];
    var box_jxl: u8[..1024] = [];
    build_test_jxl_isobmff(box_jxl, 6, 0, true, true);

    assert(etch::jxl_detect(naked_jxl));
    assert(etch::jxl_detect(box_jxl[..]));
    assert(!etch::jxl_detect([0xFF, 0xD8, 0xFF, 0xE0]));
    assert(!etch::jxl_detect("PNG!"));

    // Naked codestream read + strip.
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    assert(etch::jxl_read_into(naked_jxl, bag, meta).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Jxl && meta.media_kind == etch::MediaKind.Image);

    var naked_out: u8[..32] = [];
    assert(etch::jxl_strip_privacy(naked_jxl, etch::WriteOpts { strip_privacy: true, .. }, naked_out).ok());
    assert(naked_out[..] == naked_jxl);

    // ISOBMFF JXL read.
    bag.clear(); meta.clear();
    assert(etch::jxl_read_into(box_jxl[..], bag, meta).ok());
    assert(meta.found && meta.container == etch::ContainerKind.Jxl && meta.media_kind == etch::MediaKind.Image);
    assert(meta.has_exif && meta.has_gps && meta.has_xmp && meta.orientation == 6);
    assert(meta.title_slice() == "JxlScene");
    assert(meta.artist_slice() == "Dana");

    // strip_gps_only: keeps Exif (4-byte prefix 0 + GPS-stripped TIFF) and xml  and jxlc.
    var gps_out: u8[..1024] = [];
    assert(etch::jxl_strip_privacy(box_jxl[..], etch::WriteOpts { strip_gps_only: true, .. }, gps_out).ok());
    bag.clear(); meta.clear();
    assert(etch::jxl_read_into(gps_out[..], bag, meta).ok());
    assert(meta.has_exif && !meta.has_gps && meta.has_xmp && meta.orientation == 6);
    assert(meta.artist_slice() == "Dana" && meta.title_slice() == "JxlScene");

    // strip_privacy with Orientation=6: keeps 4-byte prefix 0 + 26-byte Orientation-only Exif box, drops xml , keeps jxlc bit-exact.
    var priv6: u8[..1024] = [];
    assert(etch::jxl_strip_privacy(box_jxl[..], etch::WriteOpts { strip_privacy: true, .. }, priv6).ok());
    bag.clear(); meta.clear();
    assert(etch::jxl_read_into(priv6[..], bag, meta).ok());
    assert(meta.has_exif && !meta.has_gps && !meta.has_xmp && meta.orientation == 6);
    assert(meta.artist_len == 0 && meta.title_len == 0);
    // Verify jxlc box at tail is bit-exact (last 14 bytes).
    assert(priv6[priv6.len - 14..priv6.len] == box_jxl[box_jxl.len - 14..box_jxl.len]);

    // strip_privacy with Orientation=1: drops Exif box completely AND drops xml , matches no-meta JXL bit-exact!
    var box_jxl_o1: u8[..1024] = [];
    build_test_jxl_isobmff(box_jxl_o1, 1, 4, true, true);
    var expected_nometa: u8[..256] = [];
    build_test_jxl_isobmff(expected_nometa, 1, 0, false, false);

    // First verify non-zero TIFF offset (4) reads cleanly.
    bag.clear(); meta.clear();
    assert(etch::jxl_read_into(box_jxl_o1[..], bag, meta).ok());
    assert(meta.orientation == 1 && meta.has_exif && meta.has_gps && meta.has_xmp);

    var priv1: u8[..1024] = [];
    assert(etch::jxl_strip_privacy(box_jxl_o1[..], etch::WriteOpts { strip_privacy: true, .. }, priv1).ok());
    assert(priv1[..] == expected_nometa[..]);

    // Malformed / truncated JXL + rollback.
    meta.set_title("KeepJxl");
    assert(etch::jxl_read_into("", bag, meta) == etch::Status.NeedMore);
    assert(etch::jxl_read_into([0xFF], bag, meta) == etch::Status.NeedMore);
    assert(etch::jxl_read_into(box_jxl[..6], bag, meta) == etch::Status.NeedMore);
    assert(etch::jxl_read_into("NOPE", bag, meta) == etch::Status.InvalidFormat);
    assert(etch::jxl_read_into(box_jxl[..^2], bag, meta) == etch::Status.NeedMore);
    assert(meta.title_slice() == "KeepJxl");

    // Corrupted Exif box (bad TIFF offset).
    var bad_exif_jxl: u8[..128] = [];
    const sig: u8[12] = [0x00, 0x00, 0x00, 0x0C, 'J', 'X', 'L', ' ', 0x0D, 0x0A, 0x87, 0x0A];
    bad_exif_jxl.append(sig);
    const bad_exif_payload: u8[8] = [0, 0, 0, 99, 'I', 'I', 0x2A, 0x00];
    push_jxl_box(bad_exif_jxl, "Exif", bad_exif_payload);
    assert(etch::jxl_read_into(bad_exif_jxl[..], bag, meta) == etch::Status.CorruptedData);

    var tiny: u8[..8] = ['K'];
    assert(etch::jxl_strip_privacy(box_jxl[..], etch::WriteOpts { strip_privacy: true, .. }, tiny) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "K");
}

fn main() {
    test_gif_read_strip_and_errors();
    test_svg_detect_read_strip_and_errors();
    test_jxl_detect_read_strip_and_errors();
    print("image_extra tests ok\n");
}
