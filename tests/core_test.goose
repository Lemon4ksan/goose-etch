// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: core tests ok
import std;
import etch from "..";
import etch.core.inflate;

fn test_types_and_meta() {
    assert(etch::Status.Ok.ok());
    assert(!etch::Status.NeedMore.ok());
    assert(!etch::Status.NeedRange.ok());

    assert(etch::PictureMime.Jpeg.mime_str() == "image/jpeg");
    assert(etch::PictureMime.Png.mime_str() == "image/png");
    assert(etch::PictureMime.Webp.mime_str() == "image/webp");
    assert(etch::PictureMime.Gif.mime_str() == "image/gif");
    assert(etch::PictureMime.Bmp.mime_str() == "image/bmp");
    assert(etch::PictureMime.Svg.mime_str() == "image/svg+xml");
    assert(etch::PictureMime.None.mime_str() == "");
    assert(etch::PictureMime.Other.mime_str() == "");

    assert(etch::PIC_OTHER == 0);
    assert(etch::PIC_FRONT_COVER == 3);
    assert(etch::PIC_PUBLISHER_LOGO == 20);
    assert(etch::META_TEXT_CAP == 128);
    assert(etch::META_YEAR_CAP == 16);

    // UTF-8 safe boundary truncation: 2-byte, 3-byte, and 4-byte scalars.
    let ru = "Привет"; // 6 * 2 = 12 bytes
    assert(etch::utf8_trunc_len(ru, 0) == 0);
    assert(etch::utf8_trunc_len(ru, -3) == 0);
    assert(etch::utf8_trunc_len(ru, 1) == 0);
    assert(etch::utf8_trunc_len(ru, 2) == 2);
    assert(etch::utf8_trunc_len(ru, 3) == 2);
    assert(etch::utf8_trunc_len(ru, 12) == 12);
    assert(etch::utf8_trunc_len(ru, 100) == 12);

    let emoji = "A😀B"; // 1 + 4 + 1 = 6 bytes
    assert(etch::utf8_trunc_len(emoji, 1) == 1);
    assert(etch::utf8_trunc_len(emoji, 2) == 1);
    assert(etch::utf8_trunc_len(emoji, 4) == 1);
    assert(etch::utf8_trunc_len(emoji, 5) == 5);

    var m = etch::TagMeta { .. };
    m.set_title("Комета");
    m.set_artist("Крем Сода");
    m.set_album("Комета EP");
    m.set_album_artist("VA");
    m.set_genre("Electronic");
    m.set_year("2026-01-01-extra-long-suffix");
    m.set_comment("Live");
    m.set_encoder("goose-etch");
    m.set_station("STVOL.FM");
    m.track_num = 3;
    m.track_total = 11;
    m.disc_num = 1;
    m.disc_total = 2;
    m.bpm = 124;
    m.sample_rate_hz = 96000;
    m.channels = 2;
    m.bit_depth = 24;
    m.bitrate_kbps = 1411;
    m.duration_ms = 245000;
    m.width = 1920;
    m.height = 1080;
    m.orientation = 6;
    m.picture_mime = etch::PictureMime.Jpeg;
    m.container = etch::ContainerKind.Mp4;
    m.media_kind = etch::MediaKind.Audio;
    m.has_picture = true;
    m.has_exif = true;
    m.has_gps = false;
    m.has_xmp = true;
    m.has_icc = true;
    m.found = true;

    assert(m.title_slice() == "Комета");
    assert(m.artist_slice() == "Крем Сода");
    assert(m.album_slice() == "Комета EP");
    assert(m.album_artist_slice() == "VA");
    assert(m.genre_slice() == "Electronic");
    assert(m.year_slice() == "2026-01-01-extra");
    assert(m.comment_slice() == "Live");
    assert(m.encoder_slice() == "goose-etch");
    assert(m.station_slice() == "STVOL.FM");
    assert(m.sample_rate_hz == 96000 && m.bit_depth == 24 && m.duration_ms == 245000);
    assert(m.width == 1920 && m.height == 1080 && m.orientation == 6);
    assert(m.has_exif && !m.has_gps && m.has_xmp && m.has_icc);

    m.clear();
    assert(!m.found && !m.has_picture && m.title_len == 0 && m.width == 0 && m.duration_ms == 0);

    // New ContainerKind variants.
    assert(etch::ContainerKind.Aiff != etch::ContainerKind.Unknown);
    assert(etch::ContainerKind.Ape != etch::ContainerKind.Aiff);
    assert(etch::ContainerKind.Asf != etch::ContainerKind.Ape);
    assert(etch::ContainerKind.Gif != etch::ContainerKind.Asf);
    assert(etch::ContainerKind.Svg != etch::ContainerKind.Gif);
    assert(etch::ContainerKind.Jxl != etch::ContainerKind.Svg);
}

fn test_utf8_and_latin1() {
    assert(etch::is_valid_utf8(""));
    assert(etch::is_valid_utf8("Привет, мир! Ёлка 🎵"));
    const valid_d7ff:   u8[3] = [0xED, 0x9F, 0xBF];
    const valid_e000:   u8[3] = [0xEE, 0x80, 0x80];
    const valid_10ffff: u8[4] = [0xF4, 0x8F, 0xBF, 0xBF];
    assert(etch::is_valid_utf8(valid_d7ff));
    assert(etch::is_valid_utf8(valid_e000));
    assert(etch::is_valid_utf8(valid_10ffff));

    const overlong:   u8[2] = [0xC0, 0xAF];
    const surrogate:  u8[3] = [0xED, 0xA0, 0x80];
    const above_max:  u8[4] = [0xF4, 0x90, 0x80, 0x80];
    const stray_cont: u8[1] = [0x80];
    const trunc3:     u8[2] = [0xE2, 0x82];
    assert(!etch::is_valid_utf8(overlong));
    assert(!etch::is_valid_utf8(surrogate));
    assert(!etch::is_valid_utf8(above_max));
    assert(!etch::is_valid_utf8(stray_cont));
    assert(!etch::is_valid_utf8(trunc3));

    var out: u8[..16] = [];
    assert(etch::push_codepoint_utf8(0x1F600, out));
    assert(out[..] == "😀");
    out.clear();
    assert(!etch::push_codepoint_utf8(0x110000, out));

    // ISO-8859-1 -> UTF-8 and transactional rollback on overflow.
    const cafe_l1: u8[4] = ['C', 'a', 'f', 0xE9];
    out.clear();
    assert(etch::latin1_to_utf8(cafe_l1, out));
    assert(out[..] == "Café");

    var tiny: u8[..4] = ['X'];
    assert(!etch::latin1_to_utf8(cafe_l1, tiny));
    assert(tiny[..] == "X");
}

fn test_utf16() {
    var out: u8[..64] = [];

    // UTF-16LE with BOM + surrogate pair 😀 (U+1F600 -> D83D DE00) + NUL stop.
    const u16le_bom: u8[12] = [0xFF, 0xFE, 'A', 0x00, 0x3D, 0xD8, 0x00, 0xDE, 0x00, 0x00, 'Z', 0x00];
    assert(etch::utf16_to_utf8(u16le_bom, etch::Utf16Endian.Big, etch::Utf16Bom.Auto, out));
    assert(out[..] == "A😀");

    // UTF-16BE with BOM + Cyrillic "П" (U+041F) + '!'.
    const u16be_cyr: u8[6] = [0xFE, 0xFF, 0x04, 0x1F, 0x00, '!'];
    out.clear();
    assert(etch::utf16_to_utf8(u16be_cyr, etch::Utf16Endian.Little, etch::Utf16Bom.Auto, out));
    assert(out[..] == "П!");

    // BOM-less strict BE & LE.
    const u16be_raw: u8[4] = [0x00, 'H', 0x00, 'i'];
    out.clear();
    assert(etch::utf16_to_utf8(u16be_raw, etch::Utf16Endian.Big, etch::Utf16Bom.Omit, out));
    assert(out[..] == "Hi");

    const u16le_cyr: u8[4] = [0x1F, 0x04, 0x40, 0x04];
    out.clear();
    assert(etch::utf16_to_utf8(u16le_cyr, etch::Utf16Endian.Little, etch::Utf16Bom.Omit, out));
    assert(out[..] == "Пр");

    // Unpaired high surrogate -> U+FFFD.
    const bad_surr: u8[4] = [0xD8, 0x3D, 0x00, 'X'];
    out.clear();
    assert(etch::utf16_to_utf8(bad_surr, etch::Utf16Endian.Big, etch::Utf16Bom.Omit, out));
    assert(out[..] == "\xEF\xBF\xBDX");

    // UTF-8 -> UTF-16LE with BOM and NUL + round-trip back.
    var u16buf: u8[..32] = [];
    assert(etch::utf8_to_utf16("П😀", etch::Utf16Endian.Little, etch::Utf16Bom.Write, etch::Utf16Null.Write, u16buf));
    const exp_le: u8[10] = [0xFF, 0xFE, 0x1F, 0x04, 0x3D, 0xD8, 0x00, 0xDE, 0x00, 0x00];
    assert(u16buf[..] == exp_le);

    out.clear();
    assert(etch::utf16_to_utf8(u16buf[..], etch::Utf16Endian.Big, etch::Utf16Bom.Auto, out));
    assert(out[..] == "П😀");

    // Rejects invalid UTF-8 and rolls back on overflow.
    const bad_u8: u8[2] = [0xC0, 0xAF];
    u16buf.clear();
    u16buf.push(0x77);
    assert(!etch::utf8_to_utf16(bad_u8, etch::Utf16Endian.Big, etch::Utf16Bom.Omit, etch::Utf16Null.Omit, u16buf));
    assert(u16buf.len == 1 && u16buf[0] == 0x77);

    var tiny: u8[..3] = [0x55];
    assert(!etch::utf8_to_utf16("AB", etch::Utf16Endian.Little, etch::Utf16Bom.Omit, etch::Utf16Null.Omit, tiny));
    assert(tiny.len == 1 && tiny[0] == 0x55);
}

fn test_cp1251() {
    assert(etch::CP1251_TO_UNICODE[0x98 - 0x80] == 0xFFFD);
    assert(etch::CP1251_TO_UNICODE[0xA8 - 0x80] == 0x0401);
    assert(etch::CP1251_TO_UNICODE[0xB8 - 0x80] == 0x0451);
    assert(etch::CP1251_TO_UNICODE[0xCF - 0x80] == 0x041F);

    var out: u8[..64] = [];
    const privet_1251: u8[6] = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
    assert(etch::cp1251_decode_to_utf8(privet_1251, out));
    assert(out[..] == "Привет");

    // 0x98 undefined byte maps to U+FFFD (EF BF BD).
    const undef_98: u8[1] = [0x98];
    out.clear();
    assert(etch::cp1251_decode_to_utf8(undef_98, out));
    assert(out[..] == "\xEF\xBF\xBD");

    // Latin-1-over-CP1251 mojibake for "Радио": C3 90 C3 A0 C3 A4 C3 A8 C3 AE.
    const radio_moji: u8[10] = [0xC3, 0x90, 0xC3, 0xA0, 0xC3, 0xA4, 0xC3, 0xA8, 0xC3, 0xAE];
    assert(etch::cp1251_looks_like_mojibake(radio_moji));
    out.clear();
    assert(etch::cp1251_normalize_text(radio_moji, out));
    assert(out[..] == "Радио");

    // Raw CP1251 normalized directly to UTF-8.
    out.clear();
    assert(etch::cp1251_normalize_text(privet_1251, out));
    assert(out[..] == "Привет");

    // European diacritics must never be misclassified as mojibake.
    assert(!etch::cp1251_looks_like_mojibake("Café"));
    assert(!etch::cp1251_looks_like_mojibake("Über"));
    assert(!etch::cp1251_looks_like_mojibake("Björk"));
    assert(!etch::cp1251_looks_like_mojibake("Röyksopp"));
    assert(!etch::cp1251_looks_like_mojibake("Sigur Rós"));

    out.clear();
    assert(etch::cp1251_normalize_text("Röyksopp", out));
    assert(out[..] == "Röyksopp");

    // Rollback on capacity overflow.
    var tiny: u8[..4] = ['Z'];
    assert(!etch::cp1251_normalize_text(privet_1251, tiny));
    assert(tiny[..] == "Z");
}

fn test_ascii_and_synchsafe() {
    assert(etch::ascii_lower('Z') == 'z');
    assert(etch::ascii_lower('a') == 'a');
    assert(etch::ascii_ieq("TiT2", "tit2"));
    assert(etch::ascii_ieq("metadata_block_picture", "METADATA_BLOCK_PICTURE"));
    assert(!etch::ascii_ieq("TIT2", "TIT"));
    assert(!etch::ascii_ieq("TIT2", "TIT3"));

    assert(!etch::has_non_ascii(""));
    assert(!etch::has_non_ascii("Hello, World! ~0123"));
    assert(etch::has_non_ascii("Café"));
    assert(etch::has_non_ascii("Привет"));

    assert(etch::trim_before_nul("Rock\0Pop") == "Rock");
    assert(etch::trim_ascii_nul("  \tArtist \r\n\0trailing") == "Artist");
    assert(etch::trim_ascii_nul("\0\0") == "");
    assert(etch::trim_ascii_nul("  \r\n ") == "");

    let enc0, ok0 = etch::synchsafe_encode_u32(0);
    const exp_0: u8[4] = [0, 0, 0, 0];
    assert(ok0 && enc0 == exp_0);
    let enc1, ok1 = etch::synchsafe_encode_u32(257);
    const exp_257: u8[4] = [0x00, 0x00, 0x02, 0x01];
    assert(ok1 && enc1 == exp_257);
    let dec1, dok1 = etch::synchsafe_decode_u32(enc1[..]);
    assert(dok1 && dec1 == 257);

    let enc_max, ok_max = etch::synchsafe_encode_u32(0x0FFFFFFF);
    const exp_max: u8[4] = [0x7F, 0x7F, 0x7F, 0x7F];
    assert(ok_max && enc_max == exp_max);
    let dec_max, dok_max = etch::synchsafe_decode_u32(enc_max[..]);
    assert(dok_max && dec_max == 0x0FFFFFFF);

    let _, bad_enc = etch::synchsafe_encode_u32(0x10000000);
    assert(!bad_enc);
    const msb_set: u8[4] = [0x00, 0x80, 0x00, 0x01];
    let _, bad_dec = etch::synchsafe_decode_u32(msb_set);
    assert(!bad_dec);
    const short_3: u8[3] = [0x00, 0x00, 0x01];
    let _, bad_short = etch::synchsafe_decode_u32(short_3);
    assert(!bad_short);
}

fn test_endian_rw_patch() {
    var buf: u8[..32] = [];
    assert(etch::write_u16be(buf, 0x1234));
    assert(etch::write_u16le(buf, 0x5678));
    assert(etch::write_u24be(buf, 0x9ABCDE));
    assert(etch::write_u32be(buf, 0x11223344));
    assert(etch::write_u32le(buf, 0x55667788));
    assert(etch::write_u64be(buf, 0x0102030405060708));
    assert(etch::write_u64le(buf, 0x1112131415161718));
    assert(buf.len == 31);

    let v16b, ok1 = etch::read_u16be(buf[..], 0);
    let v16l, ok2 = etch::read_u16le(buf[..], 2);
    let v24b, ok3 = etch::read_u24be(buf[..], 4);
    let v32b, ok4 = etch::read_u32be(buf[..], 7);
    let v32l, ok5 = etch::read_u32le(buf[..], 11);
    let v64b, ok6 = etch::read_u64be(buf[..], 15);
    let v64l, ok7 = etch::read_u64le(buf[..], 23);
    assert(ok1 && v16b == 0x1234);
    assert(ok2 && v16l == 0x5678);
    assert(ok3 && v24b == 0x9ABCDE);
    assert(ok4 && v32b == 0x11223344);
    assert(ok5 && v32l == 0x55667788);
    assert(ok6 && v64b == 0x0102030405060708);
    assert(ok7 && v64l == 0x1112131415161718);

    assert(etch::patch_u16be(buf[..], 0, 0xABCD));
    assert(etch::patch_u16le(buf[..], 2, 0xBEEF));
    assert(etch::patch_u24be(buf[..], 4, 0x123456));
    assert(etch::patch_u32be(buf[..], 7, 0xCAFEBABE));
    assert(etch::patch_u32le(buf[..], 11, 0xDEADBEEF));
    assert(etch::patch_u64be(buf[..], 15, 0xAABBCCDDEEFF0011));
    assert(etch::patch_u64le(buf[..], 23, 0x8877665544332211));

    let p1, _ = etch::read_u16be(buf[..], 0);
    let p2, _ = etch::read_u16le(buf[..], 2);
    let p3, _ = etch::read_u24be(buf[..], 4);
    let p4, _ = etch::read_u32be(buf[..], 7);
    let p5, _ = etch::read_u32le(buf[..], 11);
    let p6, _ = etch::read_u64be(buf[..], 15);
    let p7, _ = etch::read_u64le(buf[..], 23);
    assert(p1 == 0xABCD && p2 == 0xBEEF && p3 == 0x123456);
    assert(p4 == 0xCAFEBABE && p5 == 0xDEADBEEF);
    assert(p6 == 0xAABBCCDDEEFF0011 && p7 == 0x8877665544332211);

    // Bounds checks fail closed.
    let _, oob1 = etch::read_u32be(buf[..], 28);
    let _, oob2 = etch::read_u16le(buf[..], -1);
    assert(!oob1 && !oob2);
    assert(!etch::patch_u32le(buf[..], 29, 1));
    assert(!etch::patch_u24be(buf[..], 0, 0x1000000));
    assert(!etch::write_u32be(buf, 1));
}

fn test_base64() {
    var enc: u8[..64] = [];
    assert(etch::b64_encode("", enc) && enc[..] == "");
    enc.clear();
    assert(etch::b64_encode("f", enc) && enc[..] == "Zg==");
    enc.clear();
    assert(etch::b64_encode("fo", enc) && enc[..] == "Zm8=");
    enc.clear();
    assert(etch::b64_encode("foo", enc) && enc[..] == "Zm9v");
    enc.clear();
    assert(etch::b64_encode("foobar", enc) && enc[..] == "Zm9vYmFy");

    var dec_buf: u8[..64] = [];
    assert(etch::b64_decode("Zm9v\r\nYmFy ", dec_buf) && dec_buf[..] == "foobar");
    dec_buf.clear();
    assert(etch::b64_decode("Zg==", dec_buf) && dec_buf[..] == "f");
    dec_buf.clear();
    assert(etch::b64_decode("Zm8=", dec_buf) && dec_buf[..] == "fo");

    // Streaming B64Decoder across arbitrary splits and whitespace.
    var sdec = etch::B64Decoder { .. };
    dec_buf.clear();
    assert(sdec.feed("Z", dec_buf));
    assert(sdec.feed("m\n", dec_buf));
    assert(sdec.feed("9v\tY", dec_buf));
    assert(sdec.feed("mFy", dec_buf));
    assert(sdec.finish(dec_buf));
    assert(dec_buf[..] == "foobar");

    // Streaming split inside padding and unpadded tail.
    sdec.reset();
    dec_buf.clear();
    assert(sdec.feed("M", dec_buf) && sdec.feed("Q=", dec_buf) && sdec.feed("=\r\n", dec_buf));
    assert(sdec.finish(dec_buf) && dec_buf[..] == "1");

    sdec.reset();
    dec_buf.clear();
    assert(sdec.feed("MDE", dec_buf) && sdec.finish(dec_buf) && dec_buf[..] == "01");

    // Reject malformed Base64 and roll back on overflow.
    dec_buf.clear();
    assert(!etch::b64_decode("M===", dec_buf));
    assert(!etch::b64_decode("MQ==AAAA", dec_buf));
    assert(!etch::b64_decode("MQ=", dec_buf));
    assert(!etch::b64_decode("Zm$v", dec_buf));

    var tiny: u8[..2] = ['X'];
    assert(!etch::b64_decode("Zm9v", tiny));
    assert(tiny[..] == "X");
}

fn test_crc32() {
    assert(etch::crc32_ieee("") == 0);
    assert(etch::crc32_ieee("123456789") == 0xCBF43926);

    var ieee_st = etch::CRC32_IEEE_INIT;
    ieee_st = etch::crc32_ieee_update(ieee_st, "1234");
    ieee_st = etch::crc32_ieee_update(ieee_st, "56789");
    assert(etch::crc32_ieee_finish(ieee_st) == 0xCBF43926);

    assert(etch::crc32_ogg("") == 0);
    assert(etch::crc32_ogg("OggS") == 0x5FB0A94F);
    assert(etch::crc32_ogg("123456789") == 0x89A1897F);

    var ogg_st = etch::CRC32_OGG_INIT;
    ogg_st = etch::crc32_ogg_update(ogg_st, "Ogg");
    ogg_st = etch::crc32_ogg_update(ogg_st, "S");
    assert(etch::crc32_ogg_finish(ogg_st) == 0x5FB0A94F);
}

fn test_tag_bag() {
    var bag = etch::TagBag { .. };
    assert(bag.count() == 0 && bag.pic_count() == 0);
    assert(!bag.set_text("", "empty-key-rejected"));

    assert(bag.set_text("TPE2", "Album Fallback"));
    assert(bag.set_text("TPE1", "Крем Сода"));
    assert(bag.set_text("TYER", "2020"));
    assert(bag.set_text("TDRC", "2026-05-01"));
    assert(bag.set_text("TIT2", "Комета"));
    assert(bag.set_text("TRCK", "3/11"));
    assert(bag.set_text("TPOS", "1/2"));
    assert(bag.set_text("BPM", "124"));
    assert(bag.count() == 8);

    // Case-insensitive lookup and in-place value growth/shrink/removal.
    let v_title, ok_t = bag.get_text("tit2");
    assert(ok_t && v_title == "Комета");

    assert(bag.set_text("tit2", "Комета (Extended Radio Edit)"));
    let v_long, ok_l = bag.get_text("TIT2");
    assert(ok_l && v_long == "Комета (Extended Radio Edit)");
    assert(bag.count() == 8);

    assert(bag.set_text("TIT2", "Комета"));
    assert(bag.remove_key("bpm"));
    assert(bag.count() == 7);
    let _, missing_bpm = bag.get_text("BPM");
    assert(!missing_bpm);
    assert(bag.key_at(0) == "TPE2" && bag.val_at(0) == "Album Fallback");
    assert(bag.key_at(5) == "TRCK" && bag.val_at(5) == "3/11");

    // Picture precedence: PIC_FRONT_COVER beats earlier PIC_BACK_COVER.
    assert(bag.set_picture(etch::PicMeta {
        mime:     etch::PictureMime.Png,
        pic_type: etch::PIC_BACK_COVER,
        width:    500,
        height:   500,
        data_off: 100,
        data_len: 2048,
    }));
    assert(bag.set_picture(etch::PicMeta {
        mime:     etch::PictureMime.Jpeg,
        pic_type: etch::PIC_FRONT_COVER,
        width:    1000,
        height:   1000,
        data_off: 2200,
        data_len: 4096,
    }));
    assert(bag.pic_count() == 2);

    let meta = bag.to_meta();
    assert(meta.found);
    assert(meta.title_slice() == "Комета");
    assert(meta.artist_slice() == "Крем Сода");
    assert(meta.album_artist_slice() == "Album Fallback");
    assert(meta.year_slice() == "2026-05-01");
    assert(meta.track_num == 3 && meta.track_total == 11);
    assert(meta.disc_num == 1 && meta.disc_total == 2);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg);

    bag.clear_pictures();
    assert(bag.pic_count() == 0 && bag.count() == 7);

    // Multi-value add_text / count_key / get_text_nth.
    bag.clear();
    assert(!bag.truncated);
    assert(bag.add_text("ARTIST", "Artist One"));
    assert(bag.add_text("artist", "Artist Two"));
    assert(bag.add_text("TITLE", "Track"));
    assert(bag.add_text("Artist", "Artist Three"));
    assert(bag.count() == 4);
    assert(bag.count_key("ARTIST") == 3);
    assert(bag.count_key("title") == 1);
    assert(bag.count_key("MISSING") == 0);

    let a0, ok_a0 = bag.get_text_nth("artist", 0);
    let a1, ok_a1 = bag.get_text_nth("ARTIST", 1);
    let a2, ok_a2 = bag.get_text_nth("Artist", 2);
    let _, ok_a3 = bag.get_text_nth("ARTIST", 3);
    let _, ok_neg = bag.get_text_nth("ARTIST", -1);
    assert(ok_a0 && a0 == "Artist One");
    assert(ok_a1 && a1 == "Artist Two");
    assert(ok_a2 && a2 == "Artist Three");
    assert(!ok_a3 && !ok_neg);

    // get_text / set_text still target the first occurrence while preserving duplicates.
    let first_a, ok_fa = bag.get_text("ARTIST");
    assert(ok_fa && first_a == "Artist One");
    assert(bag.set_text("ARTIST", "Updated First"));
    let u0, _ = bag.get_text_nth("ARTIST", 0);
    let u1, _ = bag.get_text_nth("ARTIST", 1);
    assert(u0 == "Updated First" && u1 == "Artist Two");
    assert(bag.count_key("ARTIST") == 3);
    assert(!bag.truncated);
}

fn test_tag_bag_overflow_and_meta() {
    var bag = etch::TagBag { .. };
    var k: u8[..16] = [];
    for i in 128 {
        k.clear();
        k.push('K');
        k.push(('0' + (i / 100)) as! u8);
        k.push(('0' + ((i / 10) % 10)) as! u8);
        k.push(('0' + (i % 10)) as! u8);
        assert(bag.set_text(k[..], "val"));
    }
    assert(bag.count() == 128);
    assert(!bag.truncated);

    // Field-count overflow rolls back via defer and marks `truncated`.
    assert(!bag.set_text("EXTRA", "boom"));
    assert(bag.truncated);
    assert(bag.count() == 128);
    let v0, ok0 = bag.get_text("K000");
    assert(ok0 && v0 == "val");

    // clear() resets truncated; add_text overflow also marks truncated and rolls back.
    bag.clear();
    assert(!bag.truncated);
    for _ in 128 {
        assert(bag.add_text("DUP", "x"));
    }
    assert(!bag.add_text("DUP", "overflow"));
    assert(bag.truncated);
    assert(bag.count_key("DUP") == 128);

    // Arena-capacity overflow rolls back cleanly and sets `truncated`.
    bag.clear();
    assert(!bag.truncated);
    var big: u8[..24576] = [];
    for _ in 24500 {
        big.push('A');
    }
    assert(bag.set_text("BIG", big[..]));
    assert(!bag.set_text("SECOND", big[..200]));
    assert(bag.truncated);
    assert(bag.count() == 1);
    let big_v, ok_b = bag.get_text("BIG");
    assert(ok_b && big_v.len == 24500);

    // Picture-capacity overflow rolls back cleanly and sets `truncated`.
    bag.clear();
    assert(!bag.truncated);
    for i in 16 {
        assert(bag.set_picture(etch::PicMeta {
            mime:     etch::PictureMime.Png,
            pic_type: i as! u8,
            data_len: 10,
            ..
        }));
    }
    assert(!bag.truncated);
    assert(!bag.set_picture(etch::PicMeta { mime: etch::PictureMime.Jpeg, data_len: 10, .. }));
    assert(bag.truncated);
    assert(bag.pic_count() == 16);

    // Round-trip TagMeta -> TagBag -> TagMeta.
    var src = etch::TagMeta { .. };
    src.set_title("Test Title");
    src.set_artist("Test Artist");
    src.set_album("Test Album");
    src.set_year("2026");
    src.track_num = 5;
    src.track_total = 12;
    src.bpm = 128;
    src.has_picture = true;
    src.picture_mime = etch::PictureMime.Webp;
    assert(bag.from_meta(src));

    let rt = bag.to_meta();
    assert(rt.title_slice() == "Test Title");
    assert(rt.artist_slice() == "Test Artist");
    assert(rt.album_slice() == "Test Album");
    assert(rt.year_slice() == "2026");
    assert(rt.track_num == 5 && rt.track_total == 12 && rt.bpm == 128);
    assert(rt.has_picture && rt.picture_mime == etch::PictureMime.Webp);
}

fn test_inflate() {
    assert(etch::adler32("") == 1);
    assert(etch::adler32("Wikipedia") == 0x11E60398);

    // 1. Stored block (BTYPE=0): "Hello, stored zlib!"
    const z_stored: u8[30] = [
        0x78, 0x01, 0x01, 0x13, 0x00, 0xEC, 0xFF, 0x48, 0x65, 0x6C,
        0x6C, 0x6F, 0x2C, 0x20, 0x73, 0x74, 0x6F, 0x72, 0x65, 0x64,
        0x20, 0x7A, 0x6C, 0x69, 0x62, 0x21, 0x44, 0x88, 0x06, 0xC4,
    ];
    var out: u8[..512] = [];
    out.append("PRE:");
    assert(etch::zlib_inflate(z_stored[..], out, 256).ok());
    assert(out[..] == "PRE:Hello, stored zlib!");

    // Raw DEFLATE stored block (without 2-byte zlib header & 4-byte Adler-32 trailer).
    out.clear();
    assert(etch::deflate_inflate(z_stored[2..26], out, 256).ok());
    assert(out[..] == "Hello, stored zlib!");

    // 2. Fixed Huffman (BTYPE=1) with overlapping RLE back-reference: "ABABABABABABABAB"
    const z_fixed_rle: u8[12] = [0x78, 0x9C, 0x73, 0x74, 0x72, 0x44, 0x81, 0x00, 0x22, 0xD8, 0x04, 0x19];
    out.clear();
    assert(etch::zlib_inflate(z_fixed_rle[..], out, 64).ok());
    assert(out[..] == "ABABABABABABABAB");

    // Fixed Huffman with literals + longer LZ77 match.
    const z_fixed_str: u8[27] = [
        0x78, 0x9C, 0xF3, 0xCE, 0xCF, 0x4D, 0x2D, 0x49, 0x54, 0x70,
        0xF3, 0x55, 0x30, 0x32, 0x30, 0x32, 0x53, 0x54, 0xF0, 0x46,
        0xE5, 0x03, 0x00, 0x91, 0x23, 0x08, 0x5F,
    ];
    out.clear();
    assert(etch::zlib_inflate(z_fixed_str[..], out, 128).ok());
    assert(out[..] == "Kometa FM 2026! Kometa FM 2026!");

    // 3. Dynamic Huffman (BTYPE=2), Huffman-only (no distance codes): "AAAAABBBBCCCDDE" * 12
    const z_dyn_ho: u8[73] = [
        0x78, 0x01, 0x05, 0xC1, 0x01, 0x01, 0x00, 0x00, 0x08, 0x83,
        0xB0, 0x6C, 0xC0, 0xED, 0x5F, 0xC9, 0x0D, 0x00, 0xD5, 0x6A,
        0x3B, 0x00, 0x54, 0xAB, 0xED, 0x00, 0x50, 0xAD, 0xB6, 0x03,
        0x40, 0xB5, 0xDA, 0x0E, 0x00, 0xD5, 0x6A, 0x3B, 0x00, 0x54,
        0xAB, 0xED, 0x00, 0x50, 0xAD, 0xB6, 0x03, 0x40, 0xB5, 0xDA,
        0x0E, 0x00, 0xD5, 0x6A, 0x3B, 0x00, 0x54, 0xAB, 0xED, 0x00,
        0x50, 0xAD, 0xB6, 0x03, 0x40, 0xB5, 0xDA, 0xEE, 0x01, 0x7B,
        0x02, 0x2E, 0xA5,
    ];
    out.clear();
    assert(etch::zlib_inflate(z_dyn_ho[..], out, 256).ok());
    assert(out.len == 180);
    assert(out[..15] == "AAAAABBBBCCCDDE");
    assert(out[165..180] == "AAAAABBBBCCCDDE");

    // 4. Dynamic Huffman (BTYPE=2) with LZ77 matches (314 bytes).
    const z_dyn_lz: u8[104] = [
        0x78, 0xDA, 0xCD, 0xCE, 0x21, 0x0A, 0x45, 0x21, 0x10, 0x05,
        0xD0, 0xFD, 0x6F, 0x60, 0xA2, 0x18, 0x6E, 0x18, 0x8C, 0x62,
        0x14, 0xA3, 0x18, 0xC5, 0x70, 0xC3, 0x60, 0x14, 0xA3, 0x18,
        0x8D, 0x6F, 0x11, 0xBF, 0xFC, 0x15, 0x9C, 0x23, 0x79, 0x05,
        0xFA, 0xEE, 0x06, 0x66, 0x3C, 0x0D, 0xBB, 0xEA, 0x65, 0xD1,
        0xB7, 0xD9, 0x72, 0x0C, 0xF0, 0xCE, 0x79, 0x84, 0x98, 0x1B,
        0xF7, 0xD3, 0xC2, 0xAB, 0x75, 0xA3, 0x9D, 0x38, 0x31, 0x5C,
        0xF7, 0x0C, 0x2B, 0x0B, 0xD3, 0xB3, 0x82, 0x6B, 0x35, 0x41,
        0xCE, 0x9A, 0x1C, 0xBD, 0x0F, 0xCE, 0x75, 0x04, 0xA9, 0xDA,
        0x45, 0xB1, 0x97, 0x28, 0x7F, 0x69, 0xFC, 0xBA, 0xFA, 0x00,
        0xDC, 0xE3, 0xEF, 0xCB,
    ];
    out.clear();
    assert(etch::zlib_inflate(z_dyn_lz[..], out, 512).ok());
    assert(out.len == 314);
    for i in 250 {
        let exp: u8 = (150 + ((i * 37 + i * i) % 100)) as! u8;
        assert(out[i] == exp);
    }
    assert(out[250..314] == out[0..64]);

    // 5. Bad Adler-32 checksum -> CorruptedData and defer rollback of `out`.
    var bad_adler: u8[30] = z_stored;
    bad_adler[29] ^= 0x01;
    out.clear();
    out.append("KEEP");
    assert(etch::zlib_inflate(bad_adler[..], out, 256) == etch::Status.CorruptedData);
    assert(out[..] == "KEEP");

    // 6. Bomb protection (`max_out` and `out.cap`) -> BufferTooSmall and defer rollback.
    out.clear();
    out.append("KEEP");
    assert(etch::zlib_inflate(z_stored[..], out, 10) == etch::Status.BufferTooSmall);
    assert(out[..] == "KEEP");
    assert(etch::zlib_inflate(z_dyn_lz[..], out, 100) == etch::Status.BufferTooSmall);
    assert(out[..] == "KEEP");

    var tiny: u8[..8] = ['X', 'Y'];
    assert(etch::zlib_inflate(z_fixed_rle[..], tiny, 256) == etch::Status.BufferTooSmall);
    assert(tiny[..] == "XY");

    // 7. Invalid header / unsupported FDICT / truncated input.
    const bad_fcheck: u8[6] = [0x78, 0x00, 0x03, 0x00, 0x00, 0x01];
    assert(etch::zlib_inflate(bad_fcheck[..], out, 64) == etch::Status.InvalidFormat);
    const bad_fdict: u8[6] = [0x78, 0xBB, 0x03, 0x00, 0x00, 0x01];
    assert(etch::zlib_inflate(bad_fdict[..], out, 64) == etch::Status.UnsupportedFormat);
    assert(etch::zlib_inflate(z_stored[..10], out, 64) == etch::Status.NeedMore);
    assert(out[..] == "KEEP");
}

fn main() {
    test_types_and_meta();
    test_utf8_and_latin1();
    test_utf16();
    test_cp1251();
    test_ascii_and_synchsafe();
    test_endian_rw_patch();
    test_base64();
    test_crc32();
    test_tag_bag();
    test_tag_bag_overflow_and_meta();
    test_inflate();
    print("core tests ok\n");
}
