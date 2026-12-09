// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
// CHECK: mp4 ebml tests ok
import std;
import etch from "..";
import etch.mp4.mp4_tags;
import etch.ebml.ebml_tags;

fn box_begin<B>(out: B&, tag: const u8[:]) -> i64 {
    let off = out.len;
    assert(etch::write_u32be(out, 0));
    out.append(tag);
    return off;
}

fn box_end<B>(out: B&, off: i64) {
    let sz = (out.len - off) as! u32;
    assert(etch::patch_u32be(out[..], off, sz));
}

fn push_ftyp<B>(out: B&, major: const u8[:], compat: const u8[:]) {
    let o = box_begin(out, "ftyp");
    out.append(major);
    assert(etch::write_u32be(out, 0));
    out.append(compat);
    box_end(out, o);
}

fn push_data_item<B>(out: B&, fourcc: const u8[:], dtype: u32, val: const u8[:]) {
    let i = box_begin(out, fourcc);
    let d = box_begin(out, "data");
    assert(etch::write_u32be(out, dtype));
    assert(etch::write_u32be(out, 0));
    out.append(val);
    box_end(out, d);
    box_end(out, i);
}

fn push_freeform<B>(out: B&, mean_s: const u8[:], name_s: const u8[:], val: const u8[:]) {
    let f = box_begin(out, "----");
    let m = box_begin(out, "mean");
    assert(etch::write_u32be(out, 0));
    out.append(mean_s);
    box_end(out, m);
    let n = box_begin(out, "name");
    assert(etch::write_u32be(out, 0));
    out.append(name_s);
    box_end(out, n);
    let d = box_begin(out, "data");
    assert(etch::write_u32be(out, 1));
    assert(etch::write_u32be(out, 0));
    out.append(val);
    box_end(out, d);
    box_end(out, f);
}

fn push_soun_trak<B>(
    out:        B&,
    entry_tag:  const u8[:],
    codec_box:  const u8[:],
    codec_data: const u8[:],
    stco_off:   u32,
    use_co64:   bool,
) {
    let trak = box_begin(out, "trak");
    let mdia = box_begin(out, "mdia");
    let mdhd = box_begin(out, "mdhd");
    assert(etch::write_u32be(out, 0));
    assert(etch::write_u32be(out, 0));
    assert(etch::write_u32be(out, 0));
    assert(etch::write_u32be(out, 48000));
    assert(etch::write_u32be(out, 240000));
    box_end(out, mdhd);
    let hdlr = box_begin(out, "hdlr");
    assert(etch::write_u32be(out, 0));
    assert(etch::write_u32be(out, 0));
    out.append("soun");
    for _ in 13 { out.push(0); }
    box_end(out, hdlr);
    let minf = box_begin(out, "minf");
    let stbl = box_begin(out, "stbl");
    let stsd = box_begin(out, "stsd");
    assert(etch::write_u32be(out, 0));
    assert(etch::write_u32be(out, 1));
    let ent = box_begin(out, entry_tag);
    for _ in 8 { out.push(0); }
    assert(etch::write_u16be(out, 0)); // version 0
    for _ in 6 { out.push(0); }
    assert(etch::write_u16be(out, 2)); // channels
    assert(etch::write_u16be(out, 16));
    assert(etch::write_u32be(out, 0));
    assert(etch::write_u32be(out, 44100 << 16));
    if codec_box.len == 4 {
        let cb = box_begin(out, codec_box);
        out.append(codec_data);
        box_end(out, cb);
    }
    box_end(out, ent);
    box_end(out, stsd);
    if use_co64 {
        let co = box_begin(out, "co64");
        assert(etch::write_u32be(out, 0));
        assert(etch::write_u32be(out, 1));
        assert(etch::write_u64be(out, stco_off));
        box_end(out, co);
    } else {
        let co = box_begin(out, "stco");
        assert(etch::write_u32be(out, 0));
        assert(etch::write_u32be(out, 1));
        assert(etch::write_u32be(out, stco_off));
        box_end(out, co);
    }
    box_end(out, stbl);
    box_end(out, minf);
    box_end(out, mdia);
    box_end(out, trak);
}

fn test_mp4_fullbox_and_codecs() {
    var buf: u8[..4096] = [];
    push_ftyp(buf, "M4A ", "isomM4A ");
    let moov = box_begin(buf, "moov");
    let mvhd = box_begin(buf, "mvhd");
    assert(etch::write_u32be(buf, 0));
    assert(etch::write_u32be(buf, 0));
    assert(etch::write_u32be(buf, 0));
    assert(etch::write_u32be(buf, 1000));
    assert(etch::write_u32be(buf, 185000));
    box_end(buf, mvhd);

    var btrt: u8[12] = [0, 0, 1, 0, 0, 4, 226, 0, 0, 3, 232, 0]; // avg=256000
    push_soun_trak(buf, "mp4a", "btrt", btrt[..], 0, false);

    let udta = box_begin(buf, "udta");
    let meta_b = box_begin(buf, "meta");
    assert(etch::write_u32be(buf, 0)); // FullBox version+flags
    let ilst = box_begin(buf, "ilst");
    const cp1251_title: u8[6] = [0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2]; // "Привет"
    push_data_item(buf, "\xa9nam", 0, cp1251_title[..]);
    push_data_item(buf, "aART", 1, "Fallback AA");
    const u16_art: u8[4] = [0x04, 0x10, 0x04, 0x11]; // "АБ" UTF-16BE
    push_data_item(buf, "\xa9ART", 2, u16_art[..]);
    push_data_item(buf, "\xa9alb", 1, "Album X");
    push_data_item(buf, "\xa9day", 1, "2026");
    const gnre_rock: u8[2] = [0, 18]; // 18 -> "Rock"
    push_data_item(buf, "gnre", 0, gnre_rock[..]);
    const bpm_128: u8[2] = [0, 128];
    push_data_item(buf, "tmpo", 21, bpm_128[..]);
    const trk_3_11: u8[8] = [0, 0, 0, 3, 0, 11, 0, 0];
    push_data_item(buf, "trkn", 0, trk_3_11[..]);
    const dsk_1_2: u8[6] = [0, 0, 0, 1, 0, 2];
    push_data_item(buf, "disk", 0, dsk_1_2[..]);
    const jpg_bytes: u8[6] = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0];
    push_data_item(buf, "covr", 13, jpg_bytes[..]);
    push_freeform(buf, "com.apple.iTunes", "MBID", "abc-123");
    box_end(buf, ilst);
    box_end(buf, meta_b);
    box_end(buf, udta);
    box_end(buf, moov);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var req = etch::RangeReq { .. };
    var cov: u8[..256] = [];
    assert(etch::mp4_probe_tags(buf[..], buf.len, meta, req, bag, cov) == etch::Status.Ok);
    assert(meta.found && meta.container == etch::ContainerKind.Mp4);
    assert(meta.media_kind == etch::MediaKind.Audio);
    assert(meta.title_slice() == "Привет");
    assert(meta.artist_slice() == "АБ");
    assert(meta.album_artist_slice() == "Fallback AA");
    assert(meta.album_slice() == "Album X");
    assert(meta.year_slice() == "2026");
    assert(meta.genre_slice() == "Rock");
    assert(meta.bpm == 128 && meta.track_num == 3 && meta.track_total == 11);
    assert(meta.disc_num == 1 && meta.disc_total == 2);
    assert(meta.sample_rate_hz == 44100 && meta.channels == 2 && meta.bitrate_kbps == 256);
    assert(meta.duration_ms == 185000);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Jpeg && cov[..] == jpg_bytes[..]);
    let mbid, has_mbid = bag.get_text("----:com.apple.iTunes:MBID");
    assert(has_mbid && mbid == "abc-123");

    // Bare `meta` (no 4-byte FullBox header) + `dOps` Opus 48kHz.
    var opus_buf: u8[..2048] = [];
    push_ftyp(opus_buf, "mp42", "isom");
    let moov2 = box_begin(opus_buf, "moov");
    const dops: u8[11] = [0, 2, 0, 0x38, 0, 0, 0xBB, 0x80, 0, 0, 0];
    push_soun_trak(opus_buf, "Opus", "dOps", dops[..], 0, false);
    let bmeta = box_begin(opus_buf, "meta");
    let bilst = box_begin(opus_buf, "ilst");
    push_data_item(opus_buf, "\xa9nam", 1, "Bare Meta Opus");
    box_end(opus_buf, bilst);
    box_end(opus_buf, bmeta);
    box_end(opus_buf, moov2);

    assert(etch::mp4_probe_tags(opus_buf[..], opus_buf.len, meta, req, bag, cov) == etch::Status.Ok);
    assert(meta.title_slice() == "Bare Meta Opus");
    assert(meta.sample_rate_hz == 48000 && meta.channels == 2);

    // `dfLa` FLAC 96kHz 24-bit.
    var flac_buf: u8[..2048] = [];
    push_ftyp(flac_buf, "mp42", "isom");
    let moov3 = box_begin(flac_buf, "moov");
    var dfla: u8[42] = [0; 42];
    dfla[4] = 0x80; // last=1, type=0 (STREAMINFO)
    dfla[7] = 34;
    dfla[9] = 16; // min_bs=16
    dfla[11] = 16; // max_bs=16
    // sr=96000 (0x17700), ch=2 -> (1<<1), bps=24 -> 23 (0x17):
    // byte10=0x17, byte11=0x70, byte12=(0<<4)|(1<<1)|1 = 0x03, byte13=(7<<4) = 0x70
    dfla[18] = 0x17;
    dfla[19] = 0x70;
    dfla[20] = 0x03;
    dfla[21] = 0x70;
    dfla[25] = 0x01; // 1 sample
    push_soun_trak(flac_buf, "fLaC", "dfLa", dfla[..], 0, false);
    box_end(flac_buf, moov3);
    assert(etch::mp4_probe_tags(flac_buf[..], flac_buf.len, meta, req, bag, cov) == etch::Status.Ok);
    assert(meta.sample_rate_hz == 96000 && meta.channels == 2 && meta.bit_depth == 24);
}

fn test_mp4_need_range_and_overflow() {
    var full: u8[..4096] = [];
    push_ftyp(full, "M4A ", "isom");
    let mdat = box_begin(full, "mdat");
    for _ in 200 { full.push(0xAA); }
    box_end(full, mdat);
    let moov_off = full.len;
    let moov = box_begin(full, "moov");
    push_soun_trak(full, "mp4a", "", "", 0, false);
    let udta = box_begin(full, "udta");
    let meta_b = box_begin(full, "meta");
    assert(etch::write_u32be(full, 0));
    let ilst = box_begin(full, "ilst");
    push_data_item(full, "\xa9nam", 1, "Tail Moov Song");
    const png_cov: u8[12] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    push_data_item(full, "covr", 14, png_cov[..]);
    box_end(full, ilst);
    box_end(full, meta_b);
    box_end(full, udta);
    box_end(full, moov);
    let moov_len = full.len - moov_off;

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var req = etch::RangeReq { .. };
    var cov: u8[..256] = [];

    // Prefix ending mid-mdat triggers NeedRange pointing right to tail moov.
    assert(etch::mp4_probe_tags(full[..80], full.len, meta, req, bag, cov) == etch::Status.NeedRange);
    assert(req.valid && req.offset == moov_off && req.length == moov_len);

    // Prefix ending mid-moov header also triggers exact NeedRange.
    assert(etch::mp4_probe_tags(full[..moov_off + 12], full.len, meta, req, bag, cov) == etch::Status.NeedRange);
    assert(req.valid && req.offset == moov_off && req.length == moov_len);

    // Reading the fetched range extracts title + PNG cover.
    let tail = full[req.offset..req.offset + req.length];
    assert(etch::mp4_read_moov(tail, bag, meta, cov) == etch::Status.Ok);
    assert(meta.title_slice() == "Tail Moov Song" && meta.sample_rate_hz == 44100);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png && cov[..] == png_cov[..]);

    // Cover overflow clears cover_out, sets has_picture=false/None, keeps text + audio + Ok.
    var tiny_cov: u8[..4] = ['x'];
    assert(etch::mp4_read_moov(tail, bag, meta, tiny_cov) == etch::Status.Ok);
    assert(tiny_cov.len == 0 && !meta.has_picture && meta.picture_mime == etch::PictureMime.None);
    assert(meta.title_slice() == "Tail Moov Song" && meta.sample_rate_hz == 44100);

    // Oversized moov > 32 MiB fails closed with UnsupportedFormat.
    var big_hdr: u8[32] = [0; 32];
    let _ = etch::patch_u32be(big_hdr[..], 0, 16);
    big_hdr[4] = 'f'; big_hdr[5] = 't'; big_hdr[6] = 'y'; big_hdr[7] = 'p';
    big_hdr[8] = 'i'; big_hdr[9] = 's'; big_hdr[10] = 'o'; big_hdr[11] = 'm';
    let _ = etch::patch_u32be(big_hdr[..], 16, 40_000_000);
    big_hdr[20] = 'm'; big_hdr[21] = 'o'; big_hdr[22] = 'o'; big_hdr[23] = 'v';
    assert(etch::mp4_probe_tags(big_hdr[..], 50_000_000, meta, req, bag, cov) == etch::Status.UnsupportedFormat);
    assert(etch::mp4_probe_tags("bad", 3, meta, req, bag, cov) == etch::Status.InvalidFormat);
    assert(etch::mp4_probe_tags("ftyp", 32, meta, req, bag, cov) == etch::Status.NeedMore);
}

fn mp4_read_first_stco(src: const u8[:], is_co64: bool) -> u64 {
    let target: const u8[:] = if is_co64 { "co64" } else { "stco" };
    for i in src.len - 16 {
        if src[i] == target[0] && src[i + 1] == target[1] && src[i + 2] == target[2] && src[i + 3] == target[3] {
            if is_co64 {
                let v, _ = etch::read_u64be(src, i + 12);
                return v;
            }
            let v, _ = etch::read_u32be(src, i + 12);
            return v;
        }
    }
    return 0;
}

fn test_mp4_rewrite_and_stco_co64() {
    // 1. Build moov-before-mdat with stco + co64 tracks and a free box inside meta.
    var src: u8[..4096] = [];
    push_ftyp(src, "M4A ", "isom");
    let moov_off = src.len;
    let moov = box_begin(src, "moov");
    let stco_trak_start = src.len;
    push_soun_trak(src, "mp4a", "", "", 0, false);
    push_soun_trak(src, "mp4a", "", "", 0, true);
    let _ = stco_trak_start;
    let udta = box_begin(src, "udta");
    let meta_b = box_begin(src, "meta");
    assert(etch::write_u32be(src, 0));
    let ilst = box_begin(src, "ilst");
    push_data_item(src, "\xa9nam", 1, "Old");
    box_end(src, ilst);
    let fbox = box_begin(src, "free");
    for _ in 64 { src.push(0); }
    box_end(src, fbox);
    box_end(src, meta_b);
    box_end(src, udta);
    box_end(src, moov);

    let mdat_off = src.len;
    let mdat = box_begin(src, "mdat");
    let chunk1_off = src.len;
    src.append("CH1!");
    let chunk2_off = src.len;
    src.append("CH2!");
    box_end(src, mdat);
    let _ = mdat_off;

    // Patch initial stco & co64 offsets pointing to chunk1_off & chunk2_off.
    for i in moov_off..mdat_off - 16 {
        if src[i] == 's' && src[i + 1] == 't' && src[i + 2] == 'c' && src[i + 3] == 'o' {
            assert(etch::patch_u32be(src[..], i + 12, chunk1_off as! u32));
        } else if src[i] == 'c' && src[i + 1] == 'o' && src[i + 2] == '6' && src[i + 3] == '4' {
            assert(etch::patch_u64be(src[..], i + 12, chunk2_off as! u64));
        }
    }

    // Fast path: in-place reuse inside existing meta+free keeps file len and stco/co64 identical.
    var wbag = etch::TagBag { .. };
    var wmeta = etch::TagMeta { .. };
    wmeta.set_title("Fast");
    var out: u8[..4096] = [];
    assert(etch::mp4_rewrite_tags(src[..], wbag, wmeta, etch::PictureMime.None, "", etch::WriteOpts { .. }, out) == etch::Status.Ok);
    assert(out.len == src.len);
    assert(mp4_read_first_stco(out[..], false) == (chunk1_off as! u64));
    assert(mp4_read_first_stco(out[..], true) == (chunk2_off as! u64));

    // Resize path: grow ilst beyond free box with long text + PNG cover -> shifts stco & co64!
    wmeta.set_title("Much Longer Rewritten Title That Forces Moov Growth");
    wmeta.set_artist("Artist Z");
    const png_bytes: u8[10] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 9, 8];
    out.clear();
    assert(etch::mp4_rewrite_tags(src[..], wbag, wmeta, etch::PictureMime.Png, png_bytes[..], etch::WriteOpts { .. }, out) == etch::Status.Ok);
    assert(out.len > src.len);
    let new_c1 = mp4_read_first_stco(out[..], false) as! i64;
    let new_c2 = mp4_read_first_stco(out[..], true) as! i64;
    let delta = out.len - src.len;
    assert(new_c1 == chunk1_off + delta && new_c2 == chunk2_off + delta);
    assert(out[new_c1..new_c1 + 4] == "CH1!" && out[new_c2..new_c2 + 4] == "CH2!");

    var rbag = etch::TagBag { .. };
    var rmeta = etch::TagMeta { .. };
    var rreq = etch::RangeReq { .. };
    var rcov: u8[..256] = [];
    assert(etch::mp4_probe_tags(out[..], out.len, rmeta, rreq, rbag, rcov) == etch::Status.Ok);
    assert(rmeta.title_slice() == "Much Longer Rewritten Title That Forces Moov Growth");
    assert(rmeta.artist_slice() == "Artist Z");
    assert(rmeta.has_picture && rmeta.picture_mime == etch::PictureMime.Png && rcov[..] == png_bytes[..]);

    // Rollback on out.cap overflow.
    var tiny_out: u8[..32] = ['Z'];
    assert(etch::mp4_rewrite_tags(src[..], wbag, wmeta, etch::PictureMime.Png, png_bytes[..], etch::WriteOpts { .. }, tiny_out) == etch::Status.BufferTooSmall);
    assert(tiny_out[..] == "Z");

    // Fail closed with UnsupportedFormat if stco offset would overflow u32.
    var ov_src: u8[..2048] = [];
    push_ftyp(ov_src, "M4A ", "isom");
    let ov_moov = box_begin(ov_src, "moov");
    push_soun_trak(ov_src, "mp4a", "", "", 0xFFFF_FFF0, false);
    box_end(ov_src, ov_moov);
    let ov_mdat = box_begin(ov_src, "mdat");
    ov_src.append("ABCD");
    box_end(ov_src, ov_mdat);
    out.clear();
    assert(etch::mp4_rewrite_tags(ov_src[..], wbag, wmeta, etch::PictureMime.None, "", etch::WriteOpts { .. }, out) == etch::Status.UnsupportedFormat);
    assert(out.len == 0);
}

fn test_mp4_after_mdat_and_heif() {
    // Resize moov-after-mdat keeps stco offsets unchanged.
    var tail_src: u8[..2048] = [];
    push_ftyp(tail_src, "M4A ", "isom");
    let mdat = box_begin(tail_src, "mdat");
    let c_off = tail_src.len;
    tail_src.append("DATA");
    box_end(tail_src, mdat);
    let moov = box_begin(tail_src, "moov");
    push_soun_trak(tail_src, "mp4a", "", "", c_off as! u32, false);
    box_end(tail_src, moov);

    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    meta.set_title("After Mdat Appended Title");
    var out: u8[..2048] = [];
    assert(etch::mp4_rewrite_tags(tail_src[..], bag, meta, etch::PictureMime.None, "", etch::WriteOpts { .. }, out) == etch::Status.Ok);
    assert(mp4_read_first_stco(out[..], false) == (c_off as! u64));

    // HEIC with thumbnail 320x240 + primary 4032x3024 + Exif item (4-byte prefix skip=6 -> "MM\x00\x2A").
    var heic: u8[..2048] = [];
    push_ftyp(heic, "heic", "mif1heic");
    let hmeta = box_begin(heic, "meta");
    assert(etch::write_u32be(heic, 0));
    let pitm = box_begin(heic, "pitm");
    assert(etch::write_u32be(heic, 0));
    assert(etch::write_u16be(heic, 2)); // primary item = 2
    box_end(heic, pitm);
    let iprp = box_begin(heic, "iprp");
    let ipco = box_begin(heic, "ipco");
    let ispe1 = box_begin(heic, "ispe");
    assert(etch::write_u32be(heic, 0));
    assert(etch::write_u32be(heic, 320));
    assert(etch::write_u32be(heic, 240));
    box_end(heic, ispe1);
    let ispe2 = box_begin(heic, "ispe");
    assert(etch::write_u32be(heic, 0));
    assert(etch::write_u32be(heic, 4032));
    assert(etch::write_u32be(heic, 3024));
    box_end(heic, ispe2);
    box_end(heic, ipco);
    let ipma = box_begin(heic, "ipma");
    assert(etch::write_u32be(heic, 0));
    assert(etch::write_u32be(heic, 1)); // entry_count=1
    assert(etch::write_u16be(heic, 2)); // item_ID=2
    heic.push(1); // association_count=1
    heic.push(0x82); // essential=1, prop_idx=2
    box_end(heic, ipma);
    box_end(heic, iprp);

    let iinf = box_begin(heic, "iinf");
    assert(etch::write_u32be(heic, 0));
    assert(etch::write_u16be(heic, 1)); // 1 entry
    let infe = box_begin(heic, "infe");
    assert(etch::write_u32be(heic, 0x02000000)); // v2
    assert(etch::write_u16be(heic, 5)); // item_ID=5
    assert(etch::write_u16be(heic, 0));
    heic.append("Exif");
    heic.push(0);
    box_end(heic, infe);
    box_end(heic, iinf);

    let iloc = box_begin(heic, "iloc");
    assert(etch::write_u32be(heic, 0)); // v0
    heic.push(0x44); // off=4, len=4
    heic.push(0x00); // base=0
    assert(etch::write_u16be(heic, 1)); // item_count=1
    assert(etch::write_u16be(heic, 5)); // item_ID=5
    assert(etch::write_u16be(heic, 0)); // data_ref=0
    assert(etch::write_u16be(heic, 1)); // extent_count=1
    let iloc_off_pos = heic.len;
    assert(etch::write_u32be(heic, 0));
    assert(etch::write_u32be(heic, 18)); // 4B skip + 6B "Exif\0\0" + 8B TIFF header
    box_end(heic, iloc);
    box_end(heic, hmeta);

    let mdat_h = box_begin(heic, "mdat");
    let exif_raw_off = heic.len;
    assert(etch::write_u32be(heic, 6)); // 6 bytes before TIFF ("Exif\0\0")
    heic.append("Exif");
    heic.push(0);
    heic.push(0);
    let tiff_start = heic.len;
    const tiff_mm: u8[8] = ['M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08];
    heic.append(tiff_mm[..]);
    box_end(heic, mdat_h);
    assert(etch::patch_u32be(heic[..], iloc_off_pos, exif_raw_off as! u32));

    let hinfo, hst = etch::mp4_extract_heif_exif(heic[..]);
    assert(hst == etch::Status.Ok);
    assert(hinfo.width == 4032 && hinfo.height == 3024);
    assert(hinfo.has_exif && hinfo.exif_off == tiff_start && hinfo.exif_len == 8);
    assert(heic[hinfo.exif_off..hinfo.exif_off + 4] == "MM\x00\x2A");
}

fn ebml_push_id<B>(out: B&, id: u32) {
    if id <= 0xFF { out.push(id as! u8); }
    else if id <= 0xFFFF { assert(etch::write_u16be(out, id as! u16)); }
    else if id <= 0xFFFFFF { assert(etch::write_u24be(out, id)); }
    else { assert(etch::write_u32be(out, id)); }
}

fn ebml_begin<B>(out: B&, id: u32) -> i64 {
    ebml_push_id(out, id);
    let sz_pos = out.len;
    assert(etch::write_u32be(out, 0));
    return sz_pos;
}

fn ebml_end<B>(out: B&, sz_pos: i64) {
    let plen = (out.len - (sz_pos + 4)) as! u32;
    assert(plen < 0x0FFFFFFF);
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
    else if v <= 0xFFFF { assert(etch::write_u16be(out, v as! u16)); }
    else { assert(etch::write_u32be(out, v as! u32)); }
    ebml_end(out, s);
}

fn test_ebml_full_and_strip() {
    var mkv: u8[..4096] = [];
    let hdr = ebml_begin(mkv, 0x1A45DFA3);
    ebml_push_bytes(mkv, 0x4282, "matroska");
    ebml_end(mkv, hdr);

    let seg = ebml_begin(mkv, 0x18538067);
    let seg_start = mkv.len;

    // Reserve SeekHead with 2 Seek entries (Tags, Attachments) patched after emitting them.
    let sh = ebml_begin(mkv, 0x114D9B74);
    let sk1 = ebml_begin(mkv, 0x4DBB);
    ebml_push_u64(mkv, 0x53AB, 0x1254C367);
    let sk1_pos_off = mkv.len + 5; // 2B ID + 4B size (wait: 0x53AC is 2B ID + 4B sz + 4B u32)
    let _ = sk1_pos_off;
    let sk1_elem = ebml_begin(mkv, 0x53AC);
    let sk1_u32_off = mkv.len;
    assert(etch::write_u32be(mkv, 0));
    ebml_end(mkv, sk1_elem);
    ebml_end(mkv, sk1);

    let sk2 = ebml_begin(mkv, 0x4DBB);
    ebml_push_u64(mkv, 0x53AB, 0x1941A469);
    let sk2_elem = ebml_begin(mkv, 0x53AC);
    let sk2_u32_off = mkv.len;
    assert(etch::write_u32be(mkv, 0));
    ebml_end(mkv, sk2_elem);
    ebml_end(mkv, sk2);
    ebml_end(mkv, sh);

    // Info: CRC-32 + TimecodeScale=500_000 ns + Duration=5000.0 -> 2500 ms + Title + WritingApp.
    let info_e = ebml_begin(mkv, 0x1549A966);
    const dummy_crc: u8[6] = [0xBF, 0x84, 0x11, 0x22, 0x33, 0x44];
    mkv.append(dummy_crc[..]);
    ebml_push_u64(mkv, 0x2AD7B1, 500_000);
    const dur_f64: u8[8] = [0x40, 0xB3, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00];
    ebml_push_bytes(mkv, 0x4489, dur_f64[..]);
    ebml_push_bytes(mkv, 0x7BA9, "Info Fallback");
    ebml_push_bytes(mkv, 0x5741, "etch-mux");
    ebml_end(mkv, info_e);

    // Tracks: Audio (f32 SamplingFreq 48000.0 = 0x473B8000, ch=2, bps=24) + Video (1920x1080).
    let tracks_e = ebml_begin(mkv, 0x1654AE6B);
    let te_aud = ebml_begin(mkv, 0xAE);
    ebml_push_u64(mkv, 0x83, 2);
    ebml_push_bytes(mkv, 0x86, "A_FLAC");
    let aud_e = ebml_begin(mkv, 0xE1);
    const sr_f32: u8[4] = [0x47, 0x3B, 0x80, 0x00]; // 48000.0
    ebml_push_bytes(mkv, 0xB5, sr_f32[..]);
    ebml_push_u64(mkv, 0x9F, 2);
    ebml_push_u64(mkv, 0x6264, 24);
    ebml_end(mkv, aud_e);
    ebml_end(mkv, te_aud);

    let te_vid = ebml_begin(mkv, 0xAE);
    ebml_push_u64(mkv, 0x83, 1);
    let vid_e = ebml_begin(mkv, 0xE0);
    ebml_push_u64(mkv, 0xB0, 1920);
    ebml_push_u64(mkv, 0xBA, 1080);
    ebml_end(mkv, vid_e);
    ebml_end(mkv, te_vid);
    ebml_end(mkv, tracks_e);

    // Cluster dummy payload (prefix cut point!).
    let clus = ebml_begin(mkv, 0x1F43B675);
    let head_cut = mkv.len + 16;
    for _ in 64 { mkv.push(0x55); }
    ebml_end(mkv, clus);

    // Trailing Tags + Attachments.
    let tags_off = mkv.len;
    assert(etch::patch_u32be(mkv[..], sk1_u32_off, (tags_off - seg_start) as! u32));
    let tags_e = ebml_begin(mkv, 0x1254C367);
    let tag_e = ebml_begin(mkv, 0x7373);
    let st1 = ebml_begin(mkv, 0x67C8);
    ebml_push_bytes(mkv, 0x45A3, "TITLE");
    ebml_push_bytes(mkv, 0x4487, "Kometa Live");
    let st2 = ebml_begin(mkv, 0x67C8);
    ebml_push_bytes(mkv, 0x45A3, "CUSTOM_KEY");
    ebml_push_bytes(mkv, 0x4487, "nested-ok");
    let st3 = ebml_begin(mkv, 0x67C8);
    let st4 = ebml_begin(mkv, 0x67C8);
    ebml_push_bytes(mkv, 0x45A3, "DEPTH4_OK");
    ebml_push_bytes(mkv, 0x4487, "kept");
    let st5 = ebml_begin(mkv, 0x67C8); // depth 5 skipped safely
    ebml_push_bytes(mkv, 0x45A3, "TOO_DEEP");
    ebml_push_bytes(mkv, 0x4487, "ignored");
    ebml_end(mkv, st5);
    ebml_end(mkv, st4);
    ebml_end(mkv, st3);
    ebml_end(mkv, st2);
    ebml_end(mkv, st1);

    let st_art = ebml_begin(mkv, 0x67C8);
    ebml_push_bytes(mkv, 0x45A3, "ARTIST");
    ebml_push_bytes(mkv, 0x4487, "Kino");
    ebml_end(mkv, st_art);
    let st_aa = ebml_begin(mkv, 0x67C8);
    ebml_push_bytes(mkv, 0x45A3, "ALBUM_ARTIST");
    ebml_push_bytes(mkv, 0x4487, "Various");
    ebml_end(mkv, st_aa);
    let st_dt = ebml_begin(mkv, 0x67C8);
    ebml_push_bytes(mkv, 0x45A3, "DATE_RECORDED");
    ebml_push_bytes(mkv, 0x4487, "1988");
    ebml_end(mkv, st_dt);
    let st_pn = ebml_begin(mkv, 0x67C8);
    ebml_push_bytes(mkv, 0x45A3, "PART_NUMBER");
    ebml_push_bytes(mkv, 0x4487, "4/12");
    ebml_end(mkv, st_pn);
    ebml_end(mkv, tag_e);
    ebml_end(mkv, tags_e);
    let _ = tags_e;

    let atts_off = mkv.len;
    assert(etch::patch_u32be(mkv[..], sk2_u32_off, (atts_off - seg_start) as! u32));
    let atts_e = ebml_begin(mkv, 0x1941A469);
    let af1 = ebml_begin(mkv, 0x61A7);
    ebml_push_bytes(mkv, 0x466E, "back.jpg");
    ebml_push_bytes(mkv, 0x4660, "image/jpeg");
    const back_jpg: u8[4] = [0xFF, 0xD8, 0xFF, 0xE0];
    ebml_push_bytes(mkv, 0x465C, back_jpg[..]);
    ebml_end(mkv, af1);
    let af2 = ebml_begin(mkv, 0x61A7);
    ebml_push_bytes(mkv, 0x466E, "cover.png");
    ebml_push_bytes(mkv, 0x4660, "image/png");
    const front_png: u8[10] = [0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 7, 7];
    ebml_push_bytes(mkv, 0x465C, front_png[..]);
    ebml_end(mkv, af2);
    ebml_end(mkv, atts_e);
    ebml_end(mkv, seg);

    // 1. Prefix NeedRange from SeekHead.
    var bag = etch::TagBag { .. };
    var meta = etch::TagMeta { .. };
    var req = etch::RangeReq { .. };
    var cov: u8[..256] = [];
    assert(etch::ebml_probe_tags(mkv[..head_cut], mkv.len, meta, req, bag, cov) == etch::Status.NeedRange);
    assert(req.valid && req.offset == tags_off);
    assert(meta.sample_rate_hz == 48000 && meta.channels == 2 && meta.bit_depth == 24);
    assert(meta.duration_ms == 2500 && meta.width == 1920 && meta.height == 1080);

    // Feed fetched range to ebml_read_elements -> populates Tags + front cover.png.
    assert(etch::ebml_read_elements(mkv[req.offset..req.offset + req.length], bag, meta, cov) == etch::Status.Ok);
    assert(meta.title_slice() == "Kometa Live" && meta.artist_slice() == "Kino");
    assert(meta.album_artist_slice() == "Various" && meta.year_slice() == "1988");
    assert(meta.track_num == 4 && meta.track_total == 12);
    let cv, ok_cv = bag.get_text("CUSTOM_KEY");
    assert(ok_cv && cv == "nested-ok");
    let d4v, ok_d4 = bag.get_text("DEPTH4_OK");
    assert(ok_d4 && d4v == "kept");
    let _, ok_deep = bag.get_text("TOO_DEEP");
    assert(!ok_deep);
    assert(meta.has_picture && meta.picture_mime == etch::PictureMime.Png && cov[..] == front_png[..]);

    // 2. Cover overflow safety on full MKV.
    var tiny_cov: u8[..4] = ['q'];
    assert(etch::ebml_probe_tags(mkv[..], mkv.len, meta, req, bag, tiny_cov) == etch::Status.Ok);
    assert(tiny_cov.len == 0 && !meta.has_picture && meta.picture_mime == etch::PictureMime.None);
    assert(meta.title_slice() == "Kometa Live");

    // 3. Find spans + strip in place with Void (0xEC), then re-read.
    var spans: etch::PatchSpan[..8] = [];
    assert(etch::ebml_find_tag_spans(mkv[..], spans) == etch::Status.Ok);
    assert(spans.len == 2 && spans[0].offset == tags_off && spans[1].offset == atts_off);
    assert(etch::ebml_strip_tags_in_place(mkv[..]) == etch::Status.Ok);
    assert(mkv[tags_off] == 0xEC && mkv[atts_off] == 0xEC);

    assert(etch::ebml_probe_tags(mkv[..], mkv.len, meta, req, bag, cov) == etch::Status.Ok);
    assert(meta.sample_rate_hz == 48000 && meta.duration_ms == 2500 && meta.width == 1920);
    let _, has_stripped_title = bag.get_text("TITLE");
    let _, has_stripped_art = bag.get_text("ARTIST");
    let _, has_stripped_wrt = bag.get_text("WritingApp");
    assert(meta.title_len == 0 && meta.artist_len == 0 && meta.encoder_len == 0);
    assert(!meta.has_picture && !has_stripped_title && !has_stripped_art && !has_stripped_wrt);
}

fn ::main() {
    test_mp4_fullbox_and_codecs();
    test_mp4_need_range_and_overflow();
    test_mp4_rewrite_and_stco_co64();
    test_mp4_after_mdat_and_heif();
    test_ebml_full_and_strip();
    print("mp4 ebml tests ok\n");
}
