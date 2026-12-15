// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Core status codes, enums, bounded summary metadata, and Sans-IO request types.
namespace etch;

import std;

// Result status returned by Sans-IO parsers, writers, and range probes.
enum Status {
    Ok,
    NeedMore,
    NeedRange,
    InvalidFormat,
    CorruptedData,
    BufferTooSmall,
    UnsupportedFormat,
}

// Returns true when `s` is `Status.Ok`.
inline fn ok(s: Status) -> bool {
    return s == Status.Ok;
}

// High-level media classification for parsed containers.
enum MediaKind {
    Unknown,
    Audio,
    Image,
    Video,
}

// Container or metadata format identifier.
enum ContainerKind {
    Unknown,
    Id3v2,
    Id3v1,
    Mp3Adts,
    Flac,
    Ogg,
    Mp4,
    Wav,
    Webm,
    Jpeg,
    Png,
    Webp,
    Tiff,
    Aiff,
    Ape,
    Asf,
    Gif,
    Svg,
    Jxl,
}

// Embedded cover art or image MIME classification.
enum PictureMime {
    None,
    Jpeg,
    Png,
    Webp,
    Gif,
    Bmp,
    Svg,
    Other,
}

// Returns the canonical lowercase MIME string for `pm` (empty for None/Other).
fn mime_str(pm: PictureMime) -> const u8[:] {
    return match pm {
        Jpeg => "image/jpeg",
        Png => "image/png",
        Webp => "image/webp",
        Gif => "image/gif",
        Bmp => "image/bmp",
        Svg => "image/svg+xml",
        _ => "",
    };
}

// ID3v2 APIC / FLAC PICTURE picture-type constants.
const PIC_OTHER:              u8 = 0;
const PIC_FILE_ICON_32:       u8 = 1;
const PIC_FILE_ICON_OTHER:    u8 = 2;
const PIC_FRONT_COVER:        u8 = 3;
const PIC_BACK_COVER:         u8 = 4;
const PIC_LEAFLET_PAGE:       u8 = 5;
const PIC_MEDIA:              u8 = 6;
const PIC_LEAD_ARTIST:        u8 = 7;
const PIC_ARTIST:             u8 = 8;
const PIC_CONDUCTOR:          u8 = 9;
const PIC_BAND:               u8 = 10;
const PIC_COMPOSER:           u8 = 11;
const PIC_LYRICIST:           u8 = 12;
const PIC_RECORDING_LOC:      u8 = 13;
const PIC_DURING_RECORDING:   u8 = 14;
const PIC_DURING_PERFORMANCE: u8 = 15;
const PIC_SCREEN_CAPTURE:     u8 = 16;
const PIC_BRIGHT_FISH:        u8 = 17;
const PIC_ILLUSTRATION:       u8 = 18;
const PIC_BAND_LOGO:          u8 = 19;
const PIC_PUBLISHER_LOGO:     u8 = 20;

const META_TEXT_CAP: i64 = 128;
const META_YEAR_CAP: i64 = 16;

// Returns the largest byte count <= max_bytes that does not split a UTF-8 sequence.
//
// Example:
//   utf8_trunc_len("Привет", 3) == 2 // "П" is 2 bytes; "р" starts at byte 2
checkfree fn utf8_trunc_len(src: const u8[:], max_bytes: i64) -> i64 {
    if max_bytes <= 0 {
        return 0;
    }
    if src.len <= max_bytes {
        return src.len;
    }
    var end: i64 = max_bytes;
    if (src[end] & 0xC0) == 0x80 {
        var back: i64 = 0;
        while end > 0 && back < 3 && (src[end] & 0xC0) == 0x80 {
            end -= 1;
            back += 1;
        }
        guard end >= 0 && end < src.len else {
            return max_bytes;
        }
        if (src[end] & 0xC0) == 0x80 {
            return max_bytes;
        }
        let b0 = src[end];
        var seq_len: i64 = 1;
        if (b0 & 0xE0) == 0xC0 {
            seq_len = 2;
        } else if (b0 & 0xF0) == 0xE0 {
            seq_len = 3;
        } else if (b0 & 0xF8) == 0xF0 {
            seq_len = 4;
        }
        if end + seq_len > max_bytes {
            return end;
        }
    }
    return max_bytes;
}

// Copies UTF-8 bytes from `src` into bounded destination `dst` (max 255 bytes)
// without splitting a multi-byte UTF-8 character, returning the copied length.
fn copy_bounded_utf8(dst: u8[:], src: const u8[:]) -> u8 {
    let cap = min(dst.len, 255);
    let n = utf8_trunc_len(src, cap);
    if n > 0 && n <= dst.len && n <= src.len {
        dst[..n].copy_from(src[..n]);
        return n as! u8;
    }
    return 0;
}

// Returns `buf[..min(len, buf.len)]`.
inline fn bounded_slice(buf: const u8[:], len: u8) -> const u8[:] {
    let n = min(len as i64, buf.len);
    guard n >= 0 && n <= buf.len else { return buf; }
    return buf[..n];
}

// Bounded POD summary metadata across audio, video, and image containers.
struct TagMeta {
    title:            u8[128]       = [0; 128],
    title_len:        u8            = 0,
    artist:           u8[128]       = [0; 128],
    artist_len:       u8            = 0,
    album:            u8[128]       = [0; 128],
    album_len:        u8            = 0,
    album_artist:     u8[128]       = [0; 128],
    album_artist_len: u8            = 0,
    genre:            u8[128]       = [0; 128],
    genre_len:        u8            = 0,
    year:             u8[16]        = [0; 16],
    year_len:         u8            = 0,
    comment:          u8[128]       = [0; 128],
    comment_len:      u8            = 0,
    encoder:          u8[128]       = [0; 128],
    encoder_len:      u8            = 0,
    station:          u8[128]       = [0; 128],
    station_len:      u8            = 0,
    track_num:        u16           = 0,
    track_total:      u16           = 0,
    disc_num:         u16           = 0,
    disc_total:       u16           = 0,
    bpm:              u16           = 0,
    sample_rate_hz:   u32           = 0,
    channels:         u8            = 0,
    bit_depth:        u8            = 0,
    bitrate_kbps:     u32           = 0,
    duration_ms:      u64           = 0,
    width:            u32           = 0,
    height:           u32           = 0,
    orientation:      u8            = 0,
    picture_mime:     PictureMime   = PictureMime.None,
    container:        ContainerKind = ContainerKind.Unknown,
    media_kind:       MediaKind     = MediaKind.Unknown,
    has_picture:      bool          = false,
    has_exif:         bool          = false,
    has_gps:          bool          = false,
    has_xmp:          bool          = false,
    has_icc:          bool          = false,
    found:            bool          = false,
}

// Resets all fields of `m` to their defaults.
inline fn clear(m: TagMeta&) {
    m = TagMeta { .. };
}

inline fn title_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.title, m.title_len);
}

inline fn artist_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.artist, m.artist_len);
}

inline fn album_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.album, m.album_len);
}

inline fn album_artist_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.album_artist, m.album_artist_len);
}

inline fn genre_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.genre, m.genre_len);
}

inline fn year_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.year, m.year_len);
}

inline fn comment_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.comment, m.comment_len);
}

inline fn encoder_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.encoder, m.encoder_len);
}

inline fn station_slice(m: const TagMeta&) -> const u8[:] {
    return bounded_slice(m.station, m.station_len);
}

inline fn set_title(m: TagMeta&, s: const u8[:]) {
    m.title_len = copy_bounded_utf8(m.title[..], s);
}

inline fn set_artist(m: TagMeta&, s: const u8[:]) {
    m.artist_len = copy_bounded_utf8(m.artist[..], s);
}

inline fn set_album(m: TagMeta&, s: const u8[:]) {
    m.album_len = copy_bounded_utf8(m.album[..], s);
}

inline fn set_album_artist(m: TagMeta&, s: const u8[:]) {
    m.album_artist_len = copy_bounded_utf8(m.album_artist[..], s);
}

inline fn set_genre(m: TagMeta&, s: const u8[:]) {
    m.genre_len = copy_bounded_utf8(m.genre[..], s);
}

inline fn set_year(m: TagMeta&, s: const u8[:]) {
    m.year_len = copy_bounded_utf8(m.year[..], s);
}

inline fn set_comment(m: TagMeta&, s: const u8[:]) {
    m.comment_len = copy_bounded_utf8(m.comment[..], s);
}

inline fn set_encoder(m: TagMeta&, s: const u8[:]) {
    m.encoder_len = copy_bounded_utf8(m.encoder[..], s);
}

inline fn set_station(m: TagMeta&, s: const u8[:]) {
    m.station_len = copy_bounded_utf8(m.station[..], s);
}

// Byte-range request returned when a Sans-IO parser requires a non-contiguous slice (e.g. tail moov).
struct RangeReq {
    offset: i64  = 0,
    length: i64  = 0,
    valid:  bool = false,
}

// Options controlling tag rewriting and privacy-metadata stripping.
struct WriteOpts {
    preserve_unknown: bool = true,
    strip_privacy:    bool = false,
    strip_gps_only:   bool = false,
    prefer_in_place:  bool = true,
    id3_padding:      i64  = 1024,
}

// In-place patch span describing a replacement slice inside a separate patch payload buffer.
struct PatchSpan {
    offset:   i64 = 0,
    old_len:  i64 = 0,
    data_off: i64 = 0,
    data_len: i64 = 0,
}
