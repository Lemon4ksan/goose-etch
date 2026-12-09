// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose zero-allocation ID3v1 / ID3v1.1 footer parser, stripper, and writer.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;

const ID3V1_TAG_LEN:          i64         = 128;
const ID3V1_MAGIC:            const u8[:] = "TAG";
const ID3V1_FIELD_LEN:        i64         = 30;
const ID3V1_YEAR_LEN:         i64         = 4;
const ID3V1_COMMENT_V11_LEN:  i64         = 28;
const ID3V1_TRACK_MARKER_OFF: i64         = 125;
const ID3V1_TRACK_BYTE_OFF:   i64         = 126;
const ID3V1_GENRE_OFF:        i64         = 127;
const ID3V1_GENRE_MAX:        i64         = 191;
const ID3V1_GENRE_UNKNOWN:    u8          = 255;

// Standard ID3v1 (0..79) and Winamp extension (80..191) genre names.
const ID3V1_GENRES: const u8[:][192] = [
    // 0..15
    "Blues", "Classic Rock", "Country", "Dance", "Disco", "Funk", "Grunge", "Hip-Hop",
    "Jazz", "Metal", "New Age", "Oldies", "Other", "Pop", "R&B", "Rap",
    // 16..31
    "Reggae", "Rock", "Techno", "Industrial", "Alternative", "Ska", "Death Metal", "Pranks",
    "Soundtrack", "Euro-Techno", "Ambient", "Trip-Hop", "Vocal", "Jazz+Funk", "Fusion", "Trance",
    // 32..47
    "Classical", "Instrumental", "Acid", "House", "Game", "Sound Clip", "Gospel", "Noise",
    "AlternRock", "Bass", "Soul", "Punk", "Space", "Meditative", "Instrumental Pop", "Instrumental Rock",
    // 48..63
    "Ethnic", "Gothic", "Darkwave", "Techno-Industrial", "Electronic", "Pop-Folk", "Eurodance", "Dream",
    "Southern Rock", "Comedy", "Cult", "Gangsta", "Top 40", "Christian Rap", "Pop/Funk", "Jungle",
    // 64..79
    "Native American", "Cabaret", "New Wave", "Psychedelic", "Rave", "Showtunes", "Trailer", "Lo-Fi",
    "Tribal", "Acid Punk", "Acid Jazz", "Polka", "Retro", "Musical", "Rock & Roll", "Hard Rock",
    // 80..95
    "Folk", "Folk-Rock", "National Folk", "Swing", "Fast Fusion", "Bebop", "Latin", "Revival",
    "Celtic", "Bluegrass", "Avantgarde", "Gothic Rock", "Progressive Rock", "Psychedelic Rock", "Symphonic Rock", "Slow Rock",
    // 96..111
    "Big Band", "Chorus", "Easy Listening", "Acoustic", "Humour", "Speech", "Chanson", "Opera",
    "Chamber Music", "Sonata", "Symphony", "Booty Bass", "Primus", "Porn Groove", "Satire", "Slow Jam",
    // 112..127
    "Club", "Tango", "Samba", "Folklore", "Ballad", "Power Ballad", "Rhythmic Soul", "Freestyle",
    "Duet", "Punk Rock", "Drum Solo", "A Cappella", "Euro-House", "Dance Hall", "Goa", "Drum & Bass",
    // 128..143
    "Club-House", "Hardcore Techno", "Terror", "Indie", "BritPop", "Negerpunk", "Polsk Punk", "Beat",
    "Christian Gangsta Rap", "Heavy Metal", "Black Metal", "Crossover", "Contemporary Christian", "Christian Rock", "Merengue", "Salsa",
    // 144..159
    "Thrash Metal", "Anime", "Jpop", "Synthpop", "Abstract", "Art Rock", "Baroque", "Bhangra",
    "Big Beat", "Breakbeat", "Chillout", "Downtempo", "Dub", "EBM", "Eclectic", "Electro",
    // 160..175
    "Electroclash", "Emo", "Experimental", "Garage", "Global", "IDM", "Illbient", "Industro-Goth",
    "Jam Band", "Krautrock", "Leftfield", "Lounge", "Math Rock", "New Romantic", "Nu-Breakz", "Post-Punk",
    // 176..191
    "Post-Rock", "Psytrance", "Shoegaze", "Space Rock", "Trop Rock", "World Music", "Neoclassical", "Audiobook",
    "Audio Theatre", "Neue Deutsche Welle", "Podcast", "Indie Rock", "G-Funk", "Dubstep", "Garage Rock", "Psybient",
];

// Returns true iff `src` ends with a 128-byte ID3v1 / ID3v1.1 `"TAG"` footer.
//
// Example:
//   id3v1_has_footer(mp3_with_tag) == true
checkfree fn id3v1_has_footer(src: const u8[:]) -> bool {
    guard src.len >= ID3V1_TAG_LEN else { return false; }
    let off = src.len - ID3V1_TAG_LEN;
    return src[off] == 'T' && src[off + 1] == 'A' && src[off + 2] == 'G';
}

// Returns the length of `src` with any trailing 128-byte ID3v1 footer removed
// (`src.len - 128` when `id3v1_has_footer(src)` is true, otherwise `src.len`).
checkfree fn id3v1_strip_len(src: const u8[:]) -> i64 {
    if id3v1_has_footer(src) {
        return src.len - ID3V1_TAG_LEN;
    }
    return src.len;
}

checkfree fn id3v1_trim_field(s: const u8[:]) -> const u8[:] {
    let up_to_nul = trim_before_nul(s);
    var end = up_to_nul.len;
    while end > 0 && up_to_nul[end - 1] == ' ' {
        end -= 1;
    }
    return up_to_nul[..end];
}

fn id3v1_bag_has_any(
    bag: const TagBag&,
    k0:  const u8[:],
    k1:  const u8[:] = "",
    k2:  const u8[:] = "",
    k3:  const u8[:] = "",
    k4:  const u8[:] = "",
) -> bool {
    let _, ok0 = bag.get_text(k0);
    if ok0 { return true; }
    if k1.len > 0 {
        let _, ok1 = bag.get_text(k1);
        if ok1 { return true; }
    }
    if k2.len > 0 {
        let _, ok2 = bag.get_text(k2);
        if ok2 { return true; }
    }
    if k3.len > 0 {
        let _, ok3 = bag.get_text(k3);
        if ok3 { return true; }
    }
    if k4.len > 0 {
        let _, ok4 = bag.get_text(k4);
        if ok4 { return true; }
    }
    return false;
}

fn id3v1_push_u8_dec(v: u8, out: u8[..8]&) {
    out.clear();
    if v >= 100 {
        out.push('0' + (v / 100));
    }
    if v >= 10 {
        out.push('0' + ((v / 10) % 10));
    }
    out.push('0' + (v % 10));
}

fn id3v1_normalize_field(raw: const u8[:], tmp: u8[..256]&) -> const u8[:] {
    tmp.clear();
    let trimmed = id3v1_trim_field(raw);
    if trimmed.len == 0 {
        return "";
    }
    if !cp1251_normalize_text(trimmed, tmp) {
        tmp.clear();
        return "";
    }
    return tmp[..];
}

// Parses a trailing 128-byte ID3v1 / ID3v1.1 `"TAG"` footer into missing fields of `bag` and `meta`.
// Applies CP1251/mojibake normalization, ID3v1.1 track extraction (`buf[125]==0 && buf[126]!=0`),
// and Winamp `0..191` genre mapping. Leaves higher-precedence tags already present untouched.
//
// Example:
//   let st = id3v1_parse_into(mp3_bytes, bag, meta);
fn id3v1_parse_into(src: const u8[:], bag: TagBag&, meta: TagMeta&) -> Status {
    guard id3v1_has_footer(src) else { return Status.InvalidFormat; }
    let tag = src[src.len - ID3V1_TAG_LEN..src.len];
    var tmp: u8[..256] = [];
    let title = id3v1_normalize_field(tag[3..33], tmp);
    if title.len > 0 {
        if meta.title_len == 0 {
            meta.set_title(title);
            meta.found = true;
        }
        if !id3v1_bag_has_any(bag, "TITLE", "TIT2", "TT2") {
            guard bag.set_text("TITLE", title) else { return Status.BufferTooSmall; }
        }
    }

    let artist = id3v1_normalize_field(tag[33..63], tmp);
    if artist.len > 0 {
        if meta.artist_len == 0 {
            meta.set_artist(artist);
            meta.found = true;
        }
        if !id3v1_bag_has_any(bag, "ARTIST", "TPE1", "TP1") {
            guard bag.set_text("ARTIST", artist) else { return Status.BufferTooSmall; }
        }
    }

    let album = id3v1_normalize_field(tag[63..93], tmp);
    if album.len > 0 {
        if meta.album_len == 0 {
            meta.set_album(album);
            meta.found = true;
        }
        if !id3v1_bag_has_any(bag, "ALBUM", "TALB", "TAL") {
            guard bag.set_text("ALBUM", album) else { return Status.BufferTooSmall; }
        }
    }

    let year = id3v1_normalize_field(tag[93..97], tmp);
    if year.len > 0 {
        if meta.year_len == 0 {
            meta.set_year(year);
            meta.found = true;
        }
        if !id3v1_bag_has_any(bag, "YEAR", "DATE", "TDRC", "TYER", "TYE") {
            guard bag.set_text("YEAR", year) else { return Status.BufferTooSmall; }
        }
    }

    let is_v11 = tag[ID3V1_TRACK_MARKER_OFF] == 0 && tag[ID3V1_TRACK_BYTE_OFF] != 0;
    let cmt_end = if is_v11 { 97 + ID3V1_COMMENT_V11_LEN } else { 97 + ID3V1_FIELD_LEN };
    let comment = id3v1_normalize_field(tag[97..cmt_end], tmp);
    if comment.len > 0 {
        if meta.comment_len == 0 {
            meta.set_comment(comment);
            meta.found = true;
        }
        if !id3v1_bag_has_any(bag, "COMMENT", "COMM", "COM") {
            guard bag.set_text("COMMENT", comment) else { return Status.BufferTooSmall; }
        }
    }

    if is_v11 {
        let trk = tag[ID3V1_TRACK_BYTE_OFF];
        if meta.track_num == 0 {
            meta.track_num = trk;
            meta.found = true;
        }
        if !id3v1_bag_has_any(bag, "TRACKNUMBER", "TRCK", "TRK") {
            var trk_buf: u8[..8] = [];
            id3v1_push_u8_dec(trk, trk_buf);
            guard bag.set_text("TRACKNUMBER", trk_buf[..]) else { return Status.BufferTooSmall; }
        }
    }

    let genre_idx: i64 = tag[ID3V1_GENRE_OFF];
    if genre_idx <= ID3V1_GENRE_MAX {
        let g_name = ID3V1_GENRES[genre_idx];
        if meta.genre_len == 0 {
            meta.set_genre(g_name);
            meta.found = true;
        }
        if !id3v1_bag_has_any(bag, "GENRE", "TCON", "TCO") {
            guard bag.set_text("GENRE", g_name) else { return Status.BufferTooSmall; }
        }
    }

    if meta.container == ContainerKind.Unknown {
        meta.container = ContainerKind.Id3v1;
    }
    if meta.media_kind == MediaKind.Unknown {
        meta.media_kind = MediaKind.Audio;
    }
    return Status.Ok;
}

fn id3v1_push_padded_field<B>(s: const u8[:], width: i64, out: B&) {
    let n = utf8_trunc_len(s, width);
    if n > 0 {
        out.append(s[..n]);
    }
    for _ in (width - n) {
        out.push(0);
    }
}

fn id3v1_lookup_genre(name: const u8[:]) -> u8 {
    if name.len == 0 {
        return ID3V1_GENRE_UNKNOWN;
    }
    for i in (ID3V1_GENRE_MAX + 1) {
        if ascii_ieq(name, ID3V1_GENRES[i]) {
            return i as! u8;
        }
    }
    return ID3V1_GENRE_UNKNOWN;
}

// Appends a 128-byte ID3v1 / ID3v1.1 `"TAG"` footer built from `meta` onto `out`.
// Uses ID3v1.1 layout (`buf[125]==0 && buf[126]==track`) when `1 <= meta.track_num <= 255`.
// Rolls `out` back via `defer` and returns `Status.BufferTooSmall` if `out.cap` is insufficient.
//
// Example:
//   let st = id3v1_append(meta, out);
fn id3v1_append<B>(meta: const TagMeta&, out: B&) -> Status {
    let start_len = out.len;
    var committed = false;
    defer if !committed {
        out.resize(start_len);
    }

    guard out.cap - out.len >= ID3V1_TAG_LEN else { return Status.BufferTooSmall; }

    out.append(ID3V1_MAGIC);
    id3v1_push_padded_field(meta.title_slice(), ID3V1_FIELD_LEN, out);
    id3v1_push_padded_field(meta.artist_slice(), ID3V1_FIELD_LEN, out);
    id3v1_push_padded_field(meta.album_slice(), ID3V1_FIELD_LEN, out);
    id3v1_push_padded_field(meta.year_slice(), ID3V1_YEAR_LEN, out);

    if meta.track_num > 0 && meta.track_num <= 255 {
        id3v1_push_padded_field(meta.comment_slice(), ID3V1_COMMENT_V11_LEN, out);
        out.push(0);
        out.push(meta.track_num as! u8);
    } else {
        id3v1_push_padded_field(meta.comment_slice(), ID3V1_FIELD_LEN, out);
    }

    out.push(id3v1_lookup_genre(meta.genre_slice()));
    committed = true;
    return Status.Ok;
}
