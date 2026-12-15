// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Bounded, zero-heap key/value tag container and Pod metadata mapper.
namespace etch;

import std;
import core.types;
import core.encoding;

const BAG_MAX_FIELDS: i64 = 128;
const BAG_ARENA_CAP:  i64 = 24576;
const BAG_MAX_PICS:   i64 = 16;

// Arena index span for one key/value field stored inside `TagBag`.
struct Field {
    key_off: u16 = 0,
    key_len: u16 = 0,
    val_off: u16 = 0,
    val_len: u16 = 0,
}

// Bounded image/cover-art descriptor stored inside `TagBag`.
struct PicMeta {
    mime:     PictureMime = PictureMime.None,
    pic_type: u8          = PIC_OTHER,
    width:    u32         = 0,
    height:   u32         = 0,
    data_off: i64         = 0,
    data_len: i64         = 0,
}

// Bounded zero-heap tag collection (~26 KiB) holding up to 128 key/value fields and 16 pictures.
root struct TagBag {
    fields:    Field[..128]  = [],
    arena:     u8[..24576]   = [],
    pics:      PicMeta[..16] = [],
    truncated: bool          = false,
}

// Removes all text fields and pictures from `bag`.
inline fn clear(bag: TagBag&) {
    bag.fields.clear();
    bag.arena.clear();
    bag.pics.clear();
    bag.truncated = false;
}

// Removes all picture entries from `bag` while keeping text fields intact.
inline fn clear_pictures(bag: TagBag&) {
    bag.pics.clear();
}

// Returns the number of key/value fields currently stored in `bag`.
inline fn count(bag: const TagBag&) -> i64 {
    return bag.fields.len;
}

// Returns the number of picture descriptors stored in `bag`.
inline fn pic_count(bag: const TagBag&) -> i64 {
    return bag.pics.len;
}

// Returns a slice of field `idx`'s key (or empty if `idx` is out of range).
fn key_at(bag: const TagBag&, idx: i64) -> const u8[:] {
    guard idx >= 0 && idx < bag.fields.len else { return ""; }
    let f = bag.fields[idx];
    let start: i64 = f.key_off;
    let end:   i64 = start + f.key_len;
    guard start >= 0 && start <= end && end <= bag.arena.len else { return ""; }
    return bag.arena[start..end];
}

// Returns a slice of field `idx`'s value (or empty if `idx` is out of range).
fn val_at(bag: const TagBag&, idx: i64) -> const u8[:] {
    guard idx >= 0 && idx < bag.fields.len else { return ""; }
    let f = bag.fields[idx];
    let start: i64 = f.val_off;
    let end:   i64 = start + f.val_len;
    guard start >= 0 && start <= end && end <= bag.arena.len else { return ""; }
    return bag.arena[start..end];
}

// Returns the picture descriptor at `idx`, or `(PicMeta { .. }, false)` if out of range.
fn pic_at(bag: const TagBag&, idx: i64) -> PicMeta, bool {
    guard idx >= 0 && idx < bag.pics.len else { return PicMeta { .. }, false; }
    return bag.pics[idx], true;
}

fn bag_find_key(bag: const TagBag&, key: const u8[:]) -> i64, bool {
    for i in bag.fields.len {
        if ascii_ieq(bag.key_at(i), key) {
            return i, true;
        }
    }
    return -1, false;
}

// Looks up `key` case-insensitively in `bag`, returning `(value_slice, true)` if present.
fn get_text(bag: const TagBag&, key: const u8[:]) -> const u8[:], bool {
    let idx, found = bag_find_key(bag, key);
    guard found else { return "", false; }
    return bag.val_at(idx), true;
}

// Returns the number of fields matching `key` case-insensitively.
fn count_key(bag: const TagBag&, key: const u8[:]) -> i64 {
    var n: i64 = 0;
    for i in bag.fields.len {
        if ascii_ieq(bag.key_at(i), key) {
            n += 1;
        }
    }
    return n;
}

// Returns the `nth` (0-based) value matching `key` case-insensitively, or `("", false)`.
fn get_text_nth(bag: const TagBag&, key: const u8[:], nth: i64) -> const u8[:], bool {
    guard nth >= 0 else { return "", false; }
    var seen: i64 = 0;
    for i in bag.fields.len {
        if ascii_ieq(bag.key_at(i), key) {
            if seen == nth {
                return bag.val_at(i), true;
            }
            seen += 1;
        }
    }
    return "", false;
}

fn bag_replace_val(bag: TagBag&, idx: i64, val: const u8[:]) -> bool {
    guard idx >= 0 && idx < bag.fields.len else { return false; }
    let f = bag.fields[idx];
    let old_len: i64 = f.val_len;
    let new_len: i64 = val.len;
    let delta:   i64 = new_len - old_len;
    guard delta <= bag.arena.cap - bag.arena.len else { return false; }

    let val_start:     i64 = f.val_off;
    let old_end:       i64 = val_start + old_len;
    let old_arena_len: i64 = bag.arena.len;
    guard val_start >= 0 && val_start <= old_end && old_end <= old_arena_len else { return false; }
    let tail_len: i64 = old_arena_len - old_end;

    if delta > 0 {
        let new_arena_len = old_arena_len + delta;
        guard new_arena_len <= bag.arena.cap else { return false; }
        bag.arena.resize(new_arena_len, 0);
        for step in tail_len {
            let j = tail_len - 1 - step;
            let src_i = old_end + j;
            let dst_i = old_end + delta + j;
            guard src_i >= 0 && src_i < bag.arena.len && dst_i >= 0 && dst_i < bag.arena.len else {
                return false;
            }
            bag.arena[dst_i] = bag.arena[src_i];
        }
    } else if delta < 0 {
        for j in tail_len {
            let src_i = old_end + j;
            let dst_i = old_end + delta + j;
            guard src_i >= 0 && src_i < bag.arena.len && dst_i >= 0 && dst_i < bag.arena.len else {
                return false;
            }
            bag.arena[dst_i] = bag.arena[src_i];
        }
        let new_arena_len = old_arena_len + delta;
        guard new_arena_len >= 0 && new_arena_len <= bag.arena.len else { return false; }
        bag.arena.resize(new_arena_len);
    }

    if new_len > 0 {
        let val_end = val_start + new_len;
        guard val_start >= 0 && val_start <= val_end && val_end <= bag.arena.len else { return false; }
        bag.arena[val_start..val_end].copy_from(val);
    }
    bag.fields[idx].val_len = new_len as! u16;
    if delta != 0 {
        for k in (idx + 1)..bag.fields.len {
            let ko: i64 = bag.fields[k].key_off;
            let vo: i64 = bag.fields[k].val_off;
            bag.fields[k].key_off = (ko + delta) as! u16;
            bag.fields[k].val_off = (vo + delta) as! u16;
        }
    }
    return true;
}

fn bag_append_field(bag: TagBag&, key: const u8[:], val: const u8[:]) -> bool {
    guard key.len > 0 else { return false; }
    guard key.len <= 65535 && val.len <= 65535 else {
        bag.truncated = true;
        return false;
    }

    let saved_fields = bag.fields.len;
    let saved_arena = bag.arena.len;
    var committed = false;
    defer if !committed {
        bag.fields.resize(saved_fields);
        bag.arena.resize(saved_arena);
    }

    guard bag.fields.len < bag.fields.cap else {
        bag.truncated = true;
        return false;
    }
    guard key.len + val.len <= bag.arena.cap - bag.arena.len else {
        bag.truncated = true;
        return false;
    }

    let k_off: u16 = bag.arena.len as! u16;
    bag.arena.append(key);
    let v_off: u16 = bag.arena.len as! u16;
    bag.arena.append(val);
    bag.fields.push(Field {
        key_off: k_off,
        key_len: key.len as! u16,
        val_off: v_off,
        val_len: val.len as! u16,
    });
    committed = true;
    return true;
}

// Inserts or updates `key` (case-insensitively) with `val` inside `bag`.
// Transactionally rolls back via `defer` and sets `bag.truncated` on capacity overflow.
fn set_text(bag: TagBag&, key: const u8[:], val: const u8[:]) -> bool {
    guard key.len > 0 else { return false; }
    guard key.len <= 65535 && val.len <= 65535 else {
        bag.truncated = true;
        return false;
    }
    let idx, found = bag_find_key(bag, key);
    if found {
        if !bag_replace_val(bag, idx, val) {
            bag.truncated = true;
            return false;
        }
        return true;
    }
    return bag_append_field(bag, key, val);
}

// Appends `(key, val)` without overwriting existing entries for `key`.
// Transactionally rolls back via `defer` and sets `bag.truncated` on capacity overflow.
fn add_text(bag: TagBag&, key: const u8[:], val: const u8[:]) -> bool {
    return bag_append_field(bag, key, val);
}

// Removes `key` (case-insensitively) from `bag`, compacting remaining fields in place.
fn remove_key(bag: TagBag&, key: const u8[:]) -> bool {
    let idx, found = bag_find_key(bag, key);
    guard found && idx >= 0 && idx < bag.fields.len else { return false; }

    let f = bag.fields[idx];
    let span_start: i64 = f.key_off;
    let klen:       i64 = f.key_len;
    let vlen:       i64 = f.val_len;
    let span_len:   i64 = klen + vlen;
    let span_end:   i64 = span_start + span_len;
    guard span_start >= 0 && span_start <= span_end && span_end <= bag.arena.len else { return false; }
    let tail_len: i64 = bag.arena.len - span_end;

    for j in tail_len {
        let src_i = span_end + j;
        let dst_i = span_start + j;
        guard src_i >= 0 && src_i < bag.arena.len && dst_i >= 0 && dst_i < bag.arena.len else {
            return false;
        }
        bag.arena[dst_i] = bag.arena[src_i];
    }
    bag.arena.resize(bag.arena.len - span_len);

    for k in (idx + 1)..bag.fields.len {
        var nf = bag.fields[k];
        let ko: i64 = nf.key_off;
        let vo: i64 = nf.val_off;
        nf.key_off = (ko - span_len) as! u16;
        nf.val_off = (vo - span_len) as! u16;
        bag.fields[k - 1] = nf;
    }
    bag.fields.resize(bag.fields.len - 1);
    return true;
}

// Appends a picture metadata descriptor to `bag`, rolling back via `defer` and setting `bag.truncated` on overflow.
fn set_picture(bag: TagBag&, pic: PicMeta) -> bool {
    guard pic.data_off >= 0 && pic.data_len >= 0 else { return false; }
    let saved_pics = bag.pics.len;
    var committed = false;
    defer if !committed {
        bag.pics.resize(saved_pics);
    }
    guard bag.pics.len < bag.pics.cap else {
        bag.truncated = true;
        return false;
    }
    bag.pics.push(pic);
    committed = true;
    return true;
}

// Returns true when `bag` contains a non-empty value for any of keys `k0..k4` (case-insensitive).
fn has_any(
    bag: const TagBag&,
    k0:  const u8[:],
    k1:  const u8[:] = "",
    k2:  const u8[:] = "",
    k3:  const u8[:] = "",
    k4:  const u8[:] = "",
) -> bool {
    let keys: const u8[:][5] = [k0, k1, k2, k3, k4];
    for &k in keys {
        if k.len == 0 { continue; }
        let _, ok = bag.get_text(k);
        if ok { return true; }
    }
    return false;
}

// Returns the first non-empty trimmed value in `bag` matching keys `k0..k4` in order.
fn first_nonempty(
    bag: const TagBag&,
    k0:  const u8[:],
    k1:  const u8[:] = "",
    k2:  const u8[:] = "",
    k3:  const u8[:] = "",
    k4:  const u8[:] = "",
) -> const u8[:] {
    let keys: const u8[:][5] = [k0, k1, k2, k3, k4];
    for &k in keys {
        if k.len == 0 { continue; }
        let v, ok = bag.get_text(k);
        if ok {
            let t = trim_before_nul(v);
            if t.len > 0 { return t; }
        }
    }
    return "";
}

// Returns true when `bag` holds a front cover picture descriptor.
fn has_front_pic(bag: const TagBag&) -> bool {
    for i in bag.pics.len {
        if bag.pics[i].pic_type == PIC_FRONT_COVER {
            return true;
        }
    }
    return false;
}

fn bag_key_is_any(k: const u8[:], a: const u8[:], b: const u8[:], c: const u8[:] = "", d: const u8[:] = "", e: const u8[:] = "", f: const u8[:] = "") -> bool {
    if ascii_ieq(k, a) || ascii_ieq(k, b) { return true; }
    if c.len > 0 && ascii_ieq(k, c) { return true; }
    if d.len > 0 && ascii_ieq(k, d) { return true; }
    if e.len > 0 && ascii_ieq(k, e) { return true; }
    if f.len > 0 && ascii_ieq(k, f) { return true; }
    return false;
}

// Projects standard fields and preferred cover art from `bag` into a bounded `TagMeta`.
// Enforces primary-over-fallback precedence for artist (`TPE1`/`ARTIST` > `TPE2`/`ALBUMARTIST`),
// year (`TDRC`/`DATE` > `TYER`/`YEAR`), and picture (`PIC_FRONT_COVER` > other).
fn to_meta(bag: const TagBag&) -> TagMeta {
    var m = TagMeta { .. };
    var artist_primary = false;
    var year_primary = false;

    for i in bag.fields.len {
        let k = bag.key_at(i);
        let v = trim_before_nul(bag.val_at(i));
        if v.len == 0 { continue; }

        if bag_key_is_any(k, "TIT2", "TT2", "TITLE", "INAM", "©nam", "\xa9nam") {
            if m.title_len == 0 {
                m.set_title(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "TPE1", "TP1", "ARTIST", "IART", "©ART", "\xa9ART") {
            if !artist_primary {
                m.set_artist(v);
                artist_primary = true;
                m.found = true;
            }
        } else if bag_key_is_any(k, "TPE2", "TP2", "ALBUMARTIST", "ALBUM ARTIST", "aART") {
            if m.album_artist_len == 0 {
                m.set_album_artist(v);
                m.found = true;
            }
            if !artist_primary && m.artist_len == 0 {
                m.set_artist(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "TALB", "TAL", "ALBUM", "IPRD", "©alb", "\xa9alb") {
            if m.album_len == 0 {
                m.set_album(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "TCON", "TCO", "GENRE", "IGNR", "©gen", "\xa9gen") {
            if m.genre_len == 0 {
                m.set_genre(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "TDRC", "DATE", "ICRD", "©day", "\xa9day") {
            if !year_primary {
                m.set_year(v);
                year_primary = true;
                m.found = true;
            }
        } else if bag_key_is_any(k, "TYER", "TYE", "YEAR") {
            if !year_primary && m.year_len == 0 {
                m.set_year(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "COMM", "COMMENT", "DESCRIPTION", "ICMT", "©cmt", "\xa9cmt") {
            if m.comment_len == 0 {
                m.set_comment(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "TENC", "TEN", "ENCODER", "ISFT", "©too", "\xa9too") {
            if m.encoder_len == 0 {
                m.set_encoder(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "TRSN", "STATION") {
            if m.station_len == 0 {
                m.set_station(v);
                m.found = true;
            }
        } else if bag_key_is_any(k, "TRCK", "TRK", "TRACKNUMBER", "ITRK", "IPRT", "trkn") {
            let num, total, ok = parse_u16_pair(v);
            if ok && num > 0 && m.track_num == 0 {
                m.track_num = num;
                m.found = true;
            }
            if ok && total > 0 && m.track_total == 0 {
                m.track_total = total;
                m.found = true;
            }
        } else if bag_key_is_any(k, "TRACKTOTAL", "TOTALTRACKS") {
            let total, _, ok = parse_u16_pair(v);
            if ok && total > 0 && m.track_total == 0 {
                m.track_total = total;
                m.found = true;
            }
        } else if bag_key_is_any(k, "TPOS", "TPA", "DISCNUMBER", "disk") {
            let num, total, ok = parse_u16_pair(v);
            if ok && num > 0 && m.disc_num == 0 {
                m.disc_num = num;
                m.found = true;
            }
            if ok && total > 0 && m.disc_total == 0 {
                m.disc_total = total;
                m.found = true;
            }
        } else if bag_key_is_any(k, "DISCTOTAL", "TOTALDISCS") {
            let total, _, ok = parse_u16_pair(v);
            if ok && total > 0 && m.disc_total == 0 {
                m.disc_total = total;
                m.found = true;
            }
        } else if bag_key_is_any(k, "TBPM", "TBP", "BPM", "tmpo") {
            let bpm, _, ok = parse_u16_pair(v);
            if ok && bpm > 0 && m.bpm == 0 {
                m.bpm = bpm;
                m.found = true;
            }
        }
    }

    var picked_front = false;
    for i in bag.pics.len {
        let p = bag.pics[i];
        if p.mime == PictureMime.None && p.data_len == 0 { continue; }
        if p.pic_type == PIC_FRONT_COVER {
            m.picture_mime = p.mime;
            m.has_picture = true;
            m.found = true;
            picked_front = true;
            break;
        }
        if !picked_front && !m.has_picture {
            m.picture_mime = p.mime;
            m.has_picture = true;
            m.found = true;
        }
    }
    return m;
}

fn bag_set_if_nonempty(bag: TagBag&, key: const u8[:], val: const u8[:]) -> bool {
    if val.len == 0 { return true; }
    return bag.set_text(key, val);
}

// Replaces `bag` contents with canonical tag fields and picture metadata from `meta`.
// Rolls back `bag` cleanly via `defer` if any insertion fails.
fn from_meta(bag: TagBag&, meta: const TagMeta&) -> bool {
    bag.clear();
    var committed = false;
    defer if !committed {
        bag.clear();
    }

    guard bag_set_if_nonempty(bag, "TITLE", meta.title_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "ARTIST", meta.artist_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "ALBUM", meta.album_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "ALBUMARTIST", meta.album_artist_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "GENRE", meta.genre_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "DATE", meta.year_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "COMMENT", meta.comment_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "ENCODER", meta.encoder_slice()) else { return false; }
    guard bag_set_if_nonempty(bag, "STATION", meta.station_slice()) else { return false; }

    var num_buf: u8[..16] = [];
    if meta.track_num > 0 || meta.track_total > 0 {
        let _ = format_u16_pair(num_buf, meta.track_num, meta.track_total);
        guard bag.set_text("TRACKNUMBER", num_buf[..]) else { return false; }
    }
    if meta.disc_num > 0 || meta.disc_total > 0 {
        let _ = format_u16_pair(num_buf, meta.disc_num, meta.disc_total);
        guard bag.set_text("DISCNUMBER", num_buf[..]) else { return false; }
    }
    if meta.bpm > 0 {
        let _ = format_u16_pair(num_buf, meta.bpm, 0);
        guard bag.set_text("BPM", num_buf[..]) else { return false; }
    }
    if meta.has_picture {
        guard bag.set_picture(PicMeta {
            mime:     meta.picture_mime,
            pic_type: PIC_FRONT_COVER,
            ..
        }) else {
            return false;
        }
    }

    committed = true;
    return true;
}
