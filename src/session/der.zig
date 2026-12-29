//! A strict, allocation-free DER reader, and the small writer PEM needs.
const std = @import("std");

pub const Error = error{InvalidDer};

pub const tag = struct {
    pub const boolean = 0x01;
    pub const integer = 0x02;
    pub const bit_string = 0x03;
    pub const octet_string = 0x04;
    pub const null_ = 0x05;
    pub const oid = 0x06;
    pub const enumerated = 0x0a;
    pub const utf8 = 0x0c;
    pub const printable = 0x13;
    pub const teletex = 0x14;
    pub const ia5 = 0x16;
    pub const utc_time = 0x17;
    pub const generalized_time = 0x18;
    pub const visible = 0x1a;
    pub const universal = 0x1c;
    pub const bmp = 0x1e;
    pub const sequence = 0x30;
    pub const set = 0x31;
};

pub const Element = struct {
    tag: u8,
    /// The contents, and the element with its header.
    body: []const u8,
    full: []const u8,

    pub fn reader(e: Element) Reader {
        return .{ .bytes = e.body };
    }
};

pub const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,

    pub fn done(r: Reader) bool {
        return r.pos >= r.bytes.len;
    }

    pub fn peek(r: Reader) ?u8 {
        return if (r.pos < r.bytes.len) r.bytes[r.pos] else null;
    }

    pub fn any(r: *Reader) Error!Element {
        const rest = r.bytes[r.pos..];
        if (rest.len < 2) return error.InvalidDer;
        // No structure here has a tag number above 30.
        if (rest[0] & 0x1f == 0x1f) return error.InvalidDer;
        var len: usize = rest[1];
        var head: usize = 2;
        if (len >= 0x80) {
            const count = len & 0x7f;
            if (count == 0 or count > 4 or rest.len < 2 + count) return error.InvalidDer;
            len = 0;
            for (rest[2..][0..count]) |b| len = len << 8 | b;
            if (rest[2] == 0 or len < 0x80) return error.InvalidDer;
            head += count;
        }
        if (rest.len - head < len) return error.InvalidDer;
        r.pos += head + len;
        return .{ .tag = rest[0], .body = rest[head..][0..len], .full = rest[0 .. head + len] };
    }

    pub fn expect(r: *Reader, wanted: u8) Error!Element {
        if (r.peek() != wanted) return error.InvalidDer;
        return r.any();
    }

    pub fn optional(r: *Reader, wanted: u8) Error!?Element {
        return if (r.peek() == wanted) try r.any() else null;
    }

    pub fn sequence(r: *Reader) Error!Reader {
        return (try r.expect(tag.sequence)).reader();
    }

    /// The magnitude of a non-negative INTEGER, without its leading zeros.
    pub fn unsigned(r: *Reader) Error![]const u8 {
        const body = (try r.expect(tag.integer)).body;
        if (body.len == 0 or body[0] & 0x80 != 0) return error.InvalidDer;
        return std.mem.trimStart(u8, body, &.{0});
    }

    pub fn int(r: *Reader, comptime T: type) Error!T {
        const bytes = try r.unsigned();
        if (bytes.len > @sizeOf(T)) return error.InvalidDer;
        var value: T = 0;
        for (bytes) |b| value = @intCast((@as(u64, value) << 8) | b);
        return value;
    }

    /// A BIT STRING of whole bytes, as keys and signatures are.
    pub fn bits(r: *Reader) Error![]const u8 {
        const body = (try r.expect(tag.bit_string)).body;
        if (body.len == 0 or body[0] != 0) return error.InvalidDer;
        return body[1..];
    }

    pub fn end(r: Reader) Error!void {
        if (!r.done()) return error.InvalidDer;
    }
};

/// Seconds since 1970 of a UTCTime or GeneralizedTime.
pub fn time(e: Element) Error!i64 {
    const s = e.body;
    const digits: usize = switch (e.tag) {
        tag.utc_time => 2,
        tag.generalized_time => 4,
        else => return error.InvalidDer,
    };
    if (s.len != digits + 11 or s[s.len - 1] != 'Z') return error.InvalidDer;
    for (s[0 .. s.len - 1]) |c| if (!std.ascii.isDigit(c)) return error.InvalidDer;
    var year = std.fmt.parseInt(i64, s[0..digits], 10) catch return error.InvalidDer;
    if (digits == 2) year += if (year < 50) @as(i64, 2000) else 1900;
    var n: [5]i64 = undefined;
    for (&n, 0..) |*v, i| v.* = std.fmt.parseInt(i64, s[digits + i * 2 ..][0..2], 10) catch return error.InvalidDer;
    if (n[0] < 1 or n[0] > 12 or n[1] < 1 or n[1] > 31 or n[2] > 23 or n[3] > 59 or n[4] > 60) return error.InvalidDer;
    // Days from civil, by Howard Hinnant.
    const y = if (n[0] <= 2) year - 1 else year;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const doy = @divFloor(153 * (n[0] + (if (n[0] > 2) @as(i64, -3) else 9)) + 2, 5) + n[1] - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return days * 86400 + n[2] * 3600 + n[3] * 60 + n[4];
}

pub fn oidEql(e: Element, comptime dotted: []const u8) bool {
    return e.tag == tag.oid and std.mem.eql(u8, e.body, oid(dotted));
}

/// The contents of the OBJECT IDENTIFIER written as `1.2.840…`.
pub fn oid(comptime dotted: []const u8) []const u8 {
    return comptime blk: {
        @setEvalBranchQuota(10_000);
        var out: []const u8 = "";
        var it = std.mem.splitScalar(u8, dotted, '.');
        const first = std.fmt.parseInt(u64, it.next().?, 10) catch unreachable;
        const second = std.fmt.parseInt(u64, it.next().?, 10) catch unreachable;
        out = arc(first * 40 + second);
        while (it.next()) |part| out = out ++ arc(std.fmt.parseInt(u64, part, 10) catch unreachable);
        break :blk out;
    };
}

fn arc(comptime value: u64) []const u8 {
    var v = value;
    var out: []const u8 = &[_]u8{@intCast(v & 0x7f)};
    v >>= 7;
    while (v > 0) : (v >>= 7) out = &[_]u8{@intCast(0x80 | (v & 0x7f))} ++ out;
    return out;
}

/// `1.2.840…` of the contents of an OBJECT IDENTIFIER.
pub fn writeOid(w: *std.Io.Writer, body: []const u8) !void {
    var value: u64 = 0;
    var first = true;
    for (body) |b| {
        if (value >> 57 != 0) return error.InvalidDer;
        value = value << 7 | (b & 0x7f);
        if (b & 0x80 != 0) continue;
        if (first) {
            const top: @TypeOf(value) = @min(value / 40, 2);
            try w.print("{d}.{d}", .{ top, value - top * 40 });
            first = false;
        } else try w.print(".{d}", .{value});
        value = 0;
    }
}

/// Header of an element with `len` bytes of contents.
pub fn header(buf: *[6]u8, element_tag: u8, len: usize) []const u8 {
    buf[0] = element_tag;
    if (len < 0x80) {
        buf[1] = @intCast(len);
        return buf[0..2];
    }
    const count: usize = if (len < 0x100) 1 else if (len < 0x10000) 2 else 3;
    buf[1] = @intCast(0x80 | count);
    for (0..count) |i| buf[2 + i] = @truncate(len >> @intCast(8 * (count - 1 - i)));
    return buf[0 .. 2 + count];
}

test time {
    const e: Element = .{ .tag = tag.utc_time, .body = "240229120000Z", .full = "" };
    try std.testing.expectEqual(1709208000, try time(e));
    const g: Element = .{ .tag = tag.generalized_time, .body = "20500101000000Z", .full = "" };
    try std.testing.expectEqual(2524608000, try time(g));
}

test oid {
    try std.testing.expectEqualSlices(u8, &.{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b }, oid("1.2.840.113549.1.1.11"));
}
