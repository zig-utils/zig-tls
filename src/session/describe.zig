//! What a certificate says, in the words of OpenSSL as Node prints them.
const std = @import("std");
const der = @import("der.zig");
const x509 = @import("x509.zig");

const Allocator = std.mem.Allocator;
const Certificate = x509.Certificate;
const Writer = std.Io.Writer;
const tag = der.tag;

pub const Attribute = struct { []const u8, []const u8 };

pub const Description = struct {
    subject: []const Attribute,
    issuer: []const Attribute,
    /// `DNS:a, IP Address:1.2.3.4`; what could be mistaken for more names is quoted.
    subjectaltname: ?[]const u8 = null,
    /// A method and a location per entry.
    infoAccess: []const Attribute = &.{},
    modulus: ?[]const u8 = null,
    exponent: ?[]const u8 = null,
    bits: ?usize = null,
    asn1Curve: ?[]const u8 = null,
    nistCurve: ?[]const u8 = null,
    valid_from: []const u8,
    valid_to: []const u8,
    fingerprint: []const u8,
    fingerprint256: []const u8,
    fingerprint512: []const u8,
    ext_key_usage: ?[]const []const u8 = null,
    serialNumber: []const u8,
    ca: bool,

    fn setCurve(d: *Description, bits: usize, asn1: []const u8, nist: []const u8) void {
        d.bits = bits;
        d.asn1Curve = asn1;
        d.nistCurve = nist;
    }
};

const Error = error{ InvalidDer, OutOfMemory, WriteFailed };

/// Everything is allocated in `arena`.
pub fn describe(arena: Allocator, c: *const Certificate) Error!Description {
    var out: Description = .{
        .subject = try attributes(arena, c.subject),
        .issuer = try attributes(arena, c.issuer),
        .valid_from = try date(arena, c.not_before),
        .valid_to = try date(arena, c.not_after),
        .fingerprint = try fingerprint(std.crypto.hash.Sha1, arena, c.der),
        .fingerprint256 = try fingerprint(std.crypto.hash.sha2.Sha256, arena, c.der),
        .fingerprint512 = try fingerprint(std.crypto.hash.sha2.Sha512, arena, c.der),
        .serialNumber = try number(arena, c.serial),
        .ca = c.ca == true and !c.lacksUsage(x509.KeyUsage.cert_sign),
    };
    if (c.alt_names) |names| out.subjectaltname = try altNames(arena, names);
    if (c.key) |key| switch (key.type) {
        .rsa, .rsa_pss => {
            var r: der.Reader = .{ .bytes = key.bits };
            var pair = try r.sequence();
            const n = try pair.unsigned();
            out.modulus = try number(arena, n);
            out.bits = if (n.len == 0) 0 else 8 * n.len - @clz(n[0]);
            const e = try pair.unsigned();
            if (e.len <= 8) {
                var value: u64 = 0;
                for (e) |b| value = value << 8 | b;
                out.exponent = try std.fmt.allocPrint(arena, "0x{x}", .{value});
            }
        },
        .p256 => out.setCurve(256, "prime256v1", "P-256"),
        .p384 => out.setCurve(384, "secp384r1", "P-384"),
        .p521 => out.setCurve(521, "secp521r1", "P-521"),
        .ed25519 => {},
    };
    if (try c.find("1.3.6.1.5.5.7.1.1")) |value| out.infoAccess = try infoAccess(arena, value);
    if (try c.find("2.5.29.37")) |value| {
        var r: der.Reader = .{ .bytes = value };
        var list = try r.sequence();
        var usages: std.ArrayList([]const u8) = .empty;
        while (!list.done()) try usages.append(arena, try oidText(arena, (try list.expect(tag.oid)).body));
        out.ext_key_usage = usages.items;
    }
    return out;
}

fn fingerprint(comptime Hash: type, arena: Allocator, bytes: []const u8) Error![]const u8 {
    var digest: [Hash.digest_length]u8 = undefined;
    Hash.hash(bytes, &digest, .{});
    var w: Writer.Allocating = .init(arena);
    for (digest, 0..) |b, i| try w.writer.print("{s}{X:0>2}", .{ if (i == 0) "" else ":", b });
    return w.written();
}

fn oidText(arena: Allocator, body: []const u8) Error![]const u8 {
    var w: Writer.Allocating = .init(arena);
    try der.writeOid(&w.writer, body);
    return w.written();
}

fn number(arena: Allocator, bytes: []const u8) Error![]const u8 {
    if (bytes.len == 0) return "0";
    const rest = std.mem.trimStart(u8, bytes, "\x00");
    if (rest.len == 0) return "0";
    return std.fmt.allocPrint(arena, "{X}", .{rest});
}

const months = "JanFebMarAprMayJunJulAugSepOctNovDec";

fn date(arena: Allocator, seconds: i64) Error![]const u8 {
    // Days since 1 March 0000, so that leap days end the years.
    const days = @divFloor(seconds, 86400) + 719468;
    const time: u32 = @intCast(@mod(seconds, 86400));
    const era = @divFloor(days, 146097);
    const doe: u32 = @intCast(@mod(days, 146097));
    const yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const shifted = (5 * doy + 2) / 153;
    const day = doy - (153 * shifted + 2) / 5 + 1;
    const month = if (shifted < 10) shifted + 2 else shifted - 10;
    const year = era * 400 + yoe + @intFromBool(month < 2);
    return std.fmt.allocPrint(arena, "{s} {d: >2} {d:0>2}:{d:0>2}:{d:0>2} {d} GMT", .{
        months[3 * month ..][0..3], day, time / 3600, time / 60 % 60, time % 60, @as(u64, @intCast(@max(year, 0))),
    });
}

const labels = [_]struct { []const u8, []const u8 }{
    .{ der.oid("2.5.4.3"), "CN" },                            .{ der.oid("2.5.4.4"), "SN" },
    .{ der.oid("2.5.4.5"), "serialNumber" },                  .{ der.oid("2.5.4.6"), "C" },
    .{ der.oid("2.5.4.7"), "L" },                             .{ der.oid("2.5.4.8"), "ST" },
    .{ der.oid("2.5.4.9"), "street" },                        .{ der.oid("2.5.4.10"), "O" },
    .{ der.oid("2.5.4.11"), "OU" },                           .{ der.oid("2.5.4.12"), "title" },
    .{ der.oid("2.5.4.13"), "description" },                  .{ der.oid("2.5.4.15"), "businessCategory" },
    .{ der.oid("2.5.4.17"), "postalCode" },                   .{ der.oid("2.5.4.41"), "name" },
    .{ der.oid("2.5.4.42"), "GN" },                           .{ der.oid("2.5.4.43"), "initials" },
    .{ der.oid("2.5.4.44"), "generationQualifier" },          .{ der.oid("2.5.4.46"), "dnQualifier" },
    .{ der.oid("2.5.4.65"), "pseudonym" },                    .{ der.oid("1.2.840.113549.1.9.1"), "emailAddress" },
    .{ der.oid("1.2.840.113549.1.9.2"), "unstructuredName" }, .{ der.oid("0.9.2342.19200300.100.1.1"), "UID" },
    .{ der.oid("0.9.2342.19200300.100.1.25"), "DC" },
};

fn attributes(arena: Allocator, name: []const u8) Error![]const Attribute {
    var out: std.ArrayList(Attribute) = .empty;
    var it: x509.NameParts = .init(name);
    while (try it.next()) |part| try out.append(arena, .{ try attributeName(arena, part.id.body), try text(arena, part.value) });
    return out.items;
}

fn attributeName(arena: Allocator, id: []const u8) Error![]const u8 {
    for (labels) |known| if (std.mem.eql(u8, known[0], id)) return known[1];
    return oidText(arena, id);
}

/// A string of ASN.1 in UTF-8.
fn text(arena: Allocator, value: der.Element) Error![]const u8 {
    const unit: usize = switch (value.tag) {
        tag.utf8 => return if (std.unicode.utf8ValidateSlice(value.body)) value.body else error.InvalidDer,
        tag.bmp => 2,
        tag.universal => 4,
        else => 1,
    };
    if (value.body.len % unit != 0) return error.InvalidDer;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < value.body.len) : (i += unit) {
        var point: u32 = 0;
        for (value.body[i..][0..unit]) |b| point = point << 8 | b;
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(std.math.cast(u21, point) orelse return error.InvalidDer, &buf) catch return error.InvalidDer;
        try out.appendSlice(arena, buf[0..n]);
    }
    return out.items;
}

fn altNames(arena: Allocator, list: []const u8) Error![]const u8 {
    var w: Writer.Allocating = .init(arena);
    var it: x509.GeneralNames = .{ .reader = .{ .bytes = list } };
    var first = true;
    while (try it.next()) |name| {
        if (!first) try w.writer.writeAll(", ");
        first = false;
        try writeGeneralName(arena, &w.writer, name);
    }
    return w.written();
}

fn infoAccess(arena: Allocator, value: []const u8) Error![]const Attribute {
    var out: std.ArrayList(Attribute) = .empty;
    var r: der.Reader = .{ .bytes = value };
    var list = try r.sequence();
    while (!list.done()) {
        var entry = try list.sequence();
        const method = try entry.expect(tag.oid);
        const label = if (der.oidEql(method, "1.3.6.1.5.5.7.48.1"))
            "OCSP"
        else if (der.oidEql(method, "1.3.6.1.5.5.7.48.2"))
            "CA Issuers"
        else
            try oidText(arena, method.body);
        var w: Writer.Allocating = .init(arena);
        try writeGeneralName(arena, &w.writer, try x509.generalName(try entry.any()));
        // The kind of name belongs to the key: `CA Issuers - URI`.
        const line = w.written();
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        try out.append(arena, .{ try std.fmt.allocPrint(arena, "{s} - {s}", .{ label, line[0..colon] }), line[colon + 1 ..] });
    }
    return out.items;
}

fn writeGeneralName(arena: Allocator, w: *Writer, name: x509.GeneralName) Error!void {
    switch (name.type) {
        .dns => try writeSafe(w, "DNS:", name.value, false),
        .email => try writeSafe(w, "email:", name.value, false),
        .uri => try writeSafe(w, "URI:", name.value, false),
        .directory => {
            var line: Writer.Allocating = .init(arena);
            try writeDirectory(arena, &line.writer, name.value);
            try writeSafe(w, "DirName:", line.written(), true);
        },
        .ip => {
            const b = name.value;
            if (b.len == 4) return w.print("IP Address:{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
            if (b.len != 16) return w.writeAll("IP Address:<invalid>");
            try w.writeAll("IP Address");
            for (0..8) |i| try w.print(":{X}", .{std.mem.readInt(u16, b[2 * i ..][0..2], .big)});
        },
        .registered_id => {
            try w.writeAll("Registered ID:");
            try der.writeOid(w, name.value);
        },
        .other => try w.writeAll("othername:<unsupported>"),
        .x400 => try w.writeAll("X400Name:<unsupported>"),
        .edi => try w.writeAll("EdiPartyName:<unsupported>"),
    }
}

/// Quotes a value that would be read as more than one name (CVE-2021-44532).
fn writeSafe(w: *Writer, prefix: []const u8, value: []const u8, utf8: bool) Error!void {
    try w.writeAll(prefix);
    for (value) |b| {
        if (std.mem.indexOfScalar(u8, "\"\\,'", b) != null or b < ' ' or b == 0x7f or (b > '~' and !utf8)) break;
    } else return w.writeAll(value);
    try w.writeByte('"');
    for (value) |b| {
        if (b == '\\' or b == '"') {
            try w.writeAll(&.{ '\\', b });
        } else if ((b >= ' ' and b <= '~' and b != ',') or (utf8 and b >= 0x80)) {
            try w.writeByte(b);
        } else try w.print("\\u00{x:0>2}", .{b});
    }
    try w.writeByte('"');
}

/// As RFC 2253 has it: the last part first.
fn writeDirectory(arena: Allocator, w: *Writer, value: []const u8) Error!void {
    const parts = try attributes(arena, value);
    var i = parts.len;
    while (i > 0) {
        i -= 1;
        try w.print("{s}=", .{parts[i][0]});
        const v = parts[i][1];
        for (v, 0..) |b, at| {
            const edge = b == ' ' and (at == 0 or at == v.len - 1);
            if (edge or (b == '#' and at == 0) or std.mem.indexOfScalar(u8, ",+\"\\<>;", b) != null) try w.writeByte('\\');
            try w.writeByte(b);
        }
        if (i > 0) try w.writeByte(',');
    }
}

test date {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const t = std.testing;
    try t.expectEqualStrings("Sep  3 21:40:37 2022 GMT", try date(arena.allocator(), 1662241237));
    try t.expectEqualStrings("Feb 29 00:00:00 2000 GMT", try date(arena.allocator(), 951782400));
    try t.expectEqualStrings("Jan  1 00:00:00 1970 GMT", try date(arena.allocator(), 0));
    try t.expectEqualStrings("Dec 31 23:59:59 1969 GMT", try date(arena.allocator(), -1));
}

test writeSafe {
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try writeSafe(&w, "DNS:", "a.com, DNS:b.com", false);
    try std.testing.expectEqualStrings("DNS:\"a.com\\u002c DNS:b.com\"", w.buffered());
}
