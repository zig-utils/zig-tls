//! Sessions to resume: what a client keeps, and what a server hides in a ticket.
const std = @import("std");
const kdf = @import("kdf.zig");
const wire = @import("wire.zig");
const x509 = @import("x509.zig");
const verify = @import("verify.zig");
const der = @import("der.zig");
const random = @import("../random.zig");

const Allocator = std.mem.Allocator;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const tag = der.tag;

/// Written as BoringSSL and OpenSSL do it, so that whoever looks into a session finds what there is:
/// SSLSession ::= SEQUENCE { version INTEGER, sslVersion INTEGER, cipher OCTET STRING, sessionID OCTET STRING,
/// secret OCTET STRING, and optional fields with tags of their own }
pub const Saved = struct {
    version: u16,
    suite: u16,
    /// The master secret, or from TLS 1.3 on the PSK.
    secret: kdf.Secret,
    extended_master_secret: bool = true,
    /// Seconds since 1970, and how long from then.
    created: i64,
    timeout: u32,
    /// How long the server said that a ticket of TLS 1.2 is good.
    lifetime_hint: u32 = 0,
    age_add: u32 = 0,
    context_id: [32]u8 = @splat(0),
    verify_code: verify.Code = .ok,
    is_server: bool = false,
    alpn: []const u8 = "",
    server_name: []const u8 = "",
    ticket: []const u8 = "",
    /// The peer's certificates in DER: its own, and one after the other those that came with it.
    leaf: []const u8 = "",
    chain: []const u8 = "",

    pub fn expired(s: *const Saved, now: i64) bool {
        return now < s.created or now - s.created >= s.timeout;
    }

    pub fn write(s: *const Saved, gpa: Allocator) Allocator.Error![]u8 {
        var body: wire.Writer = .{ .gpa = gpa };
        defer body.deinit();
        const w = &body;
        try integer(w, 0, 1);
        try integer(w, 0, s.version);
        try element(w, tag.octet_string, &std.mem.toBytes(std.mem.nativeToBig(u16, s.suite)));
        try element(w, tag.octet_string, "");
        try element(w, tag.octet_string, s.secret.slice());
        try integer(w, field.time, @intCast(@max(s.created, 0)));
        try integer(w, field.timeout, s.timeout);
        if (s.leaf.len > 0) try element(w, field.peer, s.leaf);
        try octets(w, field.context_id, &s.context_id);
        try integer(w, field.verify_code, @backingInt(s.verify_code));
        if (s.server_name.len > 0) try octets(w, field.server_name, s.server_name);
        if (s.lifetime_hint > 0) try integer(w, field.lifetime_hint, s.lifetime_hint);
        if (s.ticket.len > 0) try octets(w, field.ticket, s.ticket);
        if (s.extended_master_secret) try boolean(w, field.extended_master_secret, true);
        if (s.chain.len > 0) try explicit(w, field.chain, tag.sequence, s.chain);
        if (s.version == 0x304) try integer(w, field.age_add, s.age_add);
        if (!s.is_server) try boolean(w, field.is_server, false);
        if (s.alpn.len > 0) try octets(w, field.alpn, s.alpn);
        var out: wire.Writer = .{ .gpa = gpa };
        errdefer out.deinit();
        try element(&out, tag.sequence, body.list.items);
        return out.list.toOwnedSlice(gpa);
    }

    /// Borrows from `bytes`.
    pub fn read(bytes: []const u8) error{DECODE_ERROR}!Saved {
        return parse(bytes) catch error.DECODE_ERROR;
    }
    fn parse(bytes: []const u8) !Saved {
        var outer: der.Reader = .{ .bytes = bytes };
        var r = try outer.sequence();
        try outer.end();
        if (try r.int(u16) != 1) return error.InvalidDer;
        const version = try r.int(u16);
        const suite = (try r.expect(tag.octet_string)).body;
        _ = try r.expect(tag.octet_string);
        const secret = (try r.expect(tag.octet_string)).body;
        if (suite.len != 2 or secret.len > kdf.max_digest) return error.InvalidDer;
        var s: Saved = .{
            .version = version,
            .suite = std.mem.readInt(u16, suite[0..2], .big),
            .secret = .from(secret),
            .extended_master_secret = false,
            .created = 0,
            .timeout = 0,
            .is_server = true,
        };
        while (!r.done()) {
            const e = try r.any();
            var value = e.reader();
            switch (e.tag) {
                field.time => s.created = std.math.cast(i64, try value.int(u64)) orelse return error.InvalidDer,
                field.timeout => s.timeout = try value.int(u32),
                field.peer => s.leaf = (try value.expect(tag.sequence)).full,
                field.context_id => {
                    const id = (try value.expect(tag.octet_string)).body;
                    if (id.len != 32) return error.InvalidDer;
                    s.context_id = id[0..32].*;
                },
                // One that this has no name for is no less a complaint.
                field.verify_code => s.verify_code = std.enums.fromInt(verify.Code, try value.int(u32)) orelse .unspecified,
                field.server_name => s.server_name = (try value.expect(tag.octet_string)).body,
                field.lifetime_hint => s.lifetime_hint = try value.int(u32),
                field.ticket => s.ticket = (try value.expect(tag.octet_string)).body,
                field.extended_master_secret => s.extended_master_secret = try readBoolean(&value),
                field.chain => s.chain = (try value.expect(tag.sequence)).body,
                field.age_add => s.age_add = try value.int(u32),
                field.is_server => s.is_server = try readBoolean(&value),
                field.alpn => s.alpn = (try value.expect(tag.octet_string)).body,
                else => continue,
            }
            try value.end();
        }
        return s;
    }
};

/// The tags of the optional fields.
const field = struct {
    const time = 0xa1;
    const timeout = 0xa2;
    const peer = 0xa3;
    const context_id = 0xa4;
    const verify_code = 0xa5;
    const server_name = 0xa6;
    const lifetime_hint = 0xa9;
    const ticket = 0xaa;
    const extended_master_secret = 0xb1;
    const chain = 0xb3;
    const age_add = 0xb5;
    const is_server = 0xb6;
    const alpn = 0xba;
};

fn element(w: *wire.Writer, element_tag: u8, body: []const u8) Allocator.Error!void {
    var head: [6]u8 = undefined;
    try w.bytes(der.header(&head, element_tag, body.len));
    try w.bytes(body);
}
/// An element of its type in one of the optional fields.
fn explicit(w: *wire.Writer, field_tag: u8, element_tag: u8, body: []const u8) Allocator.Error!void {
    var outer: [6]u8 = undefined;
    var inner: [6]u8 = undefined;
    const head = der.header(&inner, element_tag, body.len);
    try w.bytes(der.header(&outer, field_tag, head.len + body.len));
    try w.bytes(head);
    try w.bytes(body);
}
fn octets(w: *wire.Writer, field_tag: u8, body: []const u8) Allocator.Error!void {
    try explicit(w, field_tag, tag.octet_string, body);
}
fn boolean(w: *wire.Writer, field_tag: u8, value: bool) Allocator.Error!void {
    try explicit(w, field_tag, tag.boolean, &.{if (value) 0xff else 0});
}
/// `field_tag` is 0 for one of the first fields, which have none.
fn integer(w: *wire.Writer, field_tag: u8, value: u64) Allocator.Error!void {
    var buf: [9]u8 = @splat(0);
    std.mem.writeInt(u64, buf[1..9], value, .big);
    var at: usize = 0;
    // The first bit is the sign.
    while (at < 8 and buf[at] == 0 and buf[at + 1] < 0x80) at += 1;
    if (field_tag == 0) try element(w, tag.integer, buf[at..]) else try explicit(w, field_tag, tag.integer, buf[at..]);
}
fn readBoolean(r: *der.Reader) der.Error!bool {
    const body = (try r.expect(tag.boolean)).body;
    if (body.len != 1) return error.InvalidDer;
    return body[0] != 0;
}

/// The certificates as `leaf` and `chain` hold them.
pub const Chain = struct {
    bytes: []u8,
    leaf_len: usize = 0,

    pub fn init(gpa: Allocator, certificates: []const *x509.Certificate) Allocator.Error!Chain {
        var w: wire.Writer = .{ .gpa = gpa };
        errdefer w.deinit();
        for (certificates) |c| try w.bytes(c.der);
        return .{ .bytes = try w.list.toOwnedSlice(gpa), .leaf_len = if (certificates.len > 0) certificates[0].der.len else 0 };
    }
    pub fn deinit(c: Chain, gpa: Allocator) void {
        gpa.free(c.bytes);
    }
};

/// key: 16 bytes of name, 32 of AES. Null when it would not fit its field.
pub fn seal(gpa: Allocator, key: *const [48]u8, s: *const Saved) Allocator.Error!?[]u8 {
    const plain = try s.write(gpa);
    defer {
        std.crypto.secureZero(u8, plain);
        gpa.free(plain);
    }
    if (plain.len > 0xf000) return null;
    const out = try gpa.alloc(u8, 16 + 12 + plain.len + 16);
    out[0..16].* = key[0..16].*;
    random.fill(out[16..28]);
    Aes256Gcm.encrypt(out[28..][0..plain.len], out[28 + plain.len ..][0..16], plain, out[0..16], out[16..28].*, key[16..48].*);
    return out;
}

/// What `seal` made, or null for any other bytes. The caller frees it.
pub fn unseal(gpa: Allocator, key: *const [48]u8, ticket: []const u8) Allocator.Error!?[]u8 {
    if (ticket.len < 44 or !std.mem.eql(u8, ticket[0..16], key[0..16])) return null;
    const body = ticket[28 .. ticket.len - 16];
    const plain = try gpa.alloc(u8, body.len);
    Aes256Gcm.decrypt(plain, body, ticket[ticket.len - 16 ..][0..16].*, ticket[0..16], ticket[16..28].*, key[16..48].*) catch {
        gpa.free(plain);
        return null;
    };
    return plain;
}

test "tickets" {
    const t = std.testing;
    const s: Saved = .{ .version = 0x304, .suite = 0x1301, .secret = .from("secret"), .created = 200, .timeout = 7, .age_add = 0xffffffff, .alpn = "h2", .leaf = "\x30\x01a", .chain = "\x30\x00\x30\x00" };
    var key: [48]u8 = undefined;
    random.fill(&key);
    const ticket = (try seal(t.allocator, &key, &s)).?;
    defer t.allocator.free(ticket);
    const plain = (try unseal(t.allocator, &key, ticket)).?;
    defer t.allocator.free(plain);
    const back = try Saved.read(plain);
    try t.expectEqualStrings("h2", back.alpn);
    try t.expectEqualStrings("secret", back.secret.slice());
    try t.expectEqualDeep(s, back);
    ticket[40] ^= 1;
    try t.expect(try unseal(t.allocator, &key, ticket) == null);
}
