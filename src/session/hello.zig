//! What both hellos are made of.
const std = @import("std");
const wire = @import("wire.zig");
const suites = @import("suites.zig");

pub const ext = struct {
    pub const server_name = 0;
    pub const status_request = 5;
    pub const supported_groups = 10;
    pub const ec_point_formats = 11;
    pub const signature_algorithms = 13;
    pub const alpn = 16;
    pub const extended_master_secret = 23;
    pub const session_ticket = 35;
    pub const pre_shared_key = 41;
    pub const early_data = 42;
    pub const supported_versions = 43;
    pub const cookie = 44;
    pub const psk_key_exchange_modes = 45;
    pub const certificate_authorities = 47;
    pub const key_share = 51;
    pub const renegotiation_info = 0xff01;
};

pub const Extensions = struct {
    bytes: []const u8 = "",

    /// Checks that they can be read, and that none comes twice.
    pub fn init(bytes: []const u8) error{ DECODE_ERROR, DUPLICATE_EXTENSION }!Extensions {
        var seen: [64]u16 = undefined;
        var n: usize = 0;
        var r: wire.Reader = .{ .bytes = bytes };
        while (!r.done()) {
            const id = try r.int(u16);
            _ = try r.vec(u16);
            if (std.mem.indexOfScalar(u16, seen[0..n], id) != null) return error.DUPLICATE_EXTENSION;
            if (n == seen.len) return error.DECODE_ERROR;
            seen[n] = id;
            n += 1;
        }
        return .{ .bytes = bytes };
    }

    pub const Item = struct { id: u16, value: wire.Reader };

    pub fn next(e: *Extensions) ?Item {
        if (e.bytes.len == 0) return null;
        var r: wire.Reader = .{ .bytes = e.bytes };
        const item: Item = .{ .id = r.int(u16) catch unreachable, .value = r.sub(u16) catch unreachable };
        e.bytes = r.rest();
        return item;
    }

    pub fn find(e: Extensions, id: u16) ?wire.Reader {
        var it = e;
        while (it.next()) |item| if (item.id == id) return item.value;
        return null;
    }
};

pub const Client = struct {
    version: u16,
    random: [32]u8,
    session_id: []const u8,
    suites: []const u8,
    compression: []const u8,
    extensions: Extensions,

    /// From a whole handshake message.
    pub fn read(message: []const u8) error{ DECODE_ERROR, DUPLICATE_EXTENSION }!Client {
        var r: wire.Reader = .{ .bytes = message[4..] };
        var c: Client = undefined;
        c.version = try r.int(u16);
        c.random = try r.array(32);
        c.session_id = try r.vec(u8);
        c.suites = try r.vec(u16);
        c.compression = try r.vec(u8);
        if (c.session_id.len > 32 or c.suites.len < 2 or c.suites.len % 2 != 0 or c.compression.len == 0) return error.DECODE_ERROR;
        c.extensions = try .init(if (r.done()) "" else try r.vec(u16));
        try r.end();
        return c;
    }

    pub fn offers(c: *const Client, suite: u16) bool {
        return hasU16(c.suites, suite);
    }
};

pub const Server = struct {
    version: u16,
    random: [32]u8,
    session_id: []const u8,
    suite: u16,
    extensions: Extensions,

    pub fn read(message: []const u8) error{ DECODE_ERROR, DUPLICATE_EXTENSION, UNSUPPORTED_COMPRESSION_ALGORITHM }!Server {
        var r: wire.Reader = .{ .bytes = message[4..] };
        var c: Server = undefined;
        c.version = try r.int(u16);
        c.random = try r.array(32);
        c.session_id = try r.vec(u8);
        c.suite = try r.int(u16);
        if (try r.int(u8) != 0) return error.UNSUPPORTED_COMPRESSION_ALGORITHM;
        c.extensions = try .init(if (r.done()) "" else try r.vec(u16));
        try r.end();
        return c;
    }
};

pub fn hasU16(list: []const u8, value: u16) bool {
    var i: usize = 0;
    while (i + 2 <= list.len) : (i += 2) {
        if (std.mem.readInt(u16, list[i..][0..2], .big) == value) return true;
    }
    return false;
}

/// Whether a list of protocols has this one.
pub fn hasProtocol(list: []const u8, protocol: []const u8) bool {
    var r: wire.Reader = .{ .bytes = list };
    while (!r.done()) {
        const p = r.vec(u8) catch return false;
        if (std.mem.eql(u8, p, protocol)) return true;
    }
    return false;
}
