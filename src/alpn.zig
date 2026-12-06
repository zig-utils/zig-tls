const std = @import("std");
const mem = std.mem;
const record = @import("record.zig");

pub const Protocol = []const u8;
pub const ProtocolList = []const Protocol;

/// Select the first client protocol that appears in the server list (RFC 7301).
pub fn negotiate(client_protocols: ProtocolList, server_protocols: ProtocolList) ?Protocol {
    for (client_protocols) |client_proto| {
        for (server_protocols) |server_proto| {
            if (mem.eql(u8, client_proto, server_proto)) return client_proto;
        }
    }
    return null;
}

/// Per-connection ALPN picker (Node `ALPNCallback` semantics).
pub const Callback = *const fn (
    ctx: ?*anyopaque,
    server_name: []const u8,
    client_protocols: ProtocolList,
) ?Protocol;

pub fn negotiateWithCallback(
    callback: ?Callback,
    ctx: ?*anyopaque,
    server_name: []const u8,
    client_protocols: ProtocolList,
    server_protocols: ProtocolList,
) ?Protocol {
    if (callback) |cb| return cb(ctx, server_name, client_protocols);
    return negotiate(client_protocols, server_protocols);
}

/// Parse ALPN extension payload into caller-provided protocol pointer array.
/// Protocol name bytes are views into `payload`.
/// Enforces RFC 7301 §3.1: non-empty ProtocolNameList, no trailing bytes, and
/// non-empty ProtocolName entries (<1..2^8-1>).
pub fn parseProtocolListFixed(
    payload: []const u8,
    out: []Protocol,
) ![]Protocol {
    if (payload.len < 2) return error.TlsDecodeError;
    const list_len = mem.readInt(u16, payload[0..2], .big);
    if (list_len == 0 or list_len + 2 != payload.len) return error.TlsDecodeError;

    var count: usize = 0;
    var idx: usize = 2;
    const end = 2 + list_len;
    while (idx < end) : (count += 1) {
        if (count >= out.len) return error.TlsDecodeError;
        const name_len = payload[idx];
        idx += 1;
        if (name_len == 0 or idx + name_len > end) return error.TlsDecodeError;
        out[count] = payload[idx .. idx + name_len];
        idx += name_len;
    }
    return out[0..count];
}

/// Parse ALPN extension payload into a slice of protocol name views.
pub fn parseProtocolList(allocator: mem.Allocator, payload: []const u8) ![]const Protocol {
    if (payload.len < 2) return error.TlsDecodeError;
    const list_len = mem.readInt(u16, payload[0..2], .big);
    if (list_len == 0 or list_len + 2 != payload.len) return error.TlsDecodeError;

    var protocols: std.ArrayListUnmanaged(Protocol) = .empty;
    errdefer protocols.deinit(allocator);

    var idx: usize = 2;
    const end = 2 + list_len;
    while (idx < end) {
        const name_len = payload[idx];
        idx += 1;
        if (name_len == 0 or idx + name_len > end) return error.TlsDecodeError;
        try protocols.append(allocator, payload[idx .. idx + name_len]);
        idx += name_len;
    }
    return try protocols.toOwnedSlice(allocator);
}

/// Parse a server-selected ALPN extension body (RFC 7301 §3.1: ProtocolNameList
/// containing exactly one non-empty ProtocolName).
pub fn parseSelectedProtocol(payload: []const u8) !Protocol {
    var single: [1]Protocol = undefined;
    const list = try parseProtocolListFixed(payload, &single);
    if (list.len != 1) return error.TlsDecodeError;
    return list[0];
}

/// Write ALPN extension to a record Writer.
pub fn writeExtension(w: *record.Writer, protocols: ProtocolList) !void {
    if (protocols.len == 0) return;
    var list_len: usize = 0;
    for (protocols) |p| {
        if (p.len == 0 or p.len > 255) return error.TlsIllegalParameter;
        list_len += 1 + p.len;
    }
    try w.enumValue(@import("protocol.zig").Extension.application_layer_protocol_negotiation);
    try w.int(u16, list_len + 2);
    try w.int(u16, list_len);
    for (protocols) |p| {
        try w.byte(@intCast(p.len));
        try w.slice(p);
    }
}

/// Build encrypted_extensions body with optional ALPN selected protocol (RFC 7301 §3.1).
pub fn makeEncryptedExtensionsBody(buf: []u8, selected: ?Protocol) ![]const u8 {
    var w = record.Writer.init(buf);
    const ext_bytes: usize = if (selected) |p| 4 + 2 + 1 + p.len else 0;
    try w.int(u16, ext_bytes);
    if (selected) |p| {
        if (p.len == 0 or p.len > 255) return error.TlsIllegalParameter;
        try w.enumValue(@import("protocol.zig").Extension.application_layer_protocol_negotiation);
        try w.int(u16, 2 + 1 + p.len);
        try w.int(u16, 1 + p.len);
        try w.byte(@intCast(p.len));
        try w.slice(p);
    }
    return w.buffered();
}

const testing = std.testing;

test "negotiate" {
    const client = [_]Protocol{ "h2", "http/1.1" };
    const server = [_]Protocol{ "http/1.1", "h2" };
    try testing.expectEqualStrings("h2", negotiate(&client, &server).?);
}

test "parseProtocolList" {
    const payload = [_]u8{ 0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    const list = try parseProtocolList(testing.allocator, &payload);
    defer testing.allocator.free(list);
    try testing.expectEqual(2, list.len);
    try testing.expectEqualStrings("h2", list[0]);
    try testing.expectEqualStrings("http/1.1", list[1]);

    // Reject empty list, zero-length protocol name, and trailing garbage (RFC 7301 §3.1).
    try testing.expectError(error.TlsDecodeError, parseProtocolList(testing.allocator, &[_]u8{ 0, 0 }));
    try testing.expectError(error.TlsDecodeError, parseProtocolList(testing.allocator, &[_]u8{ 0, 1, 0 }));
    try testing.expectError(error.TlsDecodeError, parseProtocolList(testing.allocator, &[_]u8{ 0, 3, 2, 'h', '2', 0xff }));
}

test "makeEncryptedExtensionsBody and parseSelectedProtocol follow RFC 7301 wire format" {
    var buf: [64]u8 = undefined;
    const ee = try makeEncryptedExtensionsBody(&buf, "h2");
    // Expected: exts_len(9) | ext_type(0x0010) | ext_len(5) | list_len(3) | proto_len(2) | "h2"
    try testing.expectEqualSlices(u8, &[_]u8{
        0x00, 0x09,
        0x00, 0x10,
        0x00, 0x05,
        0x00, 0x03,
        0x02, 'h',
        '2',
    }, ee);
    try testing.expectEqualStrings("h2", try parseSelectedProtocol(ee[6..]));
}
