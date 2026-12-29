//! PEM blocks, one after the other, as `PEM_read_bio` finds them.
const std = @import("std");

pub const Block = struct {
    label: []const u8,
    /// RFC 1421 headers, which only encrypted keys have.
    headers: []const u8,
    body: []const u8,
};

pub const Iterator = struct {
    text: []const u8,

    pub fn next(it: *Iterator) error{ BadBase64, BadEndLine }!?Block {
        const begin = "-----BEGIN ";
        while (std.mem.indexOf(u8, it.text, begin)) |at| {
            const at_line_start = at == 0 or it.text[at - 1] == '\n' or it.text[at - 1] == '\r' or it.text[at - 1] == ' ' or it.text[at - 1] == '\t';
            const rest = it.text[at + begin.len ..];
            const dashes = std.mem.indexOf(u8, rest, "-----") orelse return error.BadEndLine;
            if (!at_line_start or std.mem.indexOfScalar(u8, rest[0..dashes], '\n') != null) {
                it.text = rest;
                continue;
            }
            const label = rest[0..dashes];
            const content = rest[dashes + 5 ..];
            const stop = std.mem.indexOf(u8, content, "-----END ") orelse return error.BadEndLine;
            const tail = content[stop + 9 ..];
            if (!std.mem.startsWith(u8, tail, label) or !std.mem.startsWith(u8, tail[label.len..], "-----")) return error.BadEndLine;
            it.text = tail[label.len + 5 ..];
            var headers: []const u8 = "";
            var body = content[0..stop];
            if (std.mem.indexOfScalar(u8, body, ':') != null) {
                const gap = std.mem.indexOf(u8, body, "\n\n") orelse std.mem.indexOf(u8, body, "\n\r\n") orelse return error.BadBase64;
                headers = body[0..gap];
                body = body[gap + 1 ..];
            }
            return .{ .label = label, .headers = headers, .body = body };
        }
        return null;
    }
};

const base64 = std.base64.standard.decoderWithIgnore(" \t\r\n");

pub fn decode(gpa: std.mem.Allocator, block: Block) error{ BadBase64, OutOfMemory }![]u8 {
    const buf = try gpa.alloc(u8, base64.calcSizeUpperBound(block.body.len));
    errdefer gpa.free(buf);
    const n = base64.decode(buf, block.body) catch return error.BadBase64;
    return gpa.realloc(buf, n);
}

pub fn encode(gpa: std.mem.Allocator, out: *std.ArrayList(u8), label: []const u8, bytes: []const u8) !void {
    try out.print(gpa, "-----BEGIN {s}-----\n", .{label});
    var rest = bytes;
    var line: [64]u8 = undefined;
    while (rest.len > 0) {
        const n = @min(rest.len, 48);
        try out.appendSlice(gpa, std.base64.standard.Encoder.encode(&line, rest[0..n]));
        try out.append(gpa, '\n');
        rest = rest[n..];
    }
    try out.print(gpa, "-----END {s}-----\n", .{label});
}
