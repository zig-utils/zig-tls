//! Reading and writing the structures of the protocol.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,

    pub const Error = error{DECODE_ERROR};

    pub fn done(r: Reader) bool {
        return r.pos == r.bytes.len;
    }

    pub fn end(r: Reader) Error!void {
        if (!r.done()) return error.DECODE_ERROR;
    }

    pub fn take(r: *Reader, n: usize) Error![]const u8 {
        if (r.bytes.len - r.pos < n) return error.DECODE_ERROR;
        defer r.pos += n;
        return r.bytes[r.pos..][0..n];
    }

    pub fn array(r: *Reader, comptime n: usize) Error![n]u8 {
        return (try r.take(n))[0..n].*;
    }

    pub fn int(r: *Reader, comptime T: type) Error!T {
        return std.mem.readInt(T, (try r.take(@divExact(@bitSizeOf(T), 8)))[0..@divExact(@bitSizeOf(T), 8)], .big);
    }

    /// A vector whose length comes first, as a `T`.
    pub fn vec(r: *Reader, comptime T: type) Error![]const u8 {
        return r.take(try r.int(T));
    }

    pub fn sub(r: *Reader, comptime T: type) Error!Reader {
        return .{ .bytes = try r.vec(T) };
    }

    pub fn rest(r: *Reader) []const u8 {
        defer r.pos = r.bytes.len;
        return r.bytes[r.pos..];
    }
};

/// Makes room for `n` more, and leaves nothing behind in the memory that the list had before.
fn reserve(list: *std.ArrayList(u8), gpa: Allocator, n: usize) Allocator.Error!void {
    if (list.capacity - list.items.len >= n) return;
    var next: std.ArrayList(u8) = try .initCapacity(gpa, @max(list.items.len + n, list.capacity * 2, 256));
    next.appendSliceAssumeCapacity(list.items);
    free(list, gpa);
    list.* = next;
}

fn free(list: *std.ArrayList(u8), gpa: Allocator) void {
    std.crypto.secureZero(u8, list.allocatedSlice());
    list.clearAndFree(gpa);
}

pub const Writer = struct {
    gpa: Allocator,
    list: std.ArrayList(u8) = .empty,

    /// What is written may come from the peer: a cookie, or a ticket.
    pub const Error = Allocator.Error || error{MESSAGE_TOO_LONG};

    pub fn deinit(w: *Writer) void {
        free(&w.list, w.gpa);
    }

    pub fn bytes(w: *Writer, data: []const u8) Allocator.Error!void {
        try reserve(&w.list, w.gpa, data.len);
        w.list.appendSliceAssumeCapacity(data);
    }

    pub fn int(w: *Writer, comptime T: type, value: T) Allocator.Error!void {
        var buf: [@divExact(@bitSizeOf(T), 8)]u8 = undefined;
        std.mem.writeInt(T, &buf, value, .big);
        try w.bytes(&buf);
    }

    pub fn vec(w: *Writer, comptime T: type, data: []const u8) Error!void {
        try w.int(T, std.math.cast(T, data.len) orelse return error.MESSAGE_TOO_LONG);
        try w.bytes(data);
    }

    /// Leaves room for a length; `close` fills it in.
    pub fn open(w: *Writer, comptime T: type) Allocator.Error!usize {
        try w.int(T, 0);
        return w.list.items.len;
    }

    pub fn close(w: *Writer, comptime T: type, at: usize) error{MESSAGE_TOO_LONG}!void {
        const n = @divExact(@bitSizeOf(T), 8);
        const len = std.math.cast(T, w.list.items.len - at) orelse return error.MESSAGE_TOO_LONG;
        std.mem.writeInt(T, w.list.items[at - n ..][0..n], len, .big);
    }
};

/// Bytes that come in at the back and leave at the front.
pub const Queue = struct {
    list: std.ArrayList(u8) = .empty,
    start: usize = 0,

    pub fn deinit(q: *Queue, gpa: Allocator) void {
        free(&q.list, gpa);
        q.* = .{};
    }

    pub fn slice(q: *const Queue) []u8 {
        return q.list.items[q.start..];
    }

    pub fn append(q: *Queue, gpa: Allocator, data: []const u8) Allocator.Error!void {
        @memcpy(try q.extend(gpa, data.len), data);
    }

    pub fn extend(q: *Queue, gpa: Allocator, n: usize) Allocator.Error![]u8 {
        if (q.start > 0 and q.list.items.len + n > q.list.capacity) {
            const left = q.slice().len;
            std.mem.copyForwards(u8, q.list.items[0..left], q.slice());
            q.list.items.len = left;
            q.start = 0;
        }
        try reserve(&q.list, gpa, n);
        return q.list.addManyAsSliceAssumeCapacity(n);
    }

    pub fn consume(q: *Queue, gpa: Allocator, n: usize) void {
        q.start += n;
        if (q.start < q.list.items.len) return;
        q.start = 0;
        q.list.items.len = 0;
        // An idle connection should not hold the buffer of its busiest moment.
        if (q.list.capacity > 64 * 1024) free(&q.list, gpa);
    }
};

test "lengths that do not fit are refused" {
    const t = std.testing;
    var w: Writer = .{ .gpa = t.allocator };
    defer w.deinit();
    const long: [0x10000]u8 = @splat(0);
    try t.expectError(error.MESSAGE_TOO_LONG, w.vec(u16, &long));
    const at = try w.open(u16);
    try w.bytes(long[1..]);
    try w.close(u16, at);
    try w.bytes("x");
    try t.expectError(error.MESSAGE_TOO_LONG, w.close(u16, at));
}
