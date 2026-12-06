/// Cross-platform CSPRNG that works on macOS, Linux, and other targets.
const std = @import("std");
const builtin = @import("builtin");

/// Fill buffer with cryptographically secure random bytes.
/// Loops on short reads / EINTR and panics rather than returning uninitialized
/// memory if the operating system fails to supply entropy.
pub fn fill(buf: []u8) void {
    if (buf.len == 0) return;
    switch (builtin.os.tag) {
        .macos, .ios, .freebsd, .netbsd, .openbsd => {
            std.c.arc4random_buf(buf.ptr, buf.len);
        },
        .linux => {
            var pos: usize = 0;
            while (pos < buf.len) {
                const rc = std.os.linux.getrandom(buf[pos..].ptr, buf.len - pos, 0);
                switch (std.os.linux.errno(rc)) {
                    .SUCCESS => {
                        if (rc == 0) {
                            urandomFill(buf[pos..]);
                            return;
                        }
                        pos += rc;
                    },
                    .INTR => continue,
                    else => {
                        urandomFill(buf[pos..]);
                        return;
                    },
                }
            }
        },
        else => {
            urandomFill(buf);
        },
    }
}

fn urandomFill(buf: []u8) void {
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/urandom", .{ .ACCMODE = .RDONLY }, 0) catch
        @panic("zig-tls: failed to open /dev/urandom for CSPRNG");
    defer {
        if (builtin.os.tag == .linux)
            _ = std.os.linux.close(fd)
        else
            _ = std.c.close(fd);
    }
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = std.posix.read(fd, buf[pos..]) catch
            @panic("zig-tls: failed to read entropy from /dev/urandom");
        if (n == 0) @panic("zig-tls: unexpected EOF reading /dev/urandom");
        pos += n;
    }
}

/// std.Random interface backed by this CSPRNG
pub const csprng: std.Random = .{
    .ptr = undefined,
    .fillFn = struct {
        fn f(_: *anyopaque, b: []u8) void {
            fill(b);
        }
    }.f,
};

test "csprng fill populates large buffers with distinct random bytes" {
    var a: [512]u8 = @splat(0);
    var b: [512]u8 = @splat(0);
    fill(&a);
    fill(&b);
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
    var or_acc: u8 = 0;
    for (a) |byte| or_acc |= byte;
    try std.testing.expect(or_acc != 0);
}
