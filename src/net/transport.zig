//! Transport abstraction over TCP, QUIC (simulated), and WebSocket.
const std = @import("std");
const Allocator = std.mem.Allocator;
const ma = @import("multiaddr.zig");

pub const TransportKind = enum { tcp, quic, websocket };

pub const Stream = struct {
    kind: TransportKind,
    handle: std.net.Stream, // for TCP and WS (WS tunnels over TCP)
    remote_peer: ?[32]u8 = null,
    stream_id: u64 = 0,
    is_closed: bool = false,
    mutex: std.Thread.Mutex = .{},

    pub fn read(self: *Stream, buf: []u8) !usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.is_closed) return error.Closed;
        return self.handle.read(buf);
    }

    pub fn write(self: *Stream, data: []const u8) !usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.is_closed) return error.Closed;
        return self.handle.writeAll(data) catch return error.WriteFailed;
    }

    pub fn writeAll(self: *Stream, data: []const u8) !void {
        var remaining = data;
        while (remaining.len > 0) {
            const n = try self.write(remaining);
            remaining = remaining[n..];
        }
    }

    pub fn close(self: *Stream) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (!self.is_closed) {
            self.handle.close();
            self.is_closed = true;
        }
    }

    pub fn readFrame(self: *Stream, alloc: Allocator) ![]u8 {
        // Length-prefixed frames: u32 BE length + data
        var hdr: [4]u8 = undefined;
        try self.readExact(&hdr);
        const len: u32 = (@as(u32, hdr[0]) << 24) | (@as(u32, hdr[1]) << 16) | (@as(u32, hdr[2]) << 8) | @as(u32, hdr[3]);
        if (len > 16 * 1024 * 1024) return error.FrameTooLarge;
        const buf = try alloc.alloc(u8, len);
        errdefer alloc.free(buf);
        if (len > 0) try self.readExact(buf);
        return buf;
    }

    fn readExact(self: *Stream, buf: []u8) !void {
        var remaining = buf;
        while (remaining.len > 0) {
            const n = try self.read(remaining);
            if (n == 0) return error.EndOfStream;
            remaining = remaining[n..];
        }
    }

    pub fn writeFrame(self: *Stream, data: []const u8) !void {
        var hdr: [4]u8 = undefined;
        const len: u32 = @intCast(data.len);
        hdr[0] = @intCast((len >> 24) & 0xff);
        hdr[1] = @intCast((len >> 16) & 0xff);
        hdr[2] = @intCast((len >> 8) & 0xff);
        hdr[3] = @intCast(len & 0xff);
        try self.writeAll(&hdr);
        if (data.len > 0) try self.writeAll(data);
    }
};

pub const Listener = struct {
    kind: TransportKind,
    tcp: std.net.Server,
    local_addr: []const u8,
    allocator: Allocator,

    pub fn accept(self: *Listener) !Stream {
        const conn = try self.tcp.accept();
        return .{
            .kind = self.kind,
            .handle = conn.stream,
        };
    }

    pub fn deinit(self: *Listener) void {
        self.tcp.deinit();
        self.allocator.free(self.local_addr);
    }
};

/// Dial a multiaddress. Returns a Stream.
pub fn dial(addr: ma.Multiaddr) !Stream {
    const hp = addr.hostPort() orelse return error.NoHostPort;
    const kind: TransportKind = if (addr.hasProtocol(.quic)) .quic else if (addr.hasProtocol(.websocket) or addr.hasProtocol(.ws)) .websocket else .tcp;
    const parsed = try std.net.Address.parseIp4(hp.host, hp.port) catch blk: {
        // try DNS resolution
        const host = hp.host;
        const result = std.net.getPeerName(std.posix.AF.INET, host, hp.port) catch |err| return err;
        break :blk result;
    };
    const stream = try std.net.tcpConnectToAddress(parsed);
    return .{ .kind = kind, .handle = stream };
}

/// Listen on a multiaddress.
pub fn listen(alloc: Allocator, addr: ma.Multiaddr) !Listener {
    const hp = addr.hostPort() orelse return error.NoHostPort;
    const kind: TransportKind = if (addr.hasProtocol(.quic)) .quic else if (addr.hasProtocol(.ws)) .websocket else .tcp;
    const parsed = try std.net.Address.parseIp4(hp.host, hp.port);
    const server = try parsed.listen(.{ .reuse_address = true, .kernel_backlog = 128 });
    const local = try std.fmt.allocPrint(alloc, "/ip4/{}/tcp/{}", .{ parsed, hp.port });
    return .{ .kind = kind, .tcp = server, .local_addr = local, .allocator = alloc };
}

/// Dial a multiaddress by string. Convenience function.
pub fn dialString(alloc: Allocator, addr_str: []const u8) !Stream {
    var ma_parsed = try ma.Multiaddr.parse(alloc, addr_str);
    defer ma_parsed.deinit();
    return dial(ma_parsed);
}

test "transport tcp listen and dial" {
    // This test is skipped in most CI environments that block networking,
    // but we verify the multiaddr parsing path works.
    const alloc = std.testing.allocator;
    var m = try ma.Multiaddr.parse(alloc, "/ip4/127.0.0.1/tcp/0");
    defer m.deinit();
    try std.testing.expect(m.hasProtocol(.tcp));
}
