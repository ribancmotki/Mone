//! Multiaddress parsing and serialization.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Protocol = enum(u16) {
    ip4 = 4,
    ip6 = 41,
    tcp = 6,
    udp = 17,
    quic = 460,
    ws = 477,
    wss = 478,
    p2p = 421,
    dns = 53,
    dns4 = 54,
    dns6 = 55,
    http = 480,
    https = 443,

    pub fn size(self: Protocol) ?u16 {
        return switch (self) {
            .ip4 => 32,
            .ip6 => 128,
            .tcp, .udp, .quic, .http, .https => 16,
            .ws, .wss => 0,
            .p2p, .dns, .dns4, .dns6 => null, // length-prefixed
        };
    }

    pub fn name(self: Protocol) []const u8 {
        return switch (self) {
            .ip4 => "ip4",
            .ip6 => "ip6",
            .tcp => "tcp",
            .udp => "udp",
            .quic => "quic",
            .ws => "ws",
            .wss => "wss",
            .p2p => "p2p",
            .dns => "dns",
            .dns4 => "dns4",
            .dns6 => "dns6",
            .http => "http",
            .https => "https",
        };
    }

    pub fn fromName(s: []const u8) ?Protocol {
        if (std.mem.eql(u8, s, "ip4")) return .ip4;
        if (std.mem.eql(u8, s, "ip6")) return .ip6;
        if (std.mem.eql(u8, s, "tcp")) return .tcp;
        if (std.mem.eql(u8, s, "udp")) return .udp;
        if (std.mem.eql(u8, s, "quic")) return .quic;
        if (std.mem.eql(u8, s, "ws")) return .ws;
        if (std.mem.eql(u8, s, "wss")) return .wss;
        if (std.mem.eql(u8, s, "p2p")) return .p2p;
        if (std.mem.eql(u8, s, "dns")) return .dns;
        if (std.mem.eql(u8, s, "dns4")) return .dns4;
        if (std.mem.eql(u8, s, "dns6")) return .dns6;
        if (std.mem.eql(u8, s, "http")) return .http;
        if (std.mem.eql(u8, s, "https")) return .https;
        return null;
    }
};

pub const Component = struct {
    protocol: Protocol,
    value: []const u8, // textual representation, owned by parent Multiaddr
};

pub const Multiaddr = struct {
    components: []Component,
    allocator: Allocator,

    pub fn deinit(self: *Multiaddr) void {
        for (self.components) |c| self.allocator.free(c.value);
        self.allocator.free(self.components);
    }

    pub fn parse(alloc: Allocator, input: []const u8) !Multiaddr {
        if (input.len == 0 or input[0] != '/') return error.InvalidMultiaddr;
        var parts = std.mem.splitScalar(u8, input[1..], '/');
        var comps = std.ArrayList(Component).init(alloc);
        defer comps.deinit();
        while (parts.next()) |name_part| {
            if (name_part.len == 0) return error.InvalidMultiaddr;
            const proto = Protocol.fromName(name_part) orelse return error.UnknownProtocol;
            const size = proto.size();
            if (size) |s| {
                if (s == 0) {
                    // valueless
                    const v = try alloc.alloc(u8, 0);
                    try comps.append(.{ .protocol = proto, .value = v });
                } else {
                    const val = parts.next() orelse return error.MissingValue;
                    const v = try alloc.alloc(u8, val.len);
                    @memcpy(v, val);
                    try comps.append(.{ .protocol = proto, .value = v });
                }
            } else {
                // length-prefixed (p2p, dns)
                const val = parts.next() orelse return error.MissingValue;
                const v = try alloc.alloc(u8, val.len);
                @memcpy(v, val);
                try comps.append(.{ .protocol = proto, .value = v });
            }
        }
        return .{ .components = try comps.toOwnedSlice(), .allocator = alloc };
    }

    pub fn format(self: Multiaddr, out: []u8) ![]const u8 {
        var fbs = std.io.fixedBufferStream(out);
        const w = fbs.writer();
        for (self.components) |c| {
            try w.print("/{s}", .{c.protocol.name()});
            if (c.value.len > 0) try w.print("/{s}", .{c.value});
        }
        return fbs.getWritten();
    }

    pub fn hasProtocol(self: Multiaddr, p: Protocol) bool {
        for (self.components) |c| if (c.protocol == p) return true;
        return false;
    }

    pub fn valueFor(self: Multiaddr, p: Protocol) ?[]const u8 {
        for (self.components) |c| if (c.protocol == p) return c.value;
        return null;
    }

    pub fn hostPort(self: Multiaddr) ?struct { host: []const u8, port: u16 } {
        var host: ?[]const u8 = null;
        var port: ?u16 = null;
        for (self.components) |c| {
            if (c.protocol == .ip4 or c.protocol == .ip6 or c.protocol == .dns or c.protocol == .dns4 or c.protocol == .dns6) {
                host = c.value;
            } else if (c.protocol == .tcp or c.protocol == .udp or c.protocol == .quic) {
                port = std.fmt.parseInt(u16, c.value, 10) catch null;
            }
        }
        if (host != null and port != null) return .{ .host = host.?, .port = port.? };
        return null;
    }

    pub fn peerId(self: Multiaddr) ?[]const u8 {
        return self.valueFor(.p2p);
    }
};

test "multiaddr parse and format" {
    const alloc = std.testing.allocator;
    var ma = try Multiaddr.parse(alloc, "/ip4/127.0.0.1/tcp/4001/p2p/QmTest");
    defer ma.deinit();
    try std.testing.expect(ma.hasProtocol(.ip4));
    try std.testing.expect(ma.hasProtocol(.tcp));
    try std.testing.expect(ma.hasProtocol(.p2p));
    const hp = ma.hostPort().?;
    try std.testing.expect(std.mem.eql(u8, hp.host, "127.0.0.1"));
    try std.testing.expectEqual(@as(u16, 4001), hp.port);
    try std.testing.expect(std.mem.eql(u8, ma.peerId().?, "QmTest"));

    var buf: [256]u8 = undefined;
    const s = try ma.format(&buf);
    try std.testing.expect(std.mem.startsWith(u8, s, "/ip4/127.0.0.1/tcp/4001/p2p/"));
}
