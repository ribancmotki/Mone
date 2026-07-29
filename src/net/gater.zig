//! Connection gater: rejects connections from banned/unauthorized peers.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const PeerId = [32]u8;

pub const ConnectionGater = struct {
    banned: std.AutoHashMap(PeerId, void),
    allowed: std.AutoHashMap(PeerId, void),
    use_allowlist: bool,
    mutex: std.Thread.RwLock = .{},
    allocator: Allocator,

    pub fn init(alloc: Allocator) ConnectionGater {
        return .{
            .banned = std.AutoHashMap(PeerId, void).init(alloc),
            .allowed = std.AutoHashMap(PeerId, void).init(alloc),
            .use_allowlist = false,
            .allocator = alloc,
        };
    }

    pub fn deinit(self: *ConnectionGater) void {
        self.banned.deinit();
        self.allowed.deinit();
    }

    pub fn ban(self: *ConnectionGater, peer: PeerId) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        try self.banned.put(peer, {});
    }

    pub fn unban(self: *ConnectionGater, peer: PeerId) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        _ = self.banned.remove(peer);
    }

    pub fn allow(self: *ConnectionGater, peer: PeerId) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        try self.allowed.put(peer, {});
    }

    pub fn setAllowlist(self: *ConnectionGater, enabled: bool) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.use_allowlist = enabled;
    }

    pub fn isBanned(self: *ConnectionGater, peer: PeerId) bool {
        self.mutex.lockShared();
        defer self.mutex.unlockShared();
        return self.banned.contains(peer);
    }

    pub fn accept(self: *ConnectionGater, peer: PeerId) bool {
        self.mutex.lockShared();
        defer self.mutex.unlockShared();
        if (self.banned.contains(peer)) return false;
        if (self.use_allowlist and !self.allowed.contains(peer)) return false;
        return true;
    }

    pub fn exportBanned(self: *ConnectionGater, alloc: Allocator) ![]PeerId {
        self.mutex.lockShared();
        defer self.mutex.unlockShared();
        const out = try alloc.alloc(PeerId, self.banned.count());
        var it = self.banned.keyIterator();
        var i: usize = 0;
        while (it.next()) |k| {
            out[i] = k.*;
            i += 1;
        }
        return out;
    }

    pub fn importBanned(self: *ConnectionGater, peers: []const PeerId) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (peers) |p| try self.banned.put(p, {});
    }
};

test "connection gater" {
    const alloc = std.testing.allocator;
    var gater = ConnectionGater.init(alloc);
    defer gater.deinit();
    var p1: PeerId = [_]u8{1} ** 32;
    var p2: PeerId = [_]u8{2} ** 32;
    try std.testing.expect(gater.accept(p1));
    try gater.ban(p1);
    try std.testing.expect(!gater.accept(p1));
    try std.testing.expect(gater.accept(p2));
    gater.setAllowlist(true);
    try std.testing.expect(!gater.accept(p2));
    try gater.allow(p2);
    try std.testing.expect(gater.accept(p2));
}
