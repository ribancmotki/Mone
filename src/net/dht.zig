//! Kademlia-based Distributed Hash Table for decentralized service discovery.
const std = @import("std");
const Allocator = std.mem.Allocator;
pub const PeerId = [32]u8;

pub const ServiceKey = struct {
    kind: []const u8,
    name: []const u8,

    pub fn hash(self: ServiceKey, out: *[32]u8) void {
        // FNV-1a 256-bit not standard; use SHA256 over "kind|name"
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(self.kind);
        h.update("|");
        h.update(self.name);
        h.final(out);
    }
};

pub const ServiceRecord = struct {
    key: ServiceKey,
    peer: PeerId,
    address: []const u8, // multiaddr string
    expires_at: i64, // unix seconds

    pub fn clone(self: ServiceRecord, alloc: Allocator) !ServiceRecord {
        const addr = try alloc.alloc(u8, self.address.len);
        @memcpy(addr, self.address);
        return .{
            .key = .{ .kind = try dupStr(alloc, self.key.kind), .name = try dupStr(alloc, self.key.name) },
            .peer = self.peer,
            .address = addr,
            .expires_at = self.expires_at,
        };
    }

    pub fn deinit(self: *ServiceRecord, alloc: Allocator) void {
        alloc.free(self.key.kind);
        alloc.free(self.key.name);
        alloc.free(self.address);
    }
};

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

/// K-bucket: list of peers sorted by last-seen time.
pub const KBucket = struct {
    peers: std.ArrayList(PeerId),
    last_seen: std.ArrayList(i64),
    addresses: std.ArrayList([]const u8),
    allocator: Allocator,

    pub fn init(alloc: Allocator) KBucket {
        return .{
            .peers = std.ArrayList(PeerId).init(alloc),
            .last_seen = std.ArrayList(i64).init(alloc),
            .addresses = std.ArrayList([]const u8).init(alloc),
            .allocator = alloc,
        };
    }

    pub fn deinit(self: *KBucket) void {
        for (self.addresses.items) |a| self.allocator.free(a);
        self.peers.deinit();
        self.last_seen.deinit();
        self.addresses.deinit();
    }

    pub fn count(self: KBucket) usize {
        return self.peers.items.len;
    }

    pub fn addOrUpdate(self: *KBucket, peer: PeerId, addr: []const u8, now: i64) !void {
        for (self.peers.items, 0..) |p, i| {
            if (std.mem.eql(u8, &p, &peer) {
                self.last_seen.items[i] = now;
                return;
            }
        }
        try self.peers.append(peer);
        try self.last_seen.append(now);
        const a = try dupStr(self.allocator, addr);
        try self.addresses.append(a);
    }

    pub fn removeExpired(self: *KBucket, older_than: i64) void {
        var i: usize = 0;
        while (i < self.peers.items.len) {
            if (self.last_seen.items[i] < older_than) {
            } else {
                i += 1;
                continue;
            }
            _ = self.peers.orderedRemove(i);
            _ = self.last_seen.orderedRemove(i);
            const a = self.addresses.orderedRemove(i);
            self.allocator.free(a);
        }
    }

    pub fn nearest(self: KBucket, target: PeerId, max_results: usize, out: []PeerId, out_addrs: [][]const u8) usize {
        // Return peers sorted by XOR distance to target.
        var indices = std.ArrayList(usize).init(self.allocator);
        defer indices.deinit();
        for (0..self.peers.items.len) |i| indices.append(i) catch {};
        const Slice = []const usize;
        const sort_ctx = struct {
            peers: []const PeerId,
            target: PeerId,
            pub fn lessThan(ctx: @This(), a: usize, b: usize) bool {
                var da: [32]u8 = undefined;
                var db: [32]u8 = undefined;
                for (0..32) |k| {
                    da[k] = ctx.peers[a][k] ^ ctx.target[k];
                    db[k] = ctx.peers[b][k] ^ ctx.target[k];
                }
                return std.mem.order(u8, &da, &db) == .lt;
            }
        }{ .peers = self.peers.items, .target = target };
        std.sort.insertionContext(indices.items, sort_ctx);
        const n = @min(max_results, indices.items.len);
        for (0..n) |i| {
            out[i] = self.peers.items[indices.items[i]];
            out_addrs[i] = self.addresses.items[indices.items[i]];
        }
        return n;
    }
};

pub const DHT = struct {
    local_id: PeerId,
    buckets: [256]KBucket,
    records: std.AutoHashMap([32]u8, std.ArrayList(ServiceRecord)),
    mutex: std.Thread.RwLock = .{},
    allocator: Allocator,
    now_fn: *const fn () i64,

    pub fn init(alloc: Allocator, local_id: PeerId, now_fn: *const fn () i64) DHT {
        var buckets: [256]KBucket = undefined;
        for (&buckets) |*b| b.* = KBucket.init(alloc);
        return .{
            .local_id = local_id,
            .buckets = buckets,
            .records = std.AutoHashMap([32]u8, std.ArrayList(ServiceRecord)).init(alloc),
            .allocator = alloc,
            .now_fn = now_fn,
        };
    }

    pub fn deinit(self: *DHT) void {
        for (&self.buckets) |*b| b.deinit();
        var it = self.records.valueIterator();
        while (it.next()) |list| {
            for (list.items) |*r| r.deinit(self.allocator);
            list.deinit();
        }
        self.records.deinit();
    }

    fn bucketIndex(self: DHT, peer: PeerId) u8 {
        // XOR prefix bit index: first differing byte XOR byte's leading zero bits
        var xor: [32]u8 = undefined;
        for (0..32) |i| xor[i] = self.local_id[i] ^ peer[i];
        var idx: u8 = 0;
        for (xor) |b| {
            if (b != 0) {
                var v = b;
                var bits: u8 = 0;
                while (v & 0x80 == 0) {
                    bits += 1;
                    v <<= 1;
                }
                return @min(idx + bits, 255);
            }
            idx += 8;
        }
        return 255;
    }

    pub fn addPeer(self: *DHT, peer: PeerId, addr: []const u8) !void {
        const bi = self.bucketIndex(peer);
        self.mutex.lock();
        defer self.mutex.unlock();
        try self.buckets[bi].addOrUpdate(peer, addr, self.now_fn());
    }

    pub fn routingTableSize(self: *DHT) usize {
        self.mutex.lockShared();
        defer self.mutex.unlockShared();
        var total: usize = 0;
        for (self.buckets) |b| total += b.count();
        return total;
    }

    pub fn findNearest(self: *DHT, target: PeerId, max: usize, out_peers: []PeerId, out_addrs: [][]const u8) usize {
        self.mutex.lockShared();
        defer self.mutex.unlockShared();
        var collected = std.ArrayList(PeerId).init(self.allocator);
        defer collected.deinit();
        var collected_addrs = std.ArrayList([]const u8).init(self.allocator);
        defer collected_addrs.deinit();
        // Search outward from target's bucket
        const bi = self.bucketIndex(target);
        var offsets = [_]isize{ 0, 1, -1, 2, -2, 3, -3, 4, -4, 5, -5, 6, -6, 7, -7, 8, -8 };
        for (offsets) |off| {
            const idx: isize = @as(isize, @intCast(bi)) + off;
            if (idx < 0 or idx >= 256) continue;
            const b = &self.buckets[@intCast(idx)];
            for (b.peers.items, b.addresses.items) |p, a| {
                if (collected.items.len >= max) break;
                collected.append(p) catch {};
                collected_addrs.append(a) catch {};
            }
            if (collected.items.len >= max) break;
        }
        const n = @min(collected.items.len, out_peers.len);
        @memcpy(out_peers[0..n], collected.items[0..n]);
        @memcpy(out_addrs[0..n], collected_addrs.items[0..n]);
        return n;
    }

    pub fn advertise(self: *DHT, key: ServiceKey, peer: PeerId, addr: []const u8, ttl_seconds: i64) !void {
        var h: [32]u8 = undefined;
        key.hash(&h);
        const now = self.now_fn();
        const rec: ServiceRecord = .{
            .key = key,
            .peer = peer,
            .address = addr,
            .expires_at = now + ttl_seconds,
        };
        self.mutex.lock();
        defer self.mutex.unlock();
        const gop = try self.records.getOrPut(h);
        if (!gop.found_existing) {
            // Remove expired records
            var list = gop.value_ptr;
        } else {
            gop.value_ptr.* = std.ArrayList(ServiceRecord).init(self.allocator);
        }
        // Filter expired
        var filtered = std.ArrayList(ServiceRecord).init(self.allocator);
        for (gop.value_ptr.items) |r| {
            if (r.expires_at > now) {
                filtered.append(try r.clone(self.allocator)) catch {};
            }
        }
        for (gop.value_ptr.items) |*r| r.deinit(self.allocator);
        gop.value_ptr.deinit();
        gop.value_ptr.* = filtered;
        try gop.value_ptr.append(try rec.clone(self.allocator));
    }

    pub fn lookup(self: *DHT, key: ServiceKey, alloc: Allocator, out: *std.ArrayList(ServiceRecord)) !void {
        var h: [32]u8 = undefined;
        key.hash(&h);
        const now = self.now_fn();
        self.mutex.lockShared();
        defer self.mutex.unlockShared();
        const list = self.records.get(h) orelse return;
        for (list.items) |r| {
            if (r.expires_at > now) {
                try out.append(try r.clone(alloc));
            }
        }
    }

    pub fn lookupByKind(self: *DHT, kind: []const u8, alloc: Allocator, out: *std.ArrayList(ServiceRecord)) !void {
        const now = self.now_fn();
        self.mutex.lockShared();
        defer self.mutex.unlockShared();
        var it = self.records.valueIterator();
        while (it.next()) |list| {
            for (list.items) |r| {
                if (r.expires_at > now and std.mem.eql(u8, r.key.kind, kind)) {
                    try out.append(try r.clone(alloc));
                }
            }
        }
    }
};

fn testNow() i64 {
    return 1700000000;
}

test "dht advertise and lookup" {
    const alloc = std.testing.allocator;
    var id: PeerId = [_]u8{0} ** 32;
    var dht = DHT.init(alloc, id, &testNow);
    defer dht.deinit();
    var p1: PeerId = [_]u8{1} ** 32;
    var p2: PeerId = [_]u8{2} ** 32;
    try dht.addPeer(p1, "/ip4/10.0.0.1/tcp/4001");
    try dht.addPeer(p2, "/ip4/10.0.0.2/tcp/4001");
    try std.testing.expect(dht.routingTableSize() == 2);
    const key: ServiceKey = .{ .kind = "mcp", .name = "search" };
    try dht.advertise(key, p1, "/ip4/10.0.0.1/tcp/4001", 3600);
    var results = std.ArrayList(ServiceRecord).init(alloc);
    defer {
        for (results.items) |*r| r.deinit(alloc);
        results.deinit();
    }
    try dht.lookup(key, alloc, &results);
    try std.testing.expect(results.items.len >= 1);
}
