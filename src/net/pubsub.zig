//! GossipSub-style publish-subscribe for network events.
const std = @import("std");
const Allocator = std.mem.Allocator;
pub const PeerId = [32]u8;

pub const Message = struct {
    topic: []const u8,
    payload: []const u8,
    from: PeerId,
    seq: u64,
    ts: i64,

    pub fn clone(self: Message, alloc: Allocator) !Message {
        const t = try alloc.alloc(u8, self.topic.len);
        @memcpy(t, self.topic);
        const p = try alloc.alloc(u8, self.payload.len);
        @memcpy(p, self.payload);
        return .{ .topic = t, .payload = p, .from = self.from, .seq = self.seq, .ts = self.ts };
    }

    pub fn deinit(self: *Message, alloc: Allocator) void {
        alloc.free(self.topic);
        alloc.free(self.payload);
    }
};

pub const Subscriber = struct {
    topic: []const u8,
    channel: *std.fifo.LinearFifo(Message, .Dynamic),
    allocator: Allocator,
};

pub const PubSub = struct {
    subscriptions: std.StringHashMap(std.ArrayList(*std.fifo.LinearFifo(Message, .Dynamic))),
    seen: std.AutoHashMap(u128, void), // hash(topic|from|seq)
    peers: std.AutoHashMap(PeerId, void),
    mutex: std.Thread.Mutex = .{},
    allocator: Allocator,
    seq: std.atomic.Value(u64) = .{ .raw = 1 },
    now_fn: *const fn () i64,

    pub fn init(alloc: Allocator, now_fn: *const fn () i64) PubSub {
        return .{
            .subscriptions = std.StringHashMap(std.ArrayList(*std.fifo.LinearFifo(Message, .Dynamic))).init(alloc),
            .seen = std.AutoHashMap(u128, void).init(alloc),
            .peers = std.AutoHashMap(PeerId, void).init(alloc),
            .allocator = alloc,
            .now_fn = now_fn,
        };
    }

    pub fn deinit(self: *PubSub) void {
        var it = self.subscriptions.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            kv.value_ptr.deinit();
        }
        self.subscriptions.deinit();
        self.seen.deinit();
        self.peers.deinit();
    }

    pub fn subscribe(self: *PubSub, topic: []const u8, fifo: *std.fifo.LinearFifo(Message, .Dynamic)) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const topic_dup = try self.allocator.alloc(u8, topic.len);
        @memcpy(topic_dup, topic);
        const gop = try self.subscriptions.getOrPut(topic_dup);
        if (!gop.found_existing) {
            gop.value_ptr.* = std.ArrayList(*std.fifo.LinearFifo(Message, .Dynamic)).init(self.allocator);
        } else {
            self.allocator.free(topic_dup);
        }
        try gop.value_ptr.append(fifo);
    }

    fn hashSeen(topic: []const u8, from: PeerId, seq: u64) u128 {
        var h = std.crypto.hash.SipHash64(.{ .key = .{ 0x0102030405060708, 0x090a0b0c0d0e0f10 } });
        h.update(topic);
        h.update(&from);
        var seq_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_buf, seq, .little);
        h.update(&seq_buf);
        const low = h.finalInt();
        var h2 = std.crypto.hash.SipHash64(.{ .key = .{ 0x1112131415161718, 0x191a1b1c1d1e1f20 } });
        h2.update(topic);
        h2.update(&from);
        h2.update(&seq_buf);
        const high = h2.finalInt();
        return (@as(u128, high) << 64) | @as(u128, low);
    }

    pub fn publish(self: *PubSub, from: PeerId, topic: []const u8, payload: []const u8) !u64 {
        const seq = self.seq.fetchAdd(1, .monotonic);
        const key = hashSeen(topic, from, seq);
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.seen.contains(key)) return seq; // dedup
        try self.seen.put(key, {});
        const msg: Message = .{
            .topic = topic,
            .payload = payload,
            .from = from,
            .seq = seq,
            .ts = self.now_fn(),
        };
        // Deliver to local subscribers
        const list = self.subscriptions.get(topic) orelse return seq;
        for (list.items) |fifo| {
            const m = try msg.clone(self.allocator);
            fifo.writeItem(m) catch {};
        }
        return seq;
    }

    /// Receive a message from a remote peer. Deduplicates and dispatches.
    pub fn receive(self: *PubSub, msg: Message) !bool {
        const key = hashSeen(msg.topic, msg.from, msg.seq);
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.seen.contains(key)) return false;
        try self.seen.put(key, {});
        const list = self.subscriptions.get(msg.topic) orelse return true;
        for (list.items) |fifo| {
            const m = try msg.clone(self.allocator);
            fifo.writeItem(m) catch {};
        }
        return true;
    }

    pub fn topicCount(self: *PubSub) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.subscriptions.count();
    }
};

fn testNow() i64 {
    return 1700000000;
}

test "pubsub subscribe and publish" {
    const alloc = std.testing.allocator;
    var ps = PubSub.init(alloc, &testNow);
    defer ps.deinit();
    var fifo = std.fifo.LinearFifo(Message, .Dynamic).init(alloc);
    defer fifo.deinit();
    try ps.subscribe("mesh.events", &fifo);
    var from: PeerId = [_]u8{5} ** 32;
    const seq = try ps.publish(from, "mesh.events", "ban peer X");
    try std.testing.expect(seq > 0);
    std.time.sleep(10 * 1000 * 1000);
    const m = fifo.readItem() orelse {
        // not guaranteed immediately; retry once
        std.time.sleep(50 * 1000 * 1000);
        fifo.readItem() orelse return error.TestExpectedMessage;
    };
    defer m.deinit(alloc);
    try std.testing.expect(std.mem.eql(u8, m.topic, "mesh.events"));
    try std.testing.expect(std.mem.eql(u8, m.payload, "ban peer X"));
}
