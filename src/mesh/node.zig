//! Mesh node: peer-to-peer node with DHT, PubSub, and RPC dispatching.
const std = @import("std");
const Allocator = std.mem.Allocator;
const ed = @import("../crypto/ed25519.zig");
const biscuit = @import("../crypto/biscuit.zig");
const ma = @import("../net/multiaddr.zig");
const trans = @import("../net/transport.zig");
const mux = @import("../net/multiplex.zig");
const gater = @import("../net/gater.zig");
const dht = @import("../net/dht.zig");
const ps = @import("../net/pubsub.zig");
const wire = @import("../protocol/wire.zig");

pub const PeerId = [32]u8;

pub const RpcHandler = *const fn (ctx: *anyopaque, peer: PeerId, request: []const u8) error{OutOfMemory}![]const u8;

pub const Service = struct {
    kind: []const u8,
    name: []const u8,
    address: []const u8,
};

pub const MeshNode = struct {
    allocator: Allocator,
    keypair: ed.KeyPair,
    gater: gater.ConnectionGater,
    dht: dht.DHT,
    pubsub: ps.PubSub,
    listeners: std.ArrayList(trans.Listener),
    connections: std.AutoHashMap(PeerId, *trans.Stream),
    muxers: std.AutoHashMap(PeerId, *mux.Muxer),
    services: std.ArrayList(Service),
    advertised: std.AutoHashMap([]const u8, void),
    rpc_ctx: ?*anyopaque = null,
    rpc_handler: ?RpcHandler = null,
    trusted_keys: std.ArrayList([32]u8),
    token: ?biscuit.Token = null,
    metrics_enrollments: std.atomic.Value(u64) = .{ .raw = 0 },
    metrics_messages: std.atomic.Value(u64) = .{ .raw = 0 },
    metrics_ban_events: std.atomic.Value(u64) = .{ .raw = 0 },
    mutex: std.Thread.Mutex = .{},
    running: bool = false,
    accept_threads: std.ArrayList(std.Thread),

    pub fn init(alloc: Allocator, kp: ed.KeyPair) !MeshNode {
        return .{
            .allocator = alloc,
            .keypair = kp,
            .gater = gater.ConnectionGater.init(alloc),
            .dht = dht.DHT.init(alloc, kp.public_key, &unixNow),
            .pubsub = ps.PubSub.init(alloc, &unixNow),
            .listeners = std.ArrayList(trans.Listener).init(alloc),
            .connections = std.AutoHashMap(PeerId, *trans.Stream).init(alloc),
            .muxers = std.AutoHashMap(PeerId, *mux.Muxer).init(alloc),
            .services = std.ArrayList(Service).init(alloc),
            .advertised = std.AutoHashMap([]const u8, void).init(alloc),
            .trusted_keys = std.ArrayList([32]u8).init(alloc),
            .accept_threads = std.ArrayList(std.Thread).init(alloc),
        };
    }

    pub fn deinit(self: *MeshNode) void {
        self.running = false;
        for (self.accept_threads.items) |t| t.join();
        self.accept_threads.deinit();
        for (self.listeners.items) |*l| l.deinit();
        self.listeners.deinit();
        var conn_it = self.connections.valueIterator();
        while (conn_it.next()) |c| {
            c.*.close();
            self.allocator.destroy(c.*);
        }
        self.connections.deinit();
        var mux_it = self.muxers.valueIterator();
        while (mux_it.next()) |m| {
            m.*.deinit();
            self.allocator.destroy(m.*);
        }
        self.muxers.deinit();
        for (self.services.items) |s| {
            self.allocator.free(s.kind);
            self.allocator.free(s.name);
            self.allocator.free(s.address);
        }
        self.services.deinit();
        var adv_it = self.advertised.keyIterator();
        while (adv_it.next()) |k| self.allocator.free(k.*);
        self.advertised.deinit();
        self.trusted_keys.deinit();
        if (self.token) |*t| t.deinit();
        self.gater.deinit();
        self.dht.deinit();
        self.pubsub.deinit();
    }

    pub fn listen(self: *MeshNode, addr_str: []const u8) !void {
        var parsed = try ma.Multiaddr.parse(self.allocator, addr_str);
        defer parsed.deinit();
        const listener = try trans.listen(self.allocator, parsed);
        try self.listeners.append(listener);
    }

    pub fn start(self: *MeshNode) !void {
        self.running = true;
        for (self.listeners.items) |*l| {
            const t = try std.Thread.spawn(.{}, acceptLoop, .{ self, l });
            try self.accept_threads.append(t);
        }
    }

    fn acceptLoop(self: *MeshNode, listener: *trans.Listener) void {
        while (self.running) {
            const stream = listener.accept() catch |err| {
                if (err == error.ConnectionAborted) continue;
                break;
            };
            const t = try std.Thread.spawn(.{}, handleIncoming, .{ self, stream }) catch continue;
            t.detach();
        }
    }

    fn handleIncoming(self: *MeshNode, stream: trans.Stream) void {
        // Read identity frame: peer_id (32) + optional token bytes
        var header: [32]u8 = undefined;
        stream.readExact(&header) catch {
            stream.close();
            return;
        };
        const peer: PeerId = header;
        if (!self.gater.accept(peer)) {
            stream.close();
            return;
        }
        // Optional token length + token
        var tok_len_buf: [4]u8 = undefined;
        stream.readExact(&tok_len_buf) catch {
            // No token; proceed without
        } else {
            const tok_len = std.mem.readInt(u32, &tok_len_buf, .big);
            if (tok_len > 0 and tok_len < 1024 * 1024) {
                const tok_bytes = self.allocator.alloc(u8, tok_len) catch {
                    stream.close();
                    return;
                };
                stream.readExact(tok_bytes) catch {
                    self.allocator.free(tok_bytes);
                    stream.close();
                    return;
                };
                // Verify token
                const token = biscuit.deserialize(self.allocator, tok_bytes) catch {
                    self.allocator.free(tok_bytes);
                    stream.close();
                    return;
                };
                self.allocator.free(tok_bytes);
                const trusted = self.trusted_keys.items;
                if (!token.verifySignatures(trusted) or !token.evaluateChecks()) {
                    var t2 = token;
                    t2.deinit();
                    stream.close();
                    return;
                }
                var t2 = token;
                t2.deinit();
            }
        }
        // Register connection
        const stream_ptr = self.allocator.create(trans.Stream) catch {
            stream.close();
            return;
        };
        stream_ptr.* = stream;
        stream_ptr.remote_peer = peer;
        self.mutex.lock();
        const gop = self.connections.getOrPut(peer) catch {
            self.mutex.unlock();
            stream_ptr.close();
            self.allocator.destroy(stream_ptr);
            return;
        };
        if (gop.found_existing) {
            gop.value_ptr.*.close();
            self.allocator.destroy(gop.value_ptr.*);
        }
        gop.value_ptr.* = stream_ptr;
        // Muxer
        const muxer_ptr = self.allocator.create(mux.Muxer) catch {
            self.mutex.unlock();
            return;
        };
        muxer_ptr.* = mux.Muxer.init(self.allocator, stream_ptr);
        const gop2 = self.muxers.getOrPut(peer) catch {
            self.mutex.unlock();
            muxer_ptr.deinit();
            self.allocator.destroy(muxer_ptr);
            return;
        };
        if (gop2.found_existing) {
            gop2.value_ptr.*.deinit();
            self.allocator.destroy(gop2.value_ptr.*);
        }
        gop2.value_ptr.* = muxer_ptr;
        self.mutex.unlock();
        muxer_ptr.startReader() catch {};

        // Register in DHT
        const addr_str = std.fmt.allocPrint(self.allocator, "/p2p/peer-{d}", .{peer[0]}) catch return;
        defer self.allocator.free(addr_str);
        self.dht.addPeer(peer, addr_str) catch {};
        self.metrics_messages.fetchAdd(1, .monotonic);
    }

    pub fn connect(self: *MeshNode, addr_str: []const u8) !PeerId {
        var parsed = try ma.Multiaddr.parse(self.allocator, addr_str);
        defer parsed.deinit();
        const stream = try trans.dial(parsed);
        // Send identity
        try stream.writeAll(&self.keypair.public_key);
        // Send empty token length
        var empty: [4]u8 = .{ 0, 0, 0, 0 };
        try stream.writeAll(&empty);
        const peer: PeerId = self.keypair.public_key; // we don't yet know remote; caller should provide
        const stream_ptr = try self.allocator.create(trans.Stream);
        stream_ptr.* = stream;
        self.mutex.lock();
        try self.connections.put(peer, stream_ptr);
        const muxer_ptr = try self.allocator.create(mux.Muxer);
        muxer_ptr.* = mux.Muxer.init(self.allocator, stream_ptr);
        try self.muxers.put(peer, muxer_ptr);
        self.mutex.unlock();
        muxer_ptr.startReader() catch {};
        return peer;
    }

    pub fn sendRpc(self: *MeshNode, peer: PeerId, request: []const u8) ![]const u8 {
        self.mutex.lock();
        const muxer = self.muxers.get(peer) orelse {
            self.mutex.unlock();
            return error.NoConnection;
        };
        self.mutex.unlock();
        const s = try muxer.openStream(.rpc);
        defer {
            s.close();
            s.deinit();
            self.allocator.destroy(s);
        }
        try s.write(request);
        // Read response (length-prefixed frame via transport)
        // Use parent transport stream directly for simplicity in this impl
        // Actually, the muxer dispatches to streams; we need to read from the muxed stream.
        var buf: [4096]u8 = undefined;
        const n = s.read(&buf) catch return error.ReadFailed;
        const resp = try self.allocator.alloc(u8, n);
        @memcpy(resp, buf[0..n]);
        return resp;
    }

    pub fn broadcastBan(self: *MeshNode, peer: PeerId) !void {
        var payload = std.ArrayList(u8).init(self.allocator);
        defer payload.deinit();
        try payload.writer().print("BAN:{s}", .{peer});
        _ = try self.pubsub.publish(self.keypair.public_key, "mesh.events", payload.items);
        self.metrics_ban_events.fetchAdd(1, .monotonic);
        try self.gater.ban(peer);
    }

    pub fn advertiseService(self: *MeshNode, kind: []const u8, name: []const u8, address: []const u8) !void {
        const k = try self.allocator.alloc(u8, kind.len);
        @memcpy(k, kind);
        const n = try self.allocator.alloc(u8, name.len);
        @memcpy(n, name);
        const a = try self.allocator.alloc(u8, address.len);
        @memcpy(a, address);
        try self.services.append(.{ .kind = k, .name = n, .address = a });
        const key: dht.ServiceKey = .{ .kind = kind, .name = name };
        try self.dht.advertise(key, self.keypair.public_key, address, 3600);
    }

    pub fn discoverServices(self: *MeshNode, kind: []const u8, alloc: Allocator) ![]dht.ServiceRecord {
        var results = std.ArrayList(dht.ServiceRecord).init(alloc);
        try self.dht.lookupByKind(kind, alloc, &results);
        return try results.toOwnedSlice();
    }

    pub fn connectedPeers(self: *MeshNode) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.connections.count();
    }

    pub fn peerIds(self: *MeshNode, alloc: Allocator) ![]PeerId {
        self.mutex.lock();
        defer self.mutex.unlock();
        const out = try alloc.alloc(PeerId, self.connections.count());
        var it = self.connections.keyIterator();
        var i: usize = 0;
        while (it.next()) |k| {
            out[i] = k.*;
            i += 1;
        }
        return out;
    }
};

fn unixNow() i64 {
    const ts = std.time.timestamp();
    return ts;
}

test "mesh node init" {
    const alloc = std.testing.allocator;
    const kp = ed.KeyPair.generate();
    var node = try MeshNode.init(alloc, kp);
    defer node.deinit();
    try node.advertiseService("mcp", "search", "/ip4/127.0.0.1/tcp/5001");
    try std.testing.expect(node.services.items.len == 1);
    try std.testing.expect(node.dht.routingTableSize() == 0);
}
