//! Connection multiplexing: multiple logical streams over a single transport.
//! Implements a simple stream-ID based multiplexer.
const std = @import("std");
const Allocator = std.mem.Allocator;
const trans = @import("transport.zig");

pub const StreamKind = enum(u8) {
    control = 0,
    dht = 1,
    pubsub = 2,
    rpc = 3,
    data = 4,
    ping = 5,
};

pub const MuxedStream = struct {
    parent: *Muxer,
    stream_id: u64,
    kind: StreamKind,
    incoming: std.fifo.LinearFifo(u8, .Dynamic),
    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Cond = .{},
    closed: bool = false,

    pub fn init(parent: *Muxer, stream_id: u64, kind: StreamKind, alloc: Allocator) MuxedStream {
        return .{
            .parent = parent,
            .stream_id = stream_id,
            .kind = kind,
            .incoming = std.fifo.LinearFifo(u8, .Dynamic).init(alloc),
        };
    }

    pub fn deinit(self: *MuxedStream) void {
        self.incoming.deinit();
    }

    pub fn read(self: *MuxedStream, buf: []u8) !usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        while (self.incoming.readableLength() == 0 and !self.closed) {
            self.cond.wait(&self.mutex);
        }
        if (self.incoming.readableLength() == 0 and self.closed) return error.EndOfStream;
        const n = self.incoming.read(buf);
        return n;
    }

    pub fn write(self: *MuxedStream, data: []const u8) !void {
        try self.parent.sendFrame(self.stream_id, self.kind, data);
    }

    pub fn close(self: *MuxedStream) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.closed = true;
        self.cond.broadcast();
    }
};

pub const Muxer = struct {
    transport: *trans.Stream,
    streams: std.AutoHashMap(u64, *MuxedStream),
    next_stream_id: std.atomic.Value(u64) = .{ .raw = 1 },
    allocator: Allocator,
    mutex: std.Thread.Mutex = .{},
    reader_thread: ?std.Thread = null,
    closed: bool = false,

    pub fn init(alloc: Allocator, transport: *trans.Stream) Muxer {
        return .{
            .transport = transport,
            .streams = std.AutoHashMap(u64, *MuxedStream).init(alloc),
            .allocator = alloc,
        };
    }

    pub fn deinit(self: *Muxer) void {
        self.mutex.lock();
        var it = self.streams.valueIterator();
        while (it.next()) |s| {
            s.*.deinit();
            self.allocator.destroy(s.*);
        }
        self.streams.deinit();
        self.mutex.unlock();
    }

    pub fn openStream(self: *Muxer, kind: StreamKind) !*MuxedStream {
        const id = self.next_stream_id.fetchAdd(2, .monotonic);
        const ms_ptr = try self.allocator.create(MuxedStream);
        ms_ptr.* = MuxedStream.init(self, id, kind, self.allocator);
        self.mutex.lock();
        try self.streams.put(id, ms_ptr);
        self.mutex.unlock();
        return ms_ptr;
    }

    pub fn acceptStream(self: *Muxer, expected_id: u64, kind: StreamKind) !*MuxedStream {
        const ms_ptr = try self.allocator.create(MuxedStream);
        ms_ptr.* = MuxedStream.init(self, expected_id, kind, self.allocator);
        self.mutex.lock();
        try self.streams.put(expected_id, ms_ptr);
        self.mutex.unlock();
        return ms_ptr;
    }

    pub fn sendFrame(self: *Muxer, stream_id: u64, kind: StreamKind, data: []const u8) !void {
        // Frame layout: [kind:1][stream_id:8][data]
        var header: [9]u8 = undefined;
        header[0] = @intFromEnum(kind);
        std.mem.writeInt(u64, header[1..9], stream_id, .big);
        self.mutex.lock();
        defer self.mutex.unlock();
        try self.transport.writeAll(&header);
        try self.transport.writeAll(data);
        // Flush marker: 0-byte terminator not needed; we use length-prefixed frames
    }

    /// Start the reader loop. Spawns a thread that reads frames from the transport
    /// and dispatches them to the appropriate muxed stream.
    pub fn startReader(self: *Muxer) !void {
        self.reader_thread = try std.Thread.spawn(.{}, readerLoop, .{self});
    }

    fn readerLoop(self: *Muxer) void {
        while (true) {
            // Read length-prefixed frame from transport
            const frame = self.transport.readFrame(self.allocator) catch break;
            defer self.allocator.free(frame);
            if (frame.len < 9) continue;
            const kind: StreamKind = @enumFromInt(frame[0]);
            const stream_id = std.mem.readInt(u64, frame[1..9], .big);
            const payload = frame[9..];

            self.mutex.lock();
            const stream = self.streams.get(stream_id) orelse blk: {
                // Auto-accept new streams for RPC kind
                self.mutex.unlock();
                if (kind == .rpc or kind == .dht or kind == .pubsub or kind == .data or kind == .control or kind == .ping) {
                    const ms_ptr = self.allocator.create(MuxedStream) catch continue;
                    ms_ptr.* = MuxedStream.init(self, stream_id, kind, self.allocator);
                    self.mutex.lock();
                    const gop = self.streams.getOrPut(stream_id) catch continue;
                    if (!gop.found_existing) {
                        gop.value_ptr.* = ms_ptr;
                    } else {
                        ms_ptr.deinit();
                        self.allocator.destroy(ms_ptr);
                    }
                    const s = gop.value_ptr.*;
                    self.mutex.unlock();
                    s.mutex.lock();
                    s.incoming.writeAll(payload) catch {};
                    s.cond.broadcast();
                    s.mutex.unlock();
                    continue;
                }
                continue;
            };
            self.mutex.unlock();
            stream.mutex.lock();
            stream.incoming.writeAll(payload) catch {};
            stream.cond.broadcast();
            stream.mutex.unlock();
        }
        // Mark all streams closed
        self.mutex.lock();
        var it = self.streams.valueIterator();
        while (it.next()) |s| {
            s.*.mutex.lock();
            s.*.closed = true;
            s.*.cond.broadcast();
            s.*.mutex.unlock();
        }
        self.closed = true;
        self.mutex.unlock();
    }

    pub fn join(self: *Muxer) void {
        if (self.reader_thread) |t| t.join();
    }
};

test "muxer basic" {
    // Basic allocation test
    const alloc = std.testing.allocator;
    var underlying: trans.Stream = undefined;
    var muxer = Muxer.init(alloc, &underlying);
    defer muxer.deinit();
    try std.testing.expect(muxer.streams.count() == 0);
}
