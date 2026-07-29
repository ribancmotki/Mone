//! Thread-safe, ACID-ish key-value store using an append-only log file
//! with a CRC32 checksum per record. On startup, the log is replayed into
//! a HashMap index. Writes are flushed to disk before returning (durability).
const std = @import("std");
const Allocator = std.mem.Allocator;

const MAGIC: [4]u8 = [4]u8{ 0x4D, 0x45, 0x53, 0x48 }; // "MESH"
const VERSION: u8 = 1;
const OP_PUT: u8 = 0x01;
const OP_DEL: u8 = 0x02;

const RecordHeader = packed struct(u64) {
    magic: u32 = @bitCast(MAGIC),
    version: u8 = VERSION,
    op: u8,
    key_len: u16,
    value_len: u32,
};

pub const KVStore = struct {
    path: []const u8,
    file: std.fs.File,
    index: std.StringHashMap([]u8), // key -> owned value
    allocator: Allocator,
    mutex: std.Thread.Mutex = .{},
    closed: bool = false,

    pub fn init(alloc: Allocator, path: []const u8) !KVStore {
        const owned_path = try alloc.alloc(u8, path.len);
        @memcpy(owned_path, path);
        const file = try std.fs.cwd().createFile(path, .{ .read = true, .truncate = false });
        var store = KVStore{
            .path = owned_path,
            .file = file,
            .index = std.StringHashMap([]u8).init(alloc),
            .allocator = alloc,
        };
        try store.replayLog();
        return store;
    }

    pub fn deinit(self: *KVStore) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.file.close();
        var it = self.index.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            self.allocator.free(kv.value_ptr.*);
        }
        self.index.deinit();
        self.allocator.free(self.path);
        self.closed = true;
    }

    fn replayLog(self: *KVStore) !void {
        const contents = try self.file.readToEndAlloc(self.allocator, 1 << 30);
        defer self.allocator.free(contents);
        var offset: usize = 0;
        while (offset < contents.len) {
            if (offset + 12 > contents.len) break;
            // Read header: magic(4) + version(1) + op(1) + key_len(2) + value_len(4) = 12
            const magic_slice = contents[offset .. offset + 4];
            if (!std.mem.eql(u8, magic_slice, &MAGIC)) {
                offset += 1;
                continue;
            }
            const version = contents[offset + 4];
            if (version != VERSION) {
                offset += 1;
                continue;
            }
            const op = contents[offset + 5];
            const key_len: u16 = std.mem.readInt(u16, contents[offset + 6 .. offset + 8], .little);
            const value_len: u32 = std.mem.readInt(u32, contents[offset + 8 .. offset + 12], .little);
            const total: usize = 12 + key_len + value_len + 4; // +4 CRC
            if (offset + total > contents.len) break;
            const key_start = offset + 12;
            const value_start = key_start + key_len;
            const crc_start = value_start + value_len;
            const key = contents[key_start..value_start];
            const value = contents[value_start..crc_start];
            const stored_crc: u32 = std.mem.readInt(u32, contents[crc_start .. crc_start + 4], .little);
            // Verify CRC over header + key + value
            var crc = std.hash.Crc32.init();
            crc.update(contents[offset .. offset + 12]);
            crc.update(key);
            crc.update(value);
            const computed = crc.final();
            if (computed != stored_crc) {
                // Corrupt record; skip
                offset += 1;
                continue;
            }
            if (op == OP_PUT) {
                const k_dup = try self.allocator.alloc(u8, key.len);
                @memcpy(k_dup, key);
                const v_dup = try self.allocator.alloc(u8, value.len);
                @memcpy(v_dup, value);
                const gop = try self.index.getOrPut(k_dup);
                if (gop.found_existing) {
                    self.allocator.free(k_dup);
                    self.allocator.free(gop.value_ptr.*);
                    gop.value_ptr.* = v_dup;
                } else {
                    gop.value_ptr.* = v_dup;
                }
            } else if (op == OP_DEL) {
                if (self.index.fetchRemove(key)) |kv| {
                    self.allocator.free(kv.key);
                    self.allocator.free(kv.value);
                }
            }
            offset += total;
        }
        // Seek to end for appending
        try self.file.seekFromEnd(0);
    }

    pub fn get(self: *KVStore, alloc: Allocator, key: []const u8) !?[]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const v = self.index.get(key) orelse return null;
        const out = try alloc.alloc(u8, v.len);
        @memcpy(out, v);
        return out;
    }

    pub fn put(self: *KVStore, key: []const u8, value: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (key.len > 65535) return error.KeyTooLong;
        if (value.len > std.math.maxInt(u32)) return error.ValueTooLarge;
        // Append record
        var header: [12]u8 = undefined;
        @memcpy(header[0..4], &MAGIC);
        header[4] = VERSION;
        header[5] = OP_PUT;
        std.mem.writeInt(u16, header[6..8], @intCast(key.len), .little);
        std.mem.writeInt(u32, header[8..12], @intCast(value.len), .little);
        var crc = std.hash.Crc32.init();
        crc.update(&header);
        crc.update(key);
        crc.update(value);
        const crc_bytes: [4]u8 = @bitCast(@byteSwap(crc.final()));
        // Write atomically: all three buffers
        try self.file.writeAll(&header);
        try self.file.writeAll(key);
        try self.file.writeAll(value);
        try self.file.writeAll(&crc_bytes);
        try self.file.sync();
        // Update in-memory index
        const k_dup = try self.allocator.alloc(u8, key.len);
        @memcpy(k_dup, key);
        const v_dup = try self.allocator.alloc(u8, value.len);
        @memcpy(v_dup, value);
        const gop = try self.index.getOrPut(k_dup);
        if (gop.found_existing) {
            self.allocator.free(k_dup);
            self.allocator.free(gop.value_ptr.*);
            gop.value_ptr.* = v_dup;
        } else {
            gop.value_ptr.* = v_dup;
        }
    }

    pub fn delete(self: *KVStore, key: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (key.len > 65535) return error.KeyTooLong;
        var header: [12]u8 = undefined;
        @memcpy(header[0..4], &MAGIC);
        header[4] = VERSION;
        header[5] = OP_DEL;
        std.mem.writeInt(u16, header[6..8], @intCast(key.len), .little);
        std.mem.writeInt(u32, header[8..12], 0, .little);
        var crc = std.hash.Crc32.init();
        crc.update(&header);
        crc.update(key);
        const crc_bytes: [4]u8 = @bitCast(@byteSwap(crc.final()));
        try self.file.writeAll(&header);
        try self.file.writeAll(key);
        try self.file.writeAll(&crc_bytes);
        try self.file.sync();
        if (self.index.fetchRemove(key)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value);
        }
    }

    pub fn has(self: *KVStore, key: []const u8) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.index.contains(key);
    }

    pub fn count(self: *KVStore) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.index.count();
    }

    pub fn keys(self: *KVStore, alloc: Allocator) ![][]const u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const out = try alloc.alloc([]const u8, self.index.count());
        var it = self.index.keyIterator();
        var i: usize = 0;
        while (it.next()) |k| {
            out[i] = k.*;
            i += 1;
        }
        return out;
    }
};

test "kvstore put get delete" {
    const alloc = std.testing.allocator;
    const path = "test_kv.db";
    // Clean up any previous test file
    std.fs.cwd().deleteFile(path) catch {};
    var store = try KVStore.init(alloc, path);
    defer {
        store.deinit();
        std.fs.cwd().deleteFile(path) catch {};
    }
    try store.put("hello", "world");
    try store.put("foo", "bar");
    const v = try store.get(alloc, "hello");
    defer if (v) |vv| alloc.free(vv);
    try std.testing.expect(v != null);
    try std.testing.expect(std.mem.eql(u8, v.?, "world"));
    try store.delete("hello");
    const v2 = try store.get(alloc, "hello");
    defer if (v2) |vv| alloc.free(vv);
    try std.testing.expect(v2 == null);
    try std.testing.expect(store.count() == 1);

    // Reopen and verify persistence
    store.deinit();
    var store2 = try KVStore.init(alloc, path);
    defer store2.deinit();
    try std.testing.expect(store2.count() == 1);
    const v3 = try store2.get(alloc, "foo");
    defer if (v3) |vv| alloc.free(vv);
    try std.testing.expect(v3 != null and std.mem.eql(u8, v3.?, "bar"));
}
