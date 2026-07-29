//! Embedded persistent key-value store (append-only log + in-memory index).
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const kv = @import("kv.zig");

test "storage module smoke" {
    _ = kv;
}
