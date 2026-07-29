//! High-level mesh node: combines transport, DHT, pubsub, gater into a coherent node.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const node = @import("node.zig");
pub const policy = @import("policy.zig");
pub const metrics = @import("metrics.zig");

test "mesh module smoke" {
    _ = node;
    _ = policy;
    _ = metrics;
}
