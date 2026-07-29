//! Wire protocol: message framing, JSON-RPC 2.0, MCP types.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const wire = @import("wire.zig");
pub const jsonrpc = @import("jsonrpc.zig");
pub const mcp_types = @import("mcp_types.zig");

test "protocol module smoke" {
    _ = wire;
    _ = jsonrpc;
    _ = mcp_types;
}
