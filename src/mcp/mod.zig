//! Model Context Protocol server: tools, SSE, HTTP.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const server = @import("server.zig");
pub const tools = @import("tools.zig");
pub const service_registry = @import("service_registry.zig");
pub const inference_proxy = @import("inference_proxy.zig");
pub const http = @import("http.zig");

test "mcp module smoke" {
    _ = server;
    _ = tools;
    _ = service_registry;
    _ = inference_proxy;
    _ = http;
}
