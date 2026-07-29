//! Built-in MCP tools exposed by the Node over the P2P network.
const std = @import("std");
const Allocator = std.mem.Allocator;
const jr = @import("../protocol/jsonrpc.zig");
const mcp = @import("../protocol/mcp_types.zig");
const mesh = @import("../mesh/node.zig");

/// Build the list of built-in tools available on a Node.
/// Caller owns the returned array and its contents.
pub fn builtinTools(alloc: Allocator) ![]mcp.Tool {
    const tools_list = [_]mcp.Tool{
        .{
            .name = "send_message",
            .description = "Send a direct message to a peer by peer ID.",
            .input_schema = try makeSchema(alloc, "object", "Send message args", .{
                .{ "peer_id", "string", "Base58 peer ID of the recipient.", true },
                .{ "message", "string", "Message payload.", true },
            }),
        },
        .{
            .name = "list_local_services",
            .description = "List services advertised by the local node.",
            .input_schema = try makeSchema(alloc, "object", "No arguments required.", &.{}),
        },
        .{
            .name = "discover_remote_services",
            .description = "Query the DHT to find remote services by kind or name.",
            .input_schema = try makeSchema(alloc, "object", "Discovery filter", .{
                .{ "kind", "string", "Service kind (e.g., 'mcp', 'inference').", false },
                .{ "name", "string", "Service name filter.", false },
                .{ "limit", "integer", "Max results (default 20).", false },
            }),
        },
        .{
            .name = "mesh_pubsub_broadcast",
            .description = "Publish a payload to a PubSub topic.",
            .input_schema = try makeSchema(alloc, "object", "Broadcast args", .{
                .{ "topic", "string", "PubSub topic name.", true },
                .{ "payload", "string", "String payload to broadcast.", true },
            }),
        },
        .{
            .name = "poll_messages",
            .description = "Poll pending PubSub messages on subscribed topics.",
            .input_schema = try makeSchema(alloc, "object", "Poll args", .{
                .{ "topic", "string", "Topic to poll.", true },
                .{ "limit", "integer", "Max messages (default 10).", false },
            }),
        },
        .{
            .name = "subscribe_topic",
            .description = "Subscribe to a PubSub topic.",
            .input_schema = try makeSchema(alloc, "object", "Subscribe args", .{
                .{ "topic", "string", "Topic name.", true },
            }),
        },
        .{
            .name = "get_mesh_info",
            .description = "Return connected peer count and DHT routing table size.",
            .input_schema = try makeSchema(alloc, "object", "No arguments.", &.{}),
        },
        .{
            .name = "find_remote_tools",
            .description = "Query a remote peer to list its available MCP tools.",
            .input_schema = try makeSchema(alloc, "object", "Query args", .{
                .{ "peer_id", "string", "Base58 peer ID to query.", true },
            }),
        },
        .{
            .name = "describe_remote_tool",
            .description = "Fetch the JSON schema for a specific remote tool.",
            .input_schema = try makeSchema(alloc, "object", "Describe args", .{
                .{ "peer_id", "string", "Base58 peer ID.", true },
                .{ "tool", "string", "Tool name.", true },
            }),
        },
        .{
            .name = "call_remote_tool",
            .description = "Execute a tool on a remote peer over the P2P network.",
            .input_schema = try makeSchema(alloc, "object", "Call args", .{
                .{ "peer_id", "string", "Base58 peer ID.", true },
                .{ "tool", "string", "Tool name.", true },
                .{ "arguments", "object", "Tool arguments as JSON object.", true },
            }),
        },
        .{
            .name = "connect_peer",
            .description = "Establish a direct P2P connection to a multiaddress.",
            .input_schema = try makeSchema(alloc, "object", "Connect args", .{
                .{ "multiaddress", "string", "Multiaddress to dial.", true },
            }),
        },
    };
    const out = try alloc.alloc(mcp.Tool, tools_list.len);
    for (tools_list, 0..) |t, i| {
        out[i] = .{
            .name = try dupStr(alloc, t.name),
            .description = try dupStr(alloc, t.description),
            .input_schema = try jr.cloneValue(alloc, t.input_schema),
        };
    }
    return out;
}

const Prop = struct { name: []const u8, type_: []const u8, desc: []const u8, required: bool };

fn makeSchema(alloc: Allocator, comptime type_: []const u8, description: []const u8, props: []const Prop) !jr.Value {
    var obj = jr.ObjectMap.init(alloc);
    try obj.put("type", .{ .string = try dupStr(alloc, type_) });
    try obj.put("description", .{ .string = try dupStr(alloc, description) });
    var props_obj = jr.ObjectMap.init(alloc);
    var required_arr = jr.Array.init(alloc);
    for (props) |p| {
        var p_obj = jr.ObjectMap.init(alloc);
        try p_obj.put("type", .{ .string = try dupStr(alloc, p.type_) });
        try p_obj.put("description", .{ .string = try dupStr(alloc, p.desc) });
        try props_obj.put(try dupStr(alloc, p.name), .{ .object = p_obj });
        if (p.required) try required_arr.append(.{ .string = try dupStr(alloc, p.name) });
    }
    try obj.put("properties", .{ .object = props_obj });
    try obj.put("required", .{ .array = required_arr });
    return .{ .object = obj };
}

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

test "builtin tools list" {
    const alloc = std.testing.allocator;
    const tools = try builtinTools(alloc);
    defer {
        for (tools) |*t| {
            alloc.free(t.name);
            alloc.free(t.description);
            // skip deep value free for test brevity
        }
        alloc.free(tools);
    }
    try std.testing.expect(tools.len >= 10);
}
