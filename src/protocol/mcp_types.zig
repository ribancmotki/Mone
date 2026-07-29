//! Model Context Protocol (MCP) types: tools, prompts, resources.
const std = @import("std");
const Allocator = std.mem.Allocator;
const jr = @import("jsonrpc.zig");

pub const Tool = struct {
    name: []const u8,
    description: []const u8,
    input_schema: jr.Value, // JSON schema
    output_schema: ?jr.Value = null,
};

pub const ToolCallResult = struct {
    content: []jr.Value,
    is_error: bool = false,
};

pub const Prompt = struct {
    name: []const u8,
    description: []const u8,
    arguments: []jr.Value,
};

pub const Resource = struct {
    uri: []const u8,
    name: []const u8,
    description: []const u8,
    mime_type: []const u8,
};

/// Build a JSON schema Value from a simple description.
pub fn buildSchema(alloc: Allocator, type_name: []const u8, description: []const u8, properties: ?jr.Value, required: ?jr.Value) !jr.Value {
    var obj = jr.ObjectMap.init(alloc);
    try obj.put("type", .{ .string = try dupStr(alloc, type_name) });
    try obj.put("description", .{ .string = try dupStr(alloc, description) });
    if (properties) |p| try obj.put("properties", try jr.cloneValue(alloc, p));
    if (required) |r| try obj.put("required", try jr.cloneValue(alloc, r));
    return .{ .object = obj };
}

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

/// Serialize a Tool to a JSON Value for transmission.
pub fn toolToValue(alloc: Allocator, tool: Tool) !jr.Value {
    var obj = jr.ObjectMap.init(alloc);
    try obj.put("name", .{ .string = try dupStr(alloc, tool.name) });
    try obj.put("description", .{ .string = try dupStr(alloc, tool.description) });
    try obj.put("inputSchema", try jr.cloneValue(alloc, tool.input_schema));
    if (tool.output_schema) |o| try obj.put("outputSchema", try jr.cloneValue(alloc, o));
    return .{ .object = obj };
}

/// Parse a Tool from a JSON Value.
pub fn valueToTool(alloc: Allocator, v: jr.Value) !Tool {
    const obj = switch (v) {
        .object => |o| o,
        else => return error.InvalidTool,
    };
    const name = switch (obj.get("name") orelse return error.MissingName) {
        .string => |s| try dupStr(alloc, s),
        else => return error.InvalidName,
    };
    const description = switch (obj.get("description") orelse return error.MissingDescription) {
        .string => |s| try dupStr(alloc, s),
        else => return error.InvalidDescription,
    };
    const input_schema = try jr.cloneValue(alloc, obj.get("inputSchema") orelse return error.MissingInputSchema);
    return .{ .name = name, .description = description, .input_schema = input_schema };
}
