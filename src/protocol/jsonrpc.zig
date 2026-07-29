//! JSON-RPC 2.0 implementation.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Value = std.json.Value;
pub const ObjectMap = std.json.ObjectMap;
pub const Array = std.json.Array;

pub const Request = struct {
    jsonrpc: []const u8 = "2.0",
    method: []const u8,
    params: ?Value = null,
    id: ?Value = null,
};

pub const Response = struct {
    jsonrpc: []const u8 = "2.0",
    result: ?Value = null,
    error: ?ErrorInfo = null,
    id: ?Value = null,
};

pub const ErrorInfo = struct {
    code: i64,
    message: []const u8,
    data: ?Value = null,
};

pub const Notification = struct {
    jsonrpc: []const u8 = "2.0",
    method: []const u8,
    params: ?Value = null,
};

/// Parse a JSON-RPC message from a string. Returns tagged union.
pub const ParsedMessage = union(enum) {
    request: Request,
    response: Response,
    notification: Notification,
    invalid: []const u8,

    pub fn deinit(self: *ParsedMessage, _: Allocator) void {
        // JSON values are owned by the parsed document; caller frees the document.
        _ = self;
    }
};

pub fn parse(alloc: Allocator, raw: []const u8) !ParsedMessage {
    var parsed = try std.json.parseFromSlice(Value, alloc, raw, .{});
    defer parsed.deinit();
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return .{ .invalid = "not an object" },
    };
    const has_method = obj.contains("method");
    const has_result = obj.contains("result");
    const has_error = obj.contains("error");
    if (has_method) {
        const method_v = obj.get("method").?;
        const method = switch (method_v) {
            .string => |s| s,
            else => return .{ .invalid = "method not string" },
        };
        const params = obj.get("params");
        const id_v = obj.get("id");
        if (id_v == null) {
            return .{ .notification = .{ .method = method, .params = if (params) |p| try cloneValue(alloc, p) else null } };
        }
        return .{ .request = .{
            .method = method,
            .params = if (params) |p| try cloneValue(alloc, p) else null,
            .id = try cloneValue(alloc, id_v.?),
        } };
    }
    if (has_result or has_error) {
        const id_v = obj.get("id");
        return .{ .response = .{
            .result = if (has_result) try cloneValue(alloc, obj.get("result").?) else null,
            .error = if (has_error) blk: {
                const eo = switch (obj.get("error").?) {
                    .object => |o| o,
                    else => return .{ .invalid = "error not object" },
                };
                const code = switch (eo.get("code") orelse return .{ .invalid = "missing code" }) {
                    .integer => |n| n,
                    .number_string => |s| std.fmt.parseInt(i64, s, 10) catch 0,
                    .float => |f| @intFromFloat(f),
                    else => 0,
                };
                const message = switch (eo.get("message") orelse return .{ .invalid = "missing message" }) {
                    .string => |s| s,
                    else => "unknown",
                };
                const data = eo.get("data");
                break :blk .{ .code = code, .message = message, .data = if (data) |d| try cloneValue(alloc, d) else null };
            } else null,
            .id = if (id_v) |v| try cloneValue(alloc, v) else null,
        } };
    }
    return .{ .invalid = "unrecognized" };
}

fn cloneValue(alloc: Allocator, v: Value) error{OutOfMemory}!Value {
    return switch (v) {
        .null => .null,
        .bool => |b| .{ .bool = b },
        .integer => |n| .{ .integer = n },
        .float => |f| .{ .float = f },
        .number_string => |s| .{ .number_string = try dupStr(alloc, s) },
        .string => |s| .{ .string = try dupStr(alloc, s) },
        .array => |a| blk: {
            var arr = Array.init(alloc);
            for (a.items) |item| try arr.append(try cloneValue(alloc, item));
            break :blk .{ .array = arr };
        },
        .object => |o| blk: {
            var obj = ObjectMap.init(alloc);
            var it = o.iterator();
            while (it.next()) |kv| {
                try obj.put(try dupStr(alloc, kv.key_ptr.*), try cloneValue(alloc, kv.value_ptr.*));
            }
            break :blk .{ .object = obj };
        },
    };
}

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

pub fn stringify(alloc: Allocator, v: Value) ![]const u8 {
    return try std.json.stringifyAlloc(alloc, v, .{});
}

pub fn writeResponse(alloc: Allocator, id: ?Value, result: Value) ![]const u8 {
    var obj = ObjectMap.init(alloc);
    try obj.put("jsonrpc", .{ .string = try dupStr(alloc, "2.0") });
    try obj.put("result", try cloneValue(alloc, result));
    if (id) |i| try obj.put("id", try cloneValue(alloc, i));
    const v: Value = .{ .object = obj };
    return try stringify(alloc, v);
}

pub fn writeError(alloc: Allocator, id: ?Value, code: i64, message: []const u8, data: ?Value) ![]const u8 {
    var err_obj = ObjectMap.init(alloc);
    try err_obj.put("code", .{ .integer = code });
    try err_obj.put("message", .{ .string = try dupStr(alloc, message) });
    if (data) |d| try err_obj.put("data", try cloneValue(alloc, d));
    var obj = ObjectMap.init(alloc);
    try obj.put("jsonrpc", .{ .string = try dupStr(alloc, "2.0") });
    try obj.put("error", .{ .object = err_obj });
    if (id) |i| try obj.put("id", try cloneValue(alloc, i));
    const v: Value = .{ .object = obj };
    return try stringify(alloc, v);
}

test "jsonrpc parse request" {
    const alloc = std.testing.allocator;
    const raw = "{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":[1,2],\"id\":1}";
    const parsed = try parse(alloc, raw);
    switch (parsed) {
        .request => |r| {
            try std.testing.expect(std.mem.eql(u8, r.method, "add"));
            try std.testing.expect(r.id != null);
        },
        else => return error.Unexpected,
    }
}
