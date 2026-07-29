//! Service Registry: allows local processes to register tools via HTTP or stdio bridging.
const std = @import("std");
const Allocator = std.mem.Allocator;
const jr = @import("../protocol/jsonrpc.zig");
const mcp = @import("../protocol/mcp_types.zig");

pub const RegisteredTool = struct {
    name: []const u8,
    description: []const u8,
    input_schema: jr.Value,
    endpoint_url: ?[]const u8 = null, // HTTP endpoint
    stdio_process: ?*std.ChildProcess = null, // stdio bridged subprocess
    allocator: Allocator,

    pub fn deinit(self: *RegisteredTool) void {
        self.allocator.free(self.name);
        self.allocator.free(self.description);
        if (self.endpoint_url) |u| self.allocator.free(u);
        // Note: schema value cleanup is handled by caller (registry owns the map)
    }
};

pub const ServiceRegistry = struct {
    tools: std.StringHashMap(RegisteredTool),
    allocator: Allocator,
    mutex: std.Thread.Mutex = .{},

    pub fn init(alloc: Allocator) ServiceRegistry {
        return .{
            .tools = std.StringHashMap(RegisteredTool).init(alloc),
            .allocator = alloc,
        };
    }

    pub fn deinit(self: *ServiceRegistry) void {
        var it = self.tools.iterator();
        while (it.next()) |kv| {
            kv.value_ptr.deinit();
            self.allocator.free(kv.key_ptr.*);
        }
        self.tools.deinit();
    }

    pub fn register(self: *ServiceRegistry, tool: mcp.Tool, endpoint_url: ?[]const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const key = try dupStr(self.allocator, tool.name);
        const reg = RegisteredTool{
            .name = try dupStr(self.allocator, tool.name),
            .description = try dupStr(self.allocator, tool.description),
            .input_schema = try jr.cloneValue(self.allocator, tool.input_schema),
            .endpoint_url = if (endpoint_url) |u| try dupStr(self.allocator, u) else null,
            .allocator = self.allocator,
        };
        const gop = try self.tools.getOrPut(key);
        if (gop.found_existing) {
            self.allocator.free(key);
            gop.value_ptr.deinit();
            gop.value_ptr.* = reg;
        } else {
            gop.value_ptr.* = reg;
        }
    }

    pub fn list(self: *ServiceRegistry, alloc: Allocator) ![]mcp.Tool {
        self.mutex.lock();
        defer self.mutex.unlock();
        const out = try alloc.alloc(mcp.Tool, self.tools.count());
        var it = self.tools.valueIterator();
        var i: usize = 0;
        while (it.next()) |t| {
            out[i] = .{
                .name = try dupStr(alloc, t.name),
                .description = try dupStr(alloc, t.description),
                .input_schema = try jr.cloneValue(alloc, t.input_schema),
            };
            i += 1;
        }
        return out;
    }

    pub fn get(self: *ServiceRegistry, name: []const u8) ?RegisteredTool {
        self.mutex.lock();
        defer self.mutex.unlock();
        const t = self.tools.get(name) orelse return null;
        // Return a shallow copy (strings share lifetime with registry)
        return .{
            .name = t.name,
            .description = t.description,
            .input_schema = t.input_schema, // shallow
            .endpoint_url = t.endpoint_url,
            .stdio_process = t.stdio_process,
            .allocator = t.allocator,
        };
    }

    pub fn has(self: *ServiceRegistry, name: []const u8) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.tools.contains(name);
    }

    pub fn count(self: *ServiceRegistry) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.tools.count();
    }

    /// Invoke a registered tool. If the tool has an HTTP endpoint, POSTs JSON-RPC
    /// to that endpoint. Otherwise, returns an error.
    pub fn invoke(self: *ServiceRegistry, alloc: Allocator, name: []const u8, arguments: jr.Value) ![]const u8 {
        const tool = self.get(name) orelse return error.ToolNotFound;
        if (tool.endpoint_url) |url| {
            // Build JSON-RPC request
            var obj = jr.ObjectMap.init(alloc);
            try obj.put("jsonrpc", .{ .string = try dupStr(alloc, "2.0") });
            try obj.put("method", .{ .string = try dupStr(alloc, name) });
            try obj.put("params", try jr.cloneValue(alloc, arguments));
            try obj.put("id", .{ .integer = 1 });
            const v: jr.Value = .{ .object = obj };
            const body = try jr.stringify(alloc, v);
            defer alloc.free(body);
            const http = @import("http.zig");
            const resp = http.httpPost(alloc, url, body, "application/json") catch |err| {
                return err;
            };
            return resp;
        }
        return error.NoEndpoint;
    }
};

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

test "service registry register and list" {
    const alloc = std.testing.allocator;
    var reg = ServiceRegistry.init(alloc);
    defer reg.deinit();
    var schema_obj = jr.ObjectMap.init(alloc);
    try schema_obj.put("type", .{ .string = "object" });
    const tool: mcp.Tool = .{
        .name = "search",
        .description = "Search the web",
        .input_schema = .{ .object = schema_obj },
    };
    try reg.register(tool, null);
    try std.testing.expect(reg.count() == 1);
    try std.testing.expect(reg.has("search"));
    const tools = try reg.list(alloc);
    defer {
        for (tools) |*t| {
            alloc.free(t.name);
            alloc.free(t.description);
        }
        alloc.free(tools);
    }
    try std.testing.expect(tools.len == 1);
}
