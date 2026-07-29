//! YAML-like policy evaluation for Hub (enrollment) and Node (attenuation).
//! Uses a simple subset of YAML parsed manually to avoid external dependencies.
const std = @import("std");
const Allocator = std.mem.Allocator;
const jr = @import("../protocol/jsonrpc.zig");
const biscuit = @import("../crypto/biscuit.zig");

pub const Policy = struct {
    allocator: Allocator,
    rules: std.StringHashMap(jr.Value), // top-level keys -> parsed values

    pub fn init(alloc: Allocator) Policy {
        return .{
            .allocator = alloc,
            .rules = std.StringHashMap(jr.Value).init(alloc),
        };
    }

    pub fn deinit(self: *Policy) void {
        var it = self.rules.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
        }
        self.rules.deinit();
    }

    /// Parse a simple YAML subset:
    ///   key: value
    ///   key2:
    ///     - item1
    ///     - item2
    ///   key3:
    ///     subkey: subvalue
    pub fn parse(self: *Policy, input: []const u8) !void {
        var lines = std.mem.splitScalar(u8, input, '\n');
        var stack = std.ArrayList(struct { indent: usize, key: []const u8, obj: *jr.ObjectMap }).init(self.allocator);
        defer stack.deinit();

        var root = jr.ObjectMap.init(self.allocator);
        // We store a pointer to the current object map.
        var current_obj: *jr.ObjectMap = &root;
        var current_indent: usize = 0;
        var current_key: ?[]const u8 = null;
        var current_array: ?*jr.Array = null;

        // We'll keep all objects in a list for cleanup on error.
        var owned_objects = std.ArrayList(*jr.ObjectMap).init(self.allocator);
        defer {
            for (owned_objects.items) |o| {
                o.deinit();
                self.allocator.destroy(o);
            }
            owned_objects.deinit();
        }
        var owned_arrays = std.ArrayList(*jr.Array).init(self.allocator);
        defer {
            for (owned_arrays.items) |a| {
                a.deinit();
                self.allocator.destroy(a);
            }
            owned_arrays.deinit();
        }

        while (lines.next()) |raw_line| {
            // Strip comments
            const line_no_comment = blk: {
                var in_quote = false;
                for (raw_line, 0..) |c, i| {
                    if (c == '"') in_quote = !in_quote;
                    if (c == '#' and !in_quote) {
                        break :blk raw_line[0..i];
                    }
                }
                break :blk raw_line;
            };
            // Trim trailing whitespace
            const trimmed = std.mem.trimRight(u8, line_no_comment, " \t\r");
            if (trimmed.len == 0) continue;
            // Count leading spaces (2-space indent)
            var indent: usize = 0;
            while (indent < trimmed.len and trimmed[indent] == ' ') indent += 1;
            const content = trimmed[indent..];
            if (content.len == 0) continue;

            // Pop stack if we dedented
            while (stack.items.len > 0 and indent < stack.items[stack.items.len - 1].indent) {
                const top = stack.items[stack.items.len - 1];
                current_obj = top.obj;
                current_indent = top.indent;
                current_key = top.key;
                current_array = null;
                _ = stack.pop();
            }

            if (content[0] == '-') {
                // Array item
                const val = std.mem.trimLeft(u8, content[1..], " ");
                const parsed_val = try parseScalar(self.allocator, val);
                if (current_key) |ck| {
                    // Create or append to array under current_key in current_obj
                    const existing = current_obj.get(ck);
                    if (existing) |ev| {
                        switch (ev) {
                            .array => |*a| {
                                try a.append(parsed_val);
                            },
                            else => {
                                // Replace with array
                                var arr = try self.allocator.create(jr.Array);
                                arr.* = jr.Array.init(self.allocator);
                                try owned_arrays.append(arr);
                                try arr.append(parsed_val);
                                try current_obj.put(ck, .{ .array = arr.* });
                            },
                        }
                    } else {
                        var arr = try self.allocator.create(jr.Array);
                        arr.* = jr.Array.init(self.allocator);
                        try owned_arrays.append(arr);
                        try arr.append(parsed_val);
                        try current_obj.put(ck, .{ .array = arr.* });
                    }
                }
                continue;
            }

            // key: value
            const colon_pos = std.mem.indexOfScalar(u8, content, ':') orelse continue;
            const key = std.mem.trimRight(u8, content[0..colon_pos], " ");
            const value_part = std.mem.trimLeft(u8, content[colon_pos + 1 ..], " ");
            if (key.len == 0) continue;

            const key_dup = try dupStr(self.allocator, key);

            if (value_part.len == 0) {
                // Nested object or array follows
                // Push current state to stack, create new object
                const new_obj = try self.allocator.create(jr.ObjectMap);
                new_obj.* = jr.ObjectMap.init(self.allocator);
                try owned_objects.append(new_obj);
                try stack.append(.{ .indent = current_indent, .key = current_key, .obj = current_obj });
                // Put new_obj into current_obj under key_dup
                try current_obj.put(key_dup, .{ .object = new_obj.* });
                current_obj = new_obj;
                current_indent = indent;
                current_key = null;
                current_array = null;
                // For next-line array items, set current_key to key_dup so items go there
                // But we need to track: if the *next* thing is a nested object vs array.
                // Simpler: also set current_key = key_dup so array items attach to it.
                current_key = key_dup;
            } else {
                const v = try parseScalar(self.allocator, value_part);
                try current_obj.put(key_dup, v);
                current_key = key_dup;
            }
        }

        // Move root into rules map with special "__root__" key
        const root_key = try dupStr(self.allocator, "__root__");
        try self.rules.put(root_key, .{ .object = root });
    }

    pub fn root(self: *Policy) ?jr.ObjectMap {
        const v = self.rules.get("__root__") orelse return null;
        return switch (v.*) {
            .object => |o| o,
            else => null,
        };
    }

    /// Evaluate a simple claim against the policy. Returns true if the claim
    /// matches an allowlist entry under the given policy key (e.g., "roles").
    pub fn claimAllowed(self: *Policy, key: []const u8, claim_value: []const u8) bool {
        const r = self.root() orelse return true; // no policy = allow
        const v = r.get(key) orelse return true; // missing key = allow
        switch (v.*) {
            .string => |s| return std.mem.eql(u8, s, claim_value),
            .array => |a| {
                for (a.items) |item| {
                    switch (item) {
                        .string => |s| if (std.mem.eql(u8, s, claim_value)) return true,
                        else => {},
                    }
                }
                return false;
            },
            else => return false,
        }
    }

    /// Check that the token has the required facts based on policy keys.
    pub fn evaluateToken(self: *Policy, token: biscuit.Token) bool {
        const r = self.root() orelse return true;
        // Required roles
        if (r.get("required_roles")) |req_v| {
            switch (req_v.*) {
                .array => |a| {
                    for (a.items) |item| {
                        switch (item) {
                            .string => |s| {
                                const facts = token.factsByPredicate("role", self.allocator) catch return false;
                                defer {
                                    for (facts) |*f| f.deinit(self.allocator);
                                    self.allocator.free(facts);
                                }
                                var found = false;
                                for (facts) |f| {
                                    if (f.terms.len >= 1) {
                                        switch (f.terms[0]) {
                                            .str => |t| if (std.mem.eql(u8, t, s)) found = true,
                                            .sym => |t| if (std.mem.eql(u8, t, s)) found = true,
                                            else => {},
                                        }
                                    }
                                }
                                if (!found) return false;
                            },
                            else => {},
                        }
                    }
                },
                else => {},
            }
        }
        return true;
    }
};

fn parseScalar(alloc: Allocator, s: []const u8) !jr.Value {
    const trimmed = std.mem.trim(u8, s, " \t");
    if (trimmed.len == 0) return .{ .string = try dupStr(alloc, "") };
    // Quoted string
    if (trimmed.len >= 2 and trimmed[0] == '"' and trimmed[trimmed.len - 1] == '"') {
        return .{ .string = try dupStr(alloc, trimmed[1 .. trimmed.len - 1]) };
    }
    if (trimmed.len >= 2 and trimmed[0] == '\'' and trimmed[trimmed.len - 1] == '\'') {
        return .{ .string = try dupStr(alloc, trimmed[1 .. trimmed.len - 1]) };
    }
    // Boolean
    if (std.mem.eql(u8, trimmed, "true") or std.mem.eql(u8, trimmed, "yes")) return .{ .bool = true };
    if (std.mem.eql(u8, trimmed, "false") or std.mem.eql(u8, trimmed, "no")) return .{ .bool = false };
    if (std.mem.eql(u8, trimmed, "null") or std.mem.eql(u8, trimmed, "~")) return .null;
    // Integer
    const n = std.fmt.parseInt(i64, trimmed, 10) catch {
        // Float
        const f = std.fmt.parseFloat(f64, trimmed) catch {
            return .{ .string = try dupStr(alloc, trimmed) };
        };
        return .{ .float = f };
    };
    return .{ .integer = n };
}

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

test "policy parse and evaluate" {
    const alloc = std.testing.allocator;
    var p = Policy.init(alloc);
    defer p.deinit();
    const yaml =
        \\issuer: https://example.com
        \\audience: mesh
        \\required_roles:
        \\  - admin
        \\  - user
        \\max_token_lifetime: 3600
    ;
    try p.parse(yaml);
    try std.testing.expect(p.claimAllowed("required_roles", "admin"));
    try std.testing.expect(!p.claimAllowed("required_roles", "guest"));
    try std.testing.expect(p.claimAllowed("issuer", "https://example.com"));
    try std.testing.expect(!p.claimAllowed("issuer", "other"));
}
