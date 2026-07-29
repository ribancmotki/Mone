//! Minimal HTTP/1.1 server and client for OIDC, SSE, and admin APIs.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Method = enum { GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, UNKNOWN };

pub fn parseMethod(s: []const u8) Method {
    if (std.mem.eql(u8, s, "GET")) return .GET;
    if (std.mem.eql(u8, s, "POST")) return .POST;
    if (std.mem.eql(u8, s, "PUT")) return .PUT;
    if (std.mem.eql(u8, s, "DELETE")) return .DELETE;
    if (std.mem.eql(u8, s, "PATCH")) return .PATCH;
    if (std.mem.eql(u8, s, "HEAD")) return .HEAD;
    if (std.mem.eql(u8, s, "OPTIONS")) return .OPTIONS;
    return .UNKNOWN;
}

pub const Request = struct {
    method: Method,
    path: []const u8,
    headers: std.StringHashMap([]const u8),
    body: []const u8,
    allocator: Allocator,

    pub fn deinit(self: *Request) void {
        var it = self.headers.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            self.allocator.free(kv.value_ptr.*);
        }
        self.headers.deinit();
        self.allocator.free(self.body);
    }

    pub fn header(self: Request, name: []const u8) ?[]const u8 {
        var it = self.headers.iterator();
        while (it.next()) |kv| {
            if (std.ascii.eqlIgnoreCase(kv.key_ptr.*, name)) return kv.value_ptr.*;
        }
        return null;
    }

    pub fn queryParam(self: Request, name: []const u8) ?[]const u8 {
        const q = std.mem.indexOfScalar(u8, self.path, '?') orelse return null;
        const query = self.path[q + 1 ..];
        var pairs = std.mem.splitScalar(u8, query, '&');
        while (pairs.next()) |pair| {
            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            const k = pair[0..eq];
            const v = pair[eq + 1 ..];
            if (std.mem.eql(u8, k, name)) return v;
        }
        return null;
    }
};

pub const Response = struct {
    status: u16,
    headers: std.StringHashMap([]const u8),
    body: []const u8,
    allocator: Allocator,

    pub fn init(alloc: Allocator, status: u16) Response {
        return .{
            .status = status,
            .headers = std.StringHashMap([]const u8).init(alloc),
            .body = &.{},
            .allocator = alloc,
        };
    }

    pub fn deinit(self: *Response) void {
        var it = self.headers.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            self.allocator.free(kv.value_ptr.*);
        }
        self.headers.deinit();
        self.allocator.free(self.body);
    }

    pub fn setHeader(self: *Response, name: []const u8, value: []const u8) !void {
        const n = try dupStr(self.allocator, name);
        const v = try dupStr(self.allocator, value);
        try self.headers.put(n, v);
    }

    pub fn setBody(self: *Response, body: []const u8) !void {
        self.allocator.free(self.body);
        const b = try self.allocator.alloc(u8, body.len);
        @memcpy(b, body);
        self.body = b;
    }

    pub fn jsonBody(self: *Response, value: anytype) !void {
        const s = try std.json.stringifyAlloc(self.allocator, value, .{});
        defer self.allocator.free(s);
        try self.setBody(s);
        try self.setHeader("Content-Type", "application/json");
    }
};

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

/// Parse an HTTP request from a reader. Reads headers, then Content-Length body.
pub fn parseRequest(alloc: Allocator, reader: anytype) !Request {
    var line_buf: [8192]u8 = undefined;
    const first_line = reader.readUntilDelimiter(&line_buf, '\n') catch return error.BadRequest;
    const fl = std.mem.trimRight(u8, first_line, "\r");
    var parts = std.mem.splitScalar(u8, fl, ' ');
    const method_s = parts.next() orelse return error.BadRequest;
    const path = parts.next() orelse return error.BadRequest;
    const method = parseMethod(method_s);

    var headers = std.StringHashMap([]const u8).init(alloc);
    var content_length: usize = 0;
    while (true) {
        const line = reader.readUntilDelimiter(&line_buf, '\n') catch break;
        const trimmed = std.mem.trimRight(u8, line, "\r");
        if (trimmed.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse continue;
        const name = std.mem.trimRight(u8, trimmed[0..colon], " ");
        const value = std.mem.trimLeft(u8, trimmed[colon + 1 ..], " ");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch 0;
        }
        const n = try dupStr(alloc, name);
        const v = try dupStr(alloc, value);
        headers.put(n, v) catch {
            alloc.free(n);
            alloc.free(v);
        };
    }
    const body = try alloc.alloc(u8, content_length);
    if (content_length > 0) {
        reader.readNoEof(body) catch |err| {
            alloc.free(body);
            return err;
        };
    }
    const path_dup = try dupStr(alloc, path);
    return .{
        .method = method,
        .path = path_dup,
        .headers = headers,
        .body = body,
        .allocator = alloc,
    };
}

/// Write an HTTP/1.1 response to a writer.
pub fn writeResponse(writer: anytype, resp: Response) !void {
    try writer.print("HTTP/1.1 {} {s}\r\n", .{ resp.status, statusText(resp.status) });
    var it = resp.headers.iterator();
    while (it.next()) |kv| {
        try writer.print("{s}: {s}\r\n", .{ kv.key_ptr.*, kv.value_ptr.* });
    }
    try writer.print("Content-Length: {}\r\n\r\n", .{resp.body.len});
    if (resp.body.len > 0) try writer.writeAll(resp.body);
}

fn statusText(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        else => "Unknown",
    };
}

/// HTTP server: listens on address, dispatches to handler.
pub const Handler = *const fn (ctx: *anyopaque, req: *Request, resp: *Response) anyerror!void;

pub const HttpServer = struct {
    allocator: Allocator,
    listener: std.net.Server,
    handler: Handler,
    ctx: *anyopaque,
    running: bool = false,
    accept_thread: ?std.Thread = null,

    pub fn init(alloc: Allocator, addr: std.net.Address, handler: Handler, ctx: *anyopaque) !HttpServer {
        const listener = try addr.listen(.{ .reuse_address = true, .kernel_backlog = 128 });
        return .{
            .allocator = alloc,
            .listener = listener,
            .handler = handler,
            .ctx = ctx,
        };
    }

    pub fn deinit(self: *HttpServer) void {
        self.running = false;
        self.listener.deinit();
    }

    pub fn start(self: *HttpServer) !void {
        self.running = true;
        self.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{self});
    }

    pub fn join(self: *HttpServer) void {
        if (self.accept_thread) |t| t.join();
    }

    fn acceptLoop(self: *HttpServer) void {
        while (self.running) {
            const conn = self.listener.accept() catch |err| {
                if (err == error.ConnectionAborted) continue;
                break;
            };
            const handler = self.handler;
            const ctx = self.ctx;
            const t = try std.Thread.spawn(.{}, handleConnection, .{ self.allocator, handler, ctx, conn.stream }) catch continue;
            t.detach();
        }
    }

    fn handleConnection(alloc: Allocator, handler: Handler, ctx: *anyopaque, stream: std.net.Stream) void {
        defer stream.close();
        var arena = std.heap.ArenaAllocator.init(alloc);
        defer arena.deinit();
        const a = arena.allocator();
        const reader = stream.reader();
        var req = parseRequest(a, reader) catch return;
        defer req.deinit();
        var resp = Response.init(a, 200);
        defer resp.deinit();
        handler(ctx, &req, &resp) catch |err| {
            resp.status = 500;
            const msg = std.fmt.allocPrint(a, "error: {}", .{err}) catch return;
            resp.setBody(msg) catch return;
        };
        const writer = stream.writer();
        writeResponse(writer, resp) catch {};
    }
};

/// Simple HTTP client for OIDC token fetching.
pub fn httpPost(alloc: Allocator, url: []const u8, body: []const u8, content_type: []const u8) ![]const u8 {
    // Parse URL: http://host:port/path
    const rest = if (std.mem.startsWith(u8, url, "http://")) url[7..] else if (std.mem.startsWith(u8, url, "https://")) url[8..] else url;
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    const host_port = rest[0..slash];
    const path = if (slash < rest.len) rest[slash..] else "/";
    const colon = std.mem.indexOfScalar(u8, host_port, ':') orelse return error.NoPort;
    const host = host_port[0..colon];
    const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch return error.InvalidPort;
    const addr = try std.net.Address.parseIp4(host, port);
    const stream = try std.net.tcpConnectToAddress(addr);
    defer stream.close();
    const w = stream.writer();
    try w.print("POST {s} HTTP/1.1\r\n", .{path});
    try w.print("Host: {s}:{}\r\n", .{ host, port });
    try w.print("Content-Type: {s}\r\n", .{content_type});
    try w.print("Content-Length: {}\r\n", .{body.len});
    try w.writeAll("Connection: close\r\n\r\n");
    try w.writeAll(body);
    // Read response
    const r = stream.reader();
    var line_buf: [4096]u8 = undefined;
    const status_line = r.readUntilDelimiter(&line_buf, '\n') catch return error.NoResponse;
    _ = status_line;
    var content_length: usize = 0;
    var chunked = false;
    while (true) {
        const line = r.readUntilDelimiter(&line_buf, '\n') catch break;
        const trimmed = std.mem.trimRight(u8, line, "\r");
        if (trimmed.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse continue;
        const name = trimmed[0..colon];
        const value = std.mem.trimLeft(u8, trimmed[colon + 1 ..], " ");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch 0;
        }
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding") and std.mem.eql(u8, value, "chunked")) {
            chunked = true;
        }
    }
    if (chunked) {
        var out = std.ArrayList(u8).init(alloc);
        while (true) {
            const size_line = r.readUntilDelimiter(&line_buf, '\n') catch break;
            const sl = std.mem.trimRight(u8, size_line, "\r");
            const size = std.fmt.parseInt(usize, sl, 16) catch break;
            if (size == 0) break;
            const buf = try out.addManyAsSlice(size);
            r.readNoEof(buf) catch break;
            _ = r.readUntilDelimiter(&line_buf, '\n') catch {};
        }
        return try out.toOwnedSlice();
    }
    const body_out = try alloc.alloc(u8, content_length);
    if (content_length > 0) try r.readNoEof(body_out);
    return body_out;
}

test "http parse request" {
    const alloc = std.testing.allocator;
    const raw = "POST /enroll HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"x\":1}";
    var fbs = std.io.fixedBufferStream(raw);
    var req = try parseRequest(alloc, fbs.reader());
    defer req.deinit();
    try std.testing.expectEqual(Method.POST, req.method);
    try std.testing.expect(std.mem.startsWith(u8, req.path, "/enroll"));
    try std.testing.expectEqual(@as(usize, 11), req.body.len);
}
