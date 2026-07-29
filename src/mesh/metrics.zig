//! Prometheus-style metrics exposition.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const MetricType = enum { counter, gauge, histogram };

pub const Metric = struct {
    name: []const u8,
    help: []const u8,
    type_: MetricType,
    labels: []const struct { key: []const u8, value: []const u8 },
    value: f64,
};

pub const MetricsRegistry = struct {
    counters: std.StringHashMap(std.atomic.Value(u64)),
    gauges: std.StringHashMap(std.atomic.Value(f64)),
    allocator: Allocator,
    mutex: std.Thread.Mutex = .{},

    pub fn init(alloc: Allocator) MetricsRegistry {
        return .{
            .counters = std.StringHashMap(std.atomic.Value(u64)).init(alloc),
            .gauges = std.StringHashMap(std.atomic.Value(f64)).init(alloc),
            .allocator = alloc,
        };
    }

    pub fn deinit(self: *MetricsRegistry) void {
        var it = self.counters.keyIterator();
        while (it.next()) |k| self.allocator.free(k.*);
        self.counters.deinit();
        var it2 = self.gauges.keyIterator();
        while (it2.next()) |k| self.allocator.free(k.*);
        self.gauges.deinit();
    }

    pub fn registerCounter(self: *MetricsRegistry, name: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const key = try dupStr(self.allocator, name);
        const gop = try self.counters.getOrPut(key);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{ .raw = 0 };
        } else {
            self.allocator.free(key);
        }
    }

    pub fn incCounter(self: *MetricsRegistry, name: []const u8) void {
        if (self.counters.get(name)) |v| {
            _ = v.fetchAdd(1, .monotonic);
        }
    }

    pub fn addCounter(self: *MetricsRegistry, name: []const u8, amount: u64) void {
        if (self.counters.get(name)) |v| {
            _ = v.fetchAdd(amount, .monotonic);
        }
    }

    pub fn setGauge(self: *MetricsRegistry, name: []const u8, value: f64) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const key = try dupStr(self.allocator, name);
        const gop = try self.gauges.getOrPut(key);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{ .raw = value };
        } else {
            self.allocator.free(key);
            gop.value_ptr.*.store(value, .monotonic);
        }
    }

    /// Render metrics to Prometheus text format.
    pub fn render(self: *MetricsRegistry, alloc: Allocator) ![]const u8 {
        var buf = std.ArrayList(u8).init(alloc);
        const w = buf.writer();
        self.mutex.lock();
        defer self.mutex.unlock();
        var cit = self.counters.iterator();
        while (cit.next()) |kv| {
            try w.print("# HELP {s} Counter\n", .{kv.key_ptr.*});
            try w.print("# TYPE {s} counter\n", .{kv.key_ptr.*});
            try w.print("{s} {d}\n", .{ kv.key_ptr.*, kv.value_ptr.*.load(.monotonic) });
        }
        var git = self.gauges.iterator();
        while (git.next()) |kv| {
            try w.print("# HELP {s} Gauge\n", .{kv.key_ptr.*});
            try w.print("# TYPE {s} gauge\n", .{kv.key_ptr.*});
            try w.print("{s} {d:.6}\n", .{ kv.key_ptr.*, kv.value_ptr.*.load(.monotonic) });
        }
        return try buf.toOwnedSlice();
    }
};

fn dupStr(alloc: Allocator, s: []const u8) ![]const u8 {
    const d = try alloc.alloc(u8, s.len);
    @memcpy(d, s);
    return d;
}

test "metrics register and render" {
    const alloc = std.testing.allocator;
    var m = MetricsRegistry.init(alloc);
    defer m.deinit();
    try m.registerCounter("mesh_enrollments_total");
    m.incCounter("mesh_enrollments_total");
    m.incCounter("mesh_enrollments_total");
    try m.setGauge("mesh_connected_peers", 42.0);
    const rendered = try m.render(alloc);
    defer alloc.free(rendered);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "mesh_enrollments_total 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered, "mesh_connected_peers") != null);
}
