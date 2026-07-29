//! Wire message types for P2P control plane.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const MessageType = enum(u8) {
    hello = 0,
    identify = 1,
    ping = 2,
    pong = 3,
    dht_find_node = 10,
    dht_find_value = 11,
    dht_put_value = 12,
    dht_response = 13,
    pubsub_subscribe = 20,
    pubsub_unsubscribe = 21,
    pubsub_publish = 22,
    pubsub_message = 23,
    rpc_request = 30,
    rpc_response = 31,
    data = 40,
    peer_ban = 50,
    key_rotate = 51,
};

pub const WireMessage = struct {
    msg_type: MessageType,
    peer_id: [32]u8,
    request_id: u64,
    payload: []const u8,

    pub fn serialize(self: WireMessage, alloc: Allocator) ![]u8 {
        var buf = std.ArrayList(u8).init(alloc);
        const w = buf.writer();
        try w.writeByte(@intFromEnum(self.msg_type));
        try w.writeAll(&self.peer_id);
        var rid: [8]u8 = undefined;
        std.mem.writeInt(u64, &rid, self.request_id, .big);
        try w.writeAll(&rid);
        var plen: [4]u8 = undefined;
        std.mem.writeInt(u32, &plen, @intCast(self.payload.len), .big);
        try w.writeAll(&plen);
        try w.writeAll(self.payload);
        return try buf.toOwnedSlice();
    }

    pub fn deserialize(alloc: Allocator, data: []const u8) !WireMessage {
        if (data.len < 1 + 32 + 8 + 4) return error.TooShort;
        const msg_type: MessageType = @enumFromInt(data[0]);
        const peer_id: [32]u8 = data[1..33].*;
        const request_id = std.mem.readInt(u64, data[33..41], .big);
        const payload_len = std.mem.readInt(u32, data[41..45], .big);
        if (data.len < 45 + payload_len) return error.TooShort;
        const payload = try alloc.alloc(u8, payload_len);
        @memcpy(payload, data[45 .. 45 + payload_len]);
        return .{
            .msg_type = msg_type,
            .peer_id = peer_id,
            .request_id = request_id,
            .payload = payload,
        };
    }

    pub fn deinit(self: *WireMessage, alloc: Allocator) void {
        if (self.payload.len > 0) alloc.free(self.payload);
    }
};

test "wire message round trip" {
    const alloc = std.testing.allocator;
    var pid: [32]u8 = [_]u8{7} ** 32;
    const msg: WireMessage = .{
        .msg_type = .ping,
        .peer_id = pid,
        .request_id = 42,
        .payload = "hello",
    };
    const bytes = try msg.serialize(alloc);
    defer alloc.free(bytes);
    var parsed = try WireMessage.deserialize(alloc, bytes);
    defer parsed.deinit(alloc);
    try std.testing.expectEqual(MessageType.ping, parsed.msg_type);
    try std.testing.expectEqual(@as(u64, 42), parsed.request_id);
    try std.testing.expect(std.mem.eql(u8, parsed.payload, "hello"));
}
