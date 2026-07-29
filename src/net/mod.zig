//! P2P networking stack: multiaddress, transports, multiplexing, connection gater.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const multiaddr = @import("multiaddr.zig");
pub const transport = @import("transport.zig");
pub const multiplex = @import("multiplex.zig");
pub const gater = @import("gater.zig");
pub const dht = @import("dht.zig");
pub const pubsub = @import("pubsub.zig");

test "net module smoke" {
    _ = multiaddr;
    _ = transport;
    _ = multiplex;
    _ = gater;
    _ = dht;
    _ = pubsub;
}
