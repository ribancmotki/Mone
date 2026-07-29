//! Cryptography module: Ed25519 identity, JWT verification, Datalog tokens.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const ed25519 = @import("ed25519.zig");
pub const jwt = @import("jwt.zig");
pub const biscuit = @import("biscuit.zig");

test "crypto module smoke" {
    _ = ed25519;
    _ = jwt;
    _ = biscuit;
}
